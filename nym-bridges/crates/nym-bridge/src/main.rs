use anyhow::{Context, Result};
use clap::Parser;
use nym_bin_common::bin_info;
use tokio::net::{TcpListener, TcpStream};
use tokio::signal;
use tokio::task::JoinSet;
use tokio_util::sync::{CancellationToken, DropGuard};
use tracing::*;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::{future::IntoFuture, net::SocketAddr, path::PathBuf, time::Duration};

use nym_bridges::{
    config::{ForwardConfig, PersistedServerConfig, TransportServerConfig},
    forward::responder::process_udp,
    session::Session,
    transport::{quic, ssh, tls},
};

#[derive(Debug, Parser, PartialEq)]
#[command(author="Nymtech", version, long_version = pretty_build_info_static())]
struct Args {
    #[clap(
        short = 'c',
        long = "config",
        default_value = "/etc/nym/default-nym-node/bridges.toml"
    )]
    /// Specify the path to the config file to load. If no file path is provided, a default path
    /// will be assumed.
    config_path: PathBuf,

    #[clap(long)]
    /// Print the `<port>/<protocol>` pairs (one per line) that the configured transports listen on,
    /// then exit without starting any listeners. Used by packaging to manage firewall rules.
    print_ports: bool,
}

static PRETTY_BUILD_INFORMATION: OnceLock<String> = OnceLock::new();
// Helper for passing LONG_VERSION to clap
fn pretty_build_info_static() -> &'static str {
    PRETTY_BUILD_INFORMATION.get_or_init(|| bin_info!().pretty_print())
}

/// How long a peer has to complete its handshake, so that stalling cannot tie up a connection slot
/// indefinitely (slowloris).
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

/// How long a QUIC client then has to open its stream, which the server only sees once the client
/// sends its first datagram.
const STREAM_TIMEOUT: Duration = Duration::from_secs(30);

/// Pause after an `accept()` error, so that the accept loop does not spin.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);

/// Accepts a connection. Errors are retried after a pause: they come from the peer or from resource
/// pressure such as file descriptor exhaustion, and returning them would stop the listener for good.
async fn accept_tcp(listener: &TcpListener, transport: &str) -> (TcpStream, SocketAddr) {
    loop {
        match listener.accept().await {
            Ok(accepted) => return accepted,
            Err(e) => {
                warn!("accept error on {transport} listener: {e}; backing off");
                tokio::time::sleep(ACCEPT_BACKOFF).await;
            }
        }
    }
}

/// Has the kernel close the connection of a peer that vanished without closing it, for example by
/// losing its network. SSH and QUIC detect this themselves.
fn enable_keepalive(stream: &TcpStream) {
    let keepalive = socket2::TcpKeepalive::new().with_time(Duration::from_secs(60));
    if let Err(e) = socket2::SockRef::from(stream).set_tcp_keepalive(&keepalive) {
        warn!("failed to enable tcp keepalive: {e}");
    }
}

/// How long a failed transport waits before it is tried again.
const RETRY_INTERVAL: Duration = Duration::from_secs(30);

/// File descriptors left for listeners, logging and the runtime when deriving the total limit.
const RESERVED_DESCRIPTORS: u64 = 32;

/// Upper bound of the total limit for huge descriptor limits. An idle session takes up to about
/// 64 KiB, so this many take about 2 GiB.
const MAX_TOTAL_CONNECTIONS: usize = 32_768;

/// The total limit for a soft `RLIMIT_NOFILE` (`None` if unlimited). A TLS or SSH session holds two
/// descriptors, its peer's socket and its forward socket; a QUIC session only the latter.
fn total_connection_limit(descriptor_limit: Option<u64>) -> usize {
    let limit = descriptor_limit.map_or(u64::MAX, |n| n.saturating_sub(RESERVED_DESCRIPTORS) / 2);
    usize::try_from(limit)
        .unwrap_or(usize::MAX)
        .clamp(1, MAX_TOTAL_CONNECTIONS)
}

/// How much of a connection limit QUIC peers that haven't validated their source address may take.
/// The address can be forged, so past this share they are sent a Retry, leaving the rest to clients
/// that have proved they receive at theirs.
fn unvalidated_share(limit: usize) -> usize {
    limit / 2
}

/// The limit on concurrent connections across all transports.
#[derive(Clone)]
struct TotalConnections {
    open: Arc<AtomicUsize>,
    max: usize,
}

impl TotalConnections {
    fn new(max: usize) -> Self {
        Self {
            open: Arc::default(),
            max,
        }
    }

    /// Whether the slots open to peers of unvalidated address are used up.
    fn requires_validation(&self) -> bool {
        self.open.load(Ordering::Relaxed) >= unvalidated_share(self.max)
    }

    /// Reserve a slot, freed by dropping the guard. Returns `None` if all are taken.
    fn try_acquire(&self) -> Option<OpenConnectionGuard> {
        self.open
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |open| {
                (open < self.max).then_some(open + 1)
            })
            .ok()?;
        Some(OpenConnectionGuard(self.open.clone()))
    }
}

/// Counts one connection against a limit until dropped.
struct OpenConnectionGuard(Arc<AtomicUsize>);

impl OpenConnectionGuard {
    fn new(open_connections: Arc<AtomicUsize>) -> Self {
        open_connections.fetch_add(1, Ordering::Relaxed);
        Self(open_connections)
    }
}

impl Drop for OpenConnectionGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Spawns a task per transport. `token` is cancelled once all of them are failed at the same time.
fn spawn_transports(
    transports: Vec<TransportServerConfig>,
    fwd_cfg: ForwardConfig,
    connections: TotalConnections,
    token: &CancellationToken,
) -> JoinSet<()> {
    // held by each transport that is not failed: dropping the last one cancels the token
    let serving = Arc::new(token.clone().drop_guard());
    let mut tasks = JoinSet::new();
    for transport in transports {
        let (name, address) = match &transport {
            TransportServerConfig::QuicPlain(options) => ("quic", options.listen),
            TransportServerConfig::TlsPlain(options) => ("tls", options.listen),
            TransportServerConfig::SshPlain(options) => ("ssh", options.listen),
        };
        let (cloned_token, fwd_cfg, connections) =
            (token.clone(), fwd_cfg.clone(), connections.clone());
        let launch = move || {
            launch_listener(
                cloned_token.clone(),
                fwd_cfg.clone(),
                transport.clone(),
                connections.clone(),
            )
        };
        tasks.spawn(keep_running(
            name,
            address,
            token.clone(),
            serving.clone(),
            launch,
        ));
    }
    tasks
}

/// Runs a listener until `token` is cancelled, trying again after a pause whenever it fails.
/// Only the first of a run of identical errors is logged.
async fn keep_running<F: Future<Output = Result<()>>>(
    name: &str,
    address: SocketAddr,
    token: CancellationToken,
    mut serving: Arc<DropGuard>,
    launch: impl Fn() -> F,
) {
    let mut logged = String::new();
    while let Err(e) = launch().await {
        let reason = format!("{e:#}");
        if reason != logged {
            error!(
                "{name} listener on {address} failed: {reason}; will retry every {}s while \
                 another transport is working",
                RETRY_INTERVAL.as_secs()
            );
            logged = reason;
        }
        let others = Arc::downgrade(&serving);
        drop(serving);
        tokio::select! {
            _ = token.cancelled() => return,
            _ = tokio::time::sleep(RETRY_INTERVAL) => {}
        }
        let Some(guard) = others.upgrade() else {
            return;
        };
        serving = guard;
    }
}

async fn launch_listener(
    token: CancellationToken,
    fwd_cfg: ForwardConfig,
    transport: TransportServerConfig,
    connections: TotalConnections,
) -> Result<()> {
    match transport {
        TransportServerConfig::QuicPlain(options) => {
            launch_quic_listener(token, fwd_cfg, options, connections).await
        }
        TransportServerConfig::TlsPlain(options) => {
            launch_tls_listener(token, fwd_cfg, options, connections).await
        }
        TransportServerConfig::SshPlain(options) => {
            launch_ssh_listener(token, fwd_cfg, options, connections).await
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    let config = PersistedServerConfig::parse_file(&args.config_path)?;

    // handled before logging is initialized so that stdout contains only the port list
    if args.print_ports {
        for port in config.listen_ports() {
            println!("{port}");
        }
        return Ok(());
    }

    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .expect("Failed to install rustls crypto provider");
    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .init();

    // Setup for graceful shutdown
    let token = CancellationToken::new();

    // Launch the listener(s). A listener that fails is retried without disturbing the others, but
    // once none is left working the token is cancelled and the process exits.
    info!("starting up");
    let descriptor_limit = rustix::process::getrlimit(rustix::process::Resource::Nofile).current;
    let connections = TotalConnections::new(total_connection_limit(descriptor_limit));
    info!(
        "limiting concurrent connections to {} across all transports",
        connections.max
    );
    let mut transport_listeners =
        spawn_transports(config.transports, config.forward, connections, &token);

    info!("local forward running, waiting for shutdown");
    // ctrl_c is a clean, operator-initiated shutdown (exit 0). Anything else is an internal
    // failure that must exit non-zero, so that systemd's `Restart=on-failure` fires.
    let internal_failure = tokio::select! {
        signal = signal::ctrl_c() => {
            match signal{
                Ok(()) => {
                    info!("received shutdown signal");
                    token.cancel();
                }
                Err(err) => {
                    panic!("Unable to listen for shutdown signal: {err}");
                }
            }
            false
        }
        // pending until no listener is left working
        _ = async { while transport_listeners.join_next().await.is_some() {} } => {
            error!("all transport listeners have exited; nothing left to serve");
            token.cancel();
            true
        }
    };

    // Wait for any remaining listener tasks to react to cancellation.
    transport_listeners.join_all().await;

    if internal_failure {
        anyhow::bail!("nym-bridge shutting down after an internal failure");
    }
    Ok(())
}

async fn launch_quic_listener(
    token: CancellationToken,
    fwd_cfg: ForwardConfig,
    options: quic::ServerConfig,
    connections: TotalConnections,
) -> Result<()> {
    let endpoint = quic::create_endpoint(&options)?;
    let address = endpoint.local_addr()?;

    tracing::info!("quic transport listening on {}", address);

    loop {
        tokio::select! {
            // Use the provided token to listen to cancellation requests
            _ = token.cancelled() => {
                // The token was cancelled, task can shut down
                info!("quic listener shutting down");
                return Ok(())
            }
            r = endpoint.accept() => {
                match r {
                    Some(conn)=> {
                        let open_connections = endpoint.open_connections();

                        if options.connection_limit.is_some_and(|n| open_connections >= n) {
                            info!("refusing due to open connection limit");
                            conn.refuse();
                        // Both sides are canonicalized: a dual-stack `[::]` listener can report an
                        // IPv4 peer as an IPv4-mapped IPv6 address, which would otherwise never
                        // match an operator-configured plain IPv4 `block` value.
                        } else if Some(conn.remote_address().ip().to_canonical())
                            == options.block.map(|b| b.to_canonical())
                        {
                            info!("refusing blocked client IP address");
                            conn.refuse();
                        } else if !conn.remote_address_validated()
                            && (options.stateless_retry
                                || connections.requires_validation()
                                || options
                                    .connection_limit
                                    .is_some_and(|n| open_connections >= unvalidated_share(n)))
                        {
                            info!("requiring connection to validate its address");
                            // a failed retry drops the connection attempt, which refuses it
                            if let Err(err) = conn.retry() {
                                warn!("failed to send retry: {err}");
                            }
                        } else if let Some(slot) = connections.try_acquire() {
                            let session_cancel = token.clone();
                            let client_addr = conn.remote_address();
                            let fwd = fwd_cfg.clone();
                            // accepts now rather than in the task, so that
                            // `open_connections` includes it for the next attempt
                            let conn = conn.into_future();
                            tokio::spawn(async move {
                                let _slot = slot;
                                handle_quic_connection(conn, client_addr, fwd, session_cancel).await;
                            });
                        } else {
                            info!("refusing due to total connection limit");
                            conn.refuse();
                        }

                    }
                    // the endpoint is gone for good, so accepting again would only spin
                    None => anyhow::bail!("quic endpoint closed"),
                }
            }
        }
    }
}

async fn launch_tls_listener(
    token: CancellationToken,
    fwd_cfg: ForwardConfig,
    options: tls::ServerConfig,
    connections: TotalConnections,
) -> Result<()> {
    let acceptor =
        tls::create_listener(&options).context("failed to initialize cryptographic config")?;

    let listener = TcpListener::bind(&options.listen).await?;
    tracing::info!("tls transport listening on {}", &options.listen);

    // Counted up on accept, down when the connection's task finishes.
    let open_connections = Arc::new(AtomicUsize::new(0));

    loop {
        tokio::select! {
            // Use the provided token to listen to cancellation requests
            _ = token.cancelled() => {
                // The token was cancelled, task can shut down
                info!("tls listener shutting down");
                return Ok(())
            }
            (stream, address) = accept_tcp(&listener, "tls") => {
                if options
                    .connection_limit
                    .is_some_and(|n| open_connections.load(Ordering::Relaxed) >= n)
                {
                    info!("refusing due to open connection limit");
                    continue;
                } else if Some(address.ip().to_canonical()) == options.block.map(|b| b.to_canonical()) {
                    info!("refusing blocked client IP address");
                    continue;
                }

                let Some(slot) = connections.try_acquire() else {
                    info!("refusing due to total connection limit");
                    continue;
                };

                enable_keepalive(&stream);
                let acceptor = acceptor.clone();
                let client_token = token.clone();
                let fwd = fwd_cfg.clone();
                // released on drop, when the handshake fails or the connection ends
                let slots = (slot, OpenConnectionGuard::new(open_connections.clone()));

                let fut = async move {
                    let stream = match tokio::time::timeout(
                        HANDSHAKE_TIMEOUT,
                        acceptor.accept(stream),
                    )
                    .await
                    {
                        Ok(Ok(stream)) => stream,
                        Ok(Err(e)) => {
                            warn!("tls handshake failed from {address}: {e}");
                            return Ok(());
                        }
                        Err(_elapsed) => {
                            warn!("tls handshake timed out from {address}");
                            return Ok(());
                        }
                    };
                    let session_cancel = client_token;

                    tokio::spawn(async move {
                        let _slots = slots;
                        handle_tls_connection(stream, address, fwd, session_cancel).await;
                    });

                    Ok(()) as Result<()>
                };

                tokio::spawn(async move {
                    if let Err(err) = fut.await {
                        eprintln!("{err:?}");
                    }
                });
            }
        }
    }
}

async fn launch_ssh_listener(
    token: CancellationToken,
    fwd_cfg: ForwardConfig,
    options: ssh::ServerConfig,
    connections: TotalConnections,
) -> Result<()> {
    let config =
        ssh::create_listener(&options).context("failed to initialize cryptographic config")?;
    let expected_username = options.expected_username();
    let expected_client_pubkey = options
        .client_auth_pubkey()
        .context("failed to derive expected client public key")?;

    let listener = TcpListener::bind(&options.listen).await?;
    tracing::info!("ssh transport listening on {}", &options.listen);

    // Counted up on accept, down when the connection's socket is dropped (see
    // `OpenConnectionGuard`), which can be later than the end of its handling task.
    let open_connections = Arc::new(AtomicUsize::new(0));

    loop {
        tokio::select! {
            // Use the provided token to listen to cancellation requests
            _ = token.cancelled() => {
                // The token was cancelled, task can shut down
                info!("ssh listener shutting down");
                return Ok(())
            }
            (stream, address) = accept_tcp(&listener, "ssh") => {
                if options
                    .connection_limit
                    .is_some_and(|n| open_connections.load(Ordering::Relaxed) >= n)
                {
                    info!("refusing due to open connection limit");
                    continue;
                } else if Some(address.ip().to_canonical()) == options.block.map(|b| b.to_canonical())
                {
                    info!("refusing blocked client IP address");
                    continue;
                }

                let Some(slot) = connections.try_acquire() else {
                    info!("refusing due to total connection limit");
                    continue;
                };

                let config = config.clone();
                let expected_username = expected_username.clone();
                let client_token = token.clone();
                let fwd = fwd_cfg.clone();
                // Both slots are handed to `ssh::accept`, which releases them when the socket is
                // actually closed: the SSH session can outlive this task.
                let slots = (slot, OpenConnectionGuard::new(open_connections.clone()));

                tokio::spawn(async move {
                    match tokio::time::timeout(
                        HANDSHAKE_TIMEOUT,
                        ssh::accept(
                            config,
                            expected_username,
                            expected_client_pubkey,
                            stream,
                            slots,
                        ),
                    )
                    .await
                    {
                        Ok(Ok(chan_stream)) => {
                            handle_ssh_connection(chan_stream, address, fwd, client_token).await;
                        }
                        Ok(Err(err)) => {
                            // `accept` can fail for reasons other than authentication (protocol
                            // errors, pre-auth timeouts) - the peer's IP is logged specifically
                            // for auth failures, in `ConnectionHandler`'s auth callbacks, not here.
                            warn!("ssh handshake failed: {err}");
                        }
                        Err(_elapsed) => {
                            // Peer stalled mid-handshake past HANDSHAKE_TIMEOUT - drop it so it
                            // can't hold a task/fd open indefinitely (slowloris).
                            warn!("ssh handshake timed out from {address}");
                        }
                    }
                });
            }
        }
    }
}

pub async fn handle_ssh_connection(
    stream: ssh::ServerChannelStream,
    transport_client_addr: SocketAddr,
    fwd_cfg: ForwardConfig,
    token: CancellationToken,
) {
    let session = Session::new(&fwd_cfg.address, &transport_client_addr);
    let span = info_span!(
        "connection",
        remote = %session.transport_remote(),
        session_id = %session.id()
    );
    async {
        debug!("accepted ssh connection");

        if let Err(err) = handle_ssh_connection_inner(stream, session, fwd_cfg, token).await {
            warn!("connection error: {err}");
        }
    }
    .instrument(span)
    .await;
}

async fn handle_ssh_connection_inner(
    stream: ssh::ServerChannelStream,
    session: Session,
    fwd_cfg: ForwardConfig,
    token: CancellationToken,
) -> Result<()> {
    let session_token = token.child_token();

    let local_sock = Arc::new(tokio::net::UdpSocket::bind("[::]:0").await?);
    local_sock.connect(fwd_cfg.address).await?;

    let (recv, send) = tokio::io::split(stream);
    process_udp(recv, send, local_sock, session.clone(), 1500, session_token).await;

    info!("end session:"); // in theory handle session logging stats on close

    Ok(())
}

pub async fn handle_tls_connection(
    conn: tokio_rustls::server::TlsStream<TcpStream>,
    transport_client_addr: SocketAddr,
    fwd_cfg: ForwardConfig,
    token: CancellationToken,
) {
    let session = Session::new(&fwd_cfg.address, &transport_client_addr);
    let span = info_span!(
        "connection",
        remote = %session.transport_remote(),
        session_id = %session.id()
    );
    async {
        debug!("accepted tls connection");

        if let Err(err) = handle_tls_connection_inner(conn, session, fwd_cfg, token).await {
            warn!("connection error: {err}");
        }
    }
    .instrument(span)
    .await;
}

async fn handle_tls_connection_inner(
    conn: tokio_rustls::server::TlsStream<TcpStream>,
    session: Session,
    fwd_cfg: ForwardConfig,
    token: CancellationToken,
) -> Result<()> {
    let session_token = token.child_token();

    let local_sock = Arc::new(tokio::net::UdpSocket::bind("[::]:0").await?);
    local_sock.connect(fwd_cfg.address).await?;

    let (recv, send) = tokio::io::split(conn);
    process_udp(recv, send, local_sock, session.clone(), 1500, session_token).await;

    info!("end session:"); // in theory handle session logging stats on close
    // debug!("stats: {:?}", session.stats());

    Ok(())
}

pub async fn handle_quic_connection(
    conn: quinn::IncomingFuture,
    transport_client_addr: SocketAddr,
    fwd_cfg: ForwardConfig,
    token: CancellationToken,
) {
    let session = Session::new(&fwd_cfg.address, &transport_client_addr);
    let span = info_span!(
        "connection",
        remote = %session.transport_remote(),
        session_id = %session.id()
    );
    async {
        debug!("accepted quic connection");

        if let Err(err) = handle_quic_connection_inner(conn, session, fwd_cfg, token).await {
            warn!("connection error: {err}");
        }
    }
    .instrument(span)
    .await;
}

/// Listen for one stream open in the established Quic connection and bidirectionally proxy the
/// traffic.
async fn handle_quic_connection_inner(
    conn: quinn::IncomingFuture,
    session: Session,
    fwd_cfg: ForwardConfig,
    token: CancellationToken,
) -> Result<()> {
    // dropping the connection attempt closes it
    let connection = tokio::time::timeout(HANDSHAKE_TIMEOUT, conn)
        .await
        .context("quic handshake timed out")??;

    info!("established");
    let Ok(stream) = tokio::time::timeout(STREAM_TIMEOUT, connection.accept_bi()).await else {
        connection.close(0u32.into(), b"timeout");
        anyhow::bail!("timed out waiting for the client to open a stream");
    };
    let (send, recv) = match stream {
        Err(quinn::ConnectionError::ApplicationClosed { .. }) => {
            info!("connection closed");
            return Ok(());
        }
        Err(e) => {
            return Err(e.into());
        }
        Ok(s) => s,
    };

    let session_token = token.child_token();

    let local_sock = Arc::new(tokio::net::UdpSocket::bind("[::]:0").await?);
    local_sock.connect(fwd_cfg.address).await?;

    process_udp(recv, send, local_sock, session.clone(), 1500, session_token).await;

    connection.close(0u32.into(), b"done");
    info!("end session"); // in theory handle session logging stats on close
    debug!("stats: {:?}", connection.stats());

    Ok(())
}

#[cfg(test)]
mod test {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[test]
    fn total_limit_follows_the_descriptor_limit() {
        for tiny in [0, 1, 32, 33, 34] {
            assert_eq!(total_connection_limit(Some(tiny)), 1, "{tiny}");
        }
        assert_eq!(total_connection_limit(Some(1024)), 496);
        assert_eq!(
            total_connection_limit(Some(65536)),
            32752.min(MAX_TOTAL_CONNECTIONS)
        );
        for huge in [Some(u64::MAX), None] {
            assert_eq!(total_connection_limit(huge), MAX_TOTAL_CONNECTIONS);
        }
    }

    #[test]
    fn total_connections_frees_slots_on_drop() {
        let connections = TotalConnections::new(2);
        assert!(!connections.requires_validation());
        let first = connections.try_acquire().unwrap();
        assert!(connections.requires_validation());
        let _second = connections.try_acquire().unwrap();
        assert!(connections.try_acquire().is_none());

        drop(first);
        assert!(connections.try_acquire().is_some());
        assert_eq!([0, 1, 2, 3, 4].map(unvalidated_share), [0, 0, 1, 1, 2]);
    }

    /// Identity key of 32 zero bytes.
    const TEST_IDENTITY_KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

    struct TestListener {
        address: SocketAddr,
        _stop: tokio_util::sync::DropGuard,
    }

    fn forward_config() -> ForwardConfig {
        ForwardConfig {
            address: "127.0.0.1:9".parse().unwrap(),
        }
    }

    fn free_address() -> SocketAddr {
        // a port free for both UDP and TCP
        std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
    }

    /// Runs `launch_quic_listener` on a free loopback port. Tests using it need the default
    /// single-threaded runtime.
    async fn quic_listener(
        connection_limit: Option<usize>,
        connections: &TotalConnections,
    ) -> TestListener {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let address = std::net::UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let options = quic::ServerConfig {
            listen: address,
            connection_limit,
            identity_key: Some(TEST_IDENTITY_KEY.into()),
            ..Default::default()
        };
        let token = CancellationToken::new();
        tokio::spawn(launch_quic_listener(
            token.clone(),
            forward_config(),
            options,
            connections.clone(),
        ));
        // lets the listener bind before anything is sent to it
        tokio::task::yield_now().await;
        TestListener {
            address,
            _stop: token.drop_guard(),
        }
    }

    async fn connect(address: SocketAddr) -> Result<quinn::Connection> {
        let id_pubkey = quic::ServerConfig {
            identity_key: Some(TEST_IDENTITY_KEY.into()),
            ..Default::default()
        }
        .get_id_pubkey()?;
        let options = quic::ClientOptions {
            addresses: vec![address],
            host: Some(nym_bridges::disguise::disguise_host(&id_pubkey)),
            id_pubkey,
        };
        Ok(quic::transport_conn(&options, |_| {}, Duration::from_secs(1)).await?)
    }

    /// The datagrams a real client opens a connection with.
    async fn first_flight() -> Vec<Vec<u8>> {
        let sink = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = tokio::spawn(connect(sink.local_addr().unwrap()));
        let mut buf = [0; 2048];
        let mut len = sink.recv(&mut buf).await.unwrap();
        let mut flight = Vec::new();
        loop {
            flight.push(buf[..len].to_vec());
            match tokio::time::timeout(Duration::from_millis(100), sink.recv(&mut buf)).await {
                Ok(next) => len = next.unwrap(),
                Err(_) => break,
            }
        }
        client.abort();
        flight
    }

    /// Opens `count` connections from 127.0.0.1 that never answer the server, which is all it sees
    /// of a forged source address. Returns whether each was answered with a Retry.
    async fn send_unanswered_hellos(server: SocketAddr, count: usize) -> Vec<bool> {
        let mut flights = Vec::new();
        for _ in 0..count {
            flights.push(first_flight().await);
        }
        // sent without yielding, so the listener finds them all queued at once
        let sockets: Vec<_> = flights
            .iter()
            .map(|flight| {
                let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
                for datagram in flight {
                    socket.send_to(datagram, server).unwrap();
                }
                socket.set_nonblocking(true).unwrap();
                tokio::net::UdpSocket::from_std(socket).unwrap()
            })
            .collect();

        let mut retried = Vec::new();
        for socket in sockets {
            let mut buf = [0; 2048];
            tokio::time::timeout(Duration::from_secs(1), socket.recv(&mut buf))
                .await
                .expect("no reply from the listener")
                .unwrap();
            // long header packet of type Retry
            retried.push(buf[0] & 0xb0 == 0xb0);
        }
        retried
    }

    async fn wait_for_open(connections: &TotalConnections, count: usize) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while connections.open.load(Ordering::Relaxed) != count {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("never reached {count} open connections"));
    }

    #[tokio::test]
    async fn quic_listener_sends_no_retry_when_unloaded() {
        let server = quic_listener(None, &TotalConnections::new(16)).await;
        assert_eq!(send_unanswered_hellos(server.address, 1).await, [false]);
    }

    #[tokio::test]
    async fn unanswered_quic_hellos_cannot_fill_the_total_limit() {
        for limit in [1, 2, 4] {
            let server = quic_listener(None, &TotalConnections::new(limit)).await;
            let retried = send_unanswered_hellos(server.address, limit * 2).await;
            connect(server.address).await.unwrap();
            let accepted = retried.iter().filter(|retry| !**retry).count();
            assert_eq!(accepted, limit / 2, "total limit {limit}");
        }
    }

    #[tokio::test]
    async fn unanswered_quic_hellos_cannot_fill_the_connection_limit() {
        for limit in [1, 2, 4] {
            let server = quic_listener(Some(limit), &TotalConnections::new(64)).await;
            let retried = send_unanswered_hellos(server.address, limit * 2).await;
            connect(server.address).await.unwrap();
            let accepted = retried.iter().filter(|retry| !**retry).count();
            assert_eq!(accepted, limit / 2, "connection limit {limit}");
        }
    }

    #[tokio::test]
    async fn quic_listener_with_a_zero_limit_refuses_clients() {
        let server = quic_listener(Some(0), &TotalConnections::new(16)).await;
        let err = connect(server.address).await.unwrap_err();
        assert!(err.to_string().contains("refused"), "{err}");
    }

    #[tokio::test]
    async fn stalled_quic_handshake_is_dropped() {
        let connections = TotalConnections::new(16);
        let server = quic_listener(None, &connections).await;
        send_unanswered_hellos(server.address, 1).await;
        wait_for_open(&connections, 1).await;

        tokio::time::pause();
        tokio::time::sleep(HANDSHAKE_TIMEOUT + Duration::from_secs(1)).await;
        assert_eq!(connections.open.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn quic_client_gets_one_stream_and_no_datagrams() {
        let server = quic_listener(None, &TotalConnections::new(16)).await;
        let connection = connect(server.address).await.unwrap();
        assert_eq!(connection.max_datagram_size(), None);

        let _stream = connection.open_bi().await.unwrap();
        let second = tokio::time::timeout(Duration::from_millis(200), connection.open_bi());
        assert!(second.await.is_err());
    }

    #[tokio::test]
    async fn keepalive_is_enabled() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        enable_keepalive(&stream);
        assert!(socket2::SockRef::from(&stream).keepalive().unwrap());
    }

    #[tokio::test]
    async fn quic_client_that_opens_no_stream_is_dropped() {
        let connections = TotalConnections::new(16);
        let server = quic_listener(None, &connections).await;
        let connection = connect(server.address).await.unwrap();
        wait_for_open(&connections, 1).await;

        // the client's keep-alives would hold the connection open for good
        tokio::time::pause();
        let reason = tokio::time::timeout(STREAM_TIMEOUT * 2, connection.closed())
            .await
            .expect("the connection was not closed");
        assert!(
            matches!(&reason, quinn::ConnectionError::ApplicationClosed(c) if c.reason == "timeout"),
            "{reason}"
        );
        wait_for_open(&connections, 0).await;
    }

    #[tokio::test]
    async fn total_limit_is_shared_across_transports() {
        let connections = TotalConnections::new(1);
        let quic = quic_listener(None, &connections).await;

        let (tls_address, ssh_address) = (free_address(), free_address());
        let token = CancellationToken::new();
        let _stop = token.clone().drop_guard();
        tokio::spawn(launch_tls_listener(
            token.clone(),
            forward_config(),
            tls::ServerConfig {
                listen: tls_address,
                identity_key: Some(TEST_IDENTITY_KEY.into()),
                ..Default::default()
            },
            connections.clone(),
        ));
        tokio::spawn(launch_ssh_listener(
            token.clone(),
            forward_config(),
            ssh::ServerConfig {
                listen: ssh_address,
                identity_key: Some(TEST_IDENTITY_KEY.into()),
                client_auth_key: Some(TEST_IDENTITY_KEY.into()),
                ..Default::default()
            },
            connections.clone(),
        ));
        tokio::task::yield_now().await;

        // a TLS peer that never sends a hello takes the only slot
        let stalled = TcpStream::connect(tls_address).await.unwrap();
        wait_for_open(&connections, 1).await;

        let refused = TcpStream::connect(ssh_address).await.unwrap();
        assert_eq!(read_first_byte(&refused).await, 0, "ssh was not refused");
        let err = connect(quic.address).await.unwrap_err();
        assert!(err.to_string().contains("refused"), "{err}");

        drop(stalled);
        wait_for_open(&connections, 0).await;
        let accepted = TcpStream::connect(ssh_address).await.unwrap();
        assert_eq!(read_first_byte(&accepted).await, 1, "ssh sent no banner");
    }

    /// The number of bytes read: 0 if the peer closed the connection without sending any.
    async fn read_first_byte(stream: &TcpStream) -> usize {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                stream.readable().await.unwrap();
                match stream.try_read(&mut [0]) {
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    result => return result.unwrap_or(0),
                }
            }
        })
        .await
        .expect("nothing from the listener")
    }

    fn tls_config(listen: SocketAddr) -> TransportServerConfig {
        tls::ServerConfig {
            listen,
            identity_key: Some(TEST_IDENTITY_KEY.into()),
            ..Default::default()
        }
        .into()
    }

    fn ssh_config(listen: SocketAddr) -> TransportServerConfig {
        ssh::ServerConfig {
            listen,
            identity_key: Some(TEST_IDENTITY_KEY.into()),
            client_auth_key: Some(TEST_IDENTITY_KEY.into()),
            ..Default::default()
        }
        .into()
    }

    /// Takes a port, so that no listener can bind it until the socket is dropped.
    fn taken_port() -> (std::net::TcpListener, SocketAddr) {
        let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = socket.local_addr().unwrap();
        (socket, address)
    }

    /// Lets `duration` pass at once. IO is left to real time, so that timeouts around it hold.
    async fn skip(duration: Duration) {
        tokio::time::pause();
        tokio::time::advance(duration).await;
        tokio::time::resume();
        tokio::task::yield_now().await;
    }

    #[tokio::test]
    async fn failed_transport_is_retried_without_disturbing_others() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let tls_address = free_address();
        let (blocker, ssh_address) = taken_port();
        let connections = TotalConnections::new(16);
        let token = CancellationToken::new();
        let _stop = token.clone().drop_guard();
        let _listeners = spawn_transports(
            vec![tls_config(tls_address), ssh_config(ssh_address)],
            forward_config(),
            connections.clone(),
            &token,
        );
        tokio::task::yield_now().await;

        // the port is still taken at the first retry
        skip(RETRY_INTERVAL + Duration::from_secs(1)).await;
        // a connection to the working transport, still in its handshake at the second one
        skip(RETRY_INTERVAL - HANDSHAKE_TIMEOUT / 2).await;
        let mut existing = TcpStream::connect(tls_address).await.unwrap();
        wait_for_open(&connections, 1).await;

        drop(blocker);
        skip(HANDSHAKE_TIMEOUT / 2).await;

        let ssh = TcpStream::connect(ssh_address).await.unwrap();
        assert_eq!(read_first_byte(&ssh).await, 1, "ssh sent no banner");
        let read = tokio::time::timeout(Duration::from_millis(100), existing.read_u8()).await;
        assert!(read.is_err(), "existing connection closed: {read:?}");
        assert!(!token.is_cancelled());
    }

    #[tokio::test(start_paused = true)]
    async fn all_transports_failing_cancels_at_once() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let (_first, first) = taken_port();
        let (_second, second) = taken_port();
        for transports in [
            vec![],
            vec![ssh_config(first)],
            vec![ssh_config(first), tls_config(second)],
        ] {
            let token = CancellationToken::new();
            let start = tokio::time::Instant::now();
            let listeners = spawn_transports(
                transports,
                forward_config(),
                TotalConnections::new(16),
                &token,
            );
            tokio::time::timeout(RETRY_INTERVAL * 2, listeners.join_all())
                .await
                .expect("still retrying with nothing served");
            assert!(token.is_cancelled());
            assert_eq!(start.elapsed(), Duration::ZERO);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn last_working_transport_failing_cancels_while_another_waits() {
        let token = CancellationToken::new();
        let serving = Arc::new(token.clone().drop_guard());
        let address = SocketAddr::from(([127, 0, 0, 1], 1));
        let lifetime = RETRY_INTERVAL + RETRY_INTERVAL / 2;
        let start = tokio::time::Instant::now();

        let broken = keep_running("first", address, token.clone(), serving.clone(), || async {
            anyhow::bail!("broken")
        });
        let dying = keep_running(
            "second",
            address,
            token.clone(),
            serving,
            move || async move {
                tokio::time::sleep(lifetime).await;
                anyhow::bail!("died")
            },
        );
        tokio::join!(broken, dying);

        assert!(token.is_cancelled());
        assert_eq!(start.elapsed(), lifetime);
    }

    #[tokio::test(start_paused = true)]
    async fn cancellation_ends_a_retry_wait() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let (_blocker, taken) = taken_port();
        let token = CancellationToken::new();
        let start = tokio::time::Instant::now();
        let listeners = spawn_transports(
            vec![tls_config(free_address()), ssh_config(taken)],
            forward_config(),
            TotalConnections::new(16),
            &token,
        );
        tokio::task::yield_now().await;
        assert!(!token.is_cancelled());

        token.cancel();
        listeners.join_all().await;
        assert_eq!(start.elapsed(), Duration::ZERO);
    }
}
