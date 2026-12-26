use anyhow::{Context, Result};
use clap::Parser;
use nym_bin_common::bin_info;
use tokio::net::TcpStream;
use tokio::signal;
use tokio_util::sync::CancellationToken;
use tracing::*;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::{
    future::IntoFuture,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    time::Duration,
};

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

/// Maximum time a peer is given to complete its TLS or SSH handshake before being dropped.
/// Without this, an unauthenticated peer can open a TCP connection and stall mid-handshake,
/// tying up a task and a file descriptor indefinitely (a slowloris: the TLS/SSH accept paths
/// otherwise have no pre-auth timeout).
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

/// Cap on concurrent connections applied to a transport whose `connection_limit` is unset.
/// Finite so that a flood cannot exhaust the process's file descriptors; operators can raise or
/// lower it via `connection_limit` in the config.
const DEFAULT_CONNECTION_LIMIT: usize = 2048;

/// How long to back off after a transient `accept()` error before trying again, so the accept
/// loop neither spins hot nor tears the listener down over recoverable resource pressure.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);

/// Classifies an `accept()` error as transient (recoverable) rather than fatal.
///
/// `ECONNABORTED`/`EINTR` are always recoverable. `EMFILE`(24)/`ENFILE`(23)/`ENOBUFS`(105) are
/// resource-pressure errors (e.g. a slowloris exhausting file descriptors) that must degrade the
/// listener gracefully instead of stopping it for good. Errno values are matched directly because
/// the standard library maps EMFILE/ENFILE to `ErrorKind::Uncategorized`.
fn is_transient_accept_error(e: &std::io::Error) -> bool {
    use std::io::ErrorKind;
    matches!(
        e.kind(),
        ErrorKind::ConnectionAborted | ErrorKind::Interrupted
    ) || matches!(e.raw_os_error(), Some(23) | Some(24) | Some(105))
}

/// Cap on concurrent connections from a single source IP, across all transports, applied when
/// `per_ip_connection_limit` is unset. A flood from one address (e.g. an SSH password-guessing
/// bot) can otherwise consume the whole `connection_limit` / file-descriptor budget on its own.
const DEFAULT_PER_IP_CONNECTION_LIMIT: usize = 64;

/// How much of a connection limit QUIC peers that haven't validated their source address may take.
/// The address can be forged, so past this share they are sent a Retry, leaving the rest to clients
/// that have proved they receive at theirs.
fn unvalidated_share(limit: usize) -> usize {
    limit / 2
}

/// Tracks concurrent connections per source IP and refuses a peer already at the limit. Shared
/// across all transports; each accepted connection holds a [`PerIpGuard`] for its lifetime, and
/// dropping the guard frees the slot.
#[derive(Clone)]
struct PerIpLimiter {
    counts: Arc<std::sync::Mutex<std::collections::HashMap<IpAddr, usize>>>,
    max: usize,
}

impl PerIpLimiter {
    /// `limit` is the configured `per_ip_connection_limit`. As with `connection_limit`, 0 refuses
    /// every connection.
    fn new(limit: Option<usize>) -> Self {
        Self {
            counts: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
            max: limit.unwrap_or(DEFAULT_PER_IP_CONNECTION_LIMIT),
        }
    }

    /// Whether `ip` has used up the slots open to a peer of unvalidated address.
    fn requires_validation(&self, ip: IpAddr) -> bool {
        let counts = self.counts.lock().expect("per-ip limiter mutex poisoned");
        let count = counts.get(&ip.to_canonical()).copied().unwrap_or(0);
        count >= unvalidated_share(self.max)
    }

    /// Reserve a slot for `ip` (canonicalized so an IPv4 peer and its IPv4-mapped IPv6 form share
    /// one budget, matching the `block` comparison elsewhere). Returns `None` if the IP is already
    /// at the limit.
    fn try_acquire(&self, ip: IpAddr) -> Option<PerIpGuard> {
        // Checked first so that refused peers never leave an entry in the map.
        if self.max == 0 {
            return None;
        }
        let ip = ip.to_canonical();
        let mut counts = self.counts.lock().expect("per-ip limiter mutex poisoned");
        let count = counts.entry(ip).or_insert(0);
        if *count >= self.max {
            return None;
        }
        *count += 1;
        Some(PerIpGuard {
            counts: self.counts.clone(),
            ip,
        })
    }
}

/// Releases a per-IP connection slot when dropped.
struct PerIpGuard {
    counts: Arc<std::sync::Mutex<std::collections::HashMap<IpAddr, usize>>>,
    ip: IpAddr,
}

impl Drop for PerIpGuard {
    fn drop(&mut self) {
        let mut counts = self.counts.lock().expect("per-ip limiter mutex poisoned");
        if let Some(count) = counts.get_mut(&self.ip) {
            *count -= 1;
            if *count == 0 {
                counts.remove(&self.ip);
            }
        }
    }
}

/// Counts one connection against a listener's `connection_limit` until dropped.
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

/// Completes once every transport listener task has finished (the set is empty). While at least
/// one listener is still running this stays pending, so a single transport failing does not bring
/// the daemon down -- only the loss of the last one does.
async fn wait_until_all_transports_exit(set: &mut tokio::task::JoinSet<()>) {
    while set.join_next().await.is_some() {}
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

    // Launch the listener(s). Each runs independently: a listener that fails logs and exits its
    // own task without cancelling the shared token, so one transport going down leaves the others
    // serving (see `wait_until_all_transports_exit`).
    info!("starting up");
    let per_ip = PerIpLimiter::new(config.per_ip_connection_limit);
    let mut transport_listeners = tokio::task::JoinSet::new();
    for transport_config in config.transports {
        let cloned_token = token.clone();
        let fwd_config = config.forward.clone();
        let per_ip = per_ip.clone();

        match transport_config {
            TransportServerConfig::QuicPlain(options) => {
                transport_listeners.spawn(async move {
                    if let Err(e) =
                        launch_quic_listener(cloned_token, fwd_config, options, per_ip).await
                    {
                        error!("quic listener failed: {e}");
                    }
                });
            }
            TransportServerConfig::TlsPlain(options) => {
                transport_listeners.spawn(async move {
                    if let Err(e) =
                        launch_tls_listener(cloned_token, fwd_config, options, per_ip).await
                    {
                        error!("tls listener failed: {e}");
                    }
                });
            }
            TransportServerConfig::SshPlain(options) => {
                transport_listeners.spawn(async move {
                    if let Err(e) =
                        launch_ssh_listener(cloned_token, fwd_config, options, per_ip).await
                    {
                        error!("ssh listener failed: {e}");
                    }
                });
            }
        }
    }

    info!("local forward running, waiting for shutdown");
    // ctrl_c is a clean, operator-initiated shutdown (exit 0). A cancelled token or every
    // transport exiting on its own is an internal failure that must surface as a non-zero exit,
    // so systemd's `Restart=on-failure` actually fires instead of the daemon looking like it
    // stopped cleanly.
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
        _ = token.cancelled() => {
            warn!("shutting down due to internal error");
            true
        }
        _ = wait_until_all_transports_exit(&mut transport_listeners) => {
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
    per_ip: PerIpLimiter,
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
                        let connection_limit = options
                            .connection_limit
                            .unwrap_or(DEFAULT_CONNECTION_LIMIT);

                        if open_connections >= connection_limit {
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
                                || open_connections >= unvalidated_share(connection_limit)
                                || per_ip.requires_validation(conn.remote_address().ip()))
                        {
                            info!("requiring connection to validate its address");
                            // a failed retry drops the connection attempt, which refuses it
                            if let Err(err) = conn.retry() {
                                warn!("failed to send retry: {err}");
                            }
                        } else {
                            let client_addr = conn.remote_address();
                            match per_ip.try_acquire(client_addr.ip()) {
                                Some(ip_guard) => {
                                    let session_cancel = token.clone();
                                    let fwd = fwd_cfg.clone();
                                    // accepts now rather than in the task, so that
                                    // `open_connections` includes it for the next attempt
                                    let conn = conn.into_future();
                                    tokio::spawn(async move {
                                        let _ip_guard = ip_guard;
                                        handle_quic_connection(conn, client_addr, fwd, session_cancel).await;
                                    });
                                }
                                None => {
                                    info!("refusing due to per-ip connection limit");
                                    conn.refuse();
                                }
                            }
                        }

                    }
                    None => warn!("listener closed"),
                }
            }
        }
    }
}

async fn launch_tls_listener(
    token: CancellationToken,
    fwd_cfg: ForwardConfig,
    options: tls::ServerConfig,
    per_ip: PerIpLimiter,
) -> Result<()> {
    let acceptor =
        tls::create_listener(&options).context("failed to initialize cryptographic config")?;

    let listener = tokio::net::TcpListener::bind(&options.listen).await?;
    tracing::info!("tls transport listening on {}", &options.listen);

    // Counted up on accept, down when the connection's task finishes. A panic inside the
    // connection-handling task (none are known today - no unwrap/expect in that path) would
    // leak one count permanently rather than double-free it; accepted as a known limitation.
    let open_connections = Arc::new(AtomicUsize::new(0));

    loop {
        tokio::select! {
            // Use the provided token to listen to cancellation requests
            _ = token.cancelled() => {
                // The token was cancelled, task can shut down
                info!("tls listener shutting down");
                return Ok(())
            }
            res = listener.accept() => {
                let (stream, address) = match res {
                    Ok(pair) => pair,
                    Err(e) if is_transient_accept_error(&e) => {
                        // Recoverable resource pressure (e.g. fd exhaustion from a slowloris).
                        // Back off and keep serving: returning would stop this listener for good.
                        warn!("transient accept error on tls listener: {e}; backing off");
                        tokio::time::sleep(ACCEPT_BACKOFF).await;
                        continue;
                    }
                    Err(e) => return Err(e.into()),
                };

                if open_connections.load(Ordering::Relaxed)
                    >= options.connection_limit.unwrap_or(DEFAULT_CONNECTION_LIMIT)
                {
                    info!("refusing due to open connection limit");
                    continue;
                } else if Some(address.ip().to_canonical()) == options.block.map(|b| b.to_canonical()) {
                    info!("refusing blocked client IP address");
                    continue;
                }

                let Some(ip_guard) = per_ip.try_acquire(address.ip()) else {
                    info!("refusing due to per-ip connection limit");
                    continue;
                };

                let acceptor = acceptor.clone();
                let client_token = token.clone();
                let fwd = fwd_cfg.clone();
                let open_connections = open_connections.clone();
                open_connections.fetch_add(1, Ordering::Relaxed);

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
                            open_connections.fetch_sub(1, Ordering::Relaxed);
                            return Ok(());
                        }
                        Err(_elapsed) => {
                            warn!("tls handshake timed out from {address}");
                            open_connections.fetch_sub(1, Ordering::Relaxed);
                            return Ok(());
                        }
                    };
                    let session_cancel = client_token;

                    tokio::spawn(async move {
                        // Hold the per-IP slot for the whole connection; released on drop.
                        let _ip_guard = ip_guard;
                        handle_tls_connection(stream, address, fwd, session_cancel).await;
                        open_connections.fetch_sub(1, Ordering::Relaxed);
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
    per_ip: PerIpLimiter,
) -> Result<()> {
    let config =
        ssh::create_listener(&options).context("failed to initialize cryptographic config")?;
    let expected_username = options.expected_username();
    let expected_client_pubkey = options
        .client_auth_pubkey()
        .context("failed to derive expected client public key")?;

    let listener = tokio::net::TcpListener::bind(&options.listen).await?;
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
            res = listener.accept() => {
                let (stream, address) = match res {
                    Ok(pair) => pair,
                    Err(e) if is_transient_accept_error(&e) => {
                        // Recoverable resource pressure (e.g. fd exhaustion from a slowloris).
                        // Back off and keep serving: returning would stop this listener for good.
                        warn!("transient accept error on ssh listener: {e}; backing off");
                        tokio::time::sleep(ACCEPT_BACKOFF).await;
                        continue;
                    }
                    Err(e) => return Err(e.into()),
                };

                if open_connections.load(Ordering::Relaxed)
                    >= options.connection_limit.unwrap_or(DEFAULT_CONNECTION_LIMIT)
                {
                    info!("refusing due to open connection limit");
                    continue;
                } else if Some(address.ip().to_canonical()) == options.block.map(|b| b.to_canonical())
                {
                    info!("refusing blocked client IP address");
                    continue;
                }

                let Some(ip_guard) = per_ip.try_acquire(address.ip()) else {
                    info!("refusing due to per-ip connection limit");
                    continue;
                };

                let config = config.clone();
                let expected_username = expected_username.clone();
                let client_token = token.clone();
                let fwd = fwd_cfg.clone();
                // Both slots are handed to `ssh::accept`, which releases them when the socket is
                // actually closed: the SSH session can outlive this task.
                let slots = (ip_guard, OpenConnectionGuard::new(open_connections.clone()));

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
    let connection = conn.await?;

    info!("established");
    let stream = connection.accept_bi().await;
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

    fn ip(addr: &str) -> IpAddr {
        addr.parse().unwrap()
    }

    #[test]
    fn per_ip_limiter_caps_each_ip_and_frees_slots_on_drop() {
        let limiter = PerIpLimiter::new(Some(2));
        let first = limiter.try_acquire(ip("192.0.2.1")).unwrap();
        // the IPv4-mapped form of the same address shares its budget
        let _second = limiter.try_acquire(ip("::ffff:192.0.2.1")).unwrap();
        assert!(limiter.try_acquire(ip("192.0.2.1")).is_none());
        assert!(limiter.try_acquire(ip("192.0.2.2")).is_some());

        drop(first);
        assert!(limiter.try_acquire(ip("192.0.2.1")).is_some());
    }

    #[test]
    fn per_ip_limiter_defaults_when_unset() {
        let limiter = PerIpLimiter::new(None);
        let guards: Vec<_> = (0..DEFAULT_PER_IP_CONNECTION_LIMIT)
            .map(|_| limiter.try_acquire(ip("192.0.2.1")).unwrap())
            .collect();
        assert!(limiter.try_acquire(ip("192.0.2.1")).is_none());

        drop(guards);
        assert!(limiter.counts.lock().unwrap().is_empty());
    }

    #[test]
    fn per_ip_limiter_zero_refuses_everything() {
        let limiter = PerIpLimiter::new(Some(0));
        assert!(limiter.try_acquire(ip("192.0.2.1")).is_none());
        assert!(limiter.counts.lock().unwrap().is_empty());
    }

    #[test]
    fn unvalidated_peers_get_half_of_a_limit() {
        assert_eq!([0, 1, 2, 3, 4].map(unvalidated_share), [0, 0, 1, 1, 2]);

        let limiter = PerIpLimiter::new(Some(2));
        assert!(!limiter.requires_validation(ip("192.0.2.1")));
        let _guard = limiter.try_acquire(ip("192.0.2.1")).unwrap();
        assert!(limiter.requires_validation(ip("::ffff:192.0.2.1")));
        assert!(!limiter.requires_validation(ip("192.0.2.2")));

        assert!(PerIpLimiter::new(Some(1)).requires_validation(ip("192.0.2.1")));
    }

    /// Identity key of 32 zero bytes.
    const TEST_IDENTITY_KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

    struct TestListener {
        address: SocketAddr,
        _stop: tokio_util::sync::DropGuard,
    }

    /// Runs `launch_quic_listener` on a free loopback port. Tests using it need the default
    /// single-threaded runtime.
    async fn quic_listener(connection_limit: Option<usize>, per_ip_limit: usize) -> TestListener {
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
            ForwardConfig {
                address: "127.0.0.1:9".parse().unwrap(),
            },
            options,
            PerIpLimiter::new(Some(per_ip_limit)),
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

    #[tokio::test]
    async fn quic_listener_sends_no_retry_when_unloaded() {
        let server = quic_listener(None, DEFAULT_PER_IP_CONNECTION_LIMIT).await;
        assert_eq!(send_unanswered_hellos(server.address, 1).await, [false]);
    }

    #[tokio::test]
    async fn unanswered_quic_hellos_cannot_fill_the_per_ip_limit() {
        for limit in [1, 2, 4] {
            let server = quic_listener(None, limit).await;
            let retried = send_unanswered_hellos(server.address, limit * 2).await;
            connect(server.address).await.unwrap();
            let accepted = retried.iter().filter(|retry| !**retry).count();
            assert_eq!(accepted, limit / 2, "per-ip limit {limit}");
        }
    }

    #[tokio::test]
    async fn unanswered_quic_hellos_cannot_fill_the_connection_limit() {
        for limit in [1, 2, 4] {
            let server = quic_listener(Some(limit), DEFAULT_PER_IP_CONNECTION_LIMIT).await;
            let retried = send_unanswered_hellos(server.address, limit * 2).await;
            connect(server.address).await.unwrap();
            let accepted = retried.iter().filter(|retry| !**retry).count();
            assert_eq!(accepted, limit / 2, "connection limit {limit}");
        }
    }

    #[tokio::test]
    async fn quic_listener_with_a_zero_limit_refuses_clients() {
        for (connection_limit, per_ip_limit) in [(Some(0), 4), (None, 0)] {
            let server = quic_listener(connection_limit, per_ip_limit).await;
            let err = connect(server.address).await.unwrap_err();
            assert!(err.to_string().contains("refused"), "{err}");
        }
    }
}
