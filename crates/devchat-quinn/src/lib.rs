/**
 * Quinn-based QUIC transport for DevChat.
 *
 * Provides:
 * - QUIC endpoint with ALPN devchat/ctrl/1 and devchat/bulk/1
 * - Connection pooling per (endpoint_id, lane)
 * - LAN interface address reporting for rendezvous/direct connection
 * - Path detection (DirectIpv4, DirectIpv6, LanDirect, ExternalRelay)
 *
 * Reflexive address discovery (RFC 5389 STUN) runs on the same UDP socket Quinn
 * owns, at startup and again after a network change when the endpoint re-binds.
 * Optional TURN relay (RFC 8656) via custom relay URLs and Quinn's abstract socket seam.
 */
mod turn;

use devchat_core::transport::{
    ConnectionRegistry, EndpointAddr, IncomingP2pPacket, PathCandidate, PeerConnectionState,
    RelayConfig, RelayConfigMode, TrafficLane, Transport, TransportPathKind, DEVCHAT_ALPN_BULK,
    DEVCHAT_ALPN_CTRL,
};
use devchat_core::types::MAX_UDP_PACKET_BYTES;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{ClientConfig, Connection, Endpoint, EndpointConfig, ServerConfig, TransportConfig};
use rcgen::{CertificateParams, KeyPair, PKCS_ED25519};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use thiserror::Error;
use tokio::sync::{Mutex as AsyncMutex, Notify, Semaphore};
use tracing::info;

const MAX_P2P_PEERS: usize = 64;
const MAX_CONCURRENT_PUNCH_SESSIONS: usize = 16;
const MAX_PUNCH_SESSION_MS: u64 = 5_000;
const MAX_PUNCH_START_DELAY_MS: u64 = 2_000;
const PUNCH_PROBE_V1: &[u8; 16] = b"DEVCHAT_PUNCH_v1";
const PUNCH_PROBE_V2_PREFIX: &[u8] = b"DEVCHAT_PUNCH_v2:";
/// Maximum size of a bulk (file transfer) packet payload.
const MAX_BULK_TCP_PACKET_BYTES: usize = 512 * 1024;
const P2P_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Per-candidate budget: a dead address (e.g. a stale LAN IPv6) must not block
/// the reachable reflexive candidate behind it for the full connect timeout.
const P2P_CANDIDATE_TIMEOUT: Duration = Duration::from_secs(4);
/// Overall budget across all candidate addresses for one send.
const P2P_TOTAL_CONNECT_BUDGET: Duration = Duration::from_secs(12);
const P2P_STREAM_IO_TIMEOUT: Duration = Duration::from_secs(15);
/// Budget for the STUN probe run over a freshly bound socket during a network
/// change. The old mapping is stale by definition, so a slow STUN server must
/// not block recovery; interface candidates alone are still usable.
const REFLEXIVE_REFRESH_TIMEOUT: Duration = Duration::from_secs(3);

/// Public STUN servers used to discover the NAT reflexive address.
const DEFAULT_STUN_SERVERS: &[&str] = &[
    "stun.l.google.com:19302",
    "stun1.l.google.com:19302",
    "stun.cloudflare.com:3478",
];

/// Public TURN servers that are genuinely available for use.
/// These are well-known community TURN servers (e.g., coturn test instances).
/// If none are configured or available, Default Public mode will report relay as unavailable.
const DEFAULT_PUBLIC_TURN_SERVERS: &[&str] = &[
    // These are example entries - in production, replace with actual verified TURN servers
    // Format: "turn:host:port?username=...&password=..."
];

#[derive(Debug, Error)]
pub enum QuinnError {
    #[error("quinn endpoint error: {0}")]
    Endpoint(String),
    #[error("invalid peer endpoint id: {0}")]
    InvalidEndpointId(String),
    #[error("invalid relay URL: {0}")]
    InvalidRelayUrl(String),
    #[error("packet exceeds lane limit ({0} bytes)")]
    PacketTooLarge(usize),
    #[error("peer rejected frame or frame malformed")]
    InvalidFrame,
    #[error("TLS config error: {0}")]
    TlsConfig(String),
    #[error("STUN error: {0}")]
    Stun(String),
    #[error("TURN error: {0}")]
    Turn(String),
}

impl From<quinn::ConnectionError> for QuinnError {
    fn from(e: quinn::ConnectionError) -> Self {
        QuinnError::Endpoint(e.to_string())
    }
}

impl From<quinn::ConnectError> for QuinnError {
    fn from(e: quinn::ConnectError) -> Self {
        QuinnError::Endpoint(e.to_string())
    }
}

impl From<quinn::ClosedStream> for QuinnError {
    fn from(e: quinn::ClosedStream) -> Self {
        QuinnError::Endpoint(e.to_string())
    }
}

impl From<quinn::WriteError> for QuinnError {
    fn from(e: quinn::WriteError) -> Self {
        QuinnError::Endpoint(e.to_string())
    }
}

impl From<std::io::Error> for QuinnError {
    fn from(e: std::io::Error) -> Self {
        QuinnError::Endpoint(e.to_string())
    }
}

fn max_bytes_for_lane(lane: TrafficLane) -> usize {
    match lane {
        TrafficLane::Control => MAX_UDP_PACKET_BYTES,
        TrafficLane::Bulk => MAX_BULK_TCP_PACKET_BYTES,
    }
}

/// Whether an address could be reached through a public TURN relay. Private,
/// loopback, link-local and multicast addresses cannot.
fn is_publicly_routable(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast())
        }
        IpAddr::V6(v6) => {
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
                || v6.is_multicast())
        }
    }
}

fn classify_ip_path(addr: SocketAddr) -> TransportPathKind {
    match addr.ip() {
        IpAddr::V4(v4) => {
            if v4.is_private() || v4.is_loopback() || v4.is_link_local() {
                TransportPathKind::LanDirect
            } else {
                TransportPathKind::DirectIpv4
            }
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() || v6.is_unique_local() || (v6.segments()[0] & 0xffc0) == 0xfe80 {
                TransportPathKind::LanDirect
            } else {
                TransportPathKind::DirectIpv6
            }
        }
    }
}

fn detect_conn_path(conn: &Connection) -> (TransportPathKind, Option<u32>, Option<String>) {
    let remote_addr = conn.remote_address();
    let rtt_ms = u32::try_from(conn.rtt().as_millis()).ok();
    let path_kind = classify_ip_path(remote_addr);
    (path_kind, rtt_ms, None)
}

/// Build a backend-agnostic [`EndpointAddr`] from string components.
pub fn build_endpoint_addr(
    endpoint_id_str: &str,
    direct_addrs: &[SocketAddr],
    relay_url: Option<&str>,
    relayed_addr: Option<SocketAddr>,
) -> Result<EndpointAddr, QuinnError> {
    Ok(EndpointAddr {
        endpoint_id: endpoint_id_str.trim().to_string(),
        direct_addrs: direct_addrs.to_vec(),
        relay_url: relay_url.map(|s| s.trim().to_string()),
        relayed_addr,
    })
}

struct PunchTrainGuard {
    cancel: Arc<AtomicBool>,
    notify: Arc<Notify>,
}

impl Drop for PunchTrainGuard {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Relaxed);
        self.notify.notify_waiters();
    }
}

struct PunchSessionEntry {
    cancel: Arc<AtomicBool>,
    notify: Arc<Notify>,
    targets: Vec<SocketAddr>,
    expires_at: Instant,
}

#[derive(Default)]
struct PunchSessionManager {
    sessions: std::sync::Mutex<HashMap<String, PunchSessionEntry>>,
}

impl PunchSessionManager {
    fn prune_locked(map: &mut HashMap<String, PunchSessionEntry>, now: Instant) {
        map.retain(|_, entry| !entry.cancel.load(Ordering::Relaxed) && entry.expires_at > now);
    }

    fn register(
        &self,
        session_id: &str,
        targets: Vec<SocketAddr>,
        ttl: Duration,
    ) -> Option<(Arc<AtomicBool>, Arc<Notify>)> {
        let now = Instant::now();
        let mut guard = self.sessions.lock().ok()?;
        Self::prune_locked(&mut guard, now);

        if let Some(prev) = guard.remove(session_id) {
            prev.cancel.store(true, Ordering::Relaxed);
            prev.notify.notify_waiters();
        }
        if guard.len() >= MAX_CONCURRENT_PUNCH_SESSIONS {
            return None;
        }

        let cancel = Arc::new(AtomicBool::new(false));
        let notify = Arc::new(Notify::new());
        guard.insert(
            session_id.to_string(),
            PunchSessionEntry {
                cancel: Arc::clone(&cancel),
                notify: Arc::clone(&notify),
                targets,
                expires_at: now + ttl,
            },
        );
        Some((cancel, notify))
    }

    fn cancel(&self, session_id: &str) -> bool {
        let Ok(mut guard) = self.sessions.lock() else {
            return false;
        };
        if let Some(entry) = guard.remove(session_id) {
            entry.cancel.store(true, Ordering::Relaxed);
            entry.notify.notify_waiters();
            true
        } else {
            false
        }
    }

    fn cancel_matching_targets(&self, targets: &[SocketAddr]) -> usize {
        if targets.is_empty() {
            return 0;
        }
        let Ok(mut guard) = self.sessions.lock() else {
            return 0;
        };
        let matching_ids: Vec<String> = guard
            .iter()
            .filter(|(_, entry)| entry.targets.iter().any(|addr| targets.contains(addr)))
            .map(|(id, _)| id.clone())
            .collect();
        let mut cancelled = 0usize;
        for id in matching_ids {
            if let Some(entry) = guard.remove(&id) {
                entry.cancel.store(true, Ordering::Relaxed);
                entry.notify.notify_waiters();
                cancelled += 1;
            }
        }
        cancelled
    }

    fn cancel_all(&self) -> usize {
        let Ok(mut guard) = self.sessions.lock() else {
            return 0;
        };
        let count = guard.len();
        for (_, entry) in guard.drain() {
            entry.cancel.store(true, Ordering::Relaxed);
            entry.notify.notify_waiters();
        }
        count
    }

    fn complete(&self, session_id: &str, token: &Arc<AtomicBool>) {
        if let Ok(mut guard) = self.sessions.lock() {
            let remove = guard
                .get(session_id)
                .map(|entry| Arc::ptr_eq(&entry.cancel, token))
                .unwrap_or(false);
            if remove {
                guard.remove(session_id);
            }
        }
    }

    fn active_count(&self) -> usize {
        let Ok(mut guard) = self.sessions.lock() else {
            return 0;
        };
        Self::prune_locked(&mut guard, Instant::now());
        guard.len()
    }
}

fn is_valid_punch_session_id(session_id: &str) -> bool {
    !session_id.is_empty()
        && session_id.len() <= 64
        && session_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

pub fn encode_punch_probe_payload(session_id: Option<&str>) -> Vec<u8> {
    match session_id {
        Some(id) if is_valid_punch_session_id(id) => {
            let mut buf = Vec::with_capacity(PUNCH_PROBE_V2_PREFIX.len() + id.len());
            buf.extend_from_slice(PUNCH_PROBE_V2_PREFIX);
            buf.extend_from_slice(id.as_bytes());
            buf
        }
        _ => PUNCH_PROBE_V1.to_vec(),
    }
}

fn filter_punch_targets(targets: &[SocketAddr]) -> Vec<SocketAddr> {
    let mut filtered = Vec::with_capacity(targets.len().min(12));
    for target in targets {
        let ip = target.ip();
        if target.port() == 0 || ip.is_unspecified() || ip.is_multicast() {
            continue;
        }
        if !filtered.contains(target) {
            filtered.push(*target);
        }
        if filtered.len() >= 12 {
            break;
        }
    }
    filtered
}

fn send_hole_punch_probes_with_payload(
    targets: &[SocketAddr],
    payload: &[u8],
    v4_sock: Option<&UdpSocket>,
    v6_sock: Option<&UdpSocket>,
) -> usize {
    let mut sent = 0usize;
    for target in targets.iter().take(12) {
        let ip = target.ip();
        if target.port() == 0 || ip.is_unspecified() || ip.is_multicast() {
            continue;
        }
        if target.is_ipv4() {
            if let Some(sock) = v4_sock {
                if sock.send_to(payload, *target).is_ok() {
                    sent += 1;
                }
            }
        } else if target.is_ipv6() {
            if let Some(sock) = v6_sock {
                if sock.send_to(payload, *target).is_ok() {
                    sent += 1;
                }
            }
        }
    }
    sent
}

fn send_hole_punch_probes_with_sockets(
    targets: &[SocketAddr],
    v4_sock: Option<&UdpSocket>,
    v6_sock: Option<&UdpSocket>,
) -> usize {
    send_hole_punch_probes_with_payload(targets, PUNCH_PROBE_V1, v4_sock, v6_sock)
}

/// Quinn-based transport implementation.
pub struct QuinnTransport {
    endpoint: Endpoint,
    endpoint_v6: Option<Endpoint>,
    registry: Arc<ConnectionRegistry>,
    connections: Arc<AsyncMutex<HashMap<(String, TrafficLane), Connection>>>,
    local_endpoint_id: String,
    local_direct_addrs: Arc<std::sync::RwLock<Vec<String>>>,
    reflexive_addrs: Arc<std::sync::RwLock<Vec<String>>>,
    local_relay_urls: Arc<std::sync::RwLock<Vec<String>>>,
    /// Serializes network-change rebinds so the advertised port and the cached
    /// reflexive candidates always describe the same socket.
    network_change_lock: AsyncMutex<()>,
    /// Local IPv4 UDP port currently advertised. Shared with the periodic interface
    /// refresher because a network change can rebind the endpoint to a new port.
    bound_port: Arc<AtomicU16>,
    /// Local IPv6 UDP port currently advertised (`0` if IPv6 UDP is unavailable).
    bound_v6_port: Arc<AtomicU16>,
    identity_cert: CertificateDer<'static>,
    identity_key: Vec<u8>,
    /// Optional TURN client for relay fallback when direct connections fail.
    /// Held in a swap-able slot so a network change can establish a fresh
    /// allocation on the new socket without rebuilding the endpoint.
    turn_client: Arc<std::sync::RwLock<Option<Arc<turn::TurnClient>>>>,
    /// Retained so a network change can re-run the allocation handshake.
    relay_config: RelayConfig,
    /// Relayed candidate (`ip:port`) advertised to peers when TURN is active.
    relayed_addr_str: Arc<std::sync::RwLock<Option<String>>>,
    /// Cloned UDP sockets used strictly to transmit lightweight hole-punching
    /// probes in parallel with QUIC dialing or host connect-back.
    punch_socket: Arc<std::sync::RwLock<Option<UdpSocket>>>,
    punch_socket_v6: Arc<std::sync::RwLock<Option<UdpSocket>>>,
    punch_sessions: Arc<PunchSessionManager>,
}

fn bind_ipv6_endpoint(
    endpoint_config: &EndpointConfig,
    server_config: &ServerConfig,
) -> Option<(u16, Option<UdpSocket>, Endpoint)> {
    let sock = UdpSocket::bind("[::]:0").ok()?;
    sock.set_nonblocking(true).ok()?;
    let port = sock.local_addr().ok()?.port();
    let punch_clone = sock.try_clone().ok();
    let endpoint = Endpoint::new(
        endpoint_config.clone(),
        Some(server_config.clone()),
        sock,
        Arc::new(quinn::TokioRuntime),
    )
    .ok()?;
    Some((port, punch_clone, endpoint))
}

fn spawn_accept_loop(
    accept_endpoint: Endpoint,
    accept_conns: Arc<AsyncMutex<HashMap<(String, TrafficLane), Connection>>>,
    accept_on_packet: Arc<dyn Fn(IncomingP2pPacket) + Send + Sync + 'static>,
    accept_turn_slot: Arc<std::sync::RwLock<Option<Arc<turn::TurnClient>>>>,
    peer_slots: Arc<Semaphore>,
) {
    tokio::spawn(async move {
        while let Some(incoming) = accept_endpoint.accept().await {
            let Ok(permit) = Arc::clone(&peer_slots).try_acquire_owned() else {
                drop(incoming);
                continue;
            };
            let conns = Arc::clone(&accept_conns);
            let on_packet = Arc::clone(&accept_on_packet);
            let turn = accept_turn_slot.read().ok().and_then(|g| g.clone());

            tokio::spawn(async move {
                let _permit = permit;
                let conn = match incoming.await {
                    Ok(c) => c,
                    Err(_) => return,
                };

                let lane = match conn.handshake_data() {
                    Some(data) => {
                        match data.downcast_ref::<quinn::crypto::rustls::HandshakeData>() {
                            Some(hd) if hd.protocol.as_deref() == Some(DEVCHAT_ALPN_BULK) => {
                                TrafficLane::Bulk
                            }
                            _ => TrafficLane::Control,
                        }
                    }
                    None => TrafficLane::Control,
                };

                let remote_eid = conn
                    .peer_identity()
                    .and_then(|data| {
                        data.downcast_ref::<Vec<CertificateDer<'static>>>()
                            .and_then(|chain| chain.first())
                            .and_then(|cert| cert_endpoint_id(cert.as_ref()))
                    })
                    .unwrap_or_else(|| conn.remote_address().to_string());
                let conn_key = (remote_eid.clone(), lane);
                {
                    let mut guard = conns.lock().await;
                    if let Some(old) = guard.insert(conn_key.clone(), conn.clone()) {
                        if old.stable_id() != conn.stable_id()
                            && old.close_reason().is_none()
                        {
                            old.close(0u32.into(), b"superseded-inbound-connection");
                        }
                    }
                }

                loop {
                    let (_send_stream, mut recv_stream) = match conn.accept_bi().await {
                        Ok(s) => s,
                        Err(err) => {
                            tracing::debug!(
                                "P2P inbound connection from {} closed: {}",
                                remote_eid,
                                err
                            );
                            break;
                        }
                    };

                    let limit = max_bytes_for_lane(lane).saturating_add(1);
                    let data = match tokio::time::timeout(
                        P2P_STREAM_IO_TIMEOUT,
                        recv_stream.read_to_end(limit),
                    )
                    .await
                    {
                        Ok(Ok(d)) => d,
                        Ok(Err(err)) => {
                            // Per-stream read/reset/oversize errors are recoverable:
                            // drop only this stream and keep reading the connection.
                            tracing::debug!(
                                "P2P inbound stream from {} rejected: {}",
                                remote_eid,
                                err
                            );
                            continue;
                        }
                        Err(_) => {
                            tracing::warn!(
                                "P2P inbound stream from {} timed out after {:?}",
                                remote_eid,
                                P2P_STREAM_IO_TIMEOUT
                            );
                            continue;
                        }
                    };
                    if data.is_empty() || data.len() > max_bytes_for_lane(lane) {
                        tracing::warn!(
                            "P2P inbound frame from {} rejected: size {} bytes (lane limit {})",
                            remote_eid,
                            data.len(),
                            max_bytes_for_lane(lane)
                        );
                        continue;
                    }

                    let packet_json = match String::from_utf8(data) {
                        Ok(s) => s,
                        Err(_) => {
                            tracing::warn!(
                                "P2P inbound frame from {} rejected: invalid UTF-8",
                                remote_eid
                            );
                            continue;
                        }
                    };
                    let path_kind = match &turn {
                        Some(client) if client.should_relay(conn.remote_address()) => {
                            TransportPathKind::ExternalRelay
                        }
                        _ => detect_conn_path(&conn).0,
                    };

                    on_packet(IncomingP2pPacket {
                        packet_json,
                        sender_endpoint_id: remote_eid.clone(),
                        lane,
                        path_kind,
                        source_addr: conn.remote_address().to_string(),
                    });
                }

                // Connection reader exited (peer closed, idle timeout, or fatal
                // transport error). Always remove our own entry and close the
                // connection so the peer evicts/redials instead of writing into
                // a zombie reader. Never remove a newer superseding connection.
                {
                    let mut guard = conns.lock().await;
                    if guard
                        .get(&conn_key)
                        .map(|existing| existing.stable_id() == conn.stable_id())
                        .unwrap_or(false)
                    {
                        guard.remove(&conn_key);
                    }
                }
                conn.close(0u32.into(), b"receiver-closed");
            });
        }
    });
}

/// Initialize TURN client and socket, or fall back to direct UDP mode.
async fn init_turn_or_direct(
    relay_config: &RelayConfig,
    endpoint_config: &EndpointConfig,
    server_config: &ServerConfig,
    _identity_endpoint_id: &str,
) -> Result<
    (
        Option<Arc<turn::TurnClient>>,
        UdpSocket,
        Arc<AtomicU16>,
        Vec<String>,
        Endpoint,
    ),
    QuinnError,
> {
    // Try to initialize the TURN relay before the endpoint is built so the
    // endpoint socket can carry relayed QUIC traffic from the first handshake.
    // A failed allocation is not fatal: direct P2P keeps working, but the
    // failure is surfaced so a misconfigured relay is not silently ignored.
    let turn_client = match relay_config.mode {
        RelayConfigMode::Disabled => {
            tracing::debug!("TURN relay disabled by configuration");
            None
        }
        RelayConfigMode::Custom => match try_init_turn(relay_config).await {
            Ok(client) => Some(client),
            Err(err) => {
                if !relay_config.custom_relay_urls.is_empty() {
                    tracing::warn!("Custom TURN relay unavailable, using direct P2P only: {err}");
                }
                None
            }
        }
        RelayConfigMode::DefaultPublic => match try_init_turn(&RelayConfig {
            mode: RelayConfigMode::Custom,
            custom_relay_urls: DEFAULT_PUBLIC_TURN_SERVERS
                .iter()
                .map(|s| s.to_string())
                .collect(),
            insecure_skip_relay_cert_verify: relay_config.insecure_skip_relay_cert_verify,
        }).await {
            Ok(client) => Some(client),
            Err(err) => {
                tracing::info!("No public TURN relay available, using direct P2P only: {err}");
                None
            }
        }
    };

    let (std_socket, bound_port, reflexive_strings) = bind_socket_with_stun().await?;
    let bound_port = Arc::new(AtomicU16::new(bound_port));

    let endpoint = match &turn_client {
        Some(client) => {
            let socket = build_turn_udp_socket(&std_socket, client)?;
            Endpoint::new_with_abstract_socket(
                endpoint_config.clone(),
                Some(server_config.clone()),
                socket,
                Arc::new(quinn::TokioRuntime),
            )
        }
        None => Endpoint::new(
            endpoint_config.clone(),
            Some(server_config.clone()),
            std_socket
                .try_clone()
                .map_err(|e| QuinnError::Endpoint(e.to_string()))?,
            Arc::new(quinn::TokioRuntime),
        ),
    }
    .map_err(|e| QuinnError::Endpoint(format!("bind failed: {e}")))?;

    Ok((
        turn_client,
        std_socket,
        bound_port,
        reflexive_strings,
        endpoint,
    ))
}

/// Wraps the endpoint's direct UDP socket in a TURN-aware abstract socket.
fn build_turn_udp_socket(
    std_socket: &UdpSocket,
    turn: &Arc<turn::TurnClient>,
) -> Result<Arc<dyn quinn::AsyncUdpSocket>, QuinnError> {
    let cloned = std_socket
        .try_clone()
        .map_err(|e| QuinnError::Endpoint(e.to_string()))?;
    let tokio_socket =
        tokio::net::UdpSocket::from_std(cloned).map_err(|e| QuinnError::Endpoint(e.to_string()))?;
    Ok(Arc::new(turn::TurnUdpSocket::new(
        Arc::new(tokio_socket),
        Arc::clone(turn),
    )))
}

/// Per-server budget for DNS resolution + allocation handshake. A dead or
/// misconfigured TURN server must not block the remaining configured servers.
const TURN_SERVER_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(6);
/// Upper bound on configured TURN servers tried in one startup pass.
const MAX_TURN_SERVERS_TRIED: usize = 4;

/// Resolves a TURN host (DNS name, IPv4, or IPv6 literal) to a UDP SocketAddr.
/// Literal addresses parse directly; hostnames go through the tokio resolver.
async fn resolve_turn_server(host: &str, port: u16) -> Result<SocketAddr, QuinnError> {
    let host = host.trim();
    // Fast path: IP literals, including IPv6 in bracket form or bare form.
    if let Ok(addr) = format!("[{host}]:{port}").parse::<SocketAddr>() {
        return Ok(addr);
    }
    if let Ok(addr) = format!("{host}:{port}").parse::<SocketAddr>() {
        return Ok(addr);
    }
    if host.contains(':') && !host.starts_with('[') {
        // Bare IPv6 literal that failed to parse is genuinely invalid.
        return Err(QuinnError::InvalidRelayUrl(format!(
            "invalid TURN server address: {host}"
        )));
    }
    let lookup = tokio::net::lookup_host((host, port)).await.map_err(|e| {
        QuinnError::InvalidRelayUrl(format!("TURN DNS lookup failed for {host}: {e}"))
    })?;
    // Prefer IPv4 results for the widest TURN server compatibility; the QUIC
    // socket is IPv4-bound today.
    let mut first_v6 = None;
    for candidate in lookup {
        match candidate {
            SocketAddr::V4(_) => return Ok(candidate),
            v6 @ SocketAddr::V6(_) => {
                if first_v6.is_none() {
                    first_v6 = Some(v6);
                }
            }
        }
    }
    first_v6.ok_or_else(|| {
        QuinnError::InvalidRelayUrl(format!("TURN DNS lookup returned no addresses for {host}"))
    })
}

/// Attempt to initialize a TURN client, trying each configured server in order
/// until one completes an authenticated allocation. Every attempt is bounded so
/// a dead server cannot stall startup, and all failures are reported together.
async fn try_init_turn(relay_config: &RelayConfig) -> Result<Arc<turn::TurnClient>, QuinnError> {
    // Check mode first: Disabled and DefaultPublic modes never use TURN
    if relay_config.mode != RelayConfigMode::Custom {
        return Err(QuinnError::InvalidRelayUrl(
            "TURN not configured".to_string(),
        ));
    }
    if relay_config.custom_relay_urls.is_empty() {
        return Err(QuinnError::InvalidRelayUrl(
            "TURN not configured: no relay URLs provided".to_string(),
        ));
    }

    let mut last_err: Option<QuinnError> = None;
    let servers = relay_config
        .custom_relay_urls
        .iter()
        .take(MAX_TURN_SERVERS_TRIED);

    for turn_url in servers {
        let attempt = async {
            let (host, port, username, password) = parse_turn_url(turn_url)?;
            let server_addr = resolve_turn_server(&host, port).await?;

            let turn_socket = UdpSocket::bind("0.0.0.0:0")
                .map_err(|e| QuinnError::Endpoint(format!("TURN socket bind failed: {e}")))?;
            turn_socket.set_nonblocking(true).map_err(|e| {
                QuinnError::Endpoint(format!("TURN socket nonblocking failed: {e}"))
            })?;
            let tokio_turn_socket = tokio::net::UdpSocket::from_std(turn_socket)
                .map_err(|e| QuinnError::Endpoint(format!("TURN socket conversion failed: {e}")))?;

            let client =
                turn::TurnClient::new(tokio_turn_socket, server_addr, username, password).await?;
            if client.relayed_addr().is_none() {
                return Err(QuinnError::Endpoint(
                    "TURN allocation did not yield a relayed address".to_string(),
                ));
            }
            Ok::<Arc<turn::TurnClient>, QuinnError>(Arc::new(client))
        };

        match tokio::time::timeout(TURN_SERVER_ATTEMPT_TIMEOUT, attempt).await {
            Ok(Ok(client)) => {
                // Credentials are never logged.
                info!(
                    "TURN allocation established (server {} of {} configured)",
                    turn_url.split('?').next().unwrap_or(turn_url),
                    relay_config.custom_relay_urls.len()
                );
                return Ok(client);
            }
            Ok(Err(err)) => {
                tracing::warn!(
                    "TURN server unavailable ({}): {}",
                    turn_url.split('?').next().unwrap_or(turn_url),
                    err
                );
                // Keep the server (without credentials) attached to the error so
                // callers can see which of the configured servers failed.
                last_err = Some(QuinnError::Endpoint(format!(
                    "{}: {err}",
                    turn_url.split('?').next().unwrap_or(turn_url)
                )));
            }
            Err(_) => {
                tracing::warn!(
                    "TURN server timed out after {:?} ({})",
                    TURN_SERVER_ATTEMPT_TIMEOUT,
                    turn_url.split('?').next().unwrap_or(turn_url)
                );
                last_err = Some(QuinnError::Endpoint(format!(
                    "TURN server {turn_url} timed out"
                )));
            }
        }
    }

    Err(last_err.unwrap_or_else(|| {
        QuinnError::InvalidRelayUrl("no usable TURN server in configuration".to_string())
    }))
}

impl QuinnTransport {
    /// Create and start a new Quinn transport.
    pub async fn start(
        secret_key: &[u8; 32],
        relay_config: RelayConfig,
        registry: Arc<ConnectionRegistry>,
        on_packet: impl Fn(IncomingP2pPacket) + Send + Sync + 'static,
    ) -> Result<Self, QuinnError> {
        let (identity_cert, identity_key) = build_identity_material(secret_key)?;
        let server_config = build_server_config(identity_cert.clone(), identity_key.clone())?;

        let endpoint_config = EndpointConfig::default();

        // Derive the stable endpoint ID from the Ed25519 identity seed.
        let identity_endpoint_id = hex::encode(
            ed25519_dalek::SigningKey::from_bytes(secret_key)
                .verifying_key()
                .to_bytes(),
        );

        let connections: Arc<AsyncMutex<HashMap<(String, TrafficLane), Connection>>> =
            Arc::new(AsyncMutex::new(HashMap::new()));

        // Initialize TURN client and socket
        let (turn_client, std_socket, bound_port, reflexive_strings, endpoint) =
            init_turn_or_direct(
                &relay_config,
                &endpoint_config,
                &server_config,
                &identity_endpoint_id,
            )
            .await?;

        let punch_socket = Arc::new(std::sync::RwLock::new(std_socket.try_clone().ok()));
        let v6_setup = bind_ipv6_endpoint(&endpoint_config, &server_config);
        let bound_v6_port = Arc::new(AtomicU16::new(v6_setup.as_ref().map(|(p, _, _)| *p).unwrap_or(0)));
        let punch_socket_v6 = Arc::new(std::sync::RwLock::new(
            v6_setup.as_ref().and_then(|(_, s, _)| s.as_ref().and_then(|u| u.try_clone().ok())),
        ));
        let endpoint_v6 = v6_setup.map(|(_, _, ep)| ep);

        let mut initial_addrs = collect_interface_addrs(
            bound_port.load(Ordering::Relaxed),
            bound_v6_port.load(Ordering::Relaxed),
        );
        for rendered in &reflexive_strings {
            if !initial_addrs.contains(rendered) {
                initial_addrs.push(rendered.clone());
            }
        }
        // Advertise the allocation's relayed address last: direct LAN and
        // reflexive candidates are tried first, and peers only fall back to the
        // relay when those paths do not complete.
        let turn_client_slot = Arc::new(std::sync::RwLock::new(turn_client.clone()));
        let relayed_addr_str = Arc::new(std::sync::RwLock::new(
            turn_client
                .as_ref()
                .and_then(|client| client.relayed_addr())
                .map(|addr| addr.to_string()),
        ));
        if let Ok(Some(relayed)) = relayed_addr_str.read().map(|g| g.clone()) {
            if !initial_addrs.contains(&relayed) {
                initial_addrs.push(relayed);
            }
        }
        let local_direct_addrs = Arc::new(std::sync::RwLock::new(initial_addrs));
        let reflexive_cache = Arc::new(std::sync::RwLock::new(reflexive_strings));
        let local_relay_urls =
            Arc::new(std::sync::RwLock::new(relay_urls_for_config(&relay_config)));

        let on_packet_cb: Arc<dyn Fn(IncomingP2pPacket) + Send + Sync + 'static> =
            Arc::new(on_packet);
        let peer_slots = Arc::new(Semaphore::new(MAX_P2P_PEERS));

        spawn_accept_loop(
            endpoint.clone(),
            Arc::clone(&connections),
            Arc::clone(&on_packet_cb),
            Arc::clone(&turn_client_slot),
            Arc::clone(&peer_slots),
        );
        if let Some(ep_v6) = endpoint_v6.as_ref() {
            spawn_accept_loop(
                ep_v6.clone(),
                Arc::clone(&connections),
                Arc::clone(&on_packet_cb),
                Arc::clone(&turn_client_slot),
                Arc::clone(&peer_slots),
            );
        }

        // Periodically refresh the advertised LAN interface addresses while
        // preserving cached STUN reflexive candidates. The port is read through
        // the shared handle because a network change can rebind it.
        let refresh_addrs = Arc::clone(&local_direct_addrs);
        let refresh_reflexive = Arc::clone(&reflexive_cache);
        let refresh_port = Arc::clone(&bound_port);
        let refresh_v6_port = Arc::clone(&bound_v6_port);
        let refresh_relayed = Arc::clone(&relayed_addr_str);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(15)).await;
                let mut next = collect_interface_addrs(
                    refresh_port.load(Ordering::Relaxed),
                    refresh_v6_port.load(Ordering::Relaxed),
                );
                if let Ok(reflexive) = refresh_reflexive.read() {
                    for addr in reflexive.iter() {
                        if !next.contains(addr) {
                            next.push(addr.clone());
                        }
                    }
                }
                if let Ok(relayed) = refresh_relayed.read() {
                    if let Some(relayed) = relayed.as_ref() {
                        if !next.contains(relayed) {
                            next.push(relayed.clone());
                        }
                    }
                }
                if let Ok(mut guard) = refresh_addrs.write() {
                    *guard = next;
                }
            }
        });

        info!(
            "Quinn transport started: endpoint_id={}",
            identity_endpoint_id
        );

        Ok(Self {
            endpoint,
            endpoint_v6,
            registry,
            connections,
            local_endpoint_id: identity_endpoint_id,
            local_direct_addrs,
            reflexive_addrs: reflexive_cache,
            local_relay_urls,
            network_change_lock: AsyncMutex::new(()),
            bound_port,
            bound_v6_port,
            identity_cert,
            identity_key,
            turn_client: turn_client_slot,
            relayed_addr_str,
            relay_config,
            punch_socket,
            punch_socket_v6,
            punch_sessions: Arc::new(PunchSessionManager::default()),
        })
    }

    /// Stable endpoint ID derived from the device identity.
    pub fn endpoint_id(&self) -> &str {
        &self.local_endpoint_id
    }

    /// Compatibility alias matching the previous mesh handle API.
    pub fn endpoint_id_string(&self) -> String {
        self.local_endpoint_id.clone()
    }

    pub fn local_direct_addrs(&self) -> Vec<String> {
        self.local_direct_addrs
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn local_relay_urls(&self) -> Vec<String> {
        self.local_relay_urls
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn local_relayed_addr(&self) -> Option<String> {
        self.relayed_addr_str
            .read()
            .ok()
            .and_then(|g| g.clone())
    }

    pub fn bound_port(&self) -> u16 {
        self.bound_port.load(Ordering::Relaxed)
    }

    pub fn bound_v6_port(&self) -> u16 {
        self.bound_v6_port.load(Ordering::Relaxed)
    }

    /// Spawn a task that reports address changes to `callback` whenever the
    /// advertised direct addresses or relay URLs change.
    pub fn spawn_addr_watcher<F>(&self, mut callback: F)
    where
        F: FnMut(Vec<String>, Vec<String>) + Send + 'static,
    {
        let direct = Arc::clone(&self.local_direct_addrs);
        let relays = Arc::clone(&self.local_relay_urls);
        tokio::spawn(async move {
            let mut last_direct: Option<Vec<String>> = None;
            let mut last_relays: Option<Vec<String>> = None;
            loop {
                let next_direct = direct.read().map(|g| g.clone()).unwrap_or_default();
                let next_relays = relays.read().map(|g| g.clone()).unwrap_or_default();
                if last_direct.as_ref() != Some(&next_direct)
                    || last_relays.as_ref() != Some(&next_relays)
                {
                    last_direct = Some(next_direct.clone());
                    last_relays = Some(next_relays.clone());
                    callback(next_direct, next_relays);
                }
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        });
    }

    pub async fn connect_and_send(
        &self,
        author_id: &str,
        endpoint_addr: EndpointAddr,
        lane: TrafficLane,
        packet: &str,
    ) -> Result<TransportPathKind, QuinnError> {
        if packet.len() > max_bytes_for_lane(lane) {
            return Err(QuinnError::PacketTooLarge(packet.len()));
        }

        let ordered_addrs = order_dial_candidates(
            &endpoint_addr.direct_addrs,
            endpoint_addr.relayed_addr,
            self.endpoint_v6.is_some(),
        );
        if ordered_addrs.is_empty() {
            self.registry.update_peer_state(
                author_id,
                Some(endpoint_addr.endpoint_id.clone()),
                PeerConnectionState::Unreachable,
                &[],
                endpoint_addr.relay_url.clone(),
                Some("no reachable peer addresses provided".into()),
                unix_now_ms(),
            );
            return Err(QuinnError::InvalidEndpointId(
                "no direct or relayed addresses provided".into(),
            ));
        }

        // Report Connecting truthfully and emit coordinated UDP hole-punch probes
        // from the bound endpoint sockets before starting the QUIC dial sequence,
        // plus bounded staggered retries for public candidates during the dial window.
        self.registry.update_peer_state(
            author_id,
            Some(endpoint_addr.endpoint_id.clone()),
            PeerConnectionState::Connecting,
            &[],
            endpoint_addr.relay_url.clone(),
            None,
            unix_now_ms(),
        );
        let _ = self.send_hole_punch_probes(&ordered_addrs);
        let _punch_guard = self.spawn_bounded_hole_punch_train(&ordered_addrs);

        // Proactively authorize known public peers on the allocation: a TURN
        // server drops inbound datagrams from an address without a permission,
        // so the *accepting* side must install it before the peer dials us.
        if let Some(client) = self.turn_client.read().ok().and_then(|g| g.clone()) {
            for target_addr in &ordered_addrs {
                if is_publicly_routable(target_addr.ip()) {
                    let client = Arc::clone(&client);
                    let ip = target_addr.ip();
                    tokio::spawn(async move {
                        let _ = client.create_permission(ip).await;
                    });
                }
            }
        }

        // Try cached connection first (and evict + redial if stale).
        if let Some(cached) = self.take_cached_connection(&endpoint_addr.endpoint_id, lane).await {
            if send_over_connection(&cached, packet).await.is_ok() {
                let mut path_kind = detect_conn_path(&cached).0;
                if self
                    .turn_client
                    .read()
                    .ok()
                    .and_then(|g| g.clone())
                    .map(|client| client.should_relay(cached.remote_address()))
                    .unwrap_or(false)
                {
                    path_kind = TransportPathKind::ExternalRelay;
                }
                self.record_connected_path(author_id, &endpoint_addr.endpoint_id, &cached, path_kind);
                return Ok(path_kind);
            }
            {
                let mut conns = self.connections.lock().await;
                if let Some(existing) = conns.get(&(endpoint_addr.endpoint_id.clone(), lane)) {
                    if existing.stable_id() == cached.stable_id() {
                        conns.remove(&(endpoint_addr.endpoint_id.clone(), lane));
                    }
                }
            }
            cached.close(0u32.into(), b"stale-stream-evicted");
        }

        // Priority order: LAN direct -> Direct IPv4 (NAT/STUN) -> Direct IPv6 -> TURN relayed addr.
        let deadline = Instant::now() + P2P_TOTAL_CONNECT_BUDGET;
        let mut last_err = None;
        for target_addr in &ordered_addrs {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                last_err.get_or_insert_with(|| {
                    QuinnError::Endpoint("P2P connect budget exhausted".to_string())
                });
                break;
            }
            let attempt_budget = remaining.min(P2P_CANDIDATE_TIMEOUT);
            match tokio::time::timeout(
                attempt_budget,
                self.dial_and_cache_connection(
                    author_id,
                    &endpoint_addr.endpoint_id,
                    lane,
                    *target_addr,
                ),
            )
            .await
            {
                Ok(Ok(conn)) => {
                    if let Err(err) = send_over_connection(&conn, packet).await {
                        let mut conns = self.connections.lock().await;
                        if conns
                            .get(&(endpoint_addr.endpoint_id.clone(), lane))
                            .map(|c| c.stable_id() == conn.stable_id())
                            .unwrap_or(false)
                        {
                            conns.remove(&(endpoint_addr.endpoint_id.clone(), lane));
                        }
                        conn.close(0u32.into(), b"send-failed");
                        last_err = Some(err);
                        continue;
                    }
                    let is_relayed_candidate = Some(*target_addr) == endpoint_addr.relayed_addr
                        || self
                            .turn_client
                            .read()
                            .ok()
                            .and_then(|g| g.clone())
                            .map(|client| client.should_relay(*target_addr))
                            .unwrap_or(false);
                    let path_kind = if is_relayed_candidate {
                        TransportPathKind::ExternalRelay
                    } else {
                        detect_conn_path(&conn).0
                    };
                    self.punch_sessions.cancel_matching_targets(&ordered_addrs);
                    self.record_connected_path(
                        author_id,
                        &endpoint_addr.endpoint_id,
                        &conn,
                        path_kind,
                    );
                    return Ok(path_kind);
                }
                Ok(Err(err)) => last_err = Some(err),
                Err(_) => {
                    last_err = Some(QuinnError::Endpoint(format!(
                        "P2P connection to {target_addr} timed out"
                    )))
                }
            }
        }

        // Fall back to forcing our local TURN allocation to dial the peer's public IPv4 candidates.
        if let Some(client) = self.turn_client.read().ok().and_then(|g| g.clone()) {
            if client.relayed_addr().is_some() {
                let relay_deadline = Instant::now() + P2P_TOTAL_CONNECT_BUDGET;
                for target_addr in &ordered_addrs {
                    if !target_addr.is_ipv4() || !is_publicly_routable(target_addr.ip()) {
                        continue;
                    }
                    let remaining = relay_deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        break;
                    }
                    let permission_budget = remaining.min(Duration::from_secs(3));
                    if tokio::time::timeout(
                        permission_budget,
                        client.create_permission(target_addr.ip()),
                    )
                    .await
                    .is_err()
                    {
                        continue;
                    }
                    client.force_relay(*target_addr);

                    let remaining = relay_deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        break;
                    }
                    let attempt_budget = remaining.min(P2P_CANDIDATE_TIMEOUT);
                    match tokio::time::timeout(
                        attempt_budget,
                        self.dial_and_cache_connection(
                            author_id,
                            &endpoint_addr.endpoint_id,
                            lane,
                            *target_addr,
                        ),
                    )
                    .await
                    {
                        Ok(Ok(conn)) => {
                            if let Err(err) = send_over_connection(&conn, packet).await {
                                let mut conns = self.connections.lock().await;
                                if conns
                                    .get(&(endpoint_addr.endpoint_id.clone(), lane))
                                    .map(|c| c.stable_id() == conn.stable_id())
                                    .unwrap_or(false)
                                {
                                    conns.remove(&(endpoint_addr.endpoint_id.clone(), lane));
                                }
                                conn.close(0u32.into(), b"turn-send-failed");
                                last_err = Some(err);
                                continue;
                            }
                            self.record_connected_path(
                                author_id,
                                &endpoint_addr.endpoint_id,
                                &conn,
                                TransportPathKind::ExternalRelay,
                            );
                            return Ok(TransportPathKind::ExternalRelay);
                        }
                        Ok(Err(err)) => last_err = Some(err),
                        Err(_) => {
                            last_err = Some(QuinnError::Endpoint(format!(
                                "TURN connection to {target_addr} timed out"
                            )))
                        }
                    }
                }
            }
        }

        let err = last_err.unwrap_or_else(|| {
            QuinnError::Endpoint("all peer candidate addresses failed".to_string())
        });
        self.registry.update_peer_state(
            author_id,
            Some(endpoint_addr.endpoint_id),
            PeerConnectionState::Unreachable,
            &[],
            endpoint_addr.relay_url,
            Some(err.to_string()),
            unix_now_ms(),
        );
        Err(err)
    }

    async fn take_cached_connection(
        &self,
        endpoint_id: &str,
        lane: TrafficLane,
    ) -> Option<Connection> {
        let mut conns = self.connections.lock().await;
        let key = (endpoint_id.to_string(), lane);
        if let Some(conn) = conns.get(&key) {
            if conn.close_reason().is_none() {
                return Some(conn.clone());
            }
            conns.remove(&key);
        }
        None
    }

    async fn dial_and_cache_connection(
        &self,
        _author_id: &str,
        endpoint_id: &str,
        lane: TrafficLane,
        target_addr: SocketAddr,
    ) -> Result<Connection, QuinnError> {
        let endpoint = if target_addr.is_ipv6() {
            self.endpoint_v6.as_ref().ok_or_else(|| {
                QuinnError::Endpoint("IPv6 UDP transport unavailable on host".to_string())
            })?
        } else {
            &self.endpoint
        };

        let client_config =
            build_client_config(endpoint_id, &self.identity_cert, &self.identity_key)?;
        let connecting = endpoint
            .connect_with(client_config, target_addr, "devchat.local")
            .map_err(|e| QuinnError::Endpoint(e.to_string()))?;
        let conn = tokio::time::timeout(P2P_CONNECT_TIMEOUT, connecting)
            .await
            .map_err(|_| QuinnError::Endpoint("P2P connection timed out".to_string()))??;

        let key = (endpoint_id.to_string(), lane);
        let superseded = {
            let mut conns = self.connections.lock().await;
            conns.insert(key, conn.clone())
        };
        if let Some(old) = superseded {
            if old.close_reason().is_none() && old.stable_id() != conn.stable_id() {
                old.close(0u32.into(), b"superseded-by-better-path");
            }
        }
        Ok(conn)
    }

    fn record_connected_path(
        &self,
        author_id: &str,
        endpoint_id: &str,
        conn: &Connection,
        path_kind: TransportPathKind,
    ) {
        let (_, rtt_ms, relay_url) = detect_conn_path(conn);
        let state = PeerConnectionState::from_path(path_kind);
        self.registry.update_peer_state(
            author_id,
            Some(endpoint_id.to_string()),
            state,
            &[PathCandidate {
                kind: path_kind,
                rtt_ms: rtt_ms.unwrap_or(0),
                healthy: true,
            }],
            relay_url,
            None,
            unix_now_ms(),
        );
    }

    /// Compatibility alias matching the previous mesh handle API.
    pub async fn connect_and_send_json(
        &self,
        author_id: &str,
        endpoint_addr: EndpointAddr,
        lane: TrafficLane,
        packet: &str,
    ) -> Result<TransportPathKind, QuinnError> {
        self.connect_and_send(author_id, endpoint_addr, lane, packet)
            .await
    }

    pub async fn disconnect_peer(&self, endpoint_id: &str, author_id: &str) {
        {
            let mut conns = self.connections.lock().await;
            for lane in [TrafficLane::Control, TrafficLane::Bulk] {
                if let Some(conn) = conns.remove(&(endpoint_id.to_string(), lane)) {
                    conn.close(0u32.into(), b"disconnected");
                }
            }
        }
        self.registry.remove_peer(author_id);
    }

    /// Clears cached connections after a network-interface change, re-runs STUN
    /// on a fresh socket, and re-advertises the resulting candidates.
    ///
    /// The previous reflexive mapping belongs to the old network, so keeping it
    /// would advertise an address peers can no longer reach. Rebinding also
    /// recovers from a changed local port; if the rebind or STUN fails, the old
    /// socket and candidates stay in place and only the live interfaces are used.
    pub async fn reset_paths_on_network_change(&self) {
        let _rebind = self.network_change_lock.lock().await;
        self.punch_sessions.cancel_all();
        let drained: Vec<Connection> = {
            let mut guard = self.connections.lock().await;
            guard.drain().map(|(_, conn)| conn).collect()
        };
        for conn in drained {
            conn.close(0u32.into(), b"network-changed");
        }
        // The old allocation is keyed to the previous network's 5-tuple; after
        // a switch it is unreachable from the new socket. Re-run the allocation
        // handshake so relayed traffic keeps flowing. Failure keeps the previous
        // client (its relayed candidate simply stops being advertised as live).
        match try_init_turn(&self.relay_config).await {
            Ok(client) => {
                if let Ok(mut slot) = self.turn_client.write() {
                    *slot = Some(Arc::clone(&client));
                }
                if let Ok(mut relayed) = self.relayed_addr_str.write() {
                    *relayed = client.relayed_addr().map(|addr| addr.to_string());
                }
            }
            Err(err) => {
                tracing::warn!("TURN re-allocation after network change failed: {err}");
                // The old allocation belonged to the previous network's
                // 5-tuple and is no longer reachable. Clear both the client
                // and advertised relayed candidate so peers do not dial a
                // stale relay address.
                if let Ok(mut slot) = self.turn_client.write() {
                    *slot = None;
                }
                if let Ok(mut relayed) = self.relayed_addr_str.write() {
                    *relayed = None;
                }
            }
        }
        if let Err(err) = self.rebind_with_fresh_stun().await {
            info!("transport rebind after network change failed: {err}");
            // STUN/reflexive candidates and any TURN allocation bound to the
            // new socket are only valid if the rebind succeeded.
            if let Ok(mut guard) = self.reflexive_addrs.write() {
                guard.clear();
            }
            if let Ok(mut relayed) = self.relayed_addr_str.write() {
                *relayed = None;
            }
        }
        self.refresh_advertised_addrs();
    }

    /// Transmits lightweight non-QUIC UDP hole-punch probes from our live bound
    /// IPv4/IPv6 sockets toward candidate addresses to open NAT mappings for
    /// coordinated bidirectional traversal. Peers' QUIC endpoints discard short
    /// unauthenticated datagrams safely with zero state allocation.
    pub fn send_hole_punch_probes(&self, targets: &[SocketAddr]) -> usize {
        send_hole_punch_probes_with_sockets(
            targets,
            self.punch_socket.read().ok().and_then(|g| g.as_ref().and_then(|s| s.try_clone().ok())).as_ref(),
            self.punch_socket_v6.read().ok().and_then(|g| g.as_ref().and_then(|s| s.try_clone().ok())).as_ref(),
        )
    }

    fn spawn_bounded_hole_punch_train(&self, ordered_addrs: &[SocketAddr]) -> Option<PunchTrainGuard> {
        let public_targets: Vec<SocketAddr> = ordered_addrs
            .iter()
            .copied()
            .filter(|a| is_publicly_routable(a.ip()))
            .take(8)
            .collect();
        if public_targets.is_empty() {
            return None;
        }
        let v4 = self.punch_socket.read().ok().and_then(|g| g.as_ref().and_then(|s| s.try_clone().ok()));
        let v6 = self.punch_socket_v6.read().ok().and_then(|g| g.as_ref().and_then(|s| s.try_clone().ok()));
        if v4.is_none() && v6.is_none() {
            return None;
        }
        let cancel = Arc::new(AtomicBool::new(false));
        let notify = Arc::new(Notify::new());
        let cancel_bg = Arc::clone(&cancel);
        let notify_bg = Arc::clone(&notify);
        tokio::spawn(async move {
            for delay_ms in [150u64, 350u64] {
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_millis(delay_ms)) => {}
                    _ = notify_bg.notified() => break,
                }
                if cancel_bg.load(Ordering::Relaxed) {
                    break;
                }
                let _ = send_hole_punch_probes_with_sockets(&public_targets, v4.as_ref(), v6.as_ref());
            }
        });
        Some(PunchTrainGuard { cancel, notify })
    }

    /// Starts a bounded, cancellable, session-tagged bidirectional hole-punch
    /// probe train after `start_delay_ms` barrier alignment so both peers punch
    /// toward each other's endpoints within a narrow overlapping window.
    pub fn coordinate_punch_session(
        &self,
        session_id: &str,
        targets: &[SocketAddr],
        start_delay_ms: u64,
        duration_ms: u64,
    ) -> Result<usize, QuinnError> {
        if !is_valid_punch_session_id(session_id) {
            return Err(QuinnError::Endpoint(
                "invalid hole-punch session id".to_string(),
            ));
        }
        let valid_targets = filter_punch_targets(targets);
        if valid_targets.is_empty() {
            return Err(QuinnError::Endpoint(
                "no valid hole-punch target addresses provided".to_string(),
            ));
        }
        let v4 = self
            .punch_socket
            .read()
            .ok()
            .and_then(|g| g.as_ref().and_then(|s| s.try_clone().ok()));
        let v6 = self
            .punch_socket_v6
            .read()
            .ok()
            .and_then(|g| g.as_ref().and_then(|s| s.try_clone().ok()));
        if v4.is_none() && v6.is_none() {
            return Err(QuinnError::Endpoint(
                "no UDP punch socket available".to_string(),
            ));
        }

        let clamped_delay_ms = start_delay_ms.min(MAX_PUNCH_START_DELAY_MS);
        let clamped_duration_ms = duration_ms.clamp(100, MAX_PUNCH_SESSION_MS);
        let total_ttl = Duration::from_millis(clamped_delay_ms + clamped_duration_ms + 250);
        let (cancel, notify) = self
            .punch_sessions
            .register(session_id, valid_targets.clone(), total_ttl)
            .ok_or_else(|| {
                QuinnError::Endpoint("concurrent hole-punch session limit reached".to_string())
            })?;

        let target_count = valid_targets.len();
        let payload = encode_punch_probe_payload(Some(session_id));
        let sessions = Arc::clone(&self.punch_sessions);
        let sid = session_id.to_string();

        tokio::spawn(async move {
            if clamped_delay_ms > 0 {
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_millis(clamped_delay_ms)) => {}
                    _ = notify.notified() => {
                        sessions.complete(&sid, &cancel);
                        return;
                    }
                }
            }
            if cancel.load(Ordering::Relaxed) {
                sessions.complete(&sid, &cancel);
                return;
            }

            let session_start = Instant::now();
            let window = Duration::from_millis(clamped_duration_ms);
            let _ = send_hole_punch_probes_with_payload(
                &valid_targets,
                &payload,
                v4.as_ref(),
                v6.as_ref(),
            );

            for interval_ms in [75u64, 125u64, 250u64, 450u64, 650u64, 900u64, 1200u64] {
                let elapsed = session_start.elapsed();
                if elapsed >= window {
                    break;
                }
                let wait = Duration::from_millis(interval_ms).min(window.saturating_sub(elapsed));
                if wait.is_zero() {
                    break;
                }
                tokio::select! {
                    _ = tokio::time::sleep(wait) => {}
                    _ = notify.notified() => break,
                }
                if cancel.load(Ordering::Relaxed) {
                    break;
                }
                let _ = send_hole_punch_probes_with_payload(
                    &valid_targets,
                    &payload,
                    v4.as_ref(),
                    v6.as_ref(),
                );
            }

            sessions.complete(&sid, &cancel);
        });

        Ok(target_count)
    }

    pub fn cancel_punch_session(&self, session_id: &str) -> bool {
        self.punch_sessions.cancel(session_id)
    }

    pub fn cancel_all_punch_sessions(&self) -> usize {
        self.punch_sessions.cancel_all()
    }

    pub fn active_punch_session_count(&self) -> usize {
        self.punch_sessions.active_count()
    }

    /// Binds a new local socket, discovers its reflexive address, and hands it to
    /// Quinn so the endpoint keeps listening on a mapping that matches the
    /// current network.
    async fn rebind_with_fresh_stun(&self) -> Result<(), QuinnError> {
        let (std_socket, port, reflexive) = bind_socket_with_stun().await?;
        let new_punch_v4 = std_socket.try_clone().ok();
        let turn_client = self.turn_client.read().ok().and_then(|g| g.clone());
        match turn_client {
            Some(client) => {
                let socket = build_turn_udp_socket(&std_socket, &client)?;
                self.endpoint
                    .rebind_abstract(socket)
                    .map_err(|e| QuinnError::Endpoint(format!("rebind failed: {e}")))?;
            }
            None => {
                self.endpoint
                    .rebind(std_socket)
                    .map_err(|e| QuinnError::Endpoint(format!("rebind failed: {e}")))?;
            }
        }
        if let Ok(mut guard) = self.punch_socket.write() {
            *guard = new_punch_v4;
        }
        self.bound_port.store(port, Ordering::Relaxed);
        if let Some(ep_v6) = self.endpoint_v6.as_ref() {
            if let Ok(v6_sock) = UdpSocket::bind("[::]:0") {
                if v6_sock.set_nonblocking(true).is_ok() {
                    if let Ok(local_v6) = v6_sock.local_addr() {
                        let new_punch_v6 = v6_sock.try_clone().ok();
                        if ep_v6.rebind(v6_sock).is_ok() {
                            self.bound_v6_port.store(local_v6.port(), Ordering::Relaxed);
                            if let Ok(mut guard) = self.punch_socket_v6.write() {
                                *guard = new_punch_v6;
                            }
                        }
                    }
                }
            }
        }
        if let Ok(mut guard) = self.reflexive_addrs.write() {
            *guard = reflexive;
        }
        Ok(())
    }

    /// Recomputes the advertised candidate list from live interfaces and the
    /// cached reflexive candidates for the current socket.
    fn refresh_advertised_addrs(&self) {
        let mut next = collect_interface_addrs(
            self.bound_port.load(Ordering::Relaxed),
            self.bound_v6_port.load(Ordering::Relaxed),
        );
        if let Ok(reflexive) = self.reflexive_addrs.read() {
            for addr in reflexive.iter() {
                if !next.contains(addr) {
                    next.push(addr.clone());
                }
            }
        }
        if let Ok(relayed) = self.relayed_addr_str.read() {
            if let Some(relayed) = relayed.as_ref() {
                if !next.contains(relayed) {
                    next.push(relayed.clone());
                }
            }
        }
        if let Ok(mut guard) = self.local_direct_addrs.write() {
            *guard = next;
        }
    }

    pub async fn close(&self) {
        self.punch_sessions.cancel_all();
        self.endpoint.close(0u32.into(), b"shutdown");
        if let Some(ep_v6) = self.endpoint_v6.as_ref() {
            ep_v6.close(0u32.into(), b"shutdown");
        }
    }
}

impl Transport for QuinnTransport {
    type Error = QuinnError;

    async fn start(
        secret_key: &[u8; 32],
        relay_config: RelayConfig,
        registry: Arc<ConnectionRegistry>,
        on_packet: impl Fn(IncomingP2pPacket) + Send + Sync + 'static,
    ) -> Result<Self, Self::Error> {
        QuinnTransport::start(secret_key, relay_config, registry, on_packet).await
    }

    fn endpoint_id(&self) -> &str {
        QuinnTransport::endpoint_id(self)
    }

    fn local_direct_addrs(&self) -> Vec<String> {
        QuinnTransport::local_direct_addrs(self)
    }

    fn local_relay_urls(&self) -> Vec<String> {
        QuinnTransport::local_relay_urls(self)
    }

    async fn connect_and_send(
        &self,
        author_id: &str,
        endpoint_addr: EndpointAddr,
        lane: TrafficLane,
        packet: &str,
    ) -> Result<TransportPathKind, Self::Error> {
        QuinnTransport::connect_and_send(self, author_id, endpoint_addr, lane, packet).await
    }

    async fn disconnect_peer(&self, endpoint_id: &str, author_id: &str) {
        QuinnTransport::disconnect_peer(self, endpoint_id, author_id).await
    }

    async fn close(&self) {
        QuinnTransport::close(self).await
    }
}

/// DER prefix for a PKCS#8 v1 Ed25519 private key (followed by the 32-byte seed).
const ED25519_PKCS8_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

/// Builds a self-signed certificate whose key **is** the device identity
/// Ed25519 key. Returns the certificate DER and the PKCS#8 private key DER.
fn build_identity_material(
    secret_key: &[u8; 32],
) -> Result<(CertificateDer<'static>, Vec<u8>), QuinnError> {
    let mut pkcs8 = Vec::with_capacity(ED25519_PKCS8_PREFIX.len() + 32);
    pkcs8.extend_from_slice(&ED25519_PKCS8_PREFIX);
    pkcs8.extend_from_slice(secret_key);
    let pkcs8_der = PrivatePkcs8KeyDer::from(pkcs8);
    let key_pair = KeyPair::from_pkcs8_der_and_sign_algo(&pkcs8_der, &PKCS_ED25519)
        .map_err(|e| QuinnError::TlsConfig(e.to_string()))?;

    let params = CertificateParams::new(vec!["devchat.local".to_string()])
        .map_err(|e| QuinnError::TlsConfig(e.to_string()))?;
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| QuinnError::TlsConfig(e.to_string()))?;

    let cert_der: CertificateDer<'static> = cert.into();
    let key_der = key_pair.serialize_der();
    Ok((cert_der, key_der))
}

/// Build server TLS config using the identity certificate and requiring mutual
/// authentication so the server can learn the client's endpoint ID.
fn build_server_config(
    cert_der: CertificateDer<'static>,
    key_der: Vec<u8>,
) -> Result<ServerConfig, QuinnError> {
    let key = PrivateKeyDer::try_from(key_der).map_err(|e| QuinnError::TlsConfig(e.to_string()))?;

    let mut rustls_config = rustls::ServerConfig::builder_with_provider(crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| QuinnError::TlsConfig(e.to_string()))?
        .with_client_cert_verifier(Arc::new(AnyClientCertVerifier))
        .with_single_cert(vec![cert_der], key)
        .map_err(|e| QuinnError::TlsConfig(e.to_string()))?;

    rustls_config.alpn_protocols = vec![DEVCHAT_ALPN_CTRL.to_vec(), DEVCHAT_ALPN_BULK.to_vec()];
    rustls_config.max_early_data_size = u32::MAX;

    let quic_server_config = QuicServerConfig::try_from(Arc::new(rustls_config))
        .map_err(|e| QuinnError::TlsConfig(e.to_string()))?;

    let mut server_config = ServerConfig::with_crypto(Arc::new(quic_server_config));
    server_config.transport_config(build_transport_config());
    Ok(server_config)
}

/// Build client TLS config pinned to a specific peer endpoint ID. Peer
/// certificates are self-signed, so their Ed25519 public key must match the
/// announced endpoint ID.
fn build_client_config(
    expected_endpoint_id: &str,
    identity_cert: &CertificateDer<'static>,
    identity_key: &[u8],
) -> Result<ClientConfig, QuinnError> {
    let expected_endpoint_id = expected_endpoint_id.to_ascii_lowercase();
    let key = PrivateKeyDer::try_from(identity_key.to_vec())
        .map_err(|e| QuinnError::TlsConfig(e.to_string()))?;
    let mut rustls_config = rustls::ClientConfig::builder_with_provider(crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| QuinnError::TlsConfig(e.to_string()))?
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_client_auth_cert(vec![identity_cert.clone()], key)
        .map_err(|e| QuinnError::TlsConfig(e.to_string()))?;

    rustls_config.alpn_protocols = vec![DEVCHAT_ALPN_CTRL.to_vec(), DEVCHAT_ALPN_BULK.to_vec()];
    rustls_config.enable_early_data = true;

    rustls_config
        .dangerous()
        .set_certificate_verifier(Arc::new(PeerIdentityVerifier {
            expected: expected_endpoint_id,
        }));

    let quic_client_config = QuicClientConfig::try_from(Arc::new(rustls_config))
        .map_err(|e| QuinnError::TlsConfig(e.to_string()))?;

    let mut client_config = ClientConfig::new(Arc::new(quic_client_config));
    client_config.transport_config(build_transport_config());
    Ok(client_config)
}

#[allow(deprecated)]
fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn build_transport_config() -> Arc<TransportConfig> {
    let mut config = TransportConfig::default();
    if let Ok(idle) = Duration::from_secs(30).try_into() {
        config.max_idle_timeout(Some(idle));
    }
    config.keep_alive_interval(Some(Duration::from_secs(10)));
    Arc::new(config)
}

fn relay_urls_for_config(config: &RelayConfig) -> Vec<String> {
    match config.mode {
        RelayConfigMode::Custom => config
            .custom_relay_urls
            .iter()
            .map(|u| u.split('?').next().unwrap_or(u).to_string())
            .collect(),
        _ => Vec::new(),
    }
}

async fn send_over_connection(conn: &Connection, packet: &str) -> Result<(), QuinnError> {
    let (mut send, _recv) = conn.open_bi().await?;
    send.write_all(packet.as_bytes()).await?;
    send.finish()?;
    Ok(())
}

/// Orders dial candidates according to the connection strategy:
/// 1) LAN direct -> 2) Direct IPv4 -> 3) Direct IPv6 (when local IPv6 socket exists) -> 4) TURN relayed.
fn order_dial_candidates(
    direct_addrs: &[SocketAddr],
    relayed_addr: Option<SocketAddr>,
    ipv6_supported: bool,
) -> Vec<SocketAddr> {
    let mut lan = Vec::new();
    let mut direct_v4 = Vec::new();
    let mut direct_v6 = Vec::new();
    let mut seen = std::collections::HashSet::new();

    for &addr in direct_addrs {
        if Some(addr) == relayed_addr || !seen.insert(addr) {
            continue;
        }
        if addr.is_ipv6() && !ipv6_supported {
            continue;
        }
        match classify_ip_path(addr) {
            TransportPathKind::LanDirect => lan.push(addr),
            TransportPathKind::DirectIpv4 => direct_v4.push(addr),
            TransportPathKind::DirectIpv6 => direct_v6.push(addr),
            _ => direct_v4.push(addr),
        }
    }

    let mut ordered = Vec::with_capacity(lan.len() + direct_v4.len() + direct_v6.len() + 1);
    ordered.extend(lan);
    ordered.extend(direct_v4);
    ordered.extend(direct_v6);
    if let Some(relayed) = relayed_addr {
        if (relayed.is_ipv4() || ipv6_supported) && seen.insert(relayed) {
            ordered.push(relayed);
        }
    }
    ordered
}

/// Parses a `turn:` URL into (host, port, username, password).
/// Format: `turn:host:port?username=...&password=...`
fn parse_turn_url(url: &str) -> Result<(String, u16, String, String), QuinnError> {
    let url = url.trim();
    if !url.starts_with("turn:") {
        return Err(QuinnError::InvalidRelayUrl(
            "TURN URL must start with 'turn:'".to_string(),
        ));
    }
    let without_scheme = &url[5..]; // Remove "turn:"

    // Split host:port from query params
    let (host_port, query) = without_scheme
        .split_once('?')
        .unwrap_or((without_scheme, ""));

    // Parse host:port
    let (host, port_str) = host_port.rsplit_once(':').ok_or_else(|| {
        QuinnError::InvalidRelayUrl("TURN URL missing port (format: turn:host:port)".to_string())
    })?;
    let port = port_str
        .parse::<u16>()
        .map_err(|_| QuinnError::InvalidRelayUrl("Invalid port in TURN URL".to_string()))?;

    // Parse query parameters
    let mut username = String::new();
    let mut password = String::new();
    for param in query.split('&') {
        if let Some((key, value)) = param.split_once('=') {
            match key {
                "username" => username = value.to_string(),
                "password" => password = value.to_string(),
                _ => {}
            }
        }
    }

    if username.is_empty() || password.is_empty() {
        return Err(QuinnError::InvalidRelayUrl(
            "TURN URL requires username and password".to_string(),
        ));
    }

    Ok((host.to_string(), port, username, password))
}

fn collect_interface_addrs(v4_port: u16, v6_port: u16) -> Vec<String> {
    let mut out = Vec::new();
    for iface in devchat_core::interface::enumerate_lan_interfaces() {
        if !iface.is_up || iface.is_loopback {
            continue;
        }
        let trimmed_v4 = iface.ipv4.trim();
        if !trimmed_v4.is_empty() && v4_port > 0 {
            if let Ok(ip) = trimmed_v4.parse::<IpAddr>() {
                if !ip.is_loopback() && !ip.is_unspecified() {
                    let rendered = SocketAddr::new(ip, v4_port).to_string();
                    if !out.contains(&rendered) {
                        out.push(rendered);
                    }
                }
            }
        }
        if v6_port > 0 {
            if let Some(ref raw_v6) = iface.ipv6 {
                if let Ok(ip) = raw_v6.trim().parse::<IpAddr>() {
                    if ip.is_ipv6() && !ip.is_loopback() && !ip.is_unspecified() {
                        let rendered = SocketAddr::new(ip, v6_port).to_string();
                        if !out.contains(&rendered) {
                            out.push(rendered);
                        }
                    }
                }
            }
        }
    }
    out
}

/// Binds a fresh IPv4 UDP socket and discovers its STUN reflexive address.
///
/// Returns the non-blocking socket ready for Quinn, its local port, and the
/// reflexive candidates as `ip:port` strings. STUN failure is not fatal: the
/// socket is still usable with interface candidates only.
async fn bind_socket_with_stun() -> Result<(UdpSocket, u16, Vec<String>), QuinnError> {
    let std_socket =
        UdpSocket::bind("0.0.0.0:0").map_err(|e| QuinnError::Endpoint(e.to_string()))?;
    std_socket
        .set_nonblocking(true)
        .map_err(|e| QuinnError::Endpoint(e.to_string()))?;
    let bound_port = std_socket
        .local_addr()
        .map_err(|e| QuinnError::Endpoint(e.to_string()))?
        .port();

    let tokio_socket = tokio::net::UdpSocket::from_std(std_socket)
        .map_err(|e| QuinnError::Endpoint(e.to_string()))?;
    let reflexive_addrs = match tokio::time::timeout(
        REFLEXIVE_REFRESH_TIMEOUT,
        discover_reflexive_addrs(&tokio_socket, DEFAULT_STUN_SERVERS),
    )
    .await
    {
        Ok(addrs) => addrs,
        Err(_) => Vec::new(),
    };
    let std_socket = tokio_socket
        .into_std()
        .map_err(|e| QuinnError::Endpoint(e.to_string()))?;
    std_socket
        .set_nonblocking(true)
        .map_err(|e| QuinnError::Endpoint(e.to_string()))?;

    Ok((
        std_socket,
        bound_port,
        reflexive_addrs.iter().map(|a| a.to_string()).collect(),
    ))
}

/// Resolves and queries public STUN servers for a reflexive (`ip:port`) candidate.
async fn discover_reflexive_addrs(
    socket: &tokio::net::UdpSocket,
    servers: &[&str],
) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    for server in servers {
        let server_addr = match tokio::net::lookup_host(*server).await {
            Ok(mut iter) => iter.next(),
            Err(_) => None,
        };
        let Some(server_addr) = server_addr else {
            continue;
        };
        if let Some(addr) = stun_binding_request(socket, server_addr).await {
            if !addr.ip().is_loopback() && !addr.ip().is_unspecified() && !out.contains(&addr) {
                out.push(addr);
            }
        }
        if !out.is_empty() {
            break;
        }
    }
    out
}

/// Sends a STUN Binding Request and parses the XOR-MAPPED-ADDRESS from the response.
async fn stun_binding_request(
    socket: &tokio::net::UdpSocket,
    server: SocketAddr,
) -> Option<SocketAddr> {
    let txid = random_transaction_id();
    let mut request = [0u8; 20];
    request[0..2].copy_from_slice(&0x0001u16.to_be_bytes());
    request[2..4].copy_from_slice(&0u16.to_be_bytes());
    request[4..8].copy_from_slice(&0x2112A442u32.to_be_bytes());
    request[8..20].copy_from_slice(&txid);

    socket.send_to(&request, server).await.ok()?;

    let deadline = Instant::now() + Duration::from_millis(1200);
    let mut buf = [0u8; 1500];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return None;
        }
        let received = tokio::time::timeout(remaining, socket.recv_from(&mut buf)).await;
        let (n, src) = match received {
            Ok(Ok(v)) => v,
            _ => return None,
        };
        if src != server {
            continue;
        }
        if let Some(addr) = parse_stun_response(&buf[..n], &txid) {
            return Some(addr);
        }
    }
}

fn random_transaction_id() -> [u8; 12] {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut out = [0u8; 12];
    let nanos_bytes = nanos.to_le_bytes();
    let take = nanos_bytes.len().min(8);
    out[..take].copy_from_slice(&nanos_bytes[..take]);
    out[8..12].copy_from_slice(&(counter as u32).to_be_bytes());
    out
}

fn parse_stun_response(buf: &[u8], txid: &[u8; 12]) -> Option<SocketAddr> {
    if buf.len() < 20 {
        return None;
    }
    let msg_type = u16::from_be_bytes([buf[0], buf[1]]);
    // Binding success response.
    if msg_type != 0x0101 {
        return None;
    }
    let len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    if buf.len() < 20 + len {
        return None;
    }
    if u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]) != 0x2112A442 {
        return None;
    }
    if &buf[8..20] != txid {
        return None;
    }

    let end = 20 + len;
    let mut i = 20;
    while i + 4 <= end {
        let attr_type = u16::from_be_bytes([buf[i], buf[i + 1]]);
        let attr_len = u16::from_be_bytes([buf[i + 2], buf[i + 3]]) as usize;
        i += 4;
        if i + attr_len > end {
            break;
        }
        let value = &buf[i..i + attr_len];
        let padded = (attr_len + 3) & !3;
        i += padded;
        if attr_type == 0x0020 || attr_type == 0x0001 {
            if let Some(addr) = parse_stun_mapped_address(value, attr_type == 0x0020, txid) {
                return Some(addr);
            }
        }
    }
    None
}

fn parse_stun_mapped_address(value: &[u8], xor: bool, txid: &[u8; 12]) -> Option<SocketAddr> {
    if value.len() < 4 {
        return None;
    }
    let family = value[1];
    let mut port = u16::from_be_bytes([value[2], value[3]]);
    if xor {
        port ^= 0x2112;
    }
    match family {
        0x01 => {
            if value.len() < 8 {
                return None;
            }
            let mut ip = [value[4], value[5], value[6], value[7]];
            if xor {
                let mask = 0x2112A442u32.to_be_bytes();
                for k in 0..4 {
                    ip[k] ^= mask[k];
                }
            }
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), port))
        }
        0x02 => {
            if value.len() < 20 {
                return None;
            }
            let mut ip = [0u8; 16];
            ip.copy_from_slice(&value[4..20]);
            if xor {
                let mut mask = [0u8; 16];
                mask[..4].copy_from_slice(&0x2112A442u32.to_be_bytes());
                mask[4..].copy_from_slice(txid);
                for k in 0..16 {
                    ip[k] ^= mask[k];
                }
            }
            Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(ip)), port))
        }
        _ => None,
    }
}

fn unix_now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Extracts the Ed25519 endpoint ID (hex public key) from a certificate.
fn cert_endpoint_id(cert_der: &[u8]) -> Option<String> {
    let (_, cert) = x509_parser::parse_x509_certificate(cert_der).ok()?;
    let spki = cert.public_key();
    if spki.algorithm.algorithm.to_id_string() != "1.3.101.112" {
        return None;
    }
    Some(hex::encode(spki.subject_public_key.data.as_ref()))
}

/// Accepts self-signed client certificates but requires them to be Ed25519 and
/// to carry a valid self-signature. Identity binding is performed by the
/// application via the announced endpoint ID.
#[derive(Debug)]
struct AnyClientCertVerifier;

impl rustls::server::danger::ClientCertVerifier for AnyClientCertVerifier {
    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
        let (_, cert) = x509_parser::parse_x509_certificate(end_entity.as_ref())
            .map_err(|e| rustls::Error::General(format!("invalid client certificate: {e}")))?;
        let spki = cert.public_key();
        if spki.algorithm.algorithm.to_id_string() != "1.3.101.112" {
            return Err(rustls::Error::General(
                "client certificate key is not Ed25519".into(),
            ));
        }
        cert.verify_signature(None).map_err(|e| {
            rustls::Error::General(format!("client certificate self-signature invalid: {e}"))
        })?;
        Ok(rustls::server::danger::ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        let provider = crypto_provider();
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        let provider = crypto_provider();
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        crypto_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }

    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }
}

/// Verifies that the peer's self-signed certificate carries the Ed25519 public
/// key matching the endpoint ID passed as the TLS server name, and performs
/// real TLS signature verification with that key.
#[derive(Debug)]
struct PeerIdentityVerifier {
    expected: String,
}

impl rustls::client::danger::ServerCertVerifier for PeerIdentityVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let expected_key = hex::decode(&self.expected)
            .map_err(|_| rustls::Error::General("peer identity is not hex".into()))?;
        if expected_key.len() != 32 {
            return Err(rustls::Error::General(
                "peer identity must be a 32-byte Ed25519 key".into(),
            ));
        }

        let (_, cert) = x509_parser::parse_x509_certificate(end_entity.as_ref())
            .map_err(|e| rustls::Error::General(format!("invalid peer certificate: {e}")))?;
        let spki = cert.public_key();
        // OID 1.3.101.112 = Ed25519
        if spki.algorithm.algorithm.to_id_string() != "1.3.101.112" {
            return Err(rustls::Error::General(
                "peer certificate key is not Ed25519".into(),
            ));
        }
        let actual_key = spki.subject_public_key.data.as_ref();
        if actual_key != expected_key.as_slice() {
            return Err(rustls::Error::General(
                "peer certificate key does not match endpoint id".into(),
            ));
        }

        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        let provider = crypto_provider();
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        let provider = crypto_provider();
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        crypto_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_seed() -> [u8; 32] {
        [7u8; 32]
    }

    #[tokio::test]
    async fn quinn_transport_starts_and_reports_identity() {
        let secret = test_seed();
        let registry = Arc::new(ConnectionRegistry::new(false));
        let handle = QuinnTransport::start(&secret, RelayConfig::default(), registry, |_| {}).await;
        assert!(handle.is_ok(), "transport should start: {:?}", handle.err());

        let handle = handle.unwrap();
        assert_eq!(handle.endpoint_id().len(), 64);
        assert!(handle.endpoint_id().chars().all(|c| c.is_ascii_hexdigit()));
        handle.close().await;
    }

    #[tokio::test]
    async fn two_transports_exchange_a_control_packet() {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let tx = Arc::new(std::sync::Mutex::new(Some(tx)));

        let a = QuinnTransport::start(
            &[1u8; 32],
            RelayConfig::default(),
            Arc::new(ConnectionRegistry::new(false)),
            |_| {},
        )
        .await
        .expect("transport a starts");

        let b = QuinnTransport::start(
            &[2u8; 32],
            RelayConfig::default(),
            Arc::new(ConnectionRegistry::new(false)),
            move |pkt| {
                if let Ok(mut guard) = tx.lock() {
                    if let Some(sender) = guard.take() {
                        let _ = sender.send(pkt);
                    }
                }
            },
        )
        .await
        .expect("transport b starts");

        let target = EndpointAddr {
            endpoint_id: b.endpoint_id().to_string(),
            direct_addrs: vec![SocketAddr::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                b.bound_port(),
            )],
            relay_url: None,
            relayed_addr: None,
        };

        a.connect_and_send_json(
            "author-b",
            target,
            TrafficLane::Control,
            r#"{"type":"hello"}"#,
        )
        .await
        .expect("send succeeds");

        let received = tokio::time::timeout(Duration::from_secs(5), rx)
            .await
            .expect("packet arrives before timeout")
            .expect("packet delivered");
        assert_eq!(received.packet_json, r#"{"type":"hello"}"#);
        assert_eq!(received.lane, TrafficLane::Control);
        assert_eq!(received.sender_endpoint_id, a.endpoint_id());

        a.close().await;
        b.close().await;
    }

    #[tokio::test]
    async fn malformed_streams_do_not_kill_incoming_connection_reader() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<IncomingP2pPacket>();
        let b = QuinnTransport::start(
            &[2u8; 32],
            RelayConfig::default(),
            Arc::new(ConnectionRegistry::new(false)),
            move |pkt| {
                let _ = tx.send(pkt);
            },
        )
        .await
        .expect("transport b starts");
        let a = QuinnTransport::start(
            &[1u8; 32],
            RelayConfig::default(),
            Arc::new(ConnectionRegistry::new(false)),
            |_| {},
        )
        .await
        .expect("transport a starts");

        let b_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), b.bound_port());
        let conn = a
            .dial_and_cache_connection(
                "author-b",
                b.endpoint_id(),
                TrafficLane::Control,
                b_addr,
            )
            .await
            .expect("raw dial succeeds");

        // 1) Invalid UTF-8 frame.
        let (mut s1, _r1) = conn.open_bi().await.expect("open invalid-utf8 stream");
        s1.write_all(&[0xff, 0xfe, 0xfd]).await.expect("write invalid utf8");
        let _ = s1.finish();

        // 2) Empty frame.
        let (mut s2, _r2) = conn.open_bi().await.expect("open empty stream");
        let _ = s2.finish();

        // 3) Oversized frame for the control lane.
        let control_limit = max_bytes_for_lane(TrafficLane::Control);
        let (mut s3, _r3) = conn.open_bi().await.expect("open oversized stream");
        let oversized = vec![b'x'; control_limit + 32];
        let _ = s3.write_all(&oversized).await;
        let _ = s3.finish();

        tokio::time::sleep(Duration::from_millis(150)).await;

        // The same cached connection must still deliver subsequent valid frames.
        let target = EndpointAddr {
            endpoint_id: b.endpoint_id().to_string(),
            direct_addrs: vec![b_addr],
            relay_url: None,
            relayed_addr: None,
        };
        a.connect_and_send_json(
            "author-b",
            target,
            TrafficLane::Control,
            r#"{"type":"after-malformed"}"#,
        )
        .await
        .expect("subsequent send succeeds");
        let received = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("valid packet arrives before timeout")
            .expect("packet delivered");
        assert_eq!(received.packet_json, r#"{"type":"after-malformed"}"#);

        // Closing the connection from the sender must make the receiver task
        // clean up its accept-connection map entry instead of leaking a zombie.
        conn.close(0u32.into(), b"test-close");
        let key = (b.endpoint_id().to_string(), TrafficLane::Control);
        let cleaned = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if !b.connections.lock().await.contains_key(&key) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await;
        assert!(cleaned.is_ok(), "receiver must remove closed connection from map");

        a.close().await;
        b.close().await;
    }

    #[tokio::test]
    async fn network_change_rebind_keeps_identity_and_accepts_new_port() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<IncomingP2pPacket>();

        let b = QuinnTransport::start(
            &[2u8; 32],
            RelayConfig::default(),
            Arc::new(ConnectionRegistry::new(false)),
            move |pkt| {
                let _ = tx.send(pkt);
            },
        )
        .await
        .expect("transport b starts");

        let a = QuinnTransport::start(
            &[1u8; 32],
            RelayConfig::default(),
            Arc::new(ConnectionRegistry::new(false)),
            |_| {},
        )
        .await
        .expect("transport a starts");

        let target = |port: u16| EndpointAddr {
            endpoint_id: b.endpoint_id().to_string(),
            direct_addrs: vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)],
            relay_url: None,
            relayed_addr: None,
        };

        a.connect_and_send_json(
            "author-b",
            target(b.bound_port()),
            TrafficLane::Control,
            r#"{"type":"hello"}"#,
        )
        .await
        .expect("initial send succeeds");
        let first = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("first packet arrives")
            .expect("first packet delivered");
        assert_eq!(first.packet_json, r#"{"type":"hello"}"#);

        let endpoint_id = b.endpoint_id().to_string();
        let old_port = b.bound_port();
        b.reset_paths_on_network_change().await;

        assert_eq!(b.endpoint_id(), endpoint_id, "identity survives a rebind");
        let new_port = b.bound_port();
        assert_ne!(new_port, old_port, "rebind must bind a fresh port");

        // A fresh sender avoids depending on the pre-change pooled connection,
        // which the reset deliberately closed.
        let c = QuinnTransport::start(
            &[3u8; 32],
            RelayConfig::default(),
            Arc::new(ConnectionRegistry::new(false)),
            |_| {},
        )
        .await
        .expect("transport c starts");

        c.connect_and_send_json(
            "author-b",
            target(new_port),
            TrafficLane::Control,
            r#"{"type":"after-rebind"}"#,
        )
        .await
        .expect("send to the rebound endpoint succeeds");
        let second = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("second packet arrives")
            .expect("second packet delivered");
        assert_eq!(second.packet_json, r#"{"type":"after-rebind"}"#);

        a.close().await;
        b.close().await;
        c.close().await;
    }

    #[tokio::test]
    async fn rejects_certificate_that_does_not_match_endpoint_id() {
        let b = QuinnTransport::start(
            &[2u8; 32],
            RelayConfig::default(),
            Arc::new(ConnectionRegistry::new(false)),
            |_| {},
        )
        .await
        .expect("transport b starts");

        let a = QuinnTransport::start(
            &[1u8; 32],
            RelayConfig::default(),
            Arc::new(ConnectionRegistry::new(false)),
            |_| {},
        )
        .await
        .expect("transport a starts");

        let target = EndpointAddr {
            endpoint_id: "00".repeat(32),
            direct_addrs: vec![SocketAddr::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                b.bound_port(),
            )],
            relay_url: None,
            relayed_addr: None,
        };

        let result = a
            .connect_and_send_json("author-b", target, TrafficLane::Control, "{}")
            .await;
        assert!(result.is_err(), "mismatched peer identity must be rejected");

        a.close().await;
        b.close().await;
    }

    #[test]
    fn parses_stun_xor_mapped_ipv4_response() {
        let txid = [1u8; 12];
        let mapped_ip = Ipv4Addr::new(203, 0, 113, 7);
        let port = 51820u16;

        let mut value = vec![0u8, 0x01];
        value.extend_from_slice(&(port ^ 0x2112).to_be_bytes());
        let mask = 0x2112A442u32.to_be_bytes();
        for k in 0..4 {
            value.push(mapped_ip.octets()[k] ^ mask[k]);
        }

        let mut msg = vec![0x01, 0x01];
        let body_len = (4 + value.len()) as u16;
        msg.extend_from_slice(&body_len.to_be_bytes());
        msg.extend_from_slice(&0x2112A442u32.to_be_bytes());
        msg.extend_from_slice(&txid);
        msg.extend_from_slice(&0x0020u16.to_be_bytes());
        msg.extend_from_slice(&(value.len() as u16).to_be_bytes());
        msg.extend_from_slice(&value);

        let parsed = parse_stun_response(&msg, &txid).expect("valid response parses");
        assert_eq!(parsed, SocketAddr::new(IpAddr::V4(mapped_ip), port));
    }

    #[test]
    fn lane_limits_match_core_constants() {
        assert_eq!(
            max_bytes_for_lane(TrafficLane::Control),
            MAX_UDP_PACKET_BYTES
        );
        assert_eq!(
            max_bytes_for_lane(TrafficLane::Bulk),
            MAX_BULK_TCP_PACKET_BYTES
        );
    }

    #[tokio::test]
    async fn resolves_turn_server_literals_without_dns() {
        let v4 = resolve_turn_server("203.0.113.50", 3478).await.unwrap();
        assert_eq!(v4.to_string(), "203.0.113.50:3478");
        // Bracketed IPv6 literal.
        let v6 = resolve_turn_server("[2001:db8::10]", 3478).await.unwrap();
        assert_eq!(v6.to_string(), "[2001:db8::10]:3478");
        // Bare IPv6 literal.
        let v6b = resolve_turn_server("2001:db8::11", 3478).await.unwrap();
        assert_eq!(v6b.to_string(), "[2001:db8::11]:3478");
        // A garbage "host" with a colon is invalid, never silently DNS'd.
        assert!(resolve_turn_server(":::", 3478).await.is_err());
    }

    #[tokio::test]
    async fn try_init_turn_requires_custom_configuration() {
        // Disabled / default modes never dial TURN.
        let disabled = RelayConfig {
            mode: RelayConfigMode::Disabled,
            custom_relay_urls: vec!["turn:nope.example:3478?username=u&password=p".into()],
            insecure_skip_relay_cert_verify: false,
        };
        assert!(matches!(
            try_init_turn(&disabled).await,
            Err(QuinnError::InvalidRelayUrl(msg)) if msg.contains("TURN not configured")
        ));
        let default_public = RelayConfig {
            mode: RelayConfigMode::DefaultPublic,
            custom_relay_urls: vec![],
            insecure_skip_relay_cert_verify: false,
        };
        assert!(try_init_turn(&default_public).await.is_err());
    }

    #[tokio::test]
    async fn try_init_turn_reports_failures_across_the_server_list() {
        // Both servers are unreachable in this environment; the error must
        // reflect the LAST attempted server, proving the loop walked the list
        // instead of stopping at the first failure.
        let config = RelayConfig {
            mode: RelayConfigMode::Custom,
            custom_relay_urls: vec![
                "turn:203.0.113.1:3478?username=u1&password=p1".into(),
                "turn:203.0.113.2:3478?username=u2&password=p2".into(),
            ],
            insecure_skip_relay_cert_verify: false,
        };
        let err = try_init_turn(&config).await.unwrap_err();
        let text = err.to_string();
        assert!(
            text.contains("203.0.113.2"),
            "expected the last attempted server in the error, got: {text}"
        );
    }

    #[tokio::test]
    async fn try_init_turn_rejects_malformed_urls_before_dialing() {
        let config = RelayConfig {
            mode: RelayConfigMode::Custom,
            custom_relay_urls: vec!["turn:no-credentials.example:3478".into()],
            insecure_skip_relay_cert_verify: false,
        };
        let err = try_init_turn(&config).await.unwrap_err();
        assert!(err.to_string().contains("username"), "got: {err}");
    }

    #[test]
    fn only_public_addresses_are_relay_routable() {
        assert!(is_publicly_routable("203.0.113.9".parse().unwrap()));
        assert!(is_publicly_routable("2001:db8::1".parse().unwrap()));
        for private in [
            "10.1.2.3",
            "172.16.0.9",
            "192.168.1.10",
            "127.0.0.1",
            "169.254.1.1",
            "0.0.0.0",
            "::1",
            "fd00::1",
            "fe80::1",
        ] {
            assert!(
                !is_publicly_routable(private.parse().unwrap()),
                "{private} must not be routed through a public relay"
            );
        }
    }

    #[test]
    fn orders_dial_candidates_lan_v4_v6_relayed() {
        let lan: SocketAddr = "192.168.1.50:42000".parse().unwrap();
        let pub_v4: SocketAddr = "198.51.100.12:42000".parse().unwrap();
        let pub_v6: SocketAddr = "[2001:db8::42]:42000".parse().unwrap();
        let relayed: SocketAddr = "203.0.113.99:49152".parse().unwrap();

        let ordered = order_dial_candidates(
            &[relayed, pub_v6, pub_v4, lan, pub_v4],
            Some(relayed),
            true,
        );
        assert_eq!(ordered, vec![lan, pub_v4, pub_v6, relayed]);

        let v4_only = order_dial_candidates(&[pub_v6, pub_v4, lan], Some(relayed), false);
        assert_eq!(v4_only, vec![lan, pub_v4, relayed]);
    }

    #[tokio::test]
    async fn evicts_dead_pooled_connection_and_falls_back_to_backup_candidate() {
        let b1 = QuinnTransport::start(
            &[11u8; 32],
            RelayConfig::default(),
            Arc::new(ConnectionRegistry::new(false)),
            |_| {},
        )
        .await
        .expect("b1 starts");
        let port1 = b1.bound_port();
        let eid = b1.endpoint_id_string();

        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let b2 = QuinnTransport::start(
            &[11u8; 32],
            RelayConfig::default(),
            Arc::new(ConnectionRegistry::new(false)),
            move |pkt| {
                let _ = tx.send(pkt);
            },
        )
        .await
        .expect("b2 starts with same identity");
        let port2 = b2.bound_port();

        let a = QuinnTransport::start(
            &[12u8; 32],
            RelayConfig::default(),
            Arc::new(ConnectionRegistry::new(false)),
            |_| {},
        )
        .await
        .expect("a starts");

        a.connect_and_send_json(
            "peer-b",
            EndpointAddr {
                endpoint_id: eid.clone(),
                direct_addrs: vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port1)],
                relay_url: None,
                relayed_addr: None,
            },
            TrafficLane::Control,
            r#"{"type":"first"}"#,
        )
        .await
        .expect("first send to b1 succeeds");

        b1.close().await;
        tokio::time::sleep(Duration::from_millis(80)).await;

        a.connect_and_send_json(
            "peer-b",
            EndpointAddr {
                endpoint_id: eid,
                direct_addrs: vec![
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port1),
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port2),
                ],
                relay_url: None,
                relayed_addr: None,
            },
            TrafficLane::Control,
            r#"{"type":"recovered"}"#,
        )
        .await
        .expect("fallback send to b2 succeeds after pooled eviction");

        let pkt = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("b2 receives fallback packet")
            .expect("packet exists");
        assert_eq!(pkt.packet_json, r#"{"type":"recovered"}"#);

        a.close().await;
        b2.close().await;
    }

    #[tokio::test]
    async fn coordinated_udp_hole_punch_probes_do_not_disrupt_quic_delivery() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let b = QuinnTransport::start(
            &[21u8; 32],
            RelayConfig::default(),
            Arc::new(ConnectionRegistry::new(false)),
            move |pkt| {
                let _ = tx.send(pkt);
            },
        )
        .await
        .expect("b starts");
        let a = QuinnTransport::start(
            &[22u8; 32],
            RelayConfig::default(),
            Arc::new(ConnectionRegistry::new(false)),
            |_| {},
        )
        .await
        .expect("a starts");

        let b_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), b.bound_port());
        let a_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), a.bound_port());

        // Host fires punch probe toward joiner, joiner fires toward host, then QUIC delivers.
        assert_eq!(b.send_hole_punch_probes(&[a_addr]), 1);
        assert_eq!(a.send_hole_punch_probes(&[b_addr]), 1);

        let path = a
            .connect_and_send_json(
                "peer-b",
                EndpointAddr {
                    endpoint_id: b.endpoint_id_string(),
                    direct_addrs: vec![b_addr],
                    relay_url: None,
                    relayed_addr: None,
                },
                TrafficLane::Control,
                r#"{"type":"punched_hello"}"#,
            )
            .await
            .expect("deliver after coordinated punch probes");
        assert_eq!(path, TransportPathKind::LanDirect);

        let received = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("receive punched hello")
            .expect("packet");
        assert_eq!(received.packet_json, r#"{"type":"punched_hello"}"#);

        a.close().await;
        b.close().await;
    }

    #[tokio::test]
    async fn coordinated_punch_session_barrier_cancels_and_respects_bounds() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let host = QuinnTransport::start(
            &[31u8; 32],
            RelayConfig::default(),
            Arc::new(ConnectionRegistry::new(false)),
            move |pkt| {
                let _ = tx.send(pkt);
            },
        )
        .await
        .expect("host starts");
        let joiner = QuinnTransport::start(
            &[32u8; 32],
            RelayConfig::default(),
            Arc::new(ConnectionRegistry::new(false)),
            |_| {},
        )
        .await
        .expect("joiner starts");

        let host_probe_sink_std = UdpSocket::bind("127.0.0.1:0").expect("host sink");
        let joiner_probe_sink_std = UdpSocket::bind("127.0.0.1:0").expect("joiner sink");
        host_probe_sink_std
            .set_nonblocking(true)
            .expect("set nonblocking");
        joiner_probe_sink_std
            .set_nonblocking(true)
            .expect("set nonblocking");
        let host_probe_sink =
            tokio::net::UdpSocket::from_std(host_probe_sink_std).expect("async host sink");
        let joiner_probe_sink =
            tokio::net::UdpSocket::from_std(joiner_probe_sink_std).expect("async joiner sink");

        let host_sink_addr = host_probe_sink.local_addr().expect("host sink addr");
        let joiner_sink_addr = joiner_probe_sink.local_addr().expect("joiner sink addr");
        let host_quic_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), host.bound_port());
        let joiner_quic_addr =
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), joiner.bound_port());

        let started_at = Instant::now();
        let session_id = "punch_coord_test_1";
        assert_eq!(
            host.coordinate_punch_session(
                session_id,
                &[joiner_sink_addr, joiner_quic_addr],
                80,
                4000,
            )
            .expect("host punch session"),
            2
        );
        assert_eq!(
            joiner
                .coordinate_punch_session(
                    session_id,
                    &[host_sink_addr, host_quic_addr],
                    80,
                    900,
                )
                .expect("joiner punch session"),
            2
        );
        assert_eq!(host.active_punch_session_count(), 1);
        assert_eq!(joiner.active_punch_session_count(), 1);

        let expected_payload = encode_punch_probe_payload(Some(session_id));
        let mut h_buf = [0u8; 128];
        let mut j_buf = [0u8; 128];
        let ((j_len, _), (h_len, _)) = tokio::join!(
            async {
                tokio::time::timeout(Duration::from_secs(2), joiner_probe_sink.recv_from(&mut j_buf))
                    .await
                    .expect("joiner sink timeout")
                    .expect("joiner sink receives host punch probe")
            },
            async {
                tokio::time::timeout(Duration::from_secs(2), host_probe_sink.recv_from(&mut h_buf))
                    .await
                    .expect("host sink timeout")
                    .expect("host sink receives joiner punch probe")
            }
        );
        let elapsed_after_barrier = started_at.elapsed();
        assert!(
            elapsed_after_barrier >= Duration::from_millis(55),
            "probes must wait for barrier delay, elapsed={elapsed_after_barrier:?}"
        );
        assert_eq!(&j_buf[..j_len], expected_payload.as_slice());
        assert_eq!(&h_buf[..h_len], expected_payload.as_slice());

        // Real QUIC delivery also succeeds concurrently and completes cleanly.
        let path = joiner
            .connect_and_send_json(
                "peer-host",
                EndpointAddr {
                    endpoint_id: host.endpoint_id_string(),
                    direct_addrs: vec![host_quic_addr],
                    relay_url: None,
                    relayed_addr: None,
                },
                TrafficLane::Control,
                r#"{"type":"coord_quic_ok"}"#,
            )
            .await
            .expect("joiner dials host after punch barrier");
        assert_eq!(path, TransportPathKind::LanDirect);
        let pkt = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("host receives QUIC packet")
            .expect("packet present");
        assert_eq!(pkt.packet_json, r#"{"type":"coord_quic_ok"}"#);
        assert_eq!(joiner.active_punch_session_count(), 0);
        assert!(host.cancel_punch_session(session_id));
        assert_eq!(host.active_punch_session_count(), 0);

        // Enforce concurrent session bound & immediate cleanup on cancel / network change / close.
        assert!(host.coordinate_punch_session("bad/id", &[joiner_sink_addr], 0, 500).is_err());
        for i in 0..MAX_CONCURRENT_PUNCH_SESSIONS {
            let sid = format!("cap_{i}");
            host.coordinate_punch_session(&sid, &[joiner_sink_addr], 500, 1500)
                .expect("within cap");
        }
        assert_eq!(host.active_punch_session_count(), MAX_CONCURRENT_PUNCH_SESSIONS);
        assert!(host
            .coordinate_punch_session("cap_overflow", &[joiner_sink_addr], 500, 1500)
            .is_err());
        assert!(host.cancel_punch_session("cap_0"));
        assert_eq!(host.active_punch_session_count(), MAX_CONCURRENT_PUNCH_SESSIONS - 1);

        host.reset_paths_on_network_change().await;
        assert_eq!(host.active_punch_session_count(), 0);

        host.coordinate_punch_session("close_me", &[joiner_sink_addr], 500, 1500)
            .expect("session before close");
        assert_eq!(host.active_punch_session_count(), 1);
        host.close().await;
        joiner.close().await;
        assert_eq!(host.active_punch_session_count(), 0);
        assert_eq!(joiner.active_punch_session_count(), 0);
    }
}
