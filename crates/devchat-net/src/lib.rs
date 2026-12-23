pub mod interface;
pub mod p2p;
pub mod peer_relay;
pub mod signaling;
pub mod transport;
pub mod verifier;

use devchat_core::safety::select_lan_interface;
use devchat_core::types::NetworkInterfaceCandidate;
pub use devchat_core::types::MAX_UDP_PACKET_BYTES;
pub use interface::{
    cached_android_interfaces, enumerate_lan_interfaces, update_android_interfaces,
};
pub use p2p::{
    build_endpoint_addr, collect_valid_direct_addrs, validate_external_direct_addr,
    IncomingP2pPacket, P2pError, RelayConfig, RelayConfigMode,
};
pub use peer_relay::{PeerRelayEnvelope, PeerRelayService, RelayDecision};
pub use signaling::{
    parse_rendezvous_endpoint, RendezvousClient, RendezvousDirectory, RendezvousEndpoint,
    RendezvousServerHandle, SignalingError, SignedPeerAnnouncement,
};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader, BufWriter};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, oneshot, Mutex as AsyncMutex, Semaphore};
pub use transport::{ConnectionRegistry, TransportEnvelopeMeta};

pub const DEVCHAT_LAN_UDP_PORT: u16 = 41739;
pub const DEVCHAT_BULK_TCP_PORT: u16 = 41740;
pub const MAX_BULK_TCP_PACKET_BYTES: usize = 512 * 1024;
const MAX_CONCURRENT_TCP_PEERS: usize = 24;
const BULK_TCP_CONNECT_TIMEOUT: Duration = Duration::from_millis(800);
const BULK_TCP_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const BULK_TCP_IDLE_READ_TIMEOUT: Duration = Duration::from_secs(120);
const INBOUND_UDP_RATE_WINDOW: Duration = Duration::from_secs(1);
const MAX_INBOUND_UDP_PACKETS_PER_SEC: usize = 1_200;
const JOIN_IP_RATE_WINDOW: Duration = Duration::from_secs(60);
const MAX_JOIN_REQUESTS_PER_IP_PER_WINDOW: usize = 12;
const JOIN_GLOBAL_RATE_WINDOW: Duration = Duration::from_secs(30);
const MAX_JOIN_REQUESTS_GLOBAL_PER_WINDOW: usize = 60;
const MAX_TRACKED_JOIN_IPS: usize = 256;

fn is_message_too_large_error(err: &std::io::Error) -> bool {
    matches!(err.raw_os_error(), Some(10040 | 90 | 40))
}

#[derive(Debug, Error)]
pub enum NetError {
    #[error("network IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("packet exceeds maximum UDP datagram limit ({0} bytes)")]
    PacketTooLarge(usize),
    #[error("LAN mesh sender closed")]
    ChannelClosed,
}

/// Validates raw inbound TCP bulk frame bytes (`file_accept`, `file_chunk_req`, `file_chunk`, `file_cancel`).
/// Isolates bulk file transfer traffic so unauthorized control/discovery packet types cannot cross the bulk port.
pub fn validate_bulk_tcp_frame_with_type(bytes: &[u8]) -> Option<(String, String)> {
    if bytes.is_empty() || bytes.len() > MAX_BULK_TCP_PACKET_BYTES {
        return None;
    }
    let text = std::str::from_utf8(bytes).ok()?;
    let trimmed = text.trim();
    if !(trimmed.starts_with('{') && trimmed.ends_with('}')) {
        return None;
    }
    let parsed: serde_json::Value = serde_json::from_str(trimmed).ok()?;
    let packet_type = parsed.as_object()?.get("type")?.as_str()?;
    match packet_type {
        "file_accept" | "file_chunk_req" | "file_chunk" | "file_cancel" => {
            Some((trimmed.to_string(), packet_type.to_string()))
        }
        _ => None,
    }
}

type BulkOutboundJob = (Vec<u8>, oneshot::Sender<Result<(), NetError>>);

/// Persistent, connection-pooled unicast TCP bulk transfer listener and sender.
/// Keeps lightweight LAN messaging/discovery on UDP port 41739 while streaming file chunks
/// over reliable OS TCP with TCP_NODELAY and buffered writes.
pub struct BulkTcpHandle {
    pub local_addr: SocketAddr,
    pools: Arc<AsyncMutex<HashMap<SocketAddr, mpsc::Sender<BulkOutboundJob>>>>,
}

impl BulkTcpHandle {
    pub async fn start<F>(on_packet: F) -> Result<Self, NetError>
    where
        F: Fn(String, SocketAddr) + Send + Sync + 'static,
    {
        let listener = match TcpListener::bind(("0.0.0.0", DEVCHAT_BULK_TCP_PORT)).await {
            Ok(sock) => sock,
            Err(_) => TcpListener::bind(("0.0.0.0", 0)).await?,
        };
        let local_addr = listener.local_addr()?;
        let on_packet = Arc::new(on_packet);
        let peer_slots = Arc::new(Semaphore::new(MAX_CONCURRENT_TCP_PEERS));

        tokio::spawn(async move {
            while let Ok((stream, src)) = listener.accept().await {
                let Ok(permit) = Arc::clone(&peer_slots).try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let cb = Arc::clone(&on_packet);
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ = stream.set_nodelay(true);
                    let mut reader = BufReader::with_capacity(64 * 1024, stream);
                    let mut len_buf = [0u8; 4];
                    loop {
                        let read_hdr = tokio::time::timeout(
                            BULK_TCP_IDLE_READ_TIMEOUT,
                            reader.read_exact(&mut len_buf),
                        )
                        .await;
                        match read_hdr {
                            Ok(Ok(_)) => {}
                            _ => break,
                        }
                        let frame_len = u32::from_be_bytes(len_buf) as usize;
                        if frame_len == 0 || frame_len > MAX_BULK_TCP_PACKET_BYTES {
                            break;
                        }
                        let mut payload = vec![0u8; frame_len];
                        let read_body = tokio::time::timeout(
                            BULK_TCP_IDLE_READ_TIMEOUT,
                            reader.read_exact(&mut payload),
                        )
                        .await;
                        match read_body {
                            Ok(Ok(_)) => {
                                if let Some((json_str, _)) =
                                    validate_bulk_tcp_frame_with_type(&payload)
                                {
                                    cb(json_str, src);
                                }
                            }
                            _ => break,
                        }
                    }
                });
            }
        });

        Ok(Self {
            local_addr,
            pools: Arc::new(AsyncMutex::new(HashMap::new())),
        })
    }

    async fn get_or_spawn_sender(
        &self,
        target_addr: SocketAddr,
    ) -> Result<mpsc::Sender<BulkOutboundJob>, NetError> {
        {
            let guard = self.pools.lock().await;
            if let Some(tx) = guard.get(&target_addr) {
                if !tx.is_closed() {
                    return Ok(tx.clone());
                }
            }
        }

        let stream =
            tokio::time::timeout(BULK_TCP_CONNECT_TIMEOUT, TcpStream::connect(target_addr))
                .await
                .map_err(|_| {
                    NetError::Io(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "Bulk TCP connect timed out",
                    ))
                })??;
        let _ = stream.set_nodelay(true);

        let (tx, mut rx) = mpsc::channel::<BulkOutboundJob>(64);
        let pools_ref = Arc::clone(&self.pools);
        tokio::spawn(async move {
            let mut writer = BufWriter::with_capacity(128 * 1024, stream);
            while let Some((payload, reply_tx)) = rx.recv().await {
                if payload.len() > MAX_BULK_TCP_PACKET_BYTES {
                    let _ = reply_tx.send(Err(NetError::PacketTooLarge(payload.len())));
                    continue;
                }
                let header = (payload.len() as u32).to_be_bytes();
                let write_res = tokio::time::timeout(BULK_TCP_WRITE_TIMEOUT, async {
                    writer.write_all(&header).await?;
                    writer.write_all(&payload).await?;
                    writer.flush().await
                })
                .await;

                match write_res {
                    Ok(Ok(())) => {
                        let _ = reply_tx.send(Ok(()));
                    }
                    Ok(Err(err)) => {
                        let _ = reply_tx.send(Err(NetError::Io(err)));
                        break;
                    }
                    Err(_) => {
                        let _ = reply_tx.send(Err(NetError::Io(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "Bulk TCP write timed out",
                        ))));
                        break;
                    }
                }
            }
            let mut guard = pools_ref.lock().await;
            guard.remove(&target_addr);
        });

        let mut guard = self.pools.lock().await;
        guard.insert(target_addr, tx.clone());
        Ok(tx)
    }

    pub async fn send_json(
        &self,
        target_addr: SocketAddr,
        packet_json: String,
    ) -> Result<(), NetError> {
        let bytes = packet_json.into_bytes();
        if bytes.len() > MAX_BULK_TCP_PACKET_BYTES {
            return Err(NetError::PacketTooLarge(bytes.len()));
        }
        let tx = self.get_or_spawn_sender(target_addr).await?;
        let (reply_tx, reply_rx) = oneshot::channel();
        if tx.send((bytes, reply_tx)).await.is_err() {
            let mut guard = self.pools.lock().await;
            guard.remove(&target_addr);
            return Err(NetError::ChannelClosed);
        }
        reply_rx.await.map_err(|_| NetError::ChannelClosed)?
    }
}

/// Validates raw inbound UDP bytes before forwarding to the WebView IPC bridge and returns
/// the sanitized JSON string alongside its validated packet `type` discriminator.
pub fn validate_inbound_udp_frame_with_type(bytes: &[u8]) -> Option<(String, String)> {
    if bytes.is_empty() || bytes.len() > MAX_UDP_PACKET_BYTES {
        return None;
    }
    let text = std::str::from_utf8(bytes).ok()?;
    let trimmed = text.trim();
    if !(trimmed.starts_with('{') && trimmed.ends_with('}')) {
        return None;
    }
    let parsed: serde_json::Value = serde_json::from_str(trimmed).ok()?;
    let packet_type = parsed.as_object()?.get("type")?.as_str()?;
    if packet_type.is_empty() || packet_type.len() > 32 {
        return None;
    }
    Some((trimmed.to_string(), packet_type.to_string()))
}

/// Validates raw inbound UDP bytes before forwarding to the WebView IPC bridge.
/// Enforces byte bounds, UTF-8 decoding, JSON object parsing, and a non-empty `type` discriminator.
pub fn validate_inbound_udp_frame(bytes: &[u8]) -> Option<String> {
    validate_inbound_udp_frame_with_type(bytes).map(|(json, _)| json)
}

#[derive(Clone, Copy)]
struct IpJoinWindow {
    window_start: Instant,
    count: usize,
    last_seen: Instant,
}

/// Bounded per-source-IP and global rate limiter for inbound UDP `join_request` packets.
/// Keys by OS socket source IP (`SocketAddr::ip()`) rather than attacker-controlled JSON claims.
struct JoinRequestRateLimiter {
    global_window_start: Instant,
    global_count: usize,
    per_ip: HashMap<IpAddr, IpJoinWindow>,
}

impl JoinRequestRateLimiter {
    fn new(now: Instant) -> Self {
        Self {
            global_window_start: now,
            global_count: 0,
            per_ip: HashMap::new(),
        }
    }

    fn allow(&mut self, src_ip: IpAddr, now: Instant) -> bool {
        if now.duration_since(self.global_window_start) >= JOIN_GLOBAL_RATE_WINDOW {
            self.global_window_start = now;
            self.global_count = 0;
        }
        if self.global_count >= MAX_JOIN_REQUESTS_GLOBAL_PER_WINDOW {
            return false;
        }

        if self.per_ip.len() >= MAX_TRACKED_JOIN_IPS && !self.per_ip.contains_key(&src_ip) {
            self.per_ip
                .retain(|_, w| now.duration_since(w.window_start) < JOIN_IP_RATE_WINDOW);
            if self.per_ip.len() >= MAX_TRACKED_JOIN_IPS {
                if let Some(oldest_ip) = self
                    .per_ip
                    .iter()
                    .min_by_key(|(_, w)| w.last_seen)
                    .map(|(ip, _)| *ip)
                {
                    self.per_ip.remove(&oldest_ip);
                }
            }
        }

        let entry = self.per_ip.entry(src_ip).or_insert(IpJoinWindow {
            window_start: now,
            count: 0,
            last_seen: now,
        });
        entry.last_seen = now;
        if now.duration_since(entry.window_start) >= JOIN_IP_RATE_WINDOW {
            entry.window_start = now;
            entry.count = 0;
        }
        if entry.count >= MAX_JOIN_REQUESTS_PER_IP_PER_WINDOW {
            return false;
        }
        entry.count += 1;
        self.global_count += 1;
        true
    }
}

struct InboundRateLimiter {
    window_start: Instant,
    count: usize,
}

impl InboundRateLimiter {
    fn new() -> Self {
        Self {
            window_start: Instant::now(),
            count: 0,
        }
    }

    fn allow(&mut self, now: Instant) -> bool {
        if now.duration_since(self.window_start) >= INBOUND_UDP_RATE_WINDOW {
            self.window_start = now;
            self.count = 0;
        }
        if self.count >= MAX_INBOUND_UDP_PACKETS_PER_SEC {
            return false;
        }
        self.count += 1;
        true
    }
}

pub fn selected_lan_interface() -> Option<NetworkInterfaceCandidate> {
    let all = enumerate_lan_interfaces();
    select_lan_interface(&all)
}

#[derive(Debug, Clone, Copy)]
enum OutboundUdpTarget {
    Broadcast,
    Unicast(SocketAddr),
}

type OutboundPacket = (
    Vec<u8>,
    OutboundUdpTarget,
    oneshot::Sender<Result<(), NetError>>,
);

#[derive(Clone)]
pub struct LanMeshHandle {
    pub local_addr: SocketAddr,
    tx: mpsc::Sender<OutboundPacket>,
}

fn lan_discovery_broadcast_target(port: u16) -> String {
    format!("255.255.255.255:{port}")
}

fn lan_discovery_loopback_target(port: u16) -> String {
    format!("127.0.0.1:{port}")
}

impl LanMeshHandle {
    /// Starts a real UDP LAN mesh listener strictly on the well-known port 41739.
    /// Fails loudly if that port cannot be bound rather than silently falling back
    /// to an ephemeral port that discovery peers never broadcast to.
    pub async fn start<F>(on_packet: F) -> Result<Self, NetError>
    where
        F: Fn(String, SocketAddr) + Send + Sync + 'static,
    {
        Self::start_on_port(DEVCHAT_LAN_UDP_PORT, on_packet).await
    }

    async fn start_on_port<F>(port: u16, on_packet: F) -> Result<Self, NetError>
    where
        F: Fn(String, SocketAddr) + Send + Sync + 'static,
    {
        // LAN discovery peers always send to the well-known UDP port. Never
        // silently fall back to an ephemeral port: doing so makes this device
        // invisible because peers still broadcast to DEVCHAT_LAN_UDP_PORT.
        let socket = UdpSocket::bind(("0.0.0.0", port)).await.map_err(|err| {
            NetError::Io(std::io::Error::new(
                err.kind(),
                format!(
                    "LAN discovery could not start: unable to bind configured DevChat UDP port {port}: {err}"
                ),
            ))
        })?;
        socket.set_broadcast(true)?;
        let local_addr = socket.local_addr()?;
        let socket = Arc::new(socket);

        let (tx, mut rx) = mpsc::channel::<OutboundPacket>(128);

        // Outbound LAN broadcaster & unicast sender task
        let send_sock = Arc::clone(&socket);
        tokio::spawn(async move {
            let broadcast_target = lan_discovery_broadcast_target(port);
            let loopback_target = lan_discovery_loopback_target(port);
            let mut v6_send_sock: Option<UdpSocket> = None;
            while let Some((payload, dest, reply_tx)) = rx.recv().await {
                if payload.len() > MAX_UDP_PACKET_BYTES {
                    let _ = reply_tx.send(Err(NetError::PacketTooLarge(payload.len())));
                    continue;
                }
                let outcome = match dest {
                    OutboundUdpTarget::Broadcast => {
                        let bcast_res = send_sock.send_to(&payload, &broadcast_target).await;
                        let loop_ok = if bcast_res
                            .as_ref()
                            .err()
                            .is_some_and(is_message_too_large_error)
                        {
                            false
                        } else {
                            send_sock.send_to(&payload, &loopback_target).await.is_ok()
                        };
                        match bcast_res {
                            Ok(_) => Ok(()),
                            Err(err) => {
                                if is_message_too_large_error(&err) || !loop_ok {
                                    Err(NetError::Io(err))
                                } else {
                                    // Broadcast failed while loopback succeeded; surface LAN send failure
                                    // so the caller does not mark peers as having received the packet.
                                    Err(NetError::Io(err))
                                }
                            }
                        }
                    }
                    OutboundUdpTarget::Unicast(addr) => match addr {
                        SocketAddr::V4(_) => send_sock
                            .send_to(&payload, addr)
                            .await
                            .map(|_| ())
                            .map_err(NetError::Io),
                        SocketAddr::V6(_) => {
                            if v6_send_sock.is_none() {
                                v6_send_sock = UdpSocket::bind("[::]:0").await.ok();
                            }
                            if let Some(ref sock6) = v6_send_sock {
                                sock6
                                    .send_to(&payload, addr)
                                    .await
                                    .map(|_| ())
                                    .map_err(NetError::Io)
                            } else {
                                Err(NetError::Io(std::io::Error::new(
                                    std::io::ErrorKind::AddrNotAvailable,
                                    "IPv6 UDP socket unavailable",
                                )))
                            }
                        }
                    },
                };
                let _ = reply_tx.send(outcome);
            }
        });

        // Inbound LAN receiver task
        let recv_sock = Arc::clone(&socket);
        tokio::spawn(async move {
            let mut buf = vec![0u8; MAX_UDP_PACKET_BYTES + 1];
            let mut limiter = InboundRateLimiter::new();
            let mut join_limiter = JoinRequestRateLimiter::new(Instant::now());
            while let Ok((len, src)) = recv_sock.recv_from(&mut buf).await {
                let now = Instant::now();
                if !limiter.allow(now) {
                    continue;
                }
                if let Some((json_str, pkt_type)) =
                    validate_inbound_udp_frame_with_type(&buf[..len])
                {
                    if pkt_type == "join_request" && !join_limiter.allow(src.ip(), now) {
                        continue;
                    }
                    on_packet(json_str, src);
                }
            }
        });

        Ok(Self { local_addr, tx })
    }

    pub async fn broadcast_json(&self, packet_json: String) -> Result<(), NetError> {
        let bytes = packet_json.into_bytes();
        if bytes.len() > MAX_UDP_PACKET_BYTES {
            return Err(NetError::PacketTooLarge(bytes.len()));
        }
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send((bytes, OutboundUdpTarget::Broadcast, reply_tx))
            .await
            .map_err(|_| NetError::ChannelClosed)?;
        reply_rx.await.map_err(|_| NetError::ChannelClosed)?
    }

    /// Sends a unicast UDP datagram directly to `target` (supports both IPv4 and IPv6).
    pub async fn send_unicast_json(
        &self,
        target: SocketAddr,
        packet_json: String,
    ) -> Result<(), NetError> {
        let bytes = packet_json.into_bytes();
        if bytes.len() > MAX_UDP_PACKET_BYTES {
            return Err(NetError::PacketTooLarge(bytes.len()));
        }
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send((bytes, OutboundUdpTarget::Unicast(target), reply_tx))
            .await
            .map_err(|_| NetError::ChannelClosed)?;
        reply_rx.await.map_err(|_| NetError::ChannelClosed)?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_udp_frame_bounds_and_json_shape() {
        assert_eq!(validate_inbound_udp_frame(b""), None);
        assert_eq!(validate_inbound_udp_frame(b"not-json"), None);
        assert_eq!(validate_inbound_udp_frame(b"[1,2,3]"), None);
        assert_eq!(validate_inbound_udp_frame(b"{malformed json}"), None);
        assert_eq!(validate_inbound_udp_frame(br#"{"foo":"bar"}"#), None);
        assert_eq!(validate_inbound_udp_frame(br#"{"type":""}"#), None);
        let exact_max = format!(
            r#"{{"type":"hello","pad":"{}"}}"#,
            "a".repeat(MAX_UDP_PACKET_BYTES - r#"{"type":"hello","pad":""}"#.len())
        );
        assert_eq!(exact_max.len(), MAX_UDP_PACKET_BYTES);
        assert_eq!(
            validate_inbound_udp_frame(exact_max.as_bytes()),
            Some(exact_max)
        );
        assert_eq!(
            validate_inbound_udp_frame(&[b'{'; MAX_UDP_PACKET_BYTES + 1]),
            None
        );
        assert_eq!(
            validate_inbound_udp_frame(br#"  {"type":"hello"}  "#),
            Some(r#"{"type":"hello"}"#.to_string())
        );
    }

    #[tokio::test]
    async fn rejects_oversized_outbound_udp_packet_without_silent_drop() {
        let handle = LanMeshHandle::start(|_, _| {})
            .await
            .expect("UDP handle should bind in test");
        assert_eq!(
            handle.local_addr.port(),
            DEVCHAT_LAN_UDP_PORT,
            "LAN discovery must listen on the same fixed port peers broadcast to"
        );
        let oversized = format!(
            r#"{{"type":"hello","pad":"{}"}}"#,
            "x".repeat(MAX_UDP_PACKET_BYTES)
        );
        assert!(oversized.len() > MAX_UDP_PACKET_BYTES);
        let err = handle
            .broadcast_json(oversized)
            .await
            .expect_err("oversized packet must error");
        assert!(matches!(err, NetError::PacketTooLarge(len) if len > MAX_UDP_PACKET_BYTES));
    }

    #[tokio::test]
    async fn lan_discovery_fixed_port_bind_fails_without_ephemeral_fallback_and_receives_on_port() {
        assert_eq!(DEVCHAT_LAN_UDP_PORT, 41739);
        assert_eq!(
            lan_discovery_broadcast_target(DEVCHAT_LAN_UDP_PORT),
            "255.255.255.255:41739"
        );
        assert_eq!(
            lan_discovery_loopback_target(DEVCHAT_LAN_UDP_PORT),
            "127.0.0.1:41739"
        );

        // Reserve an arbitrary local port without exclusive reuse conflicts on fixed 41739.
        let blocker = UdpSocket::bind(("0.0.0.0", 0))
            .await
            .expect("reserve occupied UDP port");
        let occupied_port = blocker.local_addr().unwrap().port();

        let err = match LanMeshHandle::start_on_port(occupied_port, |_, _| {}).await {
            Ok(unexpected) => panic!(
                "expected bind failure on occupied port {occupied_port}, got ephemeral/fallback port {}",
                unexpected.local_addr.port()
            ),
            Err(err) => err,
        };
        match err {
            NetError::Io(io_err) => {
                assert_eq!(io_err.kind(), std::io::ErrorKind::AddrInUse);
                let msg = io_err.to_string();
                assert!(
                    msg.contains("LAN discovery could not start")
                        && msg.contains(&occupied_port.to_string()),
                    "unexpected bind error message: {msg}"
                );
            }
            other => panic!("expected NetError::Io on bind failure, got {other:?}"),
        }

        // Release the port and confirm listener binds the exact requested port and receives packets.
        drop(blocker);
        let (rx_tx, rx_rx) = oneshot::channel::<String>();
        let rx_cell = Arc::new(tokio::sync::Mutex::new(Some(rx_tx)));
        let rx_cb = Arc::clone(&rx_cell);
        let handle = LanMeshHandle::start_on_port(occupied_port, move |json, _src| {
            if let Ok(mut guard) = rx_cb.try_lock() {
                if let Some(tx) = guard.take() {
                    let _ = tx.send(json);
                }
            }
        })
        .await
        .expect("should bind exact released port");
        assert_eq!(handle.local_addr.port(), occupied_port);
        assert_eq!(
            lan_discovery_broadcast_target(handle.local_addr.port()),
            format!("255.255.255.255:{occupied_port}")
        );

        let sender = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let target = lan_discovery_loopback_target(occupied_port);
        let probe = r#"{"type":"hello","roomIds":[]}"#;
        sender.send_to(probe.as_bytes(), &target).await.unwrap();
        let received = tokio::time::timeout(Duration::from_secs(2), rx_rx)
            .await
            .expect("discovery packet arrives on fixed listener port")
            .unwrap();
        assert_eq!(received, probe);
    }

    #[test]
    fn inbound_rate_limiter_caps_burst_and_resets_window() {
        let start = Instant::now();
        let mut limiter = InboundRateLimiter::new();
        limiter.window_start = start;
        for _ in 0..MAX_INBOUND_UDP_PACKETS_PER_SEC {
            assert!(limiter.allow(start));
        }
        assert!(!limiter.allow(start));
        assert!(limiter.allow(start + INBOUND_UDP_RATE_WINDOW));
    }

    #[test]
    fn join_request_rate_limiter_enforces_per_ip_limits_expiry_and_memory_bounds() {
        let start = Instant::now();
        let mut limiter = JoinRequestRateLimiter::new(start);
        let attacker_ip: IpAddr = "192.168.1.99".parse().unwrap();
        let peer_ip: IpAddr = "192.168.1.50".parse().unwrap();

        for _ in 0..MAX_JOIN_REQUESTS_PER_IP_PER_WINDOW {
            assert!(limiter.allow(attacker_ip, start));
        }
        assert!(!limiter.allow(attacker_ip, start));
        // Distinct LAN peer IP is not locked out by attacker IP flood
        assert!(limiter.allow(peer_ip, start));

        // Window expiry restores access (no permanent lockout)
        assert!(limiter.allow(attacker_ip, start + JOIN_IP_RATE_WINDOW));

        // Bounded tracking map across > MAX_TRACKED_JOIN_IPS distinct source IPs
        let later = start + Duration::from_secs(120);
        let mut flood_limiter = JoinRequestRateLimiter::new(later);
        for i in 0..(MAX_TRACKED_JOIN_IPS + 20) {
            let ip: IpAddr = format!("10.0.{}.{}", (i >> 8) & 0xff, i & 0xff)
                .parse()
                .unwrap();
            let _ = flood_limiter.allow(ip, later);
        }
        assert!(flood_limiter.per_ip.len() <= MAX_TRACKED_JOIN_IPS);
    }

    #[test]
    fn validates_bulk_tcp_frame_allowlist_and_bounds() {
        assert!(
            validate_bulk_tcp_frame_with_type(br#"{"type":"file_chunk","chunkIndex":0}"#).is_some()
        );
        assert!(validate_bulk_tcp_frame_with_type(br#"{"type":"file_chunk_req"}"#).is_some());
        assert!(validate_bulk_tcp_frame_with_type(br#"{"type":"file_accept"}"#).is_some());
        assert!(validate_bulk_tcp_frame_with_type(br#"{"type":"file_cancel"}"#).is_some());
        assert!(validate_bulk_tcp_frame_with_type(br#"{"type":"join_request"}"#).is_none());
        assert!(validate_bulk_tcp_frame_with_type(br#"{"type":"hello"}"#).is_none());
        let oversized = vec![b'{'; MAX_BULK_TCP_PACKET_BYTES + 1];
        assert!(validate_bulk_tcp_frame_with_type(&oversized).is_none());
    }

    #[tokio::test]
    async fn bulk_tcp_streams_128k_frames_over_loopback() {
        let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count_cb = Arc::clone(&count);
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        let done_cell = Arc::new(tokio::sync::Mutex::new(Some(done_tx)));
        let total_frames = 32usize;

        let receiver = BulkTcpHandle::start(move |json, _src| {
            let prev = count_cb.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            assert!(json.contains("\"file_chunk\""));
            if prev + 1 == total_frames {
                if let Ok(mut guard) = done_cell.try_lock() {
                    if let Some(tx) = guard.take() {
                        let _ = tx.send(());
                    }
                }
            }
        })
        .await
        .expect("bulk tcp receiver starts");

        let sender = BulkTcpHandle::start(|_, _| {})
            .await
            .expect("bulk tcp sender starts");
        let target: SocketAddr = format!("127.0.0.1:{}", receiver.local_addr.port())
            .parse()
            .unwrap();
        let chunk_payload = format!(
            r#"{{"type":"file_chunk","payload":"{}"}}"#,
            "A".repeat(174_000)
        );
        for _ in 0..total_frames {
            sender
                .send_json(target, chunk_payload.clone())
                .await
                .expect("bulk tcp send succeeds");
        }
        tokio::time::timeout(Duration::from_secs(5), done_rx)
            .await
            .expect("all 32 x 128KiB frames arrive within 5s")
            .unwrap();
        assert_eq!(
            count.load(std::sync::atomic::Ordering::SeqCst),
            total_frames
        );
    }
}
