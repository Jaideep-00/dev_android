use crate::transport::ConnectionRegistry;
use crate::{
    validate_bulk_tcp_frame_with_type, validate_inbound_udp_frame_with_type,
    MAX_BULK_TCP_PACKET_BYTES, MAX_UDP_PACKET_BYTES,
};
use devchat_core::transport::{
    PathCandidate, PeerConnectionState, TrafficLane, TransportPathKind, DEVCHAT_ALPN_BULK,
    DEVCHAT_ALPN_CTRL,
};
use iroh::endpoint::{presets, Connection, SendStream};
use iroh::{
    Endpoint, EndpointAddr, EndpointId, RelayMap, RelayMode, RelayUrl, SecretKey, TransportAddr,
    Watcher,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;
use thiserror::Error;
use tokio::sync::{watch, Mutex as AsyncMutex, Semaphore};

pub const MAX_P2P_PEERS: usize = 64;
const P2P_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const P2P_STREAM_IO_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Error)]
pub enum P2pError {
    #[error("iroh endpoint error: {0}")]
    Endpoint(String),
    #[error("invalid peer endpoint id: {0}")]
    InvalidEndpointId(String),
    #[error("invalid relay URL: {0}")]
    InvalidRelayUrl(String),
    #[error("packet exceeds lane limit ({0} bytes)")]
    PacketTooLarge(usize),
    #[error("peer rejected frame or frame malformed")]
    InvalidFrame,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RelayConfig {
    pub mode: RelayConfigMode,
    #[serde(default)]
    pub custom_relay_urls: Vec<String>,
    #[serde(default)]
    pub insecure_skip_relay_cert_verify: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelayConfigMode {
    Disabled,
    Custom,
    DefaultPublic,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            mode: RelayConfigMode::DefaultPublic,
            custom_relay_urls: Vec::new(),
            insecure_skip_relay_cert_verify: false,
        }
    }
}

/// Validates a direct socket candidate received from external discovery (`hello`, QR, or rendezvous)
/// so untrusted peers cannot trigger loopback, link-local, multicast, or privileged-port (< 1024) probing.
pub fn validate_external_direct_addr(addr: SocketAddr) -> bool {
    if addr.port() < 1024 {
        return false;
    }
    match addr.ip() {
        IpAddr::V4(v4) => {
            !v4.is_loopback()
                && !v4.is_unspecified()
                && !v4.is_multicast()
                && !v4.is_broadcast()
                && !v4.is_link_local()
        }
        IpAddr::V6(v6) => {
            !v6.is_loopback()
                && !v6.is_unspecified()
                && !v6.is_multicast()
                && (v6.segments()[0] & 0xffc0) != 0xfe80
        }
    }
}

/// Filters and orders validated candidate socket addresses (global/public first, then LAN/private)
/// bounded to [`crate::signaling::MAX_DIRECT_ADDRS`].
pub fn collect_valid_direct_addrs<I>(addrs: I) -> Vec<SocketAddr>
where
    I: IntoIterator<Item = SocketAddr>,
{
    let mut public_v6 = Vec::new();
    let mut public_v4 = Vec::new();
    let mut private_addrs = Vec::new();
    let mut seen = std::collections::HashSet::new();

    for sa in addrs {
        if !validate_external_direct_addr(sa) || !seen.insert(sa) {
            continue;
        }
        match sa.ip() {
            IpAddr::V6(v6) if !v6.is_unique_local() => public_v6.push(sa),
            IpAddr::V4(v4) if !v4.is_private() => public_v4.push(sa),
            _ => private_addrs.push(sa),
        }
    }

    public_v4
        .into_iter()
        .chain(public_v6)
        .chain(private_addrs)
        .take(crate::signaling::MAX_DIRECT_ADDRS)
        .collect()
}

#[derive(Debug, Clone)]
pub struct IncomingP2pPacket {
    pub packet_json: String,
    pub sender_endpoint_id: String,
    pub lane: TrafficLane,
    pub path_kind: TransportPathKind,
    pub source_addr: String,
}

fn unix_now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn alpn_for_lane(lane: TrafficLane) -> &'static [u8] {
    match lane {
        TrafficLane::Control => DEVCHAT_ALPN_CTRL,
        TrafficLane::Bulk => DEVCHAT_ALPN_BULK,
    }
}

fn max_bytes_for_lane(lane: TrafficLane) -> usize {
    match lane {
        TrafficLane::Control => MAX_UDP_PACKET_BYTES,
        TrafficLane::Bulk => MAX_BULK_TCP_PACKET_BYTES,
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
    for p in conn.paths().iter() {
        if !p.is_selected() {
            continue;
        }
        let rtt_ms = u32::try_from(p.rtt().as_millis()).ok();
        match p.remote_addr() {
            TransportAddr::Ip(sa) => return (classify_ip_path(*sa), rtt_ms, None),
            TransportAddr::Relay(url) => {
                return (
                    TransportPathKind::ExternalRelay,
                    rtt_ms,
                    Some(url.to_string()),
                );
            }
            _ => {}
        }
    }
    (TransportPathKind::DirectIpv4, None, None)
}

pub fn build_endpoint_addr(
    endpoint_id_str: &str,
    direct_addrs: &[SocketAddr],
    relay_url: Option<&str>,
) -> Result<EndpointAddr, P2pError> {
    let endpoint_id: EndpointId = endpoint_id_str
        .trim()
        .parse()
        .map_err(|e| P2pError::InvalidEndpointId(format!("{e}")))?;

    let mut addrs = Vec::with_capacity(direct_addrs.len() + 1);
    for sa in direct_addrs {
        addrs.push(TransportAddr::Ip(*sa));
    }
    if let Some(raw_relay) = relay_url {
        let parsed: RelayUrl = raw_relay
            .trim()
            .parse()
            .map_err(|e| P2pError::InvalidRelayUrl(format!("{e}")))?;
        addrs.push(TransportAddr::Relay(parsed));
    }
    Ok(EndpointAddr::from_parts(endpoint_id, addrs))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EndpointAddressSnapshot {
    pub endpoint_id: String,
    pub direct_addrs: Vec<String>,
    pub relay_urls: Vec<String>,
}

fn collect_snapshot_from_endpoint(
    endpoint: &Endpoint,
    ep_addr: &EndpointAddr,
) -> EndpointAddressSnapshot {
    let mut raw_addrs: Vec<SocketAddr> = ep_addr.ip_addrs().copied().collect();
    let bound = endpoint.bound_sockets();
    let lan_ifaces = crate::interface::enumerate_lan_interfaces();
    for b in bound {
        if !b.ip().is_unspecified() && !b.ip().is_loopback() {
            raw_addrs.push(b);
            continue;
        }
        if b.port() == 0 {
            continue;
        }
        for iface in &lan_ifaces {
            if !iface.is_up || iface.is_loopback {
                continue;
            }
            if b.is_ipv4() && !iface.ipv4.trim().is_empty() {
                if let Ok(ip4) = iface.ipv4.trim().parse::<std::net::Ipv4Addr>() {
                    raw_addrs.push(SocketAddr::from((ip4, b.port())));
                }
            } else if b.is_ipv6() {
                if let Some(ref v6_raw) = iface.ipv6 {
                    let clean = v6_raw.split('%').next().unwrap_or("").trim();
                    if let Ok(ip6) = clean.parse::<std::net::Ipv6Addr>() {
                        raw_addrs.push(SocketAddr::from((ip6, b.port())));
                    }
                }
            }
        }
    }

    let direct_addrs = collect_valid_direct_addrs(raw_addrs)
        .into_iter()
        .map(|sa| sa.to_string())
        .collect();
    let mut relay_urls: Vec<String> = ep_addr.relay_urls().map(|u| u.to_string()).collect();
    relay_urls.sort();
    relay_urls.dedup();

    EndpointAddressSnapshot {
        endpoint_id: endpoint.id().to_string(),
        direct_addrs,
        relay_urls,
    }
}

/// Encrypted, peer-authenticated cross-network P2P QUIC transport backed by `iroh`.
/// Preserves full LAN independence while enabling IPv6, IPv4 hole punching, and
/// replaceable external relay fallback.
pub struct IrohMeshHandle {
    endpoint: Endpoint,
    registry: Arc<ConnectionRegistry>,
    connections: Arc<AsyncMutex<HashMap<(EndpointId, TrafficLane), Connection>>>,
    send_streams: Arc<AsyncMutex<HashMap<(EndpointId, TrafficLane), Arc<AsyncMutex<SendStream>>>>>,
    peer_author_hints: Arc<AsyncMutex<HashMap<EndpointId, String>>>,
    latest_snapshot: Arc<StdMutex<EndpointAddressSnapshot>>,
    shutdown_tx: watch::Sender<bool>,
    nudge_addr_tx: watch::Sender<u64>,
}

impl IrohMeshHandle {
    pub async fn start<F>(
        secret_key_bytes: Option<[u8; 32]>,
        relay_config: RelayConfig,
        registry: Arc<ConnectionRegistry>,
        on_packet: F,
    ) -> Result<Self, P2pError>
    where
        F: Fn(IncomingP2pPacket) + Send + Sync + 'static,
    {
        Self::start_with_addr_watcher(secret_key_bytes, relay_config, registry, on_packet, |_| {})
            .await
    }

    pub async fn start_with_addr_watcher<F, W>(
        secret_key_bytes: Option<[u8; 32]>,
        relay_config: RelayConfig,
        registry: Arc<ConnectionRegistry>,
        on_packet: F,
        on_addr_change: W,
    ) -> Result<Self, P2pError>
    where
        F: Fn(IncomingP2pPacket) + Send + Sync + 'static,
        W: Fn(EndpointAddressSnapshot) + Send + Sync + 'static,
    {
        let secret_key = match secret_key_bytes {
            Some(raw) => SecretKey::from_bytes(&raw),
            None => SecretKey::generate(),
        };

        let mut builder = match relay_config.mode {
            RelayConfigMode::DefaultPublic => Endpoint::builder(presets::N0),
            RelayConfigMode::Disabled | RelayConfigMode::Custom => {
                Endpoint::builder(presets::Minimal)
            }
        };

        builder = builder
            .secret_key(secret_key)
            .alpns(vec![DEVCHAT_ALPN_CTRL.to_vec(), DEVCHAT_ALPN_BULK.to_vec()]);

        match relay_config.mode {
            RelayConfigMode::Disabled => {
                builder = builder.relay_mode(RelayMode::Disabled);
            }
            RelayConfigMode::Custom => {
                if relay_config.custom_relay_urls.is_empty() {
                    return Err(P2pError::InvalidRelayUrl(
                        "Custom relay mode requires at least one HTTPS relay URL".to_string(),
                    ));
                }
                let mut parsed_urls = Vec::new();
                for raw in &relay_config.custom_relay_urls {
                    let url: RelayUrl = raw
                        .trim()
                        .parse()
                        .map_err(|e| P2pError::InvalidRelayUrl(format!("{e}")))?;
                    parsed_urls.push(url);
                }
                builder = builder.relay_mode(RelayMode::Custom(RelayMap::from_iter(parsed_urls)));
            }
            RelayConfigMode::DefaultPublic => {
                builder = builder.relay_mode(RelayMode::Default);
            }
        }

        #[cfg(test)]
        if relay_config.insecure_skip_relay_cert_verify {
            builder = builder.ca_tls_config(iroh::tls::CaTlsConfig::insecure_skip_verify());
        } else if cfg!(target_os = "android") {
            builder = builder.ca_tls_config(iroh::tls::CaTlsConfig::embedded());
        }

        #[cfg(all(target_os = "android", not(test)))]
        {
            // Android builds do not ship rustls-platform-verifier's JVM initializer;
            // verify relay/discovery TLS certificates against bundled Mozilla webpki-roots.
            builder = builder.ca_tls_config(iroh::tls::CaTlsConfig::embedded());
        }

        let endpoint = builder
            .bind()
            .await
            .map_err(|e| P2pError::Endpoint(format!("bind failed: {e}")))?;

        let connections: Arc<AsyncMutex<HashMap<(EndpointId, TrafficLane), Connection>>> =
            Arc::new(AsyncMutex::new(HashMap::new()));
        let send_streams: Arc<
            AsyncMutex<HashMap<(EndpointId, TrafficLane), Arc<AsyncMutex<SendStream>>>>,
        > = Arc::new(AsyncMutex::new(HashMap::new()));
        let peer_author_hints: Arc<AsyncMutex<HashMap<EndpointId, String>>> =
            Arc::new(AsyncMutex::new(HashMap::new()));

        let initial_snap = collect_snapshot_from_endpoint(&endpoint, &endpoint.addr());
        let latest_snapshot = Arc::new(StdMutex::new(initial_snap.clone()));
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let (nudge_addr_tx, mut nudge_addr_rx) = watch::channel(0u64);

        let handle = Self {
            endpoint: endpoint.clone(),
            registry: Arc::clone(&registry),
            connections: Arc::clone(&connections),
            send_streams: Arc::clone(&send_streams),
            peer_author_hints: Arc::clone(&peer_author_hints),
            latest_snapshot: Arc::clone(&latest_snapshot),
            shutdown_tx: shutdown_tx.clone(),
            nudge_addr_tx: nudge_addr_tx.clone(),
        };

        {
            let watch_ep = endpoint.clone();
            let snap_store = Arc::clone(&latest_snapshot);
            let watch_cb = Arc::new(on_addr_change);
            tokio::spawn(async move {
                let mut addr_watcher = watch_ep.watch_addr();
                let mut last_emitted =
                    collect_snapshot_from_endpoint(&watch_ep, &addr_watcher.get());
                if let Ok(mut g) = snap_store.lock() {
                    *g = last_emitted.clone();
                }

                loop {
                    tokio::select! {
                        changed = shutdown_rx.changed() => {
                            if changed.is_err() || *shutdown_rx.borrow() {
                                break;
                            }
                        }
                        upd = addr_watcher.updated() => {
                            match upd {
                                Ok(_ep_addr) => {
                                    // Brief coalesce so simultaneous IP/relay interface events emit one clean update.
                                    tokio::select! {
                                        _ = tokio::time::sleep(Duration::from_millis(250)) => {}
                                        ch = shutdown_rx.changed() => {
                                            if ch.is_err() || *shutdown_rx.borrow() {
                                                break;
                                            }
                                        }
                                    }
                                    let current = addr_watcher.get();
                                    let next_snap = collect_snapshot_from_endpoint(&watch_ep, &current);
                                    if next_snap != last_emitted {
                                        last_emitted = next_snap.clone();
                                        if let Ok(mut g) = snap_store.lock() {
                                            *g = next_snap.clone();
                                        }
                                        watch_cb(next_snap);
                                    }
                                }
                                Err(_) => break,
                            }
                        }
                        nudged = nudge_addr_rx.changed() => {
                            if nudged.is_err() {
                                break;
                            }
                            let current = watch_ep.addr();
                            let next_snap = collect_snapshot_from_endpoint(&watch_ep, &current);
                            if next_snap != last_emitted {
                                last_emitted = next_snap.clone();
                                if let Ok(mut g) = snap_store.lock() {
                                    *g = next_snap.clone();
                                }
                                watch_cb(next_snap);
                            }
                        }
                    }
                }
            });
        }

        let accept_ep = endpoint;
        let accept_cb = Arc::new(on_packet);
        let accept_conns = Arc::clone(&connections);
        let accept_reg = Arc::clone(&registry);
        let accept_hints = Arc::clone(&peer_author_hints);
        let peer_slots = Arc::new(Semaphore::new(MAX_P2P_PEERS));

        tokio::spawn(async move {
            while let Some(incoming) = accept_ep.accept().await {
                let Ok(permit) = Arc::clone(&peer_slots).try_acquire_owned() else {
                    drop(incoming);
                    continue;
                };
                let cb = Arc::clone(&accept_cb);
                let conns = Arc::clone(&accept_conns);
                let reg = Arc::clone(&accept_reg);
                let hints = Arc::clone(&accept_hints);

                tokio::spawn(async move {
                    let _permit = permit;
                    let Ok(conn) = incoming.await else {
                        return;
                    };
                    let remote_eid = conn.remote_id();
                    let lane = if conn.alpn() == DEVCHAT_ALPN_BULK {
                        TrafficLane::Bulk
                    } else {
                        TrafficLane::Control
                    };

                    {
                        let mut guard = conns.lock().await;
                        guard.insert((remote_eid, lane), conn.clone());
                    }

                    let (path_kind, rtt_ms, relay_url) = detect_conn_path(&conn);
                    let logical_key = {
                        let h = hints.lock().await;
                        h.get(&remote_eid)
                            .cloned()
                            .unwrap_or_else(|| remote_eid.to_string())
                    };
                    reg.update_peer_state(
                        &logical_key,
                        Some(remote_eid.to_string()),
                        PeerConnectionState::from_path(path_kind),
                        &[PathCandidate {
                            kind: path_kind,
                            rtt_ms: rtt_ms.unwrap_or(50),
                            healthy: true,
                        }],
                        relay_url.clone(),
                        None,
                        unix_now_ms(),
                    );

                    let stream_slots = Arc::new(Semaphore::new(16));
                    loop {
                        let Ok(mut recv) = conn.accept_uni().await else {
                            break;
                        };
                        let Ok(stream_permit) = Arc::clone(&stream_slots).try_acquire_owned()
                        else {
                            drop(recv);
                            continue;
                        };
                        let cb_stream = Arc::clone(&cb);
                        let conn_stream = conn.clone();
                        let initial_path = path_kind;
                        let initial_src = relay_url
                            .clone()
                            .unwrap_or_else(|| format!("iroh:{remote_eid}"));
                        tokio::spawn(async move {
                            let _stream_permit = stream_permit;
                            let mut len_buf = [0u8; 4];
                            let mut frame_counter = 0u32;
                            let mut curr_path = initial_path;
                            let mut src_label = initial_src;
                            loop {
                                let hdr_res = tokio::time::timeout(
                                    P2P_STREAM_IO_TIMEOUT,
                                    recv.read_exact(&mut len_buf),
                                )
                                .await;
                                if !matches!(hdr_res, Ok(Ok(()))) {
                                    break;
                                }
                                let frame_len = u32::from_be_bytes(len_buf) as usize;
                                if frame_len == 0 || frame_len > max_bytes_for_lane(lane) {
                                    break;
                                }
                                let mut buf = vec![0u8; frame_len];
                                let body_res = tokio::time::timeout(
                                    P2P_STREAM_IO_TIMEOUT,
                                    recv.read_exact(&mut buf),
                                )
                                .await;
                                if !matches!(body_res, Ok(Ok(()))) {
                                    break;
                                }

                                let validated_json = match lane {
                                    TrafficLane::Control => {
                                        validate_inbound_udp_frame_with_type(&buf).map(|(j, _)| j)
                                    }
                                    TrafficLane::Bulk => {
                                        validate_bulk_tcp_frame_with_type(&buf).map(|(j, _)| j)
                                    }
                                };

                                if let Some(json_str) = validated_json {
                                    if frame_counter % 32 == 0 {
                                        let (p, _, r) = detect_conn_path(&conn_stream);
                                        curr_path = p;
                                        src_label =
                                            r.unwrap_or_else(|| format!("iroh:{remote_eid}"));
                                    }
                                    frame_counter = frame_counter.wrapping_add(1);
                                    cb_stream(IncomingP2pPacket {
                                        packet_json: json_str,
                                        sender_endpoint_id: remote_eid.to_string(),
                                        lane,
                                        path_kind: curr_path,
                                        source_addr: src_label.clone(),
                                    });
                                }
                            }
                        });
                    }

                    {
                        let mut guard = conns.lock().await;
                        guard.remove(&(remote_eid, lane));
                    }
                    reg.update_peer_state(
                        &logical_key,
                        Some(remote_eid.to_string()),
                        PeerConnectionState::Reconnecting,
                        &[],
                        None,
                        Some("P2P QUIC session closed".to_string()),
                        unix_now_ms(),
                    );
                });
            }
        });

        Ok(handle)
    }

    pub fn endpoint_id_string(&self) -> String {
        self.endpoint.id().to_string()
    }

    pub async fn local_endpoint_addr(&self) -> EndpointAddr {
        self.endpoint.addr()
    }

    /// Returns deduplicated, validated `ip:port` / `[ipv6]:port` direct candidates currently
    /// known for this endpoint (endpoint-discovered reflexive/mapped addrs + bound LAN sockets).
    pub fn local_direct_addrs(&self) -> Vec<String> {
        collect_snapshot_from_endpoint(&self.endpoint, &self.endpoint.addr()).direct_addrs
    }

    /// Returns active HTTPS relay URLs currently assigned to this endpoint.
    pub fn local_relay_urls(&self) -> Vec<String> {
        collect_snapshot_from_endpoint(&self.endpoint, &self.endpoint.addr()).relay_urls
    }

    pub fn current_address_snapshot(&self) -> EndpointAddressSnapshot {
        self.latest_snapshot
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|_| {
                collect_snapshot_from_endpoint(&self.endpoint, &self.endpoint.addr())
            })
    }

    pub async fn bind_author_to_endpoint(
        &self,
        endpoint_id_str: &str,
        author_id: String,
    ) -> Result<(), P2pError> {
        let eid: EndpointId = endpoint_id_str
            .trim()
            .parse()
            .map_err(|e| P2pError::InvalidEndpointId(format!("{e}")))?;
        let mut guard = self.peer_author_hints.lock().await;
        guard.insert(eid, author_id);
        Ok(())
    }

    pub async fn disconnect_peer(&self, endpoint_id_str: &str, author_id: &str) {
        if let Ok(eid) = endpoint_id_str.trim().parse::<EndpointId>() {
            {
                let mut stream_guard = self.send_streams.lock().await;
                stream_guard.remove(&(eid, TrafficLane::Control));
                stream_guard.remove(&(eid, TrafficLane::Bulk));
            }
            let mut guard = self.connections.lock().await;
            for lane in [TrafficLane::Control, TrafficLane::Bulk] {
                if let Some(conn) = guard.remove(&(eid, lane)) {
                    conn.close(0u32.into(), b"removed");
                }
            }
            self.peer_author_hints.lock().await.remove(&eid);
        }
        self.registry.remove_peer(author_id);
    }

    pub async fn connect_and_send_json(
        &self,
        author_id: &str,
        target_addr: EndpointAddr,
        lane: TrafficLane,
        packet_json: &str,
    ) -> Result<TransportPathKind, P2pError> {
        let bytes = packet_json.as_bytes();
        if bytes.is_empty() {
            return Err(P2pError::InvalidFrame);
        }
        if bytes.len() > max_bytes_for_lane(lane) {
            return Err(P2pError::PacketTooLarge(bytes.len()));
        }

        let target_eid = target_addr.id;
        {
            let mut hints = self.peer_author_hints.lock().await;
            hints.insert(target_eid, author_id.to_string());
        }

        let existing = {
            let guard = self.connections.lock().await;
            guard.get(&(target_eid, lane)).cloned()
        };

        let conn = match existing {
            Some(c) if c.close_reason().is_none() => c,
            _ => {
                self.registry.update_peer_state(
                    author_id,
                    Some(target_eid.to_string()),
                    PeerConnectionState::Connecting,
                    &[],
                    None,
                    None,
                    unix_now_ms(),
                );
                let connected = tokio::time::timeout(
                    P2P_CONNECT_TIMEOUT,
                    self.endpoint.connect(target_addr, alpn_for_lane(lane)),
                )
                .await
                .map_err(|_| {
                    self.registry.update_peer_state(
                        author_id,
                        Some(target_eid.to_string()),
                        PeerConnectionState::Offline,
                        &[],
                        None,
                        Some("P2P connection timed out".to_string()),
                        unix_now_ms(),
                    );
                    P2pError::Endpoint("P2P connection timed out".to_string())
                })?
                .map_err(|e| {
                    self.registry.update_peer_state(
                        author_id,
                        Some(target_eid.to_string()),
                        PeerConnectionState::Offline,
                        &[],
                        None,
                        Some(format!("{e}")),
                        unix_now_ms(),
                    );
                    P2pError::Endpoint(format!("connect failed: {e}"))
                })?;

                let mut guard = self.connections.lock().await;
                guard.insert((target_eid, lane), connected.clone());
                connected
            }
        };

        let (path_kind, rtt_ms, relay_url) = detect_conn_path(&conn);
        self.registry.update_peer_state(
            author_id,
            Some(target_eid.to_string()),
            PeerConnectionState::from_path(path_kind),
            &[PathCandidate {
                kind: path_kind,
                rtt_ms: rtt_ms.unwrap_or(45),
                healthy: true,
            }],
            relay_url,
            None,
            unix_now_ms(),
        );

        let stream_arc = {
            let cached = {
                let s_guard = self.send_streams.lock().await;
                s_guard.get(&(target_eid, lane)).cloned()
            };
            match cached {
                Some(s) => s,
                None => {
                    let opened = conn
                        .open_uni()
                        .await
                        .map_err(|e| P2pError::Endpoint(format!("open_uni failed: {e}")))?;
                    let arc = Arc::new(AsyncMutex::new(opened));
                    let mut s_guard = self.send_streams.lock().await;
                    s_guard.insert((target_eid, lane), Arc::clone(&arc));
                    arc
                }
            }
        };

        let mut frame = Vec::with_capacity(4 + bytes.len());
        frame.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        frame.extend_from_slice(bytes);

        let write_res = {
            let mut send = stream_arc.lock().await;
            tokio::time::timeout(P2P_STREAM_IO_TIMEOUT, send.write_all(&frame)).await
        };

        match write_res {
            Ok(Ok(())) => Ok(path_kind),
            Ok(Err(e)) => {
                self.send_streams.lock().await.remove(&(target_eid, lane));
                self.connections.lock().await.remove(&(target_eid, lane));
                let err_msg = format!("stream write failed: {e}");
                self.registry.update_peer_state(
                    author_id,
                    Some(target_eid.to_string()),
                    PeerConnectionState::Offline,
                    &[],
                    None,
                    Some(err_msg.clone()),
                    unix_now_ms(),
                );
                Err(P2pError::Endpoint(err_msg))
            }
            Err(_) => {
                self.send_streams.lock().await.remove(&(target_eid, lane));
                self.connections.lock().await.remove(&(target_eid, lane));
                let err_msg = "stream write timed out".to_string();
                self.registry.update_peer_state(
                    author_id,
                    Some(target_eid.to_string()),
                    PeerConnectionState::Offline,
                    &[],
                    None,
                    Some(err_msg.clone()),
                    unix_now_ms(),
                );
                Err(P2pError::Endpoint(err_msg))
            }
        }
    }

    /// Clears cached QUIC send streams and connections and triggers an address snapshot refresh so
    /// iroh/ICE immediately negotiate fresh sockets/relays after a host network transition.
    pub async fn reset_paths_on_network_change(&self) {
        self.send_streams.lock().await.clear();
        let drained: Vec<Connection> = {
            let mut guard = self.connections.lock().await;
            guard.drain().map(|(_, conn)| conn).collect()
        };
        for conn in drained {
            conn.close(0u32.into(), b"network-changed");
        }
        let next = self.nudge_addr_tx.borrow().wrapping_add(1);
        let _ = self.nudge_addr_tx.send(next);
    }

    pub async fn close(&self) {
        let _ = self.shutdown_tx.send(true);
        self.endpoint.close().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::mpsc;

    #[tokio::test]
    async fn direct_iroh_quic_p2p_streams_ctrl_and_bulk_lanes_over_loopback() {
        let reg_a = Arc::new(ConnectionRegistry::new(false));
        let reg_b = Arc::new(ConnectionRegistry::new(false));
        let (tx_b, mut rx_b) = mpsc::channel::<IncomingP2pPacket>(16);

        let peer_a =
            IrohMeshHandle::start(None, RelayConfig::default(), Arc::clone(&reg_a), |_| {})
                .await
                .expect("peer_a starts");
        let peer_b = IrohMeshHandle::start(
            None,
            RelayConfig::default(),
            Arc::clone(&reg_b),
            move |pkt| {
                let _ = tx_b.try_send(pkt);
            },
        )
        .await
        .expect("peer_b starts");

        // Wait briefly for bound local IP sockets without blocking on disabled relay
        tokio::time::sleep(Duration::from_millis(80)).await;
        let addr_b = peer_b.local_endpoint_addr().await;

        let ctrl_json = r#"{"type":"data","senderId":"alice","roomId":"r1"}"#;
        let path_ctrl = peer_a
            .connect_and_send_json("bob", addr_b.clone(), TrafficLane::Control, ctrl_json)
            .await
            .expect("ctrl direct QUIC send succeeds");
        assert!(path_ctrl.is_direct());

        let bulk_json = format!(
            r#"{{"type":"file_chunk","payload":"{}"}}"#,
            "Z".repeat(131_072)
        );
        let path_bulk = peer_a
            .connect_and_send_json("bob", addr_b, TrafficLane::Bulk, &bulk_json)
            .await
            .expect("128KiB bulk QUIC send succeeds");
        assert!(path_bulk.is_direct());

        let recv1 = tokio::time::timeout(Duration::from_secs(5), rx_b.recv())
            .await
            .unwrap()
            .unwrap();
        let recv2 = tokio::time::timeout(Duration::from_secs(5), rx_b.recv())
            .await
            .unwrap()
            .unwrap();

        let lanes = [recv1.lane, recv2.lane];
        assert!(lanes.contains(&TrafficLane::Control));
        assert!(lanes.contains(&TrafficLane::Bulk));

        // Verify disconnect removes peer cleanly
        peer_a
            .disconnect_peer(&peer_b.endpoint_id_string(), "bob")
            .await;
        assert!(reg_a.snapshots().is_empty());

        peer_a.close().await;
        peer_b.close().await;
    }

    #[tokio::test]
    async fn external_relay_fallback_forwards_opaque_packets_without_direct_ips() {
        let (_relay_map, relay_url, _server) = iroh::test_utils::run_relay_server()
            .await
            .expect("in-process iroh relay server starts");

        let relay_cfg = RelayConfig {
            mode: RelayConfigMode::Custom,
            custom_relay_urls: vec![relay_url.to_string()],
            insecure_skip_relay_cert_verify: true,
        };

        let reg_a = Arc::new(ConnectionRegistry::new(false));
        let reg_b = Arc::new(ConnectionRegistry::new(false));
        let (tx_b, mut rx_b) = mpsc::channel::<IncomingP2pPacket>(8);

        let peer_a = IrohMeshHandle::start(None, relay_cfg.clone(), Arc::clone(&reg_a), |_| {})
            .await
            .expect("peer_a starts with custom relay");
        let peer_b = IrohMeshHandle::start(None, relay_cfg, Arc::clone(&reg_b), move |pkt| {
            let _ = tx_b.try_send(pkt);
        })
        .await
        .expect("peer_b starts with custom relay");

        peer_a.endpoint.online().await;
        peer_b.endpoint.online().await;

        // Force pure relay addressing (zero direct IP addresses provided!)
        let relay_only_addr_b = EndpointAddr::new(peer_b.endpoint.id()).with_relay_url(relay_url);
        let msg = r#"{"type":"data","roomId":"r-ext","ciphertextHex":"cafe01"}"#;

        let path = peer_a
            .connect_and_send_json("bob-relayed", relay_only_addr_b, TrafficLane::Control, msg)
            .await
            .expect("external relay delivery succeeds when direct IPs are stripped");
        assert_eq!(path, TransportPathKind::ExternalRelay);

        let received = tokio::time::timeout(Duration::from_secs(5), rx_b.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received.packet_json, msg);
        assert_eq!(received.path_kind, TransportPathKind::ExternalRelay);

        peer_a.close().await;
        peer_b.close().await;
    }

    #[tokio::test]
    async fn p2p_quic_throughput_and_latency_benchmark() {
        let reg_a = Arc::new(ConnectionRegistry::new(false));
        let reg_b = Arc::new(ConnectionRegistry::new(false));
        let received_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let rc_clone = Arc::clone(&received_count);
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
        let done_cell = Arc::new(tokio::sync::Mutex::new(Some(done_tx)));
        let total_chunks = 80usize; // 80 x 128 KiB ~ 10 MiB raw payload

        let peer_a =
            IrohMeshHandle::start(None, RelayConfig::default(), Arc::clone(&reg_a), |_| {})
                .await
                .unwrap();
        let peer_b = IrohMeshHandle::start(
            None,
            RelayConfig::default(),
            Arc::clone(&reg_b),
            move |pkt| {
                if pkt.lane == TrafficLane::Bulk {
                    let prev = rc_clone.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    if prev + 1 == total_chunks {
                        if let Ok(mut g) = done_cell.try_lock() {
                            if let Some(tx) = g.take() {
                                let _ = tx.send(());
                            }
                        }
                    }
                }
            },
        )
        .await
        .unwrap();

        tokio::time::sleep(Duration::from_millis(80)).await;
        let addr_b = peer_b.local_endpoint_addr().await;

        let t_connect = std::time::Instant::now();
        let ctrl_json = r#"{"type":"data","senderId":"bench-a","roomId":"bench-r"}"#;
        peer_a
            .connect_and_send_json("bench-b", addr_b.clone(), TrafficLane::Control, ctrl_json)
            .await
            .unwrap();
        let connect_plus_first_ctrl_ms = t_connect.elapsed().as_secs_f64() * 1000.0;

        let bulk_json = format!(
            r#"{{"type":"file_chunk","payload":"{}"}}"#,
            "B".repeat(131_072)
        );
        let t_bulk = std::time::Instant::now();
        for _ in 0..total_chunks {
            peer_a
                .connect_and_send_json("bench-b", addr_b.clone(), TrafficLane::Bulk, &bulk_json)
                .await
                .unwrap();
        }
        tokio::time::timeout(Duration::from_secs(10), done_rx)
            .await
            .unwrap()
            .unwrap();
        let bulk_ms = t_bulk.elapsed().as_secs_f64() * 1000.0;
        let throughput_mbps = (total_chunks as f64 * 128.0 / 1024.0) / (bulk_ms / 1000.0);
        println!(
            "[P2P QUIC BENCH] connect_plus_ctrl_ms={:.2} bulk_10MiB_ms={:.2} throughput_MB_s={:.2}",
            connect_plus_first_ctrl_ms, bulk_ms, throughput_mbps
        );
        assert_eq!(
            received_count.load(std::sync::atomic::Ordering::SeqCst),
            total_chunks
        );

        peer_a.close().await;
        peer_b.close().await;
    }

    #[tokio::test]
    async fn embedded_ca_tls_config_endpoint_binds_without_platform_verifier() {
        let endpoint = Endpoint::builder(iroh::endpoint::presets::Minimal)
            .ca_tls_config(iroh::tls::CaTlsConfig::embedded())
            .bind()
            .await
            .expect("endpoint with embedded webpki roots should bind without platform verifier");
        endpoint.close().await;
    }

    #[tokio::test]
    async fn relay_config_default_uses_default_public_and_empty_custom_fails() {
        let def = RelayConfig::default();
        assert_eq!(def.mode, RelayConfigMode::DefaultPublic);
        assert!(def.custom_relay_urls.is_empty());

        let reg = Arc::new(ConnectionRegistry::new(false));
        let empty_custom = RelayConfig {
            mode: RelayConfigMode::Custom,
            custom_relay_urls: vec![],
            insecure_skip_relay_cert_verify: false,
        };
        let err = match IrohMeshHandle::start(None, empty_custom, reg, |_| {}).await {
            Ok(handle) => {
                handle.close().await;
                panic!("empty custom relay list must fail closed");
            }
            Err(e) => e,
        };
        assert!(matches!(err, P2pError::InvalidRelayUrl(_)));
    }

    #[test]
    fn collect_valid_direct_addrs_rejects_unusable_and_prioritizes_public() {
        let candidates: Vec<SocketAddr> = vec![
            "127.0.0.1:41739".parse().unwrap(),
            "[::1]:41739".parse().unwrap(),
            "0.0.0.0:41739".parse().unwrap(),
            "169.254.1.5:41739".parse().unwrap(),
            "[fe80::1]:41739".parse().unwrap(),
            "203.0.113.1:80".parse().unwrap(),
            "192.168.1.44:41739".parse().unwrap(),
            "198.51.100.7:41739".parse().unwrap(),
            "198.51.100.7:41739".parse().unwrap(),
            "[2001:db8::22]:41739".parse().unwrap(),
        ];
        let filtered = collect_valid_direct_addrs(candidates);
        let strs: Vec<String> = filtered.into_iter().map(|s| s.to_string()).collect();
        assert_eq!(
            strs,
            vec![
                "198.51.100.7:41739",
                "[2001:db8::22]:41739",
                "192.168.1.44:41739",
            ]
        );
    }

    #[tokio::test]
    async fn dead_direct_addr_falls_back_to_external_relay() {
        let (_relay_map, relay_url, _server) = iroh::test_utils::run_relay_server()
            .await
            .expect("in-process iroh relay server starts");
        let relay_cfg = RelayConfig {
            mode: RelayConfigMode::Custom,
            custom_relay_urls: vec![relay_url.to_string()],
            insecure_skip_relay_cert_verify: true,
        };

        let reg_a = Arc::new(ConnectionRegistry::new(false));
        let reg_b = Arc::new(ConnectionRegistry::new(false));
        let (tx_b, mut rx_b) = mpsc::channel::<IncomingP2pPacket>(8);

        let peer_a = IrohMeshHandle::start(None, relay_cfg.clone(), Arc::clone(&reg_a), |_| {})
            .await
            .expect("peer_a starts with custom relay");
        let peer_b = IrohMeshHandle::start(None, relay_cfg, Arc::clone(&reg_b), move |pkt| {
            let _ = tx_b.try_send(pkt);
        })
        .await
        .expect("peer_b starts with custom relay");

        peer_a.endpoint.online().await;
        peer_b.endpoint.online().await;

        let unreachable_direct: SocketAddr = "203.0.113.99:59123".parse().unwrap();
        let fallback_addr = build_endpoint_addr(
            &peer_b.endpoint_id_string(),
            &[unreachable_direct],
            Some(&relay_url.to_string()),
        )
        .expect("build endpoint addr with dead direct ip and valid relay");

        let msg = r#"{"type":"data","roomId":"r-fb","ciphertextHex":"beef02"}"#;
        let path = peer_a
            .connect_and_send_json("bob-fallback", fallback_addr, TrafficLane::Control, msg)
            .await
            .expect("relay fallback succeeds when direct address is unreachable");
        assert_eq!(path, TransportPathKind::ExternalRelay);

        let received = tokio::time::timeout(Duration::from_secs(5), rx_b.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received.packet_json, msg);

        peer_a.close().await;
        peer_b.close().await;
    }

    #[tokio::test]
    async fn address_watcher_emits_endpoint_and_relay_updates_and_stops_on_close() {
        let (_relay_map, relay_url, _server) = iroh::test_utils::run_relay_server()
            .await
            .expect("in-process iroh relay server starts");
        let relay_cfg = RelayConfig {
            mode: RelayConfigMode::Custom,
            custom_relay_urls: vec![relay_url.to_string()],
            insecure_skip_relay_cert_verify: true,
        };
        let reg = Arc::new(ConnectionRegistry::new(false));
        let (addr_tx, mut addr_rx) = mpsc::unbounded_channel::<EndpointAddressSnapshot>();

        let peer = IrohMeshHandle::start_with_addr_watcher(
            None,
            relay_cfg,
            Arc::clone(&reg),
            |_| {},
            move |snap| {
                let _ = addr_tx.send(snap);
            },
        )
        .await
        .expect("peer starts with address watcher");

        peer.endpoint.online().await;
        peer.reset_paths_on_network_change().await;

        let update = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(snap) = addr_rx.recv().await {
                    if !snap.relay_urls.is_empty() || !snap.direct_addrs.is_empty() {
                        break snap;
                    }
                } else {
                    panic!("address watcher channel closed unexpectedly");
                }
            }
        })
        .await
        .expect("address watcher published updated endpoint snapshot");

        assert_eq!(update.endpoint_id, peer.endpoint_id_string());
        assert_eq!(update.relay_urls, vec![relay_url.to_string()]);
        assert_eq!(
            peer.current_address_snapshot().endpoint_id,
            peer.endpoint_id_string()
        );

        // Closing the handle cleanly shuts down the watcher without hanging.
        tokio::time::timeout(Duration::from_secs(3), peer.close())
            .await
            .expect("peer closes promptly with watcher shutdown");
    }
}
