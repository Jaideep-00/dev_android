use crate::types::AuthorId;
use serde::{Deserialize, Serialize};

pub const DEVCHAT_ALPN_CTRL: &[u8] = b"devchat/ctrl/1";
pub const DEVCHAT_ALPN_BULK: &[u8] = b"devchat/bulk/1";
pub const PATH_HYSTERESIS_DWELL_MS: u64 = 15_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportPathKind {
    LanDirect,
    DirectIpv6,
    DirectIpv4,
    PeerRelay,
    ExternalRelay,
}

impl TransportPathKind {
    /// Strict path preference order (lower value = higher priority).
    pub const fn priority_rank(self) -> u8 {
        match self {
            Self::LanDirect => 0,
            Self::DirectIpv4 => 1,
            Self::DirectIpv6 => 2,
            Self::ExternalRelay => 3,
            Self::PeerRelay => 4,
        }
    }

    pub const fn is_direct(self) -> bool {
        matches!(self, Self::LanDirect | Self::DirectIpv6 | Self::DirectIpv4)
    }

    pub const fn is_relayed(self) -> bool {
        matches!(self, Self::PeerRelay | Self::ExternalRelay)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerConnectionState {
    Discovering,
    Connecting,
    Authenticating,
    DirectConnection,
    PeerRelay,
    ExternalRelay,
    Reconnecting,
    Offline,
    Unreachable,
}

impl PeerConnectionState {
    pub fn from_path(path: TransportPathKind) -> Self {
        match path {
            TransportPathKind::LanDirect
            | TransportPathKind::DirectIpv6
            | TransportPathKind::DirectIpv4 => Self::DirectConnection,
            TransportPathKind::PeerRelay => Self::PeerRelay,
            TransportPathKind::ExternalRelay => Self::ExternalRelay,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrafficLane {
    Control,
    Bulk,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ResourceProfile {
    #[default]
    GoodNetwork,
    WeakOrMetered,
    MobileBattery,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdaptiveNetworkBudget {
    pub profile: ResourceProfile,
    pub max_concurrent_transfers: usize,
    pub file_chunk_window: usize,
    pub heartbeat_interval_ms: u64,
    pub reconnecting_timeout_ms: u64,
    pub offline_timeout_ms: u64,
    pub retry_base_ms: u64,
    pub peer_relay_eligible: bool,
    pub allow_background_lan_multicast: bool,
}

impl AdaptiveNetworkBudget {
    pub const fn for_profile(profile: ResourceProfile, is_mobile_platform: bool) -> Self {
        let can_relay = !is_mobile_platform && matches!(profile, ResourceProfile::GoodNetwork);
        match profile {
            ResourceProfile::GoodNetwork => Self {
                profile,
                max_concurrent_transfers: 4,
                file_chunk_window: 32,
                heartbeat_interval_ms: 12_000,
                reconnecting_timeout_ms: 26_000,
                offline_timeout_ms: 40_000,
                retry_base_ms: 1_500,
                peer_relay_eligible: can_relay,
                allow_background_lan_multicast: !is_mobile_platform,
            },
            ResourceProfile::WeakOrMetered => Self {
                profile,
                max_concurrent_transfers: 1,
                file_chunk_window: 8,
                heartbeat_interval_ms: 20_000,
                reconnecting_timeout_ms: 42_000,
                offline_timeout_ms: 65_000,
                retry_base_ms: 3_500,
                peer_relay_eligible: false,
                allow_background_lan_multicast: false,
            },
            ResourceProfile::MobileBattery => Self {
                profile,
                max_concurrent_transfers: 1,
                file_chunk_window: 12,
                heartbeat_interval_ms: 35_000,
                reconnecting_timeout_ms: 60_000,
                offline_timeout_ms: 90_000,
                retry_base_ms: 4_000,
                peer_relay_eligible: false,
                allow_background_lan_multicast: false,
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PeerTransportSnapshot {
    pub author_id: AuthorId,
    pub endpoint_id: Option<String>,
    pub state: PeerConnectionState,
    pub active_path: Option<TransportPathKind>,
    pub relay_url: Option<String>,
    pub rtt_ms: Option<u32>,
    pub last_error: Option<String>,
    pub updated_at_ms: u64,
    pub reconnect_attempts: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathCandidate {
    pub kind: TransportPathKind,
    pub rtt_ms: u32,
    pub healthy: bool,
}

/// Evaluates whether switching from `current` to `candidates` improves reliability or efficiency
/// while enforcing anti-flapping hysteresis so healthy connections stay stable.
pub fn select_best_path(
    current: Option<(TransportPathKind, u64)>,
    candidates: &[PathCandidate],
    now_ms: u64,
) -> Option<TransportPathKind> {
    let best = candidates
        .iter()
        .filter(|c| c.healthy)
        .min_by_key(|c| (c.kind.priority_rank(), c.rtt_ms))?;

    let Some((curr_kind, last_switch_ms)) = current else {
        return Some(best.kind);
    };

    let current_still_healthy = candidates.iter().any(|c| c.kind == curr_kind && c.healthy);

    if !current_still_healthy {
        return Some(best.kind);
    }

    if best.kind == curr_kind {
        return Some(curr_kind);
    }

    // Immediate upgrade from any relay path to a newly verified direct path
    if curr_kind.is_relayed() && best.kind.is_direct() {
        return Some(best.kind);
    }

    // Upgrade between direct paths (e.g., DirectIpv4 -> LanDirect) only after dwell hysteresis
    if best.kind.priority_rank() < curr_kind.priority_rank()
        && now_ms.saturating_sub(last_switch_ms) >= PATH_HYSTERESIS_DWELL_MS
    {
        return Some(best.kind);
    }

    Some(curr_kind)
}

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RelayConfig {
    pub mode: RelayConfigMode,
    #[serde(default)]
    pub custom_relay_urls: Vec<String>,
    #[serde(default)]
    pub insecure_skip_relay_cert_verify: bool,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelayConfigMode {
    Disabled,
    Custom,
    DefaultPublic,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EndpointAddr {
    pub endpoint_id: String,
    pub direct_addrs: Vec<SocketAddr>,
    #[serde(default)]
    pub relay_url: Option<String>,
    #[serde(default)]
    pub relayed_addr: Option<SocketAddr>,
}

impl EndpointAddr {
    pub fn new(endpoint_id: String) -> Self {
        Self {
            endpoint_id,
            direct_addrs: Vec::new(),
            relay_url: None,
            relayed_addr: None,
        }
    }

    pub fn with_direct_addrs(mut self, addrs: Vec<SocketAddr>) -> Self {
        self.direct_addrs = addrs;
        self
    }

    pub fn with_relay_url(mut self, url: String) -> Self {
        self.relay_url = Some(url);
        self
    }

    pub fn with_relayed_addr(mut self, addr: SocketAddr) -> Self {
        self.relayed_addr = Some(addr);
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportHandle {
    pub endpoint_id: String,
    pub direct_addrs: Vec<String>,
    pub relay_urls: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct IncomingP2pPacket {
    pub packet_json: String,
    pub sender_endpoint_id: String,
    pub lane: TrafficLane,
    pub path_kind: TransportPathKind,
    pub source_addr: String,
}

pub const MAX_TRACKED_PEERS: usize = 256;

#[derive(Debug, Clone)]
struct PeerEntry {
    author_id: AuthorId,
    endpoint_id: Option<String>,
    state: PeerConnectionState,
    active_path: Option<(TransportPathKind, u64)>,
    relay_url: Option<String>,
    rtt_ms: Option<u32>,
    last_error: Option<String>,
    updated_at_ms: u64,
    reconnect_attempts: u32,
}

/// Thread-safe, bounded registry tracking logical peer connection states and active
/// path selection independent of ephemeral IP addresses.
pub struct ConnectionRegistry {
    profile: RwLock<ResourceProfile>,
    peers: RwLock<HashMap<AuthorId, PeerEntry>>,
    is_mobile_platform: bool,
}

impl Default for ConnectionRegistry {
    fn default() -> Self {
        Self::new(cfg!(target_os = "android"))
    }
}

impl std::fmt::Debug for ConnectionRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectionRegistry")
            .field("is_mobile_platform", &self.is_mobile_platform)
            .finish()
    }
}

impl ConnectionRegistry {
    pub fn new(is_mobile_platform: bool) -> Self {
        let initial_profile = if is_mobile_platform {
            ResourceProfile::MobileBattery
        } else {
            ResourceProfile::GoodNetwork
        };
        Self {
            profile: RwLock::new(initial_profile),
            peers: RwLock::new(HashMap::new()),
            is_mobile_platform,
        }
    }

    pub fn set_resource_profile(&self, next: ResourceProfile) -> AdaptiveNetworkBudget {
        if let Ok(mut guard) = self.profile.write() {
            *guard = next;
        }
        self.budget()
    }

    pub fn budget(&self) -> AdaptiveNetworkBudget {
        let profile = self
            .profile
            .read()
            .map(|g| *g)
            .unwrap_or(ResourceProfile::GoodNetwork);
        AdaptiveNetworkBudget::for_profile(profile, self.is_mobile_platform)
    }

    pub fn update_peer_state(
        &self,
        author_id: &str,
        endpoint_id: Option<String>,
        state: PeerConnectionState,
        candidates: &[PathCandidate],
        relay_url: Option<String>,
        last_error: Option<String>,
        now_ms: u64,
    ) {
        let Ok(mut map) = self.peers.write() else {
            return;
        };

        if map.len() >= MAX_TRACKED_PEERS && !map.contains_key(author_id) {
            if let Some(oldest_key) = map
                .iter()
                .min_by_key(|(_, entry)| entry.updated_at_ms)
                .map(|(k, _)| k.clone())
            {
                map.remove(&oldest_key);
            }
        }

        let prev_active = map.get(author_id).and_then(|e| e.active_path);
        let prev_attempts = map
            .get(author_id)
            .map(|e| e.reconnect_attempts)
            .unwrap_or(0);
        let chosen = select_best_path(prev_active, candidates, now_ms);
        let next_active = chosen.map(|kind| {
            let switched_at = match prev_active {
                Some((prev_kind, ts)) if prev_kind == kind => ts,
                _ => now_ms,
            };
            (kind, switched_at)
        });
        let rtt_ms = chosen.and_then(|kind| {
            candidates
                .iter()
                .find(|c| c.kind == kind && c.healthy)
                .map(|c| c.rtt_ms)
        });
        let next_state = match (state, chosen) {
            (
                PeerConnectionState::DirectConnection
                | PeerConnectionState::PeerRelay
                | PeerConnectionState::ExternalRelay,
                Some(path),
            ) => PeerConnectionState::from_path(path),
            _ => state,
        };
        let reconnect_attempts = match next_state {
            PeerConnectionState::Reconnecting | PeerConnectionState::Unreachable => {
                prev_attempts.saturating_add(1)
            }
            PeerConnectionState::DirectConnection
            | PeerConnectionState::PeerRelay
            | PeerConnectionState::ExternalRelay => 0,
            _ => prev_attempts,
        };

        map.insert(
            author_id.to_string(),
            PeerEntry {
                author_id: author_id.to_string(),
                endpoint_id,
                state: next_state,
                active_path: next_active,
                relay_url,
                rtt_ms,
                last_error,
                updated_at_ms: now_ms,
                reconnect_attempts,
            },
        );
    }

    pub fn remove_peer(&self, author_id: &str) {
        if let Ok(mut map) = self.peers.write() {
            map.remove(author_id);
        }
    }

    pub fn get(&self, author_id: &str) -> Option<PeerTransportSnapshot> {
        let map = self.peers.read().ok()?;
        map.get(author_id).map(|e| PeerTransportSnapshot {
            author_id: e.author_id.clone(),
            endpoint_id: e.endpoint_id.clone(),
            state: e.state,
            active_path: e.active_path.map(|(k, _)| k),
            relay_url: e.relay_url.clone(),
            rtt_ms: e.rtt_ms,
            last_error: e.last_error.clone(),
            updated_at_ms: e.updated_at_ms,
            reconnect_attempts: e.reconnect_attempts,
        })
    }

    pub fn snapshots(&self) -> Vec<PeerTransportSnapshot> {
        let Ok(map) = self.peers.read() else {
            return Vec::new();
        };
        map.values()
            .map(|e| PeerTransportSnapshot {
                author_id: e.author_id.clone(),
                endpoint_id: e.endpoint_id.clone(),
                state: e.state,
                active_path: e.active_path.map(|(k, _)| k),
                relay_url: e.relay_url.clone(),
                rtt_ms: e.rtt_ms,
                last_error: e.last_error.clone(),
                updated_at_ms: e.updated_at_ms,
                reconnect_attempts: e.reconnect_attempts,
            })
            .collect()
    }
}

/// Abstract transport trait for cross-network P2P.
/// Implementations: Quinn, libdatachannel, etc.
#[allow(async_fn_in_trait)]
pub trait Transport: Send + Sync + 'static {
    type Error: std::error::Error + Send + Sync + 'static;

    /// Start the transport.
    async fn start(
        secret_key: &[u8; 32],
        relay_config: RelayConfig,
        registry: Arc<ConnectionRegistry>,
        on_packet: impl Fn(IncomingP2pPacket) + Send + Sync + 'static,
    ) -> Result<Self, Self::Error>
    where
        Self: Sized;

    /// Local endpoint ID (stable identity).
    fn endpoint_id(&self) -> &str;

    /// Current local direct addresses (reflexive candidates).
    fn local_direct_addrs(&self) -> Vec<String>;

    /// Current relay URLs.
    fn local_relay_urls(&self) -> Vec<String>;

    /// Connect to a remote endpoint and send a packet.
    async fn connect_and_send(
        &self,
        author_id: &str,
        endpoint_addr: EndpointAddr,
        lane: TrafficLane,
        packet: &str,
    ) -> Result<TransportPathKind, Self::Error>;

    /// Disconnect a peer.
    async fn disconnect_peer(&self, endpoint_id: &str, author_id: &str);

    /// Close the transport.
    async fn close(&self);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_path_priority_and_anti_flapping_hysteresis() {
        let candidates = vec![
            PathCandidate {
                kind: TransportPathKind::ExternalRelay,
                rtt_ms: 85,
                healthy: true,
            },
            PathCandidate {
                kind: TransportPathKind::DirectIpv4,
                rtt_ms: 42,
                healthy: true,
            },
            PathCandidate {
                kind: TransportPathKind::LanDirect,
                rtt_ms: 3,
                healthy: true,
            },
        ];

        // Fresh selection chooses LanDirect over DirectIpv4 and ExternalRelay
        assert_eq!(
            select_best_path(None, &candidates, 1_000),
            Some(TransportPathKind::LanDirect)
        );

        // Relay upgrades immediately to direct once direct arrives
        assert_eq!(
            select_best_path(
                Some((TransportPathKind::ExternalRelay, 1_000)),
                &candidates,
                1_200
            ),
            Some(TransportPathKind::LanDirect)
        );

        // Healthy DirectIpv4 does NOT flap to LanDirect before dwell hysteresis passes
        assert_eq!(
            select_best_path(
                Some((TransportPathKind::DirectIpv4, 1_000)),
                &candidates,
                5_000
            ),
            Some(TransportPathKind::DirectIpv4)
        );

        // Upgrades smoothly after hysteresis passes
        assert_eq!(
            select_best_path(
                Some((TransportPathKind::DirectIpv4, 1_000)),
                &candidates,
                1_000 + PATH_HYSTERESIS_DWELL_MS
            ),
            Some(TransportPathKind::LanDirect)
        );
    }

    #[test]
    fn adaptive_profile_restricts_mobile_relay_and_metered_concurrency() {
        let desktop = AdaptiveNetworkBudget::for_profile(ResourceProfile::GoodNetwork, false);
        assert_eq!(desktop.max_concurrent_transfers, 4);
        assert!(desktop.peer_relay_eligible);

        let mobile_good = AdaptiveNetworkBudget::for_profile(ResourceProfile::GoodNetwork, true);
        assert!(!mobile_good.peer_relay_eligible);
        assert!(!mobile_good.allow_background_lan_multicast);

        let weak = AdaptiveNetworkBudget::for_profile(ResourceProfile::WeakOrMetered, false);
        assert_eq!(weak.max_concurrent_transfers, 1);
        assert_eq!(weak.file_chunk_window, 8);
        assert!(!weak.peer_relay_eligible);
    }
}
