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
            Self::DirectIpv6 => 1,
            Self::DirectIpv4 => 2,
            Self::PeerRelay => 3,
            Self::ExternalRelay => 4,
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
