use devchat_core::transport::{
    select_best_path, AdaptiveNetworkBudget, PathCandidate, PeerConnectionState,
    PeerTransportSnapshot, ResourceProfile, TrafficLane, TransportPathKind,
};
use devchat_core::types::AuthorId;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::RwLock;

pub const MAX_TRACKED_PEERS: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TransportEnvelopeMeta {
    pub sender_id: AuthorId,
    pub endpoint_id: Option<String>,
    pub lane: TrafficLane,
    pub path: TransportPathKind,
    pub source_addr: String,
    pub received_at_ms: u64,
}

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
            PeerConnectionState::Reconnecting => prev_attempts.saturating_add(1),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracks_peer_lifecycle_and_evicts_bounded_entries() {
        let reg = ConnectionRegistry::new(false);
        reg.update_peer_state(
            "peer-1",
            Some("eid-1".into()),
            PeerConnectionState::DirectConnection,
            &[PathCandidate {
                kind: TransportPathKind::LanDirect,
                rtt_ms: 4,
                healthy: true,
            }],
            None,
            None,
            1_000,
        );
        let list = reg.snapshots();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].state, PeerConnectionState::DirectConnection);
        assert_eq!(list[0].active_path, Some(TransportPathKind::LanDirect));

        for idx in 0..(MAX_TRACKED_PEERS + 15) {
            reg.update_peer_state(
                &format!("p-{idx}"),
                None,
                PeerConnectionState::Discovering,
                &[],
                None,
                None,
                2_000 + idx as u64,
            );
        }
        assert!(reg.snapshots().len() <= MAX_TRACKED_PEERS);
    }
}
