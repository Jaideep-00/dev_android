use devchat_core::transport::{AdaptiveNetworkBudget, ResourceProfile};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Mutex,
};

pub const MAX_PEER_RELAY_BYTES: usize = 256 * 1024;
pub const MAX_RELAY_HOP_COUNT: u8 = 1;
pub const MAX_SEEN_RELAY_FRAMES: usize = 2_048;
pub const MAX_RELAY_BYTES_PER_WINDOW: usize = 512 * 1024;
pub const RELAY_WINDOW_MS: u64 = 1_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PeerRelayEnvelope {
    pub version: u8,
    pub room_id: String,
    pub sender_id: String,
    pub target_id: String,
    pub relay_peer_id: String,
    pub hop_count: u8,
    pub frame_id: String,
    /// Opaque serialized encrypted DevChat wire packet (`data`, `collab_event`, `have`, `want`, etc.).
    /// Must never carry plaintext `body` or private/room key material.
    pub opaque_payload_json: String,
    pub epoch: u32,
    /// ECDSA P-256 signature (64-byte r||s hex) over the canonical envelope payload.
    /// Verified by the app layer with the sender's identity JWK before forwarding.
    pub signature_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayDecision {
    Forward(PeerRelayEnvelope),
    Reject(&'static str),
}

#[derive(Debug, Default)]
struct PeerQuota {
    window_start_ms: u64,
    bytes_used: usize,
}

/// Optional one-hop encrypted peer relay controller (desktop good-network opt-in only).
/// Never exposes plaintext or room keys to relays and forbids mobile battery devices from relaying.
pub struct PeerRelayService {
    enabled: AtomicBool,
    is_mobile_platform: bool,
    state: Mutex<RelayGuardState>,
}

#[derive(Default)]
struct RelayGuardState {
    seen_order: VecDeque<String>,
    seen_set: HashSet<String>,
    quotas: HashMap<String, PeerQuota>,
    authorized_rooms: HashMap<String, HashSet<String>>,
}

impl PeerRelayService {
    pub fn new(enabled: bool, is_mobile_platform: bool) -> Self {
        Self {
            enabled: AtomicBool::new(enabled),
            is_mobile_platform,
            state: Mutex::new(RelayGuardState::default()),
        }
    }

    pub fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::Relaxed);
    }

    pub fn is_eligible(&self, profile: ResourceProfile) -> bool {
        let budget = AdaptiveNetworkBudget::for_profile(profile, self.is_mobile_platform);
        self.enabled.load(Ordering::Relaxed)
            && !self.is_mobile_platform
            && budget.peer_relay_eligible
    }

    pub fn set_room_members(&self, room_id: &str, active_members: &[String]) {
        if let Ok(mut guard) = self.state.lock() {
            let set = active_members.iter().cloned().collect::<HashSet<_>>();
            guard.authorized_rooms.insert(room_id.to_string(), set);
        }
    }

    pub fn remove_room_member(&self, room_id: &str, member_id: &str) {
        if let Ok(mut guard) = self.state.lock() {
            if let Some(members) = guard.authorized_rooms.get_mut(room_id) {
                members.remove(member_id);
            }
        }
    }

    pub fn evaluate_forward(
        &self,
        envelope: &PeerRelayEnvelope,
        local_peer_id: &str,
        profile: ResourceProfile,
        now_ms: u64,
    ) -> RelayDecision {
        if !self.is_eligible(profile) {
            return RelayDecision::Reject("peer relay disabled or device ineligible");
        }
        if envelope.version != 1 {
            return RelayDecision::Reject("unsupported relay envelope version");
        }
        // Signature verification itself happens in the app layer (the relay
        // owns the room member keys); the transport-level service still rejects
        // empty or malformed signatures so a relayed frame is never anonymous.
        if envelope.signature_hex.len() != 128
            || !envelope
                .signature_hex
                .bytes()
                .all(|b| b.is_ascii_hexdigit())
        {
            return RelayDecision::Reject("missing or malformed relay envelope signature");
        }
        if envelope.hop_count != MAX_RELAY_HOP_COUNT {
            return RelayDecision::Reject("multi-hop or zero-hop forwarding is forbidden");
        }
        if envelope.relay_peer_id != local_peer_id {
            return RelayDecision::Reject("relay target mismatch");
        }
        if envelope.sender_id.is_empty()
            || envelope.target_id.is_empty()
            || envelope.sender_id == envelope.target_id
            || envelope.target_id == local_peer_id
        {
            return RelayDecision::Reject("invalid relay endpoints or routing loop");
        }
        let payload_len = envelope.opaque_payload_json.len();
        if payload_len == 0 || payload_len > MAX_PEER_RELAY_BYTES {
            return RelayDecision::Reject("relay payload exceeds size bounds");
        }

        // Reject plaintext `body` / secret fields explicitly even inside opaque envelope strings.
        let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&envelope.opaque_payload_json)
        else {
            return RelayDecision::Reject("malformed inner packet");
        };
        let Some(obj) = parsed.as_object() else {
            return RelayDecision::Reject("inner packet must be JSON object");
        };
        if obj.contains_key("body")
            || obj.contains_key("privateKeyJwk")
            || obj.contains_key("keys")
            || obj.get("message").and_then(|m| m.get("body")).is_some()
        {
            return RelayDecision::Reject("plaintext or secret fields cannot traverse peer relay");
        }

        let Ok(mut guard) = self.state.lock() else {
            return RelayDecision::Reject("relay lock poisoned");
        };

        let Some(members) = guard.authorized_rooms.get(&envelope.room_id) else {
            return RelayDecision::Reject("unauthorized room");
        };
        if !members.contains(&envelope.sender_id) || !members.contains(&envelope.target_id) {
            return RelayDecision::Reject("sender or target is not an active authorized member");
        }

        let dedup_key = format!(
            "{}:{}:{}",
            envelope.room_id, envelope.sender_id, envelope.frame_id
        );
        if guard.seen_set.contains(&dedup_key) {
            return RelayDecision::Reject("duplicate or looped relay frame");
        }

        let quota = guard
            .quotas
            .entry(envelope.sender_id.clone())
            .or_insert(PeerQuota {
                window_start_ms: now_ms,
                bytes_used: 0,
            });
        if now_ms.saturating_sub(quota.window_start_ms) >= RELAY_WINDOW_MS {
            quota.window_start_ms = now_ms;
            quota.bytes_used = 0;
        }
        if quota.bytes_used.saturating_add(payload_len) > MAX_RELAY_BYTES_PER_WINDOW {
            return RelayDecision::Reject("relay bandwidth cap exceeded");
        }
        quota.bytes_used += payload_len;

        if guard.seen_order.len() >= MAX_SEEN_RELAY_FRAMES {
            if let Some(evicted) = guard.seen_order.pop_front() {
                guard.seen_set.remove(&evicted);
            }
        }
        guard.seen_order.push_back(dedup_key.clone());
        guard.seen_set.insert(dedup_key);

        let mut forwarded = envelope.clone();
        forwarded.hop_count = 0; // Consumed single hop; target drops if re-forwarded
        RelayDecision::Forward(forwarded)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_envelope() -> PeerRelayEnvelope {
        PeerRelayEnvelope {
            version: 1,
            room_id: "room-1".into(),
            sender_id: "alice".into(),
            target_id: "bob".into(),
            relay_peer_id: "relay-desktop".into(),
            hop_count: 1,
            frame_id: "f-1".into(),
            opaque_payload_json: r#"{"type":"data","ciphertextHex":"deadbeef"}"#.into(),
            epoch: 1,
            signature_hex: "00".repeat(64),
        }
    }

    #[test]
    fn permits_single_hop_authorized_desktop_relay_and_blocks_loops_unauthorized_and_mobile() {
        let desktop_relay = PeerRelayService::new(true, false);
        desktop_relay.set_room_members(
            "room-1",
            &["alice".into(), "bob".into(), "relay-desktop".into()],
        );

        // Authorized 1-hop succeeds and decrements hop_count to 0 so further forwarding is blocked
        let res = desktop_relay.evaluate_forward(
            &sample_envelope(),
            "relay-desktop",
            ResourceProfile::GoodNetwork,
            1_000,
        );
        match res {
            RelayDecision::Forward(out) => {
                assert_eq!(out.hop_count, 0);
                // Re-submitting forwarded 0-hop packet fails loop prevention
                assert!(matches!(
                    desktop_relay.evaluate_forward(
                        &out,
                        "relay-desktop",
                        ResourceProfile::GoodNetwork,
                        1_010
                    ),
                    RelayDecision::Reject(_)
                ));
            }
            RelayDecision::Reject(r) => panic!("expected relay forward, got {r}"),
        }

        // Duplicate frame_id rejected
        assert!(matches!(
            desktop_relay.evaluate_forward(
                &sample_envelope(),
                "relay-desktop",
                ResourceProfile::GoodNetwork,
                1_020
            ),
            RelayDecision::Reject("duplicate or looped relay frame")
        ));

        // Removed/unauthorized member rejected
        let mut unauth = sample_envelope();
        unauth.sender_id = "mallory".into();
        unauth.frame_id = "f-2".into();
        assert!(matches!(
            desktop_relay.evaluate_forward(
                &unauth,
                "relay-desktop",
                ResourceProfile::GoodNetwork,
                1_030
            ),
            RelayDecision::Reject(_)
        ));

        // Missing or malformed signature is rejected before any forwarding.
        let sig_relay = PeerRelayService::new(true, false);
        sig_relay.set_room_members(
            "room-1",
            &["alice".into(), "bob".into(), "relay-desktop".into()],
        );
        let mut unsigned = sample_envelope();
        unsigned.signature_hex.clear();
        assert!(matches!(
            sig_relay.evaluate_forward(
                &unsigned,
                "relay-desktop",
                ResourceProfile::GoodNetwork,
                1_050
            ),
            RelayDecision::Reject("missing or malformed relay envelope signature")
        ));
        unsigned.signature_hex = "zz".repeat(64);
        assert!(matches!(
            sig_relay.evaluate_forward(
                &unsigned,
                "relay-desktop",
                ResourceProfile::GoodNetwork,
                1_060
            ),
            RelayDecision::Reject("missing or malformed relay envelope signature")
        ));

        // Mobile battery profile NEVER relays even if enabled=true
        let mobile_relay = PeerRelayService::new(true, true);
        mobile_relay.set_room_members("room-1", &["alice".into(), "bob".into()]);
        assert!(!mobile_relay.is_eligible(ResourceProfile::GoodNetwork));
        assert!(matches!(
            mobile_relay.evaluate_forward(
                &sample_envelope(),
                "relay-desktop",
                ResourceProfile::GoodNetwork,
                1_040
            ),
            RelayDecision::Reject(_)
        ));
    }

    #[test]
    fn blocks_oversized_plaintext_bearing_unrouted_and_over_quota_frames() {
        // Oversized payload
        let oversize = PeerRelayService::new(true, false);
        oversize.set_room_members(
            "room-1",
            &["alice".into(), "bob".into(), "relay-desktop".into()],
        );
        let mut big = sample_envelope();
        big.frame_id = "f-big".into();
        big.opaque_payload_json = format!(
            "{{\"type\":\"data\",\"ciphertextHex\":\"{}\"}}",
            "a".repeat(MAX_PEER_RELAY_BYTES)
        );
        assert!(matches!(
            oversize.evaluate_forward(&big, "relay-desktop", ResourceProfile::GoodNetwork, 1_000),
            RelayDecision::Reject("relay payload exceeds size bounds")
        ));

        // Plaintext body / key material inside the opaque payload is refused
        let mut plaintext = sample_envelope();
        plaintext.frame_id = "f-plain".into();
        plaintext.opaque_payload_json = r#"{"type":"data","message":{"body":"hello"}}"#.into();
        assert!(matches!(
            oversize.evaluate_forward(
                &plaintext,
                "relay-desktop",
                ResourceProfile::GoodNetwork,
                1_010
            ),
            RelayDecision::Reject("plaintext or secret fields cannot traverse peer relay")
        ));
        let mut keys = sample_envelope();
        keys.frame_id = "f-keys".into();
        keys.opaque_payload_json = r#"{"type":"hello","keys":{}}"#.into();
        assert!(matches!(
            oversize.evaluate_forward(&keys, "relay-desktop", ResourceProfile::GoodNetwork, 1_020),
            RelayDecision::Reject("plaintext or secret fields cannot traverse peer relay")
        ));

        // Unknown room is refused before any quota is consumed
        let mut foreign = sample_envelope();
        foreign.room_id = "room-unknown".into();
        foreign.frame_id = "f-foreign".into();
        assert!(matches!(
            oversize.evaluate_forward(
                &foreign,
                "relay-desktop",
                ResourceProfile::GoodNetwork,
                1_030
            ),
            RelayDecision::Reject("unauthorized room")
        ));

        // Bandwidth cap: small frames from one sender exceed the per-window budget
        let mut i = 0u32;
        let mut quota_hit = false;
        for _ in 0..64 {
            let mut frame = sample_envelope();
            frame.frame_id = format!("f-quota-{i}");
            i += 1;
            frame.opaque_payload_json = format!(
                "{{\"type\":\"data\",\"ciphertextHex\":\"{}\"}}",
                "b".repeat(16 * 1024)
            );
            if matches!(
                oversize.evaluate_forward(
                    &frame,
                    "relay-desktop",
                    ResourceProfile::GoodNetwork,
                    2_000
                ),
                RelayDecision::Reject("relay bandwidth cap exceeded")
            ) {
                quota_hit = true;
                break;
            }
        }
        assert!(quota_hit, "per-window bandwidth cap must engage");

        // A different sender is not starved by the first sender's quota.
        let mut other = sample_envelope();
        other.sender_id = "bob".into();
        other.target_id = "alice".into();
        other.frame_id = "f-other".into();
        assert!(matches!(
            oversize.evaluate_forward(&other, "relay-desktop", ResourceProfile::GoodNetwork, 2_100),
            RelayDecision::Forward(_)
        ));
    }
}
