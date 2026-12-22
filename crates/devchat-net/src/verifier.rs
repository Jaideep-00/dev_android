use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use base64::{engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL}, Engine as _};
use devchat_core::transport::{TrafficLane, TransportPathKind};
use devchat_core::types::{MAX_TEXT_MESSAGE_BYTES, MAX_UDP_PACKET_BYTES};
use p256::ecdsa::{signature::Verifier, Signature as P256Signature, VerifyingKey as P256VerifyingKey};
use p256::EncodedPoint;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

pub const MAX_BULK_VERIFIER_PACKET_BYTES: usize = 512 * 1024;
pub const ANDROID_QUEUE_MAX_ITEMS: usize = 256;
pub const ANDROID_QUEUE_MAX_BYTES: usize = 4 * 1024 * 1024;
pub const DESKTOP_QUEUE_MAX_ITEMS: usize = 1024;
pub const DESKTOP_QUEUE_MAX_BYTES: usize = 16 * 1024 * 1024;
pub const DEFAULT_PER_PEER_QUEUE_CAP: usize = 64;
pub const MAX_HELD_UNKNOWN_ITEMS: usize = 32;
pub const MAX_HELD_UNKNOWN_BYTES: usize = 256 * 1024;
pub const NORMAL_FRESHNESS_WINDOW_MS: u64 = 5 * 60 * 1000;
pub const PEER_RATE_WINDOW_MS: u64 = 10_000;
pub const MAX_PEER_PACKETS_PER_WINDOW: usize = 240;
pub const MAX_SEQUENCE_GAP: u64 = 10_000;
const MESSAGE_SIGNATURE_DOMAIN: &str = "devchat:message:v1:";

/// Normalizes source IP for rate-limiting keys.
/// Handles IPv4, IPv6, and IPv4-mapped IPv6 addresses.
fn normalize_source_ip(source_addr: String) -> String {
    if source_addr.is_empty() {
        return "unknown".to_string();
    }
    // Parse as socket addr to extract IP
    if let Ok(socket_addr) = source_addr.parse::<std::net::SocketAddr>() {
        return normalize_ip(socket_addr.ip()).to_string();
    }
    // Fallback: try to extract IP from formats like "192.168.1.1:41739" or "[::1]:41739"
    if let Some(last_colon) = source_addr.rfind(':') {
        let potential_ip = &source_addr[..last_colon];
        // Handle bracketed IPv6
        if potential_ip.starts_with('[') && potential_ip.ends_with(']') {
            if let Ok(ip) = potential_ip[1..potential_ip.len()-1].parse::<std::net::IpAddr>() {
                return normalize_ip(ip).to_string();
            }
        }
        if let Ok(ip) = potential_ip.parse::<std::net::IpAddr>() {
            return normalize_ip(ip).to_string();
        }
    }
    // If all parsing fails, use the raw address but sanitize
    source_addr.replace([':', '[', ']'], "_")
}

fn normalize_ip(ip: std::net::IpAddr) -> std::net::IpAddr {
    match ip {
        std::net::IpAddr::V4(v4) => {
            // Map IPv4-mapped IPv6 to IPv4
            std::net::IpAddr::V4(v4)
        }
        std::net::IpAddr::V6(v6) => {
            // Convert IPv4-mapped IPv6 to IPv4
            if let Some(v4) = v6.to_ipv4_mapped() {
                std::net::IpAddr::V4(v4)
            } else {
                std::net::IpAddr::V6(v6)
            }
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct QueueLimits {
    pub max_items: usize,
    pub max_bytes: usize,
    pub max_per_peer: usize,
}

impl QueueLimits {
    pub const fn android() -> Self {
        Self {
            max_items: ANDROID_QUEUE_MAX_ITEMS,
            max_bytes: ANDROID_QUEUE_MAX_BYTES,
            max_per_peer: DEFAULT_PER_PEER_QUEUE_CAP,
        }
    }

    pub const fn desktop() -> Self {
        Self {
            max_items: DESKTOP_QUEUE_MAX_ITEMS,
            max_bytes: DESKTOP_QUEUE_MAX_BYTES,
            max_per_peer: DEFAULT_PER_PEER_QUEUE_CAP * 2,
        }
    }

    pub const fn platform_default() -> Self {
        #[cfg(target_os = "android")]
        {
            Self::android()
        }
        #[cfg(not(target_os = "android"))]
        {
            Self::desktop()
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifierPublicJwk {
    pub kty: String,
    pub crv: String,
    pub x: String,
    pub y: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifierMemberSnapshot {
    pub id: String,
    pub display_name: String,
    pub status: String, // "active" | "removed"
    pub joined_epoch: u64,
    pub removed_epoch: Option<u64>,
    pub public_key_jwk: Option<VerifierPublicJwk>,
    pub highest_seq: Option<u64>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifierRoomSnapshot {
    pub room_id: String,
    pub current_epoch: u64,
    pub keys: HashMap<u64, String>, // epoch -> base64(32B AES-GCM key)
    pub members: HashMap<String, VerifierMemberSnapshot>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HlcValue {
    pub physical_ms: u64,
    pub logical: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifiedMessage {
    pub spool_id: String,
    pub message_id: String,
    pub room_id: String,
    pub epoch: u64,
    pub author_id: String,
    pub author_name: String,
    pub sequence: u64,
    pub hlc: HlcValue,
    pub kind_json: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_to_json: Option<String>,
    pub plaintext_body: String,
    pub ciphertext_hex: String,
    pub signature_hex: String,
    #[serde(default)]
    pub commitment_hex: String,
    pub source_addr: String,
    pub path_kind: TransportPathKind,
    pub sender_endpoint_id: Option<String>,
}

/// Computes a deterministic SHA-256 commitment matching `devchat-store::compute_message_commitment_hex`
/// and TypeScript `computeMessageCommitmentHex`.
pub fn compute_message_commitment_hex(
    room_id: &str,
    message_id: &str,
    epoch: u64,
    sequence: u64,
    ciphertext_hex: &str,
    signature_hex: &str,
) -> String {
    let canonical = format!(
        "devchat:msg-commit:v1:{room_id}:{message_id}:{epoch}:{sequence}:{ciphertext_hex}:{signature_hex}"
    );
    hex::encode(Sha256::digest(canonical.as_bytes()))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifiedControlEvent {
    pub packet_type: String,
    pub room_id: Option<String>,
    pub sender_id: String,
    pub packet_json: String,
    pub source_addr: String,
    pub lane: TrafficLane,
    pub path_kind: TransportPathKind,
    pub sender_endpoint_id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerifierRejectReason {
    OversizedPacket,
    MalformedStructure,
    UnsupportedProtocol,
    InvalidRoom,
    UnknownAuthor,
    RemovedAuthor,
    RateLimited,
    InvalidSignature,
    DecryptionFailed,
    MissingRoomKey,
    ExpiredTimestamp,
    InvalidSequence,
    DuplicateMessage,
    ConflictingDuplicate,
    InvalidPayloadSchema,
    QueueBackpressure,
    PersistenceFailed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum VerifiedEvent {
    Message(VerifiedMessage),
    DuplicateCommitted(VerifiedMessage),
    DuplicateSpooled(VerifiedMessage),
    Control(VerifiedControlEvent),
    #[serde(rename_all = "camelCase")]
    UnknownSenderNeedsLogSync {
        room_id: String,
        sender_id: String,
    },
    #[serde(rename_all = "camelCase")]
    Rejected {
        reason: VerifierRejectReason,
        room_id: Option<String>,
        sender_id: Option<String>,
    },
}

#[derive(Debug, Clone)]
struct QueuedItem {
    byte_len: usize,
    event: VerifiedEvent,
}

/// Fair round-robin bounded verified event queue with hard item and total-byte caps.
/// Never silently evicts queued verified items; refuses new admissions with backpressure instead.
pub struct BoundedVerifiedQueue {
    limits: QueueLimits,
    total_items: usize,
    total_bytes: usize,
    peer_order: VecDeque<String>,
    per_peer: HashMap<String, VecDeque<QueuedItem>>,
}

impl BoundedVerifiedQueue {
    pub fn new(limits: QueueLimits) -> Self {
        Self {
            limits,
            total_items: 0,
            total_bytes: 0,
            peer_order: VecDeque::new(),
            per_peer: HashMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.total_items
    }

    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    pub fn is_empty(&self) -> bool {
        self.total_items == 0
    }

    pub fn can_push(&self, peer_id: &str, byte_len: usize) -> Result<(), VerifierRejectReason> {
        let entry_bytes = byte_len.max(64);
        if self.total_items >= self.limits.max_items
            || self.total_bytes.saturating_add(entry_bytes) > self.limits.max_bytes
        {
            return Err(VerifierRejectReason::QueueBackpressure);
        }
        let peer_queue_len = self.per_peer.get(peer_id).map(|q| q.len()).unwrap_or(0);
        if peer_queue_len >= self.limits.max_per_peer {
            return Err(VerifierRejectReason::QueueBackpressure);
        }
        Ok(())
    }

    pub fn push(&mut self, peer_id: &str, event: VerifiedEvent, byte_len: usize) -> Result<(), VerifierRejectReason> {
        self.can_push(peer_id, byte_len)?;
        let entry_bytes = byte_len.max(64);
        let queue = self.per_peer.entry(peer_id.to_string()).or_insert_with(|| {
            self.peer_order.push_back(peer_id.to_string());
            VecDeque::new()
        });
        queue.push_back(QueuedItem {
            byte_len: entry_bytes,
            event,
        });
        self.total_items += 1;
        self.total_bytes += entry_bytes;
        Ok(())
    }

    /// Dequeues one item in round-robin order along with its peer ID and tracked byte length.
    pub fn pop_one(&mut self) -> Option<(String, usize, VerifiedEvent)> {
        while self.total_items > 0 {
            let peer_id = self.peer_order.pop_front()?;
            let mut popped = None;
            let mut keep_in_ring = false;
            if let Some(q) = self.per_peer.get_mut(&peer_id) {
                if let Some(item) = q.pop_front() {
                    self.total_items = self.total_items.saturating_sub(1);
                    self.total_bytes = self.total_bytes.saturating_sub(item.byte_len);
                    popped = Some((peer_id.clone(), item.byte_len, item.event));
                }
                keep_in_ring = !q.is_empty();
            }
            if keep_in_ring {
                self.peer_order.push_back(peer_id);
            } else {
                self.per_peer.remove(&peer_id);
            }
            if popped.is_some() {
                return popped;
            }
        }
        None
    }

    /// Re-inserts an item at the head of a peer's queue when downstream event emission fails,
    /// enforcing the exact same item, byte, and per-peer caps as `push()`.
    pub fn requeue_front(
        &mut self,
        peer_id: &str,
        byte_len: usize,
        event: VerifiedEvent,
    ) -> Result<(), VerifierRejectReason> {
        self.can_push(peer_id, byte_len)?;
        let entry_bytes = byte_len.max(64);
        let already_in_ring = self.per_peer.contains_key(peer_id);
        let queue = self
            .per_peer
            .entry(peer_id.to_string())
            .or_insert_with(VecDeque::new);
        queue.push_front(QueuedItem {
            byte_len: entry_bytes,
            event,
        });
        if !already_in_ring {
            self.peer_order.push_front(peer_id.to_string());
        } else if let Some(pos) = self.peer_order.iter().position(|p| p == peer_id) {
            self.peer_order.remove(pos);
            self.peer_order.push_front(peer_id.to_string());
        }
        self.total_items += 1;
        self.total_bytes += entry_bytes;
        Ok(())
    }

    /// Dequeues up to `max_items` in round-robin order across peers so a noisy peer cannot starve others.
    pub fn pop_batch(&mut self, max_items: usize) -> Vec<VerifiedEvent> {
        let mut out = Vec::new();
        let cap = max_items.max(1);
        while out.len() < cap {
            let Some((_, _, evt)) = self.pop_one() else {
                break;
            };
            out.push(evt);
        }
        out
    }
}

#[derive(Debug, Clone)]
struct HeldUnknownPacket {
    room_id: String,
    sender_id: String,
    raw_json: String,
    source_addr: String,
    lane: TrafficLane,
    path_kind: TransportPathKind,
    sender_endpoint_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct IngressContext {
    pub source_addr: String,
    pub lane: TrafficLane,
    pub path_kind: TransportPathKind,
    pub sender_endpoint_id: Option<String>,
    pub now_ms: u64,
    pub is_sync_replay: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayCheckOutcome {
    NotSeen,
    ExactCommitted,
    ExactSpooled,
    LegacySeen,
    Conflicting,
}

pub trait ReplayAndSpoolBackend: Send + Sync {
    fn has_seen(&self, room_id: &str, sender_id: &str, message_id: &str) -> Result<bool, String>;
    fn check_message_state(
        &self,
        room_id: &str,
        sender_id: &str,
        message_id: &str,
        _commitment_hex: &str,
    ) -> Result<ReplayCheckOutcome, String> {
        if self.has_seen(room_id, sender_id, message_id)? {
            Ok(ReplayCheckOutcome::LegacySeen)
        } else {
            Ok(ReplayCheckOutcome::NotSeen)
        }
    }
    fn record_seen_and_spool(&self, msg: &VerifiedMessage, now_ms: u64) -> Result<(), String>;
}

#[derive(Default)]
pub struct MemoryReplayBackend {
    seen: std::sync::Mutex<HashMap<String, String>>,
    committed: std::sync::Mutex<HashMap<String, String>>,
    spooled: std::sync::Mutex<Vec<VerifiedMessage>>,
}

impl MemoryReplayBackend {
    pub fn spooled_len(&self) -> usize {
        self.spooled.lock().map(|g| g.len()).unwrap_or(0)
    }

    pub fn mark_committed_for_test(
        &self,
        room_id: &str,
        sender_id: &str,
        message_id: &str,
        commitment_hex: &str,
    ) {
        if let Ok(mut guard) = self.committed.lock() {
            guard.insert(
                format!("{room_id}:{sender_id}:{message_id}"),
                commitment_hex.to_string(),
            );
        }
        if let Ok(mut spooled) = self.spooled.lock() {
            spooled.retain(|m| !(m.room_id == room_id && m.author_id == sender_id && m.message_id == message_id));
        }
    }
}

impl ReplayAndSpoolBackend for MemoryReplayBackend {
    fn has_seen(&self, room_id: &str, sender_id: &str, message_id: &str) -> Result<bool, String> {
        let guard = self.seen.lock().map_err(|_| "seen lock poisoned".to_string())?;
        Ok(guard.contains_key(&format!("{room_id}:{sender_id}:{message_id}")))
    }

    fn check_message_state(
        &self,
        room_id: &str,
        sender_id: &str,
        message_id: &str,
        commitment_hex: &str,
    ) -> Result<ReplayCheckOutcome, String> {
        let key = format!("{room_id}:{sender_id}:{message_id}");
        if let Some(stored) = self
            .committed
            .lock()
            .map_err(|_| "committed lock poisoned".to_string())?
            .get(&key)
            .cloned()
        {
            if !commitment_hex.is_empty() && !stored.is_empty() && stored != commitment_hex {
                return Ok(ReplayCheckOutcome::Conflicting);
            }
            return Ok(ReplayCheckOutcome::ExactCommitted);
        }
        if let Some(spooled_msg) = self
            .spooled
            .lock()
            .map_err(|_| "spooled lock poisoned".to_string())?
            .iter()
            .find(|m| m.room_id == room_id && m.author_id == sender_id && m.message_id == message_id)
            .cloned()
        {
            if !commitment_hex.is_empty()
                && !spooled_msg.commitment_hex.is_empty()
                && spooled_msg.commitment_hex != commitment_hex
            {
                return Ok(ReplayCheckOutcome::Conflicting);
            }
            return Ok(ReplayCheckOutcome::ExactSpooled);
        }
        let guard = self.seen.lock().map_err(|_| "seen lock poisoned".to_string())?;
        if let Some(stored) = guard.get(&key) {
            if !commitment_hex.is_empty() && !stored.is_empty() && stored != commitment_hex {
                return Ok(ReplayCheckOutcome::Conflicting);
            }
            return Ok(ReplayCheckOutcome::LegacySeen);
        }
        Ok(ReplayCheckOutcome::NotSeen)
    }

    fn record_seen_and_spool(&self, msg: &VerifiedMessage, _now_ms: u64) -> Result<(), String> {
        let mut seen = self.seen.lock().map_err(|_| "seen lock poisoned".to_string())?;
        let mut spooled = self.spooled.lock().map_err(|_| "spooled lock poisoned".to_string())?;
        if seen.len() >= 50_000 {
            seen.clear();
        }
        seen.insert(
            format!("{}:{}:{}", msg.room_id, msg.author_id, msg.message_id),
            msg.commitment_hex.clone(),
        );
        if spooled.len() < 1024 && !spooled.iter().any(|existing| existing.message_id == msg.message_id) {
            spooled.push(msg.clone());
        }
        Ok(())
    }
}

/// Deterministic JSON serialization sorting object keys recursively, matching TypeScript `stableStringify`.
pub fn stable_stringify(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::Null => "null".to_string(),
        serde_json::Value::Bool(b) => b.to_string(),
        serde_json::Value::Number(n) => n.to_string(),
        serde_json::Value::String(s) => serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string()),
        serde_json::Value::Array(arr) => {
            let parts: Vec<String> = arr.iter().map(stable_stringify).collect();
            format!("[{}]", parts.join(","))
        }
        serde_json::Value::Object(map) => {
            let mut sorted: BTreeMap<&String, &serde_json::Value> = BTreeMap::new();
            for (k, v) in map {
                if !v.is_null() || map.contains_key(k) {
                    sorted.insert(k, v);
                }
            }
            let parts: Vec<String> = sorted
                .into_iter()
                .map(|(k, v)| {
                    format!(
                        "{}:{}",
                        serde_json::to_string(k).unwrap_or_default(),
                        stable_stringify(v)
                    )
                })
                .collect();
            format!("{{{}}}", parts.join(","))
        }
    }
}

fn decode_p256_verifying_key(jwk: &VerifierPublicJwk) -> Result<P256VerifyingKey, VerifierRejectReason> {
    if jwk.kty != "EC" || jwk.crv != "P-256" {
        return Err(VerifierRejectReason::InvalidSignature);
    }
    let x = B64_URL
        .decode(jwk.x.as_bytes())
        .map_err(|_| VerifierRejectReason::InvalidSignature)?;
    let y = B64_URL
        .decode(jwk.y.as_bytes())
        .map_err(|_| VerifierRejectReason::InvalidSignature)?;
    if x.len() != 32 || y.len() != 32 {
        return Err(VerifierRejectReason::InvalidSignature);
    }
    let mut sec1 = [0u8; 65];
    sec1[0] = 0x04;
    sec1[1..33].copy_from_slice(&x);
    sec1[33..65].copy_from_slice(&y);
    let point = EncodedPoint::from_bytes(sec1).map_err(|_| VerifierRejectReason::InvalidSignature)?;
    P256VerifyingKey::from_encoded_point(&point).map_err(|_| VerifierRejectReason::InvalidSignature)
}

fn verify_p256_ecdsa_message(
    jwk: &VerifierPublicJwk,
    canonical_payload: &str,
    signature_hex: &str,
) -> bool {
    let Ok(vk) = decode_p256_verifying_key(jwk) else {
        return false;
    };
    let Ok(sig_bytes) = hex::decode(signature_hex) else {
        return false;
    };
    if sig_bytes.len() != 64 {
        return false;
    }
    let Ok(sig) = P256Signature::from_slice(&sig_bytes) else {
        return false;
    };
    vk.verify(canonical_payload.as_bytes(), &sig).is_ok()
}

fn decrypt_aes256_gcm_hex(key_b64: &str, aad: &[u8], ciphertext_hex: &str) -> Result<String, VerifierRejectReason> {
    let key_bytes = B64_STD
        .decode(key_b64.trim())
        .map_err(|_| VerifierRejectReason::MissingRoomKey)?;
    if key_bytes.len() != 32 {
        return Err(VerifierRejectReason::MissingRoomKey);
    }
    let combined = hex::decode(ciphertext_hex).map_err(|_| VerifierRejectReason::DecryptionFailed)?;
    if combined.len() < 12 + 16 {
        return Err(VerifierRejectReason::DecryptionFailed);
    }
    let cipher = Aes256Gcm::new_from_slice(&key_bytes).map_err(|_| VerifierRejectReason::MissingRoomKey)?;
    let nonce = Nonce::from_slice(&combined[..12]);
    let plaintext = cipher
        .decrypt(
            nonce,
            Payload {
                msg: &combined[12..],
                aad,
            },
        )
        .map_err(|_| VerifierRejectReason::DecryptionFailed)?;
    String::from_utf8(plaintext).map_err(|_| VerifierRejectReason::InvalidPayloadSchema)
}

pub const MAX_PENDING_NOTICE_EVENTS: usize = 64;
pub const MAX_REQUIRED_SYNC_NOTICES: usize = 64;
pub const MAX_DIAGNOSTIC_NOTICE_EVENTS: usize = 64;

pub fn is_required_protocol_notice(evt: &VerifiedEvent) -> bool {
    matches!(evt, VerifiedEvent::UnknownSenderNeedsLogSync { .. })
}

/// Core in-process Rust incoming packet verifier, unknown-sender holder, and bounded queue.
pub struct IncomingVerifier {
    rooms: HashMap<String, VerifierRoomSnapshot>,
    rate_windows: HashMap<String, VecDeque<u64>>,
    highest_seq_seen: HashMap<(String, String), u64>,
    sync_windows: HashMap<String, u64>,
    held_unknown: VecDeque<HeldUnknownPacket>,
    held_unknown_bytes: usize,
    required_sync_notices: VecDeque<VerifiedEvent>,
    diagnostic_notices: VecDeque<VerifiedEvent>,
    dropped_diagnostic_notices: u64,
    emit_retry_scheduled: Arc<AtomicBool>,
    pub queue: BoundedVerifiedQueue,
}

impl IncomingVerifier {
    pub fn new(limits: QueueLimits) -> Self {
        Self {
            rooms: HashMap::new(),
            rate_windows: HashMap::new(),
            highest_seq_seen: HashMap::new(),
            sync_windows: HashMap::new(),
            held_unknown: VecDeque::new(),
            held_unknown_bytes: 0,
            required_sync_notices: VecDeque::new(),
            diagnostic_notices: VecDeque::new(),
            dropped_diagnostic_notices: 0,
            emit_retry_scheduled: Arc::new(AtomicBool::new(false)),
            queue: BoundedVerifiedQueue::new(limits),
        }
    }

    /// Clears all in-memory room snapshots, sequence caches, pending notices, and held packets on workspace reset.
    pub fn reset_state(&mut self) {
        self.rooms.clear();
        self.rate_windows.clear();
        self.highest_seq_seen.clear();
        self.sync_windows.clear();
        self.held_unknown.clear();
        self.held_unknown_bytes = 0;
        self.required_sync_notices.clear();
        self.diagnostic_notices.clear();
        self.dropped_diagnostic_notices = 0;
        self.emit_retry_scheduled.store(false, Ordering::SeqCst);
        while self.queue.pop_one().is_some() {}
    }

    fn contains_required_sync_notice(&self, room_id: &str, sender_id: &str) -> bool {
        self.required_sync_notices.iter().any(|existing| {
            matches!(
                existing,
                VerifiedEvent::UnknownSenderNeedsLogSync {
                    room_id: r,
                    sender_id: s,
                } if r == room_id && s == sender_id
            )
        })
    }

    /// Queues a verifier notice into the required-sync lane or bounded diagnostic lane.
    /// Required protocol sync notices are deduplicated idempotently and NEVER evicted when full;
    /// instead `Err(evt)` is returned so the caller persists to durable storage or applies backpressure.
    pub fn push_notice(&mut self, evt: VerifiedEvent) -> Result<(), VerifiedEvent> {
        if let VerifiedEvent::UnknownSenderNeedsLogSync {
            ref room_id,
            ref sender_id,
        } = evt
        {
            if self.contains_required_sync_notice(room_id, sender_id) {
                return Ok(());
            }
            if self.required_sync_notices.len() >= MAX_REQUIRED_SYNC_NOTICES {
                return Err(evt);
            }
            self.required_sync_notices.push_back(evt);
            return Ok(());
        }

        if self.diagnostic_notices.len() >= MAX_DIAGNOSTIC_NOTICE_EVENTS {
            self.diagnostic_notices.pop_front();
            self.dropped_diagnostic_notices = self.dropped_diagnostic_notices.saturating_add(1);
        }
        self.diagnostic_notices.push_back(evt);
        Ok(())
    }

    /// Re-inserts a failed emit notice at the head of its lane. Required sync notices return
    /// `Err(evt)` rather than being discarded if the required lane filled concurrently.
    pub fn requeue_notice_front(&mut self, evt: VerifiedEvent) -> Result<(), VerifiedEvent> {
        if let VerifiedEvent::UnknownSenderNeedsLogSync {
            ref room_id,
            ref sender_id,
        } = evt
        {
            if self.contains_required_sync_notice(room_id, sender_id) {
                return Ok(());
            }
            if self.required_sync_notices.len() >= MAX_REQUIRED_SYNC_NOTICES {
                return Err(evt);
            }
            self.required_sync_notices.push_front(evt);
            return Ok(());
        }

        if self.diagnostic_notices.len() >= MAX_DIAGNOSTIC_NOTICE_EVENTS {
            self.dropped_diagnostic_notices = self.dropped_diagnostic_notices.saturating_add(1);
            return Err(evt);
        }
        self.diagnostic_notices.push_front(evt);
        Ok(())
    }

    pub fn pop_notice(&mut self) -> Option<VerifiedEvent> {
        self.required_sync_notices
            .pop_front()
            .or_else(|| self.diagnostic_notices.pop_front())
    }

    pub fn drain_notices(&mut self, max_items: usize) -> Vec<VerifiedEvent> {
        let mut out = Vec::new();
        while out.len() < max_items {
            let Some(evt) = self.pop_notice() else {
                break;
            };
            out.push(evt);
        }
        out
    }

    pub fn required_notice_len(&self) -> usize {
        self.required_sync_notices.len()
    }

    pub fn diagnostic_notice_len(&self) -> usize {
        self.diagnostic_notices.len()
    }

    pub fn dropped_diagnostic_notices(&self) -> u64 {
        self.dropped_diagnostic_notices
    }

    pub fn try_schedule_emit_retry(&self) -> bool {
        self.emit_retry_scheduled
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
    }

    pub fn clear_emit_retry(&self) {
        self.emit_retry_scheduled.store(false, Ordering::SeqCst);
    }

    pub fn mark_room_sync_active(&mut self, room_id: &str, now_ms: u64) {
        self.sync_windows.insert(room_id.to_string(), now_ms.saturating_add(120_000));
    }

    fn is_room_sync_active(&self, room_id: &str, now_ms: u64) -> bool {
        self.sync_windows
            .get(room_id)
            .map(|&until| now_ms <= until)
            .unwrap_or(false)
    }

    pub fn sync_rooms(&mut self, next_rooms: Vec<VerifierRoomSnapshot>) {
        self.rooms.clear();
        for r in next_rooms {
            for (m_id, m) in &r.members {
                if let Some(seq) = m.highest_seq {
                    let entry = self
                        .highest_seq_seen
                        .entry((r.room_id.clone(), m_id.clone()))
                        .or_insert(0);
                    if seq > *entry {
                        *entry = seq;
                    }
                }
            }
            self.rooms.insert(r.room_id.clone(), r);
        }
    }

    pub fn held_unknown_len(&self) -> usize {
        self.held_unknown.len()
    }

    fn check_peer_rate_limit(&mut self, peer_key: &str, now_ms: u64) -> bool {
        let win = self.rate_windows.entry(peer_key.to_string()).or_default();
        let cutoff = now_ms.saturating_sub(PEER_RATE_WINDOW_MS);
        while let Some(&front) = win.front() {
            if front <= cutoff {
                win.pop_front();
            } else {
                break;
            }
        }
        if win.len() >= MAX_PEER_PACKETS_PER_WINDOW {
            return false;
        }
        win.push_back(now_ms);
        true
    }

    fn hold_unknown_packet(&mut self, pkt: HeldUnknownPacket) {
        let size = pkt.raw_json.len();
        if size > MAX_HELD_UNKNOWN_BYTES {
            return;
        }
        while self.held_unknown.len() >= MAX_HELD_UNKNOWN_ITEMS
            || self.held_unknown_bytes.saturating_add(size) > MAX_HELD_UNKNOWN_BYTES
        {
            if let Some(evicted) = self.held_unknown.pop_front() {
                self.held_unknown_bytes = self.held_unknown_bytes.saturating_sub(evicted.raw_json.len());
            } else {
                break;
            }
        }
        self.held_unknown_bytes += size;
        self.held_unknown.push_back(pkt);
    }

    /// Re-verifies any packets held for unknown senders after new member-log updates arrive.
    pub fn drain_reverified_unknown(
        &mut self,
        room_id: Option<&str>,
        now_ms: u64,
        backend: &dyn ReplayAndSpoolBackend,
    ) -> Vec<VerifiedEvent> {
        let mut remaining = VecDeque::new();
        let mut results = Vec::new();
        let mut next_bytes = 0usize;

        while let Some(held) = self.held_unknown.pop_front() {
            let matches_room = room_id.map(|r| r == held.room_id).unwrap_or(true);
            let known_now = self
                .rooms
                .get(&held.room_id)
                .and_then(|r| r.members.get(&held.sender_id))
                .is_some();
            if matches_room && known_now {
                let outcome = self.verify_and_enqueue_bytes(
                    held.raw_json.as_bytes(),
                    &IngressContext {
                        source_addr: held.source_addr,
                        lane: held.lane,
                        path_kind: held.path_kind,
                        sender_endpoint_id: held.sender_endpoint_id,
                        now_ms,
                        is_sync_replay: true,
                    },
                    backend,
                );
                results.push(outcome);
            } else {
                next_bytes += held.raw_json.len();
                remaining.push_back(held);
            }
        }
        self.held_unknown = remaining;
        self.held_unknown_bytes = next_bytes;
        results
    }

    /// Runs the strict 12-step verification order BEFORE admitting any packet into the bounded queue.
    pub fn verify_and_enqueue_bytes(
        &mut self,
        raw_bytes: &[u8],
        ctx: &IngressContext,
        backend: &dyn ReplayAndSpoolBackend,
    ) -> VerifiedEvent {
        // 1. Packet size check before any allocation/JSON parsing
        let max_bytes = match ctx.lane {
            TrafficLane::Bulk => MAX_BULK_VERIFIER_PACKET_BYTES,
            TrafficLane::Control => MAX_UDP_PACKET_BYTES,
        };
        if raw_bytes.is_empty() || raw_bytes.len() > max_bytes {
            return VerifiedEvent::Rejected {
                reason: VerifierRejectReason::OversizedPacket,
                room_id: None,
                sender_id: None,
            };
        }

        // 2. Basic structure
        let Ok(text) = std::str::from_utf8(raw_bytes) else {
            return VerifiedEvent::Rejected {
                reason: VerifierRejectReason::MalformedStructure,
                room_id: None,
                sender_id: None,
            };
        };
        let trimmed = text.trim();
        if !(trimmed.starts_with('{') && trimmed.ends_with('}')) {
            return VerifiedEvent::Rejected {
                reason: VerifierRejectReason::MalformedStructure,
                room_id: None,
                sender_id: None,
            };
        }
        let Ok(parsed) = serde_json::from_str::<serde_json::Value>(trimmed) else {
            return VerifiedEvent::Rejected {
                reason: VerifierRejectReason::MalformedStructure,
                room_id: None,
                sender_id: None,
            };
        };
        let Some(obj) = parsed.as_object() else {
            return VerifiedEvent::Rejected {
                reason: VerifierRejectReason::MalformedStructure,
                room_id: None,
                sender_id: None,
            };
        };

        // 3. Protocol version / packet type
        let Some(pkt_type) = obj.get("type").and_then(|v| v.as_str()) else {
            return VerifiedEvent::Rejected {
                reason: VerifierRejectReason::UnsupportedProtocol,
                room_id: None,
                sender_id: None,
            };
        };
        let supported = matches!(
            pkt_type,
            "data"
                | "have"
                | "want"
                | "sync_request"
                | "member_log_sync"
                | "roster_sync"
                | "member_joined"
                | "key_rotate"
                | "key_rotate_ack"
                | "message_ack"
                | "admin_delegation"
                | "admin_action"
                | "history_share"
                | "join_request"
                | "join_challenge"
                | "join_auth"
                | "join_accept"
                | "join_reject"
                | "file_accept"
                | "file_chunk_req"
                | "file_chunk"
                | "file_cancel"
                | "collab_event"
                | "hello"
                | "peer_relay"
                | "relay_receipt"
                | "localhost_share_request"
                | "localhost_share_response"
                | "localhost_share_revoke"
                | "punch_coord"
                | "lab_control"
        );
        if !supported {
            return VerifiedEvent::Rejected {
                reason: VerifierRejectReason::UnsupportedProtocol,
                room_id: None,
                sender_id: None,
            };
        }

        let Some(envelope_sender_id) = obj.get("senderId").and_then(|v| v.as_str()) else {
            return VerifiedEvent::Rejected {
                reason: VerifierRejectReason::MalformedStructure,
                room_id: None,
                sender_id: None,
            };
        };
        if envelope_sender_id.is_empty() || envelope_sender_id.len() > 128 {
            return VerifiedEvent::Rejected {
                reason: VerifierRejectReason::MalformedStructure,
                room_id: None,
                sender_id: None,
            };
        }

        // Control packets go through rate-limit & bounded queue admission
        if pkt_type != "data" {
            let room_id_opt = obj
                .get("roomId")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .or_else(|| {
                    obj.get("summary")
                        .and_then(|s| s.get("roomId"))
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string())
                });
            // For unauthenticated control packets, rate-limit by normalized source IP.
            // Only after signature verification (for data packets) do we rate-limit by authenticated author ID.
            let rate_key = if pkt_type == "join_request" || pkt_type == "punch_coord" {
                format!("ip:{}", normalize_source_ip(ctx.source_addr.clone()))
            } else {
                format!("ip:{}", normalize_source_ip(ctx.source_addr.clone()))
            };
            if !self.check_peer_rate_limit(&rate_key, ctx.now_ms) {
                return VerifiedEvent::Rejected {
                    reason: VerifierRejectReason::RateLimited,
                    room_id: room_id_opt,
                    sender_id: Some(envelope_sender_id.to_string()),
                };
            }
            // Reject control packets from known removed authors in the room (except self-removal notice or join requests).
            if let (Some(rid), Some(room)) = (room_id_opt.as_ref(), room_id_opt.as_ref().and_then(|r| self.rooms.get(r))) {
                if let Some(m) = room.members.get(envelope_sender_id) {
                    if m.status == "removed" && pkt_type != "key_rotate" {
                        return VerifiedEvent::Rejected {
                            reason: VerifierRejectReason::RemovedAuthor,
                            room_id: Some(rid.clone()),
                            sender_id: Some(envelope_sender_id.to_string()),
                        };
                    }
                }
            }
            let evt = VerifiedEvent::Control(VerifiedControlEvent {
                packet_type: pkt_type.to_string(),
                room_id: room_id_opt.clone(),
                sender_id: envelope_sender_id.to_string(),
                packet_json: trimmed.to_string(),
                source_addr: ctx.source_addr.clone(),
                lane: ctx.lane,
                path_kind: ctx.path_kind,
                sender_endpoint_id: ctx.sender_endpoint_id.clone(),
            });
            if let Err(err) = self.queue.push(envelope_sender_id, evt.clone(), raw_bytes.len()) {
                return VerifiedEvent::Rejected {
                    reason: err,
                    room_id: room_id_opt,
                    sender_id: Some(envelope_sender_id.to_string()),
                };
            }
            return evt;
        }

        // Strict 12-step verification pipeline for encrypted chat `data` packets:
        // 4. Room ID
        let Some(room_id) = obj.get("roomId").and_then(|v| v.as_str()) else {
            return VerifiedEvent::Rejected {
                reason: VerifierRejectReason::InvalidRoom,
                room_id: None,
                sender_id: Some(envelope_sender_id.to_string()),
            };
        };
        let Some(msg_val) = obj.get("message") else {
            return VerifiedEvent::Rejected {
                reason: VerifierRejectReason::MalformedStructure,
                room_id: Some(room_id.to_string()),
                sender_id: Some(envelope_sender_id.to_string()),
            };
        };
        let Some(msg_obj) = msg_val.as_object() else {
            return VerifiedEvent::Rejected {
                reason: VerifierRejectReason::MalformedStructure,
                room_id: Some(room_id.to_string()),
                sender_id: Some(envelope_sender_id.to_string()),
            };
        };

        let Some(msg_room_id) = msg_obj.get("roomId").and_then(|v| v.as_str()) else {
            return VerifiedEvent::Rejected {
                reason: VerifierRejectReason::InvalidRoom,
                room_id: Some(room_id.to_string()),
                sender_id: Some(envelope_sender_id.to_string()),
            };
        };
        if msg_room_id != room_id {
            return VerifiedEvent::Rejected {
                reason: VerifierRejectReason::InvalidRoom,
                room_id: Some(room_id.to_string()),
                sender_id: Some(envelope_sender_id.to_string()),
            };
        }
        let Some(author_id) = msg_obj.get("authorId").and_then(|v| v.as_str()) else {
            return VerifiedEvent::Rejected {
                reason: VerifierRejectReason::MalformedStructure,
                room_id: Some(room_id.to_string()),
                sender_id: Some(envelope_sender_id.to_string()),
            };
        };
        let Some(msg_id) = msg_obj.get("id").and_then(|v| v.as_str()) else {
            return VerifiedEvent::Rejected {
                reason: VerifierRejectReason::MalformedStructure,
                room_id: Some(room_id.to_string()),
                sender_id: Some(author_id.to_string()),
            };
        };
        let Some(epoch) = msg_obj.get("epoch").and_then(|v| v.as_u64()) else {
            return VerifiedEvent::Rejected {
                reason: VerifierRejectReason::InvalidPayloadSchema,
                room_id: Some(room_id.to_string()),
                sender_id: Some(author_id.to_string()),
            };
        };
        let Some(seq) = msg_obj.get("sequence").and_then(|v| v.as_u64()) else {
            return VerifiedEvent::Rejected {
                reason: VerifierRejectReason::InvalidSequence,
                room_id: Some(room_id.to_string()),
                sender_id: Some(author_id.to_string()),
            };
        };
        if seq == 0 || msg_id != format!("{author_id}:{seq}") {
            return VerifiedEvent::Rejected {
                reason: VerifierRejectReason::InvalidSequence,
                room_id: Some(room_id.to_string()),
                sender_id: Some(author_id.to_string()),
            };
        }

        // 5. Sender membership using synced verified member-log state (check unknown or removed BEFORE crypto!)
        let Some(room) = self.rooms.get(room_id).cloned() else {
            return VerifiedEvent::Rejected {
                reason: VerifierRejectReason::InvalidRoom,
                room_id: Some(room_id.to_string()),
                sender_id: Some(author_id.to_string()),
            };
        };

        let Some(author_member) = room.members.get(author_id).cloned() else {
            // Bounded Unknown-Sender Holding Area: hold and request missing member log!
            self.hold_unknown_packet(HeldUnknownPacket {
                room_id: room_id.to_string(),
                sender_id: author_id.to_string(),
                raw_json: trimmed.to_string(),
                source_addr: ctx.source_addr.clone(),
                lane: ctx.lane,
                path_kind: ctx.path_kind,
                sender_endpoint_id: ctx.sender_endpoint_id.clone(),
            });
            return VerifiedEvent::UnknownSenderNeedsLogSync {
                room_id: room_id.to_string(),
                sender_id: author_id.to_string(),
            };
        };

        if author_member.status == "removed"
            && author_member.removed_epoch.map(|re| epoch >= re).unwrap_or(true)
        {
            return VerifiedEvent::Rejected {
                reason: VerifierRejectReason::RemovedAuthor,
                room_id: Some(room_id.to_string()),
                sender_id: Some(author_id.to_string()),
            };
        }
        if epoch < author_member.joined_epoch {
            return VerifiedEvent::Rejected {
                reason: VerifierRejectReason::RemovedAuthor,
                room_id: Some(room_id.to_string()),
                sender_id: Some(author_id.to_string()),
            };
        }

        // 7. Sender signature verification (ECDSA P-256 over canonical payload matching TypeScript)
        let Some(author_name) = msg_obj.get("authorName").and_then(|v| v.as_str()) else {
            return VerifiedEvent::Rejected {
                reason: VerifierRejectReason::InvalidPayloadSchema,
                room_id: Some(room_id.to_string()),
                sender_id: Some(author_id.to_string()),
            };
        };
        let Some(ciphertext_hex) = msg_obj.get("ciphertextHex").and_then(|v| v.as_str()) else {
            return VerifiedEvent::Rejected {
                reason: VerifierRejectReason::InvalidPayloadSchema,
                room_id: Some(room_id.to_string()),
                sender_id: Some(author_id.to_string()),
            };
        };
        let Some(signature_hex) = msg_obj.get("signatureHex").and_then(|v| v.as_str()) else {
            return VerifiedEvent::Rejected {
                reason: VerifierRejectReason::InvalidSignature,
                room_id: Some(room_id.to_string()),
                sender_id: Some(author_id.to_string()),
            };
        };
        let Some(hlc_obj) = msg_obj.get("hlc").and_then(|v| v.as_object()) else {
            return VerifiedEvent::Rejected {
                reason: VerifierRejectReason::InvalidPayloadSchema,
                room_id: Some(room_id.to_string()),
                sender_id: Some(author_id.to_string()),
            };
        };
        let Some(physical_ms) = hlc_obj.get("physicalMs").and_then(|v| v.as_u64()) else {
            return VerifiedEvent::Rejected {
                reason: VerifierRejectReason::InvalidPayloadSchema,
                room_id: Some(room_id.to_string()),
                sender_id: Some(author_id.to_string()),
            };
        };
        let Some(logical) = hlc_obj.get("logical").and_then(|v| v.as_u64()) else {
            return VerifiedEvent::Rejected {
                reason: VerifierRejectReason::InvalidPayloadSchema,
                room_id: Some(room_id.to_string()),
                sender_id: Some(author_id.to_string()),
            };
        };
        let Some(kind_val) = msg_obj.get("kind") else {
            return VerifiedEvent::Rejected {
                reason: VerifierRejectReason::InvalidPayloadSchema,
                room_id: Some(room_id.to_string()),
                sender_id: Some(author_id.to_string()),
            };
        };
        let reply_to_opt = msg_obj.get("replyTo");
        if let Some(reply_val) = reply_to_opt {
            let Some(reply_obj) = reply_val.as_object() else {
                return VerifiedEvent::Rejected {
                    reason: VerifierRejectReason::InvalidPayloadSchema,
                    room_id: Some(room_id.to_string()),
                    sender_id: Some(author_id.to_string()),
                };
            };
            let valid_id = reply_obj
                .get("messageId")
                .and_then(|v| v.as_str())
                .map(|s| !s.trim().is_empty() && s.len() <= 128)
                .unwrap_or(false);
            let valid_preview = reply_obj
                .get("preview")
                .and_then(|v| v.as_str())
                .map(|s| s.len() <= 240)
                .unwrap_or(false);
            let valid_author = reply_obj
                .get("authorName")
                .map(|v| v.as_str().map(|s| !s.trim().is_empty() && s.len() <= 64).unwrap_or(false))
                .unwrap_or(true);
            let valid_ts = reply_obj
                .get("timestampMs")
                .map(|v| v.as_u64().is_some())
                .unwrap_or(true);
            if !valid_id || !valid_preview || !valid_author || !valid_ts {
                return VerifiedEvent::Rejected {
                    reason: VerifierRejectReason::InvalidPayloadSchema,
                    room_id: Some(room_id.to_string()),
                    sender_id: Some(author_id.to_string()),
                };
            }
        }
        let Some(pub_jwk) = author_member.public_key_jwk.as_ref() else {
            return VerifiedEvent::Rejected {
                reason: VerifierRejectReason::InvalidSignature,
                room_id: Some(room_id.to_string()),
                sender_id: Some(author_id.to_string()),
            };
        };

        let mut canonical_map = serde_json::Map::new();
        canonical_map.insert("roomId".to_string(), serde_json::json!(room_id));
        canonical_map.insert("epoch".to_string(), serde_json::json!(epoch));
        canonical_map.insert("authorId".to_string(), serde_json::json!(author_id));
        canonical_map.insert("authorName".to_string(), serde_json::json!(author_name));
        canonical_map.insert("sequence".to_string(), serde_json::json!(seq));
        canonical_map.insert(
            "hlc".to_string(),
            serde_json::json!({
                "physicalMs": physical_ms,
                "logical": logical,
            }),
        );
        canonical_map.insert("kind".to_string(), kind_val.clone());
        if let Some(reply_val) = reply_to_opt {
            canonical_map.insert("replyTo".to_string(), reply_val.clone());
        }
        canonical_map.insert("ciphertextHex".to_string(), serde_json::json!(ciphertext_hex));
        let canonical_signable = serde_json::Value::Object(canonical_map);
        let sign_payload = format!("{MESSAGE_SIGNATURE_DOMAIN}{}", stable_stringify(&canonical_signable));
        if !verify_p256_ecdsa_message(pub_jwk, &sign_payload, signature_hex) {
            return VerifiedEvent::Rejected {
                reason: VerifierRejectReason::InvalidSignature,
                room_id: Some(room_id.to_string()),
                sender_id: Some(author_id.to_string()),
            };
        }

        // 6. Per-peer rate limit AFTER signature verification (authenticated author ID)
        // This prevents forged messages from exhausting legitimate members' rate limit budgets
        if !self.check_peer_rate_limit(author_id, ctx.now_ms) {
            return VerifiedEvent::Rejected {
                reason: VerifierRejectReason::RateLimited,
                room_id: Some(room_id.to_string()),
                sender_id: Some(author_id.to_string()),
            };
        }

        // 8. Authenticated decryption (AES-256-GCM)
        let Some(key_b64) = room.keys.get(&epoch) else {
            return VerifiedEvent::Rejected {
                reason: VerifierRejectReason::MissingRoomKey,
                room_id: Some(room_id.to_string()),
                sender_id: Some(author_id.to_string()),
            };
        };
        let aad = format!("{room_id}:{epoch}:{author_id}:{seq}");
        let plaintext_body = match decrypt_aes256_gcm_hex(key_b64, aad.as_bytes(), ciphertext_hex) {
            Ok(body) => body,
            Err(reason) => {
                return VerifiedEvent::Rejected {
                    reason,
                    room_id: Some(room_id.to_string()),
                    sender_id: Some(author_id.to_string()),
                };
            }
        };

        // 9a. Future-skew check always enforced
        if physical_ms > ctx.now_ms.saturating_add(NORMAL_FRESHNESS_WINDOW_MS) {
            return VerifiedEvent::Rejected {
                reason: VerifierRejectReason::ExpiredTimestamp,
                room_id: Some(room_id.to_string()),
                sender_id: Some(author_id.to_string()),
            };
        }

        // 10. Per-sender sequence validation
        let highest = self
            .highest_seq_seen
            .get(&(room_id.to_string(), author_id.to_string()))
            .copied()
            .unwrap_or(0);
        if seq > highest.saturating_add(MAX_SEQUENCE_GAP) {
            return VerifiedEvent::Rejected {
                reason: VerifierRejectReason::InvalidSequence,
                room_id: Some(room_id.to_string()),
                sender_id: Some(author_id.to_string()),
            };
        }

        // 11. Payload schema & commitment-based duplicate / equivocation classification
        if plaintext_body.len() > MAX_TEXT_MESSAGE_BYTES || author_name.trim().is_empty() || author_name.len() > 64 {
            return VerifiedEvent::Rejected {
                reason: VerifierRejectReason::InvalidPayloadSchema,
                room_id: Some(room_id.to_string()),
                sender_id: Some(author_id.to_string()),
            };
        }

        let commitment_hex = compute_message_commitment_hex(
            room_id,
            msg_id,
            epoch,
            seq,
            ciphertext_hex,
            signature_hex,
        );
        let spool_hash = Sha256::digest(format!("{room_id}:{msg_id}:{signature_hex}").as_bytes());
        let verified_msg = VerifiedMessage {
            spool_id: hex::encode(&spool_hash[..16]),
            message_id: msg_id.to_string(),
            room_id: room_id.to_string(),
            epoch,
            author_id: author_id.to_string(),
            author_name: author_name.to_string(),
            sequence: seq,
            hlc: HlcValue { physical_ms, logical },
            kind_json: kind_val.to_string(),
            reply_to_json: reply_to_opt.map(|v| v.to_string()),
            plaintext_body,
            ciphertext_hex: ciphertext_hex.to_string(),
            signature_hex: signature_hex.to_string(),
            commitment_hex: commitment_hex.clone(),
            source_addr: ctx.source_addr.clone(),
            path_kind: ctx.path_kind,
            sender_endpoint_id: ctx.sender_endpoint_id.clone(),
        };

        match backend.check_message_state(room_id, author_id, msg_id, &commitment_hex) {
            Ok(ReplayCheckOutcome::ExactCommitted) => {
                return VerifiedEvent::DuplicateCommitted(verified_msg);
            }
            Ok(ReplayCheckOutcome::ExactSpooled) => {
                return VerifiedEvent::DuplicateSpooled(verified_msg);
            }
            Ok(ReplayCheckOutcome::Conflicting) => {
                return VerifiedEvent::Rejected {
                    reason: VerifierRejectReason::ConflictingDuplicate,
                    room_id: Some(room_id.to_string()),
                    sender_id: Some(author_id.to_string()),
                };
            }
            Ok(ReplayCheckOutcome::LegacySeen) => {
                return VerifiedEvent::Rejected {
                    reason: VerifierRejectReason::DuplicateMessage,
                    room_id: Some(room_id.to_string()),
                    sender_id: Some(author_id.to_string()),
                };
            }
            Ok(ReplayCheckOutcome::NotSeen) => {}
            Err(_) => {
                return VerifiedEvent::Rejected {
                    reason: VerifierRejectReason::PersistenceFailed,
                    room_id: Some(room_id.to_string()),
                    sender_id: Some(author_id.to_string()),
                };
            }
        }

        // 9b. Timestamp stale-past freshness for newly unseen live packets
        if !ctx.is_sync_replay
            && !self.is_room_sync_active(room_id, ctx.now_ms)
            && ctx.now_ms > physical_ms.saturating_add(NORMAL_FRESHNESS_WINDOW_MS)
        {
            return VerifiedEvent::Rejected {
                reason: VerifierRejectReason::ExpiredTimestamp,
                room_id: Some(room_id.to_string()),
                sender_id: Some(author_id.to_string()),
            };
        }

        // Check queue capacity BEFORE committing durable seen+spool state so backpressure
        // never poisons replay detection.
        if let Err(err) = self.queue.can_push(author_id, raw_bytes.len()) {
            return VerifiedEvent::Rejected {
                reason: err,
                room_id: Some(room_id.to_string()),
                sender_id: Some(author_id.to_string()),
            };
        }

        // Persist seen state + encrypted spool atomically BEFORE enqueuing: if durable storage
        // fails, replay marker rolls back so sender retries can still recover the message.
        if backend.record_seen_and_spool(&verified_msg, ctx.now_ms).is_err() {
            return VerifiedEvent::Rejected {
                reason: VerifierRejectReason::PersistenceFailed,
                room_id: Some(room_id.to_string()),
                sender_id: Some(author_id.to_string()),
            };
        }

        let verified_evt = VerifiedEvent::Message(verified_msg);
        if let Err(err) = self.queue.push(author_id, verified_evt.clone(), raw_bytes.len()) {
            return VerifiedEvent::Rejected {
                reason: err,
                room_id: Some(room_id.to_string()),
                sender_id: Some(author_id.to_string()),
            };
        }

        let entry = self
            .highest_seq_seen
            .entry((room_id.to_string(), author_id.to_string()))
            .or_insert(0);
        if seq > *entry {
            *entry = seq;
        }

        verified_evt
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes_gcm::aead::OsRng;
    use p256::ecdsa::{signature::Signer, SigningKey};

    fn make_signed_test_packet(
        signing: &SigningKey,
        author_id: &str,
        room_id: &str,
        epoch: u64,
        seq: u64,
        ts_ms: u64,
        room_key: &[u8; 32],
        plaintext: &str,
    ) -> String {
        let cipher = Aes256Gcm::new_from_slice(room_key).unwrap();
        let iv = [7u8; 12];
        let aad = format!("{room_id}:{epoch}:{author_id}:{seq}");
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&iv),
                Payload {
                    msg: plaintext.as_bytes(),
                    aad: aad.as_bytes(),
                },
            )
            .unwrap();
        let mut combined = iv.to_vec();
        combined.extend_from_slice(&ct);
        let ct_hex = hex::encode(combined);

        let kind = serde_json::json!({ "type": "text" });
        let signable = serde_json::json!({
            "roomId": room_id,
            "epoch": epoch,
            "authorId": author_id,
            "authorName": "Alice",
            "sequence": seq,
            "hlc": { "physicalMs": ts_ms, "logical": 0 },
            "kind": kind,
            "ciphertextHex": ct_hex,
        });
        let payload = format!("{MESSAGE_SIGNATURE_DOMAIN}{}", stable_stringify(&signable));
        let sig: P256Signature = signing.sign(payload.as_bytes());

        serde_json::json!({
            "type": "data",
            "senderId": author_id,
            "roomId": room_id,
            "message": {
                "id": format!("{author_id}:{seq}"),
                "roomId": room_id,
                "epoch": epoch,
                "authorId": author_id,
                "authorName": "Alice",
                "sequence": seq,
                "hlc": { "physicalMs": ts_ms, "logical": 0 },
                "kind": kind,
                "ciphertextHex": ct_hex,
                "signatureHex": hex::encode(sig.to_bytes()),
            }
        })
        .to_string()
    }

    fn jwk_from_signing_key(sk: &SigningKey) -> VerifierPublicJwk {
        let ep = sk.verifying_key().to_encoded_point(false);
        VerifierPublicJwk {
            kty: "EC".to_string(),
            crv: "P-256".to_string(),
            x: B64_URL.encode(ep.x().unwrap()),
            y: B64_URL.encode(ep.y().unwrap()),
        }
    }

    #[test]
    fn verifies_authenticates_decrypts_and_rejects_tamper_replay_and_stale() {
        let sk = SigningKey::random(&mut OsRng);
        let jwk = jwk_from_signing_key(&sk);
        let room_key = [42u8; 32];
        let mut keys = HashMap::new();
        keys.insert(1u64, B64_STD.encode(room_key));
        let mut members = HashMap::new();
        members.insert(
            "alice-1".to_string(),
            VerifierMemberSnapshot {
                id: "alice-1".to_string(),
                display_name: "Alice".to_string(),
                status: "active".to_string(),
                joined_epoch: 1,
                removed_epoch: None,
                public_key_jwk: Some(jwk),
                highest_seq: Some(0),
            },
        );

        let mut verifier = IncomingVerifier::new(QueueLimits {
            max_items: 256,
            max_bytes: 4 * 1024 * 1024,
            max_per_peer: 64,
        });
        verifier.sync_rooms(vec![VerifierRoomSnapshot {
            room_id: "room-1".to_string(),
            current_epoch: 1,
            keys,
            members,
        }]);
        let backend = MemoryReplayBackend::default();
        let now_ms = 1_700_000_000_000;
        let ctx = IngressContext {
            source_addr: "192.168.1.5:41739".to_string(),
            lane: TrafficLane::Control,
            path_kind: TransportPathKind::LanDirect,
            sender_endpoint_id: None,
            now_ms,
            is_sync_replay: false,
        };

        let pkt = make_signed_test_packet(&sk, "alice-1", "room-1", 1, 1, now_ms, &room_key, "hello rust verifier");
        let res = verifier.verify_and_enqueue_bytes(pkt.as_bytes(), &ctx, &backend);
        assert!(matches!(res, VerifiedEvent::Message(ref m) if m.plaintext_body == "hello rust verifier"));
        assert_eq!(backend.spooled_len(), 1);
        assert_eq!(verifier.queue.pop_batch(10).len(), 1);

        // Exact retransmission of spooled entry returns DuplicateSpooled so caller avoids duplicate UI emit
        let replay = verifier.verify_and_enqueue_bytes(pkt.as_bytes(), &ctx, &backend);
        assert!(matches!(replay, VerifiedEvent::DuplicateSpooled(ref m) if m.message_id == "alice-1:1"));

        // Exact retransmission after workspace commit returns DuplicateCommitted even past live window
        backend.mark_committed_for_test("room-1", "alice-1", "alice-1:1", &match res {
            VerifiedEvent::Message(ref m) => m.commitment_hex.clone(),
            _ => unreachable!(),
        });
        let late_ctx = IngressContext {
            now_ms: now_ms + 30 * 60_000,
            ..ctx.clone()
        };
        let committed_replay = verifier.verify_and_enqueue_bytes(pkt.as_bytes(), &late_ctx, &backend);
        assert!(matches!(committed_replay, VerifiedEvent::DuplicateCommitted(ref m) if m.message_id == "alice-1:1"));

        // Different valid signed content reusing the same sequence/id is rejected as ConflictingDuplicate
        let equivocation_pkt = make_signed_test_packet(&sk, "alice-1", "room-1", 1, 1, now_ms, &room_key, "equivocating body");
        let conflict_res = verifier.verify_and_enqueue_bytes(equivocation_pkt.as_bytes(), &ctx, &backend);
        assert!(matches!(
            conflict_res,
            VerifiedEvent::Rejected {
                reason: VerifierRejectReason::ConflictingDuplicate,
                ..
            }
        ));

        // Expired timestamp (>5 min) must be rejected when not sync replay
        let stale_pkt = make_signed_test_packet(
            &sk,
            "alice-1",
            "room-1",
            1,
            2,
            now_ms - 10 * 60_000,
            &room_key,
            "old",
        );
        let stale_res = verifier.verify_and_enqueue_bytes(stale_pkt.as_bytes(), &ctx, &backend);
        assert!(matches!(
            stale_res,
            VerifiedEvent::Rejected {
                reason: VerifierRejectReason::ExpiredTimestamp,
                ..
            }
        ));

        // Tampered ciphertext rejected
        let tampered_pkt = pkt.replacen("07070707", "ffffffff", 1);
        let tampered_res = verifier.verify_and_enqueue_bytes(tampered_pkt.as_bytes(), &ctx, &backend);
        assert!(matches!(
            tampered_res,
            VerifiedEvent::Rejected {
                reason: VerifierRejectReason::InvalidSignature,
                ..
            }
        ));
    }

    #[test]
    fn enforces_queue_backpressure_and_unknown_sender_holding_then_reverify() {
        let sk = SigningKey::random(&mut OsRng);
        let jwk = jwk_from_signing_key(&sk);
        let room_key = [9u8; 32];
        let mut keys = HashMap::new();
        keys.insert(1u64, B64_STD.encode(room_key));

        let mut verifier = IncomingVerifier::new(QueueLimits {
            max_items: 2,
            max_bytes: 64 * 1024,
            max_per_peer: 2,
        });
        verifier.sync_rooms(vec![VerifierRoomSnapshot {
            room_id: "room-u".to_string(),
            current_epoch: 1,
            keys: keys.clone(),
            members: HashMap::new(),
        }]);
        let backend = MemoryReplayBackend::default();
        let now_ms = 1_700_000_000_000;
        let ctx = IngressContext {
            source_addr: "10.0.0.2:41739".to_string(),
            lane: TrafficLane::Control,
            path_kind: TransportPathKind::DirectIpv4,
            sender_endpoint_id: None,
            now_ms,
            is_sync_replay: false,
        };

        // Unknown sender held cleanly instead of delivering
        let p1 = make_signed_test_packet(&sk, "charlie", "room-u", 1, 1, now_ms, &room_key, "from c1");
        let hold_res = verifier.verify_and_enqueue_bytes(p1.as_bytes(), &ctx, &backend);
        assert!(matches!(hold_res, VerifiedEvent::UnknownSenderNeedsLogSync { .. }));
        assert_eq!(verifier.held_unknown_len(), 1);
        assert_eq!(verifier.queue.len(), 0);

        // Once member log sync admits charlie, re-verify releases held message into verified queue
        let mut members = HashMap::new();
        members.insert(
            "charlie".to_string(),
            VerifierMemberSnapshot {
                id: "charlie".to_string(),
                display_name: "Charlie".to_string(),
                status: "active".to_string(),
                joined_epoch: 1,
                removed_epoch: None,
                public_key_jwk: Some(jwk),
                highest_seq: Some(0),
            },
        );
        verifier.sync_rooms(vec![VerifierRoomSnapshot {
            room_id: "room-u".to_string(),
            current_epoch: 1,
            keys,
            members,
        }]);
        let drained = verifier.drain_reverified_unknown(Some("room-u"), now_ms, &backend);
        assert_eq!(drained.len(), 1);
        assert!(matches!(drained[0], VerifiedEvent::Message(ref m) if m.plaintext_body == "from c1"));
        assert_eq!(verifier.held_unknown_len(), 0);
        assert_eq!(verifier.queue.len(), 1);

        // Second message fills cap=2; third hits backpressure without silently evicting prior verified messages
        let p2 = make_signed_test_packet(&sk, "charlie", "room-u", 1, 2, now_ms, &room_key, "from c2");
        let p3 = make_signed_test_packet(&sk, "charlie", "room-u", 1, 3, now_ms, &room_key, "from c3");
        assert!(matches!(verifier.verify_and_enqueue_bytes(p2.as_bytes(), &ctx, &backend), VerifiedEvent::Message(_)));
        assert!(matches!(
            verifier.verify_and_enqueue_bytes(p3.as_bytes(), &ctx, &backend),
            VerifiedEvent::Rejected {
                reason: VerifierRejectReason::QueueBackpressure,
                ..
            }
        ));
        let popped = verifier.queue.pop_batch(10);
        assert_eq!(popped.len(), 2);
    }

    #[test]
    fn requeue_front_preserves_event_order_after_emit_failure() {
        let mut queue = BoundedVerifiedQueue::new(QueueLimits::android());
        let evt1 = VerifiedEvent::Rejected {
            reason: VerifierRejectReason::DuplicateMessage,
            room_id: Some("r1".to_string()),
            sender_id: Some("p1".to_string()),
        };
        let evt2 = VerifiedEvent::Rejected {
            reason: VerifierRejectReason::ExpiredTimestamp,
            room_id: Some("r1".to_string()),
            sender_id: Some("p1".to_string()),
        };
        queue.push("p1", evt1, 100).unwrap();
        queue.push("p1", evt2, 120).unwrap();
        let (peer, bytes, popped1) = queue.pop_one().expect("first pop");
        assert_eq!(queue.len(), 1);
        // Simulate downstream UI emit failure -> must push back without loss or reordering
        queue.requeue_front(&peer, bytes, popped1).expect("requeue within bounds succeeds");
        assert_eq!(queue.len(), 2);
        assert_eq!(queue.total_bytes(), 220);
        let (_, _, redrained1) = queue.pop_one().expect("redrained1");
        let (_, _, redrained2) = queue.pop_one().expect("redrained2");
        assert!(matches!(
            redrained1,
            VerifiedEvent::Rejected {
                reason: VerifierRejectReason::DuplicateMessage,
                ..
            }
        ));
        assert!(matches!(
            redrained2,
            VerifiedEvent::Rejected {
                reason: VerifierRejectReason::ExpiredTimestamp,
                ..
            }
        ));
    }

    #[test]
    fn requeue_front_enforces_queue_limits_under_concurrent_fill() {
        let mut queue = BoundedVerifiedQueue::new(QueueLimits {
            max_items: 2,
            max_bytes: 1024,
            max_per_peer: 2,
        });
        let evt = VerifiedEvent::Rejected {
            reason: VerifierRejectReason::DuplicateMessage,
            room_id: Some("r1".to_string()),
            sender_id: Some("p1".to_string()),
        };
        queue.push("p1", evt.clone(), 100).unwrap();
        queue.push("p1", evt.clone(), 100).unwrap();
        let (peer, bytes, popped) = queue.pop_one().unwrap();
        // Another peer fills the freed slot concurrently
        queue.push("p2", evt.clone(), 100).unwrap();
        assert_eq!(
            queue.requeue_front(&peer, bytes, popped),
            Err(VerifierRejectReason::QueueBackpressure)
        );
        assert_eq!(queue.len(), 2);
    }

    #[test]
    fn persistence_failure_does_not_poison_replay_state() {
        struct FailingBackend;
        impl ReplayAndSpoolBackend for FailingBackend {
            fn has_seen(&self, _room_id: &str, _sender_id: &str, _message_id: &str) -> Result<bool, String> {
                Ok(false)
            }
            fn record_seen_and_spool(&self, _msg: &VerifiedMessage, _now_ms: u64) -> Result<(), String> {
                Err("simulated sqlite write failure".to_string())
            }
        }

        let mut verifier = IncomingVerifier::new(QueueLimits::android());
        let signing = SigningKey::random(&mut OsRng);
        let jwk = jwk_from_signing_key(&signing);
        let author_id = "author-a".to_string();
        let room_id = "room-1".to_string();
        let room_key = [9u8; 32];
        let now_ms = 1_735_000_005_000u64;

        let mut keys = HashMap::new();
        keys.insert(1, B64_STD.encode(room_key));
        let mut members = HashMap::new();
        members.insert(
            author_id.clone(),
            VerifierMemberSnapshot {
                id: author_id.clone(),
                display_name: "Alice".to_string(),
                status: "active".to_string(),
                joined_epoch: 1,
                removed_epoch: None,
                public_key_jwk: Some(jwk),
                highest_seq: Some(0),
            },
        );
        verifier.sync_rooms(vec![VerifierRoomSnapshot {
            room_id: room_id.clone(),
            current_epoch: 1,
            keys,
            members,
        }]);

        let pkt = make_signed_test_packet(
            &signing,
            &author_id,
            &room_id,
            1,
            1,
            1_735_000_000_000,
            &room_key,
            "should retry cleanly",
        );
        let ctx = IngressContext {
            source_addr: "192.168.1.50:41739".to_string(),
            lane: TrafficLane::Control,
            path_kind: TransportPathKind::LanDirect,
            sender_endpoint_id: None,
            now_ms,
            is_sync_replay: false,
        };

        let failed = verifier.verify_and_enqueue_bytes(pkt.as_bytes(), &ctx, &FailingBackend);
        assert!(matches!(
            failed,
            VerifiedEvent::Rejected {
                reason: VerifierRejectReason::PersistenceFailed,
                ..
            }
        ));
        assert!(verifier.queue.is_empty());

        let healthy = MemoryReplayBackend::default();
        let retried = verifier.verify_and_enqueue_bytes(pkt.as_bytes(), &ctx, &healthy);
        assert!(matches!(retried, VerifiedEvent::Message(_)));
        assert_eq!(healthy.spooled_len(), 1);
    }

    #[test]
    fn verifies_shared_cross_language_webcrypto_vector() {
        let mut verifier = IncomingVerifier::new(QueueLimits::android());
        let backend = MemoryReplayBackend::default();
        let author_id = "74346f37b2ce83b54bb49ff756230831";
        let room_id = "room-vector-v1";
        let now_ms = 1_735_000_005_000u64;

        let mut keys = HashMap::new();
        keys.insert(1, "KioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKio=".to_string());
        let mut members = HashMap::new();
        members.insert(
            author_id.to_string(),
            VerifierMemberSnapshot {
                id: author_id.to_string(),
                display_name: "VectorAlice".to_string(),
                status: "active".to_string(),
                joined_epoch: 1,
                removed_epoch: None,
                public_key_jwk: Some(VerifierPublicJwk {
                    kty: "EC".to_string(),
                    crv: "P-256".to_string(),
                    x: "jlM7b6C_e0YluzBmfAH7YH75-LioD-9bMAYocDGHsqM".to_string(),
                    y: "c-sdveAzGDZtBp-DpvWQAFPHNjPLBBshxV4ahsH0ALQ".to_string(),
                }),
                highest_seq: Some(0),
            },
        );
        verifier.sync_rooms(vec![VerifierRoomSnapshot {
            room_id: room_id.to_string(),
            current_epoch: 1,
            keys,
            members,
        }]);

        let packet_json = serde_json::json!({
            "type": "data",
            "senderId": author_id,
            "roomId": room_id,
            "message": {
                "id": format!("{author_id}:1"),
                "roomId": room_id,
                "epoch": 1,
                "authorId": author_id,
                "authorName": "VectorAlice",
                "sequence": 1,
                "hlc": { "physicalMs": 1_735_000_000_000u64, "logical": 0 },
                "kind": { "type": "text" },
                "replyTo": {
                    "messageId": format!("{author_id}:0"),
                    "preview": "Parent msg",
                    "authorName": "VectorAlice",
                    "timestampMs": 1_734_999_999_000u64
                },
                "ciphertextHex": "0707070707070707070707077c8d90d626b9555d983e16cff891976b17b45845be164074ef69afa5690a2f55bde1d46d1bbefa90821b337731d074b31d238d265318e04513",
                "signatureHex": "afa5012ddc29891103921a538db717392b058f97b749bdef3429b31309f78bb553a9927db9da1942a68413a97a7729f8339d53114faf22a08ad76699d1c3bd23"
            }
        })
        .to_string();

        let evt = verifier.verify_and_enqueue_bytes(
            packet_json.as_bytes(),
            &IngressContext {
                source_addr: "192.168.1.42:41739".to_string(),
                lane: TrafficLane::Control,
                path_kind: TransportPathKind::LanDirect,
                sender_endpoint_id: None,
                now_ms,
                is_sync_replay: false,
            },
            &backend,
        );
        match evt {
            VerifiedEvent::Message(msg) => {
                assert_eq!(msg.plaintext_body, "Cross-platform P-256 + AES-256-GCM vector");
                assert!(msg.reply_to_json.is_some());
            }
            other => panic!("expected verified shared vector message, got {other:?}"),
        }
    }

    #[test]
    fn required_notices_never_evicted_by_diagnostic_flood_or_overflow() {
        let mut verifier = IncomingVerifier::new(QueueLimits::android());
        let req1 = VerifiedEvent::UnknownSenderNeedsLogSync {
            room_id: "r1".to_string(),
            sender_id: "alice".to_string(),
        };
        assert!(verifier.push_notice(req1.clone()).is_ok());
        // Duplicate required notice is idempotent (no duplicate entry queued).
        assert!(verifier.push_notice(req1.clone()).is_ok());
        assert_eq!(verifier.required_notice_len(), 1);

        // Flooding diagnostic notices must never evict required sync notices.
        for i in 0..(MAX_DIAGNOSTIC_NOTICE_EVENTS + 16) {
            assert!(verifier
                .push_notice(VerifiedEvent::Rejected {
                    reason: VerifierRejectReason::RateLimited,
                    room_id: Some("r1".to_string()),
                    sender_id: Some(format!("spammer-{i}")),
                })
                .is_ok());
        }
        assert_eq!(verifier.required_notice_len(), 1);
        assert_eq!(verifier.diagnostic_notice_len(), MAX_DIAGNOSTIC_NOTICE_EVENTS);
        assert_eq!(verifier.dropped_diagnostic_notices(), 16);

        // Required notices drain strictly before diagnostics.
        assert!(matches!(
            verifier.pop_notice(),
            Some(VerifiedEvent::UnknownSenderNeedsLogSync { ref room_id, ref sender_id })
            if room_id == "r1" && sender_id == "alice"
        ));

        // Filling required sync queue refuses to silently evict oldest required notice and returns Err(evt).
        for i in 0..MAX_REQUIRED_SYNC_NOTICES {
            assert!(verifier
                .push_notice(VerifiedEvent::UnknownSenderNeedsLogSync {
                    room_id: "r1".to_string(),
                    sender_id: format!("peer-{i}"),
                })
                .is_ok());
        }
        let overflow_evt = VerifiedEvent::UnknownSenderNeedsLogSync {
            room_id: "r1".to_string(),
            sender_id: "peer-overflow".to_string(),
        };
        assert!(verifier.push_notice(overflow_evt.clone()).is_err());
        assert!(verifier.requeue_notice_front(overflow_evt).is_err());
        assert_eq!(verifier.required_notice_len(), MAX_REQUIRED_SYNC_NOTICES);
        // Oldest required notice peer-0 is still intact!
        assert!(matches!(
            verifier.pop_notice(),
            Some(VerifiedEvent::UnknownSenderNeedsLogSync { ref sender_id, .. }) if sender_id == "peer-0"
        ));
    }

    #[test]
    fn serializes_unknown_sender_and_rejected_with_camel_case_fields() {
        let unknown_json = serde_json::to_value(VerifiedEvent::UnknownSenderNeedsLogSync {
            room_id: "room-xyz".to_string(),
            sender_id: "sender-abc".to_string(),
        })
        .unwrap();
        assert_eq!(unknown_json.get("kind").and_then(|v| v.as_str()), Some("unknown_sender_needs_log_sync"));
        assert_eq!(unknown_json.get("roomId").and_then(|v| v.as_str()), Some("room-xyz"));
        assert_eq!(unknown_json.get("senderId").and_then(|v| v.as_str()), Some("sender-abc"));
        assert!(unknown_json.get("room_id").is_none());

        let rejected_json = serde_json::to_value(VerifiedEvent::Rejected {
            reason: VerifierRejectReason::ConflictingDuplicate,
            room_id: Some("room-xyz".to_string()),
            sender_id: Some("sender-abc".to_string()),
        })
        .unwrap();
        assert_eq!(rejected_json.get("kind").and_then(|v| v.as_str()), Some("rejected"));
        assert_eq!(rejected_json.get("reason").and_then(|v| v.as_str()), Some("conflicting_duplicate"));
        assert_eq!(rejected_json.get("roomId").and_then(|v| v.as_str()), Some("room-xyz"));
        assert_eq!(rejected_json.get("senderId").and_then(|v| v.as_str()), Some("sender-abc"));
    }
}
