#[cfg(target_os = "android")]
mod android_bridge;
mod android_request_registry;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use devchat_core::safety::{
    inspect_executable_magic_bytes, is_blocked_executable_filename, quarantine_resolve_safe_path,
    sanitize_windows_filename,
};
use devchat_core::transport::{
    AdaptiveNetworkBudget, PeerTransportSnapshot, ResourceProfile, TrafficLane, TransportPathKind,
};
use devchat_core::types::NetworkInterfaceCandidate;
use devchat_crypto::dpapi::is_dpapi_active;
use devchat_crypto::vault::platform_default_vault;
use devchat_net::{
    build_endpoint_addr, collect_valid_direct_addrs, enumerate_lan_interfaces,
    selected_lan_interface, validate_bulk_tcp_frame_with_type, validate_inbound_udp_frame,
    verifier::{
        IncomingVerifier, IngressContext, QueueLimits, ReplayAndSpoolBackend, ReplayCheckOutcome,
        VerifiedEvent, VerifiedMessage, VerifierRoomSnapshot,
    },
    BulkTcpHandle, ConnectionRegistry, LanMeshHandle, PeerRelayService, RelayConfig,
    RelayConfigMode, RendezvousClient, SignedPeerAnnouncement, MAX_BULK_TCP_PACKET_BYTES,
    MAX_UDP_PACKET_BYTES,
};
use devchat_quinn::QuinnTransport;
use devchat_store::{
    CommitMessageCandidate, CommitWorkspaceResult, DuplicateCheckState, FtsSearchHit, LocalStore,
    PendingAckIntent, SpooledLoadPage, SpooledVerifiedRecord, MAX_FTS_SEARCH_LIMIT,
};
use rand::RngCore;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::future::Future;
use std::pin::Pin;
use tauri::{Emitter, Manager, State};
#[cfg(not(target_os = "android"))]
use tokio::net::TcpStream;
use tokio::sync::RwLock;
use zeroize::Zeroize;

const MAX_WORKSPACE_JSON_BYTES: usize = 16 * 1024 * 1024;
const MAX_IDENTIFIER_BYTES: usize = 128;
const MAX_AUTHOR_NAME_BYTES: usize = 128;
const MAX_FTS_BODY_BYTES: usize = 64 * 1024;
const MAX_SEARCH_QUERY_BYTES: usize = 256;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct CliStagedFilePayload {
    request_id: String,
    room: String,
    sanitized_name: String,
    size: u64,
    bytes_base64: String,
}

struct ZeroizedP2pSecret([u8; 32]);

impl Drop for ZeroizedP2pSecret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum AccountResetStatus {
    Idle,
    FailedRecoverable {
        stage: String,
        detail: String,
        rollback_attempted: bool,
        rollback_restored: bool,
    },
}

struct AppState {
    store: Arc<Mutex<Result<LocalStore, String>>>,
    db_path: Mutex<Result<PathBuf, String>>,
    vault_error: Mutex<Option<String>>,
    lan_mesh: Arc<RwLock<Option<LanMeshHandle>>>,
    lan_mesh_error: Arc<RwLock<Option<String>>>,
    bulk_tcp: Arc<RwLock<Option<BulkTcpHandle>>>,
    p2p_mesh: Arc<RwLock<Option<QuinnTransport>>>,
    p2p_mesh_error: Arc<RwLock<Option<String>>>,
    p2p_secret_key: Mutex<Option<ZeroizedP2pSecret>>,
    p2p_relay_config: Arc<RwLock<RelayConfig>>,
    peer_relay: Arc<PeerRelayService>,
    connection_registry: Arc<ConnectionRegistry>,
    verifier: Arc<Mutex<IncomingVerifier>>,
    reset_status: Arc<Mutex<AccountResetStatus>>,
}

struct StoreBackedReplaySpool<'a>(&'a Arc<Mutex<Result<LocalStore, String>>>);

impl<'a> ReplayAndSpoolBackend for StoreBackedReplaySpool<'a> {
    fn has_seen(&self, room_id: &str, sender_id: &str, message_id: &str) -> Result<bool, String> {
        let guard = self.0.lock().map_err(|_| "Local store lock error.".to_string())?;
        let store = guard.as_ref().map_err(|e| e.clone())?;
        store
            .has_seen_message(room_id, sender_id, message_id)
            .map_err(|e| e.to_string())
    }

    fn check_message_state(
        &self,
        room_id: &str,
        sender_id: &str,
        message_id: &str,
        commitment_hex: &str,
    ) -> Result<ReplayCheckOutcome, String> {
        let guard = self.0.lock().map_err(|_| "Local store lock error.".to_string())?;
        let store = guard.as_ref().map_err(|e| e.clone())?;
        match store
            .check_seen_or_committed_state(room_id, sender_id, message_id, commitment_hex)
            .map_err(|e| e.to_string())?
        {
            DuplicateCheckState::NotSeen => Ok(ReplayCheckOutcome::NotSeen),
            DuplicateCheckState::ExactCommitted => Ok(ReplayCheckOutcome::ExactCommitted),
            DuplicateCheckState::ExactSpooled => Ok(ReplayCheckOutcome::ExactSpooled),
            DuplicateCheckState::LegacySeen => Ok(ReplayCheckOutcome::LegacySeen),
            DuplicateCheckState::Conflicting => Ok(ReplayCheckOutcome::Conflicting),
        }
    }

    fn record_seen_and_spool(&self, msg: &VerifiedMessage, now_ms: u64) -> Result<(), String> {
        let guard = self.0.lock().map_err(|_| "Local store lock error.".to_string())?;
        let store = guard.as_ref().map_err(|e| e.clone())?;
        let json = serde_json::to_string(msg).map_err(|e| e.to_string())?;
        store
            .record_seen_and_spool_verified_message_with_commitment(
                &msg.spool_id,
                &msg.room_id,
                &msg.message_id,
                &msg.author_id,
                &msg.commitment_hex,
                &json,
                now_ms as i64,
            )
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
}

fn persist_required_notice_to_store(
    store: &Arc<Mutex<Result<LocalStore, String>>>,
    evt: &VerifiedEvent,
) -> Result<(), String> {
    if let VerifiedEvent::UnknownSenderNeedsLogSync { room_id, sender_id } = evt {
        let guard = store
            .lock()
            .map_err(|_| "Local store lock error.".to_string())?;
        let db = guard.as_ref().map_err(|e| e.clone())?;
        db.record_pending_sync_notice(room_id, sender_id, unix_now_ms())
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn flush_verifier_events_with_ops<FRecord, FLoad, FAck, FEmit>(
    verifier: &Arc<Mutex<IncomingVerifier>>,
    mut record_fn: FRecord,
    mut load_fn: FLoad,
    mut ack_fn: FAck,
    mut emit_fn: FEmit,
) -> bool
where
    FRecord: FnMut(&VerifiedEvent) -> Result<(), String>,
    FLoad: FnMut(usize) -> Result<Vec<(String, String)>, String>,
    FAck: FnMut(&str, &str) -> Result<bool, String>,
    FEmit: FnMut(&VerifiedEvent) -> Result<(), String>,
{
    const MAX_FLUSH_PER_PASS: usize = 256;
    let mut needs_retry = false;
    let mut delivered_sync: std::collections::HashSet<(String, String)> =
        std::collections::HashSet::new();

    for _ in 0..MAX_FLUSH_PER_PASS {
        let notice = {
            let Ok(mut guard) = verifier.lock() else {
                return true;
            };
            guard.pop_notice()
        };
        let Some(evt) = notice else {
            break;
        };

        if let VerifiedEvent::UnknownSenderNeedsLogSync {
            ref room_id,
            ref sender_id,
        } = evt
        {
            if !delivered_sync.insert((room_id.clone(), sender_id.clone())) {
                if let Err(err) = ack_fn(room_id, sender_id) {
                    eprintln!("[devchat] failed to acknowledge duplicate pending sync notice: {err}");
                    needs_retry = true;
                }
                continue;
            }
        }

        if emit_fn(&evt).is_err() {
            if let VerifiedEvent::UnknownSenderNeedsLogSync {
                ref room_id,
                ref sender_id,
            } = evt
            {
                delivered_sync.remove(&(room_id.clone(), sender_id.clone()));
            }
            let overflow = {
                let Ok(mut guard) = verifier.lock() else {
                    if let Err(err) = record_fn(&evt) {
                        eprintln!("[devchat] failed to persist un-emitted required notice: {err}");
                    }
                    return true;
                };
                guard.requeue_notice_front(evt).err()
            };
            if let Some(overflow_evt) = overflow {
                if let Err(err) = record_fn(&overflow_evt) {
                    eprintln!("[devchat] failed to persist overflowing required notice: {err}");
                }
            }
            return true;
        }

        if let VerifiedEvent::UnknownSenderNeedsLogSync {
            ref room_id,
            ref sender_id,
        } = evt
        {
            if let Err(err) = ack_fn(room_id, sender_id) {
                eprintln!("[devchat] failed to acknowledge delivered pending sync notice: {err}");
                needs_retry = true;
            }
        }
    }

    match load_fn(64) {
        Ok(durable_notices) => {
            for (room_id, sender_id) in durable_notices {
                if !delivered_sync.insert((room_id.clone(), sender_id.clone())) {
                    if let Err(err) = ack_fn(&room_id, &sender_id) {
                        eprintln!("[devchat] failed to acknowledge duplicate durable sync notice: {err}");
                        needs_retry = true;
                    }
                    continue;
                }
                let evt = VerifiedEvent::UnknownSenderNeedsLogSync {
                    room_id: room_id.clone(),
                    sender_id: sender_id.clone(),
                };
                if emit_fn(&evt).is_err() {
                    return true;
                }
                if let Err(err) = ack_fn(&room_id, &sender_id) {
                    eprintln!("[devchat] failed to acknowledge durable sync notice after delivery: {err}");
                    needs_retry = true;
                }
            }
        }
        Err(err) => {
            eprintln!("[devchat] failed to load durable pending sync notices: {err}");
            needs_retry = true;
        }
    }

    for _ in 0..MAX_FLUSH_PER_PASS {
        let next = {
            let Ok(mut guard) = verifier.lock() else {
                return true;
            };
            guard.queue.pop_one()
        };
        let Some((peer_id, byte_len, evt)) = next else {
            break;
        };
        if emit_fn(&evt).is_err() {
            if let Ok(mut guard) = verifier.lock() {
                let _ = guard.queue.requeue_front(&peer_id, byte_len, evt);
            }
            return true;
        }
    }
    needs_retry
}

fn flush_verifier_events_with_emitter<F>(
    verifier: &Arc<Mutex<IncomingVerifier>>,
    store: &Arc<Mutex<Result<LocalStore, String>>>,
    emit_fn: F,
) -> bool
where
    F: FnMut(&VerifiedEvent) -> Result<(), String>,
{
    flush_verifier_events_with_ops(
        verifier,
        |evt| persist_required_notice_to_store(store, evt),
        |limit| {
            let guard = store
                .lock()
                .map_err(|_| "Local store lock error.".to_string())?;
            let db = guard.as_ref().map_err(|e| e.clone())?;
            db.load_pending_sync_notices(limit)
                .map_err(|e| e.to_string())
        },
        |room_id, sender_id| {
            let guard = store
                .lock()
                .map_err(|_| "Local store lock error.".to_string())?;
            let db = guard.as_ref().map_err(|e| e.clone())?;
            db.ack_pending_sync_notice(room_id, sender_id)
                .map_err(|e| e.to_string())
        },
        emit_fn,
    )
}

fn schedule_verifier_flush_retry(
    app_handle: tauri::AppHandle,
    verifier: Arc<Mutex<IncomingVerifier>>,
    store: Arc<Mutex<Result<LocalStore, String>>>,
) {
    let should_spawn = verifier
        .lock()
        .map(|guard| guard.try_schedule_emit_retry())
        .unwrap_or(false);
    if !should_spawn {
        return;
    }
    tauri::async_runtime::spawn(async move {
        for delay_ms in [250u64, 500, 1000, 2000, 4000] {
            tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
            let needs_retry = flush_verifier_events_with_emitter(&verifier, &store, |evt| {
                app_handle
                    .emit("devchat://verified-event", evt)
                    .map_err(|e| e.to_string())
            });
            if !needs_retry {
                break;
            }
        }
        if let Ok(guard) = verifier.lock() {
            guard.clear_emit_retry();
        }
    });
}

fn flush_verifier_events_to_app(
    app_handle: &tauri::AppHandle,
    verifier: &Arc<Mutex<IncomingVerifier>>,
    store: &Arc<Mutex<Result<LocalStore, String>>>,
) {
    let needs_retry = flush_verifier_events_with_emitter(verifier, store, |evt| {
        app_handle
            .emit("devchat://verified-event", evt)
            .map_err(|e| e.to_string())
    });
    if needs_retry {
        schedule_verifier_flush_retry(
            app_handle.clone(),
            Arc::clone(verifier),
            Arc::clone(store),
        );
    }
}

fn route_verifier_immediate_event(
    guard: &mut IncomingVerifier,
    immediate: VerifiedEvent,
    packet_len: usize,
) -> (Option<VerifiedEvent>, Option<VerifiedEvent>) {
    match &immediate {
        VerifiedEvent::UnknownSenderNeedsLogSync { .. } | VerifiedEvent::Rejected { .. } => {
            let persist = if matches!(immediate, VerifiedEvent::UnknownSenderNeedsLogSync { .. }) {
                Some(immediate.clone())
            } else {
                None
            };
            (persist, guard.push_notice(immediate).err())
        }
        VerifiedEvent::DuplicateCommitted(msg) | VerifiedEvent::DuplicateSpooled(msg) => {
            let author_id = msg.author_id.clone();
            if let Err(reason) = guard.queue.push(&author_id, immediate, packet_len.max(64)) {
                eprintln!("[devchat] dropped duplicate event due to bounded queue backpressure: {reason:?}");
            }
            (None, None)
        }
        _ => (None, None),
    }
}

fn process_inbound_with_verifier(
    app_handle: &tauri::AppHandle,
    verifier: &Arc<Mutex<IncomingVerifier>>,
    store: &Arc<Mutex<Result<LocalStore, String>>>,
    packet_json: &str,
    ctx: IngressContext,
) {
    let backend = StoreBackedReplaySpool(store);
    let (persist_candidate, overflow_evt) = if let Ok(mut guard) = verifier.lock() {
        let immediate = guard.verify_and_enqueue_bytes(packet_json.as_bytes(), &ctx, &backend);
        route_verifier_immediate_event(&mut guard, immediate, packet_json.len())
    } else {
        (None, None)
    };
    if let Some(evt) = persist_candidate.or(overflow_evt) {
        if let Err(err) = persist_required_notice_to_store(store, &evt) {
            eprintln!("[devchat] failed to persist inbound required notice: {err}");
        }
    }
    flush_verifier_events_to_app(app_handle, verifier, store);
}

#[cfg(test)]
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(any(not(target_os = "android"), test))]
fn validate_localhost_share_config(
    port: u16,
    duration_minutes: u32,
    bind_all_interfaces: bool,
    approved: bool,
) -> Result<(), String> {
    if !approved {
        return Err("Explicit host approval is required before sharing localhost.".to_string());
    }
    if bind_all_interfaces {
        return Err("Binding all interfaces (0.0.0.0) is forbidden; only loopback/scoped LAN sharing is allowed.".to_string());
    }
    if port < 1024 {
        return Err("Privileged ports (< 1024) cannot be shared.".to_string());
    }
    if duration_minutes == 0 || duration_minutes > 120 {
        return Err("Share duration must be between 1 and 120 minutes.".to_string());
    }
    Ok(())
}

fn with_store<T>(
    state: &State<'_, AppState>,
    op: impl FnOnce(&LocalStore) -> Result<T, devchat_store::StoreError>,
) -> Result<T, String> {
    let guard = state
        .store
        .lock()
        .map_err(|_| "Local store lock error.".to_string())?;
    let store = guard.as_ref().map_err(|err| err.clone())?;
    op(store).map_err(|e| e.to_string())
}

fn redacted_db_filename(db_path: &Path) -> String {
    let raw = db_path.to_string_lossy();
    let trimmed = raw.trim().trim_end_matches(|c| c == '/' || c == '\\');
    if trimmed.is_empty() {
        return "devchat.db".to_string();
    }
    let candidate = trimmed
        .rsplit(|c| c == '/' || c == '\\')
        .next()
        .unwrap_or("");
    if candidate.is_empty()
        || (candidate.len() == 2
            && candidate.as_bytes()[0].is_ascii_alphabetic()
            && candidate.as_bytes()[1] == b':')
    {
        return "devchat.db".to_string();
    }
    candidate.to_string()
}

fn validate_identifier(raw: &str, label: &str) -> Result<(), String> {
    if raw.is_empty() || raw.len() > MAX_IDENTIFIER_BYTES {
        return Err(format!("{label} length is out of bounds."));
    }
    if raw.chars().any(|c| c.is_control()) {
        return Err(format!("{label} contains forbidden control characters."));
    }
    Ok(())
}

fn validate_author_name(raw: &str) -> Result<(), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || raw.len() > MAX_AUTHOR_NAME_BYTES {
        return Err("Author display name length is out of bounds.".to_string());
    }
    if raw.chars().any(|c| c.is_control()) {
        return Err("Author display name contains forbidden control characters.".to_string());
    }
    Ok(())
}

fn validate_fts_body(raw: &str) -> Result<(), String> {
    if raw.len() > MAX_FTS_BODY_BYTES {
        return Err("Message body exceeds the FTS index size limit.".to_string());
    }
    if raw.contains('\0') {
        return Err("Message body contains forbidden NUL byte.".to_string());
    }
    Ok(())
}

fn validate_search_query(raw: &str) -> Result<(), String> {
    if raw.len() > MAX_SEARCH_QUERY_BYTES {
        return Err("Search query exceeds maximum length.".to_string());
    }
    if raw.chars().any(|c| c.is_control() && c != ' ') {
        return Err("Search query contains forbidden control characters.".to_string());
    }
    Ok(())
}

fn validate_workspace_payload(workspace_json: &str) -> Result<(), String> {
    if workspace_json.is_empty() || workspace_json.len() > MAX_WORKSPACE_JSON_BYTES {
        return Err("Workspace payload size is out of bounds.".to_string());
    }
    let trimmed = workspace_json.trim();
    if !(trimmed.starts_with('{') && trimmed.ends_with('}')) {
        return Err("Workspace payload must be a JSON object.".to_string());
    }
    let parsed: serde_json::Value = serde_json::from_str(trimmed)
        .map_err(|_| "Workspace payload is not valid JSON.".to_string())?;
    let Some(obj) = parsed.as_object() else {
        return Err("Workspace payload must deserialize to a JSON object.".to_string());
    };
    if let Some(identity_val) = obj.get("identity") {
        let Some(identity_obj) = identity_val.as_object() else {
            return Err("Workspace identity must be a JSON object.".to_string());
        };
        let author_id = identity_obj
            .get("authorId")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .unwrap_or("");
        let display_name = identity_obj
            .get("displayName")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .unwrap_or("");
        if author_id.is_empty() || author_id.len() > MAX_IDENTIFIER_BYTES {
            return Err("Workspace identity authorId is missing or out of bounds.".to_string());
        }
        if display_name.is_empty() || display_name.len() > MAX_AUTHOR_NAME_BYTES {
            return Err("Workspace identity displayName is missing or out of bounds.".to_string());
        }
        let pub_jwk = identity_obj
            .get("publicKeyJwk")
            .and_then(|v| v.as_object())
            .ok_or_else(|| "Workspace identity publicKeyJwk is missing.".to_string())?;
        let priv_jwk = identity_obj
            .get("privateKeyJwk")
            .and_then(|v| v.as_object())
            .ok_or_else(|| "Workspace identity privateKeyJwk is missing.".to_string())?;
        let pub_x = pub_jwk.get("x").and_then(|v| v.as_str()).unwrap_or("");
        let pub_y = pub_jwk.get("y").and_then(|v| v.as_str()).unwrap_or("");
        let priv_x = priv_jwk.get("x").and_then(|v| v.as_str()).unwrap_or("");
        let priv_y = priv_jwk.get("y").and_then(|v| v.as_str()).unwrap_or("");
        let priv_d = priv_jwk.get("d").and_then(|v| v.as_str()).unwrap_or("");
        if pub_x.is_empty() || pub_y.is_empty() || priv_d.is_empty() || pub_x != priv_x || pub_y != priv_y {
            return Err("Workspace identity keypair is malformed or mismatched.".to_string());
        }
    }
    Ok(())
}

fn validate_outbound_lan_json(packet_json: &str) -> Result<String, String> {
    let bytes = packet_json.as_bytes();
    if bytes.len() > MAX_UDP_PACKET_BYTES {
        return Err(format!(
            "packet exceeds maximum UDP datagram limit ({} bytes)",
            bytes.len()
        ));
    }
    validate_inbound_udp_frame(bytes)
        .ok_or_else(|| "LAN packet must be a valid JSON object with a packet type.".to_string())
}

fn validate_bulk_tcp_target(target_addr: &str) -> Result<SocketAddr, String> {
    let addr: SocketAddr = target_addr
        .trim()
        .parse()
        .map_err(|_| "Invalid peer TCP endpoint address.".to_string())?;
    if addr.port() == 0 || addr.ip().is_unspecified() || addr.ip().is_multicast() {
        return Err("Refusing unspecified, multicast, or zero-port TCP target.".to_string());
    }
    Ok(addr)
}

fn validate_lan_udp_target(target_addr: &str) -> Result<SocketAddr, String> {
    let addr: SocketAddr = target_addr.trim().parse().map_err(|_| {
        "Invalid peer UDP endpoint address (expected IP:port or [IPv6]:port).".to_string()
    })?;
    if addr.port() == 0 || addr.ip().is_unspecified() || addr.ip().is_multicast() {
        return Err("Refusing unspecified, multicast, or zero-port UDP target.".to_string());
    }
    Ok(addr)
}

fn validate_outbound_bulk_tcp_json(packet_json: &str) -> Result<String, String> {
    let bytes = packet_json.as_bytes();
    if bytes.len() > MAX_BULK_TCP_PACKET_BYTES {
        return Err(format!(
            "Bulk TCP frame exceeds limit ({} bytes)",
            bytes.len()
        ));
    }
    validate_bulk_tcp_frame_with_type(bytes)
        .map(|(json, _)| json)
        .ok_or_else(|| "Bulk TCP packet must be an authenticated file transfer frame.".to_string())
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct RuntimeInfo {
    platform: String,
    rust_backend: bool,
    dpapi_enabled: bool,
    os_vault_enabled: bool,
    vault_backend: String,
    vault_error: Option<String>,
    db_path: String,
    lan_ip: Option<String>,
    udp_port: u16,
    bulk_tcp_port: Option<u16>,
    endpoint_id: Option<String>,
    direct_addrs: Vec<String>,
    relay_mode: RelayConfigMode,
    relay_urls: Vec<String>,
    lan_listening: bool,
    lan_error: Option<String>,
    p2p_error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct P2pStatusEvent {
    ready: bool,
    endpoint_id: Option<String>,
    direct_addrs: Vec<String>,
    relay_urls: Vec<String>,
    error: Option<String>,
}

fn load_or_create_p2p_secret_key(db_path: &Path) -> Result<ZeroizedP2pSecret, String> {
    let parent = db_path
        .parent()
        .ok_or_else(|| "Database path has no parent directory for P2P key.".to_string())?;
    std::fs::create_dir_all(parent)
        .map_err(|e| format!("Unable to create DevChat storage directory: {e}"))?;

    let key_path = db_path.with_file_name("devchat_p2p.key");
    let tmp_path = db_path.with_file_name("devchat_p2p.key.tmp");
    let vault = platform_default_vault();

    if key_path.exists() {
        let sealed = std::fs::read(&key_path).map_err(|e| {
            format!(
                "Unable to read existing sealed P2P transport key ({e}); existing key preserved."
            )
        })?;
        let mut raw = vault.unprotect(&sealed).map_err(|e| {
            format!("Unable to unlock sealed P2P transport key via OS Keystore/Vault ({e}); existing key preserved.")
        })?;
        if raw.len() != 32 {
            raw.zeroize();
            return Err(
                "Sealed P2P transport key has invalid length; existing key preserved without replacement."
                    .to_string(),
            );
        }
        let mut out = ZeroizedP2pSecret([0u8; 32]);
        out.0.copy_from_slice(&raw);
        raw.zeroize();
        return Ok(out);
    }

    if !vault.is_os_backed() {
        return Err(
            "OS-backed Keystore/DPAPI vault is unavailable; refusing to persist unsealed P2P transport key."
                .to_string(),
        );
    }

    let fresh = ZeroizedP2pSecret(devchat_identity::generate_identity());
    let sealed = vault.protect(&fresh.0).map_err(|e| {
        format!("Unable to protect new P2P transport key via OS Keystore/Vault: {e}")
    })?;

    use std::io::Write as _;
    let write_res = (|| -> Result<(), std::io::Error> {
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp_path)?;
        file.write_all(&sealed)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp_path, &key_path)?;
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!(
            "Unable to atomically persist sealed P2P transport key: {e}"
        ));
    }

    Ok(fresh)
}

fn validate_relay_config(cfg: &RelayConfig) -> Result<(), String> {
    if cfg.mode == RelayConfigMode::Custom && cfg.custom_relay_urls.is_empty() {
        return Err("Custom relay mode requires at least one valid TURN or HTTPS relay URL.".to_string());
    }
    if cfg.custom_relay_urls.len() > 8 {
        return Err("Too many custom relay URLs (max 8).".to_string());
    }
    for url in &cfg.custom_relay_urls {
        if !devchat_net::signaling::validate_relay_config_url(url.trim()) {
            return Err(format!("Invalid relay URL (expected turn:host:port?username=...&password=... or https://...): {url}"));
        }
    }
    Ok(())
}

fn ensure_private_db_dir(base: &Path) -> Result<PathBuf, String> {
    let devchat_dir = base.join("DevChat");
    std::fs::create_dir_all(&devchat_dir).map_err(|e| {
        format!("Unable to create application-private DevChat database directory: {e}")
    })?;
    if !devchat_dir.is_dir() {
        return Err("Application-private DevChat database path is not a directory.".to_string());
    }
    Ok(devchat_dir.join("devchat.db"))
}

#[cfg(not(target_os = "android"))]
fn resolve_db_path(_app: &tauri::AppHandle) -> Result<PathBuf, String> {
    let base = dirs::data_local_dir()
        .ok_or_else(|| "Unable to resolve local application data directory.".to_string())?;
    ensure_private_db_dir(&base)
}

#[cfg(target_os = "android")]
fn resolve_db_path(app: &tauri::AppHandle) -> Result<PathBuf, String> {
    let base = app
        .path()
        .app_local_data_dir()
        .or_else(|_| app.path().app_data_dir())
        .or_else(|_| android_bridge::app_private_files_dir())
        .map_err(|e| {
            format!("Unable to resolve Android application-private data directory: {e}")
        })?;
    ensure_private_db_dir(&base)
}

fn unix_now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[tauri::command]
async fn get_runtime_info(state: State<'_, AppState>) -> Result<RuntimeInfo, String> {
    let chosen = selected_lan_interface();
    let (lan_listening, port, lan_error) = {
        let guard = state.lan_mesh.read().await;
        if let Some(handle) = guard.as_ref() {
            (true, handle.local_addr.port(), None)
        } else {
            let err_guard = state.lan_mesh_error.read().await;
            (false, 0, err_guard.clone())
        }
    };
    let bulk_tcp_port = {
        let guard = state.bulk_tcp.read().await;
        guard.as_ref().map(|h| h.local_addr.port())
    };
    let (endpoint_id, direct_addrs, live_relay_urls) = {
        let guard = state.p2p_mesh.read().await;
        if let Some(h) = guard.as_ref() {
            (
                Some(h.endpoint_id_string()),
                h.local_direct_addrs(),
                h.local_relay_urls(),
            )
        } else {
            (None, Vec::new(), Vec::new())
        }
    };
    let relay_cfg = state.p2p_relay_config.read().await.clone();
    let relay_urls = if relay_cfg.mode == RelayConfigMode::Custom {
        relay_cfg.custom_relay_urls
    } else if !live_relay_urls.is_empty() {
        live_relay_urls
    } else {
        relay_cfg.custom_relay_urls
    };
    let vault = platform_default_vault();
    let vault_error = state.vault_error.lock().ok().and_then(|g| g.clone());
    let db_filename = state
        .db_path
        .lock()
        .ok()
        .and_then(|g| g.as_ref().ok().map(|p| redacted_db_filename(p)))
        .unwrap_or_else(|| "devchat.db".to_string());

    Ok(RuntimeInfo {
        platform: std::env::consts::OS.to_string(),
        rust_backend: true,
        dpapi_enabled: is_dpapi_active(),
        os_vault_enabled: vault.is_os_backed(),
        vault_backend: vault.backend_name().to_string(),
        vault_error,
        db_path: db_filename,
        lan_ip: chosen.and_then(|c| {
            if !c.ipv4.trim().is_empty() {
                Some(c.ipv4)
            } else {
                c.ipv6
            }
        }),
        udp_port: port,
        bulk_tcp_port,
        endpoint_id,
        direct_addrs,
        relay_mode: relay_cfg.mode,
        relay_urls,
        lan_listening,
        lan_error,
        p2p_error: state.p2p_mesh_error.read().await.clone(),
    })
}

#[tauri::command]
fn list_windows_adapters() -> Vec<NetworkInterfaceCandidate> {
    enumerate_lan_interfaces()
}

#[tauri::command]
fn load_workspace(state: State<'_, AppState>) -> Result<Option<String>, String> {
    with_store(&state, |store| store.load_workspace_json())
}

#[tauri::command]
fn save_workspace(state: State<'_, AppState>, workspace_json: String) -> Result<(), String> {
    validate_workspace_payload(&workspace_json)?;
    with_store(&state, |store| {
        store.save_workspace_json(&workspace_json, unix_now_ms())
    })
}

async fn start_p2p_mesh_with_key(
    app_handle: tauri::AppHandle,
    p2p_mesh: Arc<RwLock<Option<QuinnTransport>>>,
    p2p_mesh_error: Arc<RwLock<Option<String>>>,
    reg: Arc<ConnectionRegistry>,
    verifier: Arc<Mutex<IncomingVerifier>>,
    store: Arc<Mutex<Result<LocalStore, String>>>,
    relay_config: RelayConfig,
    mut key_bytes: [u8; 32],
) -> Result<String, String> {
    let emitter = app_handle.clone();
    let res = QuinnTransport::start(&key_bytes, relay_config, reg, move |pkt| {
        let ctx = IngressContext {
            source_addr: pkt.source_addr,
            lane: pkt.lane,
            path_kind: pkt.path_kind,
            sender_endpoint_id: Some(pkt.sender_endpoint_id),
            now_ms: unix_now_ms() as u64,
            is_sync_replay: false,
        };
        process_inbound_with_verifier(&emitter, &verifier, &store, &pkt.packet_json, ctx);
    })
    .await;
    key_bytes.zeroize();
    match res {
        Ok(handle) => {
            let eid = handle.endpoint_id_string();
            let direct_addrs = handle.local_direct_addrs();
            let relay_urls = handle.local_relay_urls();
            let watch_app = app_handle.clone();
            let watch_eid = eid.clone();
            handle.spawn_addr_watcher(move |next_direct, next_relays| {
                let _ = watch_app.emit(
                    "devchat://p2p-status",
                    P2pStatusEvent {
                        ready: true,
                        endpoint_id: Some(watch_eid.clone()),
                        direct_addrs: next_direct,
                        relay_urls: next_relays,
                        error: None,
                    },
                );
            });
            *p2p_mesh.write().await = Some(handle);
            *p2p_mesh_error.write().await = None;
            let _ = app_handle.emit(
                "devchat://p2p-status",
                P2pStatusEvent {
                    ready: true,
                    endpoint_id: Some(eid.clone()),
                    direct_addrs,
                    relay_urls,
                    error: None,
                },
            );
            Ok(eid)
        }
        Err(err) => {
            let msg = format!("Cross-network P2P transport startup failed: {err}");
            *p2p_mesh.write().await = None;
            *p2p_mesh_error.write().await = Some(msg.clone());
            let _ = app_handle.emit(
                "devchat://p2p-status",
                P2pStatusEvent {
                    ready: false,
                    endpoint_id: None,
                    direct_addrs: Vec::new(),
                    relay_urls: Vec::new(),
                    error: Some(msg.clone()),
                },
            );
            Err(msg)
        }
    }
}

#[tauri::command]
async fn retry_vault_unlock(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> Result<bool, String> {
    let resolved_path = resolve_db_path(&app)?;
    if let Ok(mut db_guard) = state.db_path.lock() {
        *db_guard = Ok(resolved_path.clone());
    }

    let reopened = LocalStore::open(&resolved_path)
        .map_err(|e| format!("Failed to open protected local database: {e}"))?;
    {
        let mut store_guard = state
            .store
            .lock()
            .map_err(|_| "Local store lock error.".to_string())?;
        *store_guard = Ok(reopened);
    }

    let key = load_or_create_p2p_secret_key(&resolved_path)?;
    let mut key_copy = key.0;
    {
        let mut key_guard = state
            .p2p_secret_key
            .lock()
            .map_err(|_| "P2P key lock error.".to_string())?;
        *key_guard = Some(key);
    }
    if let Ok(mut err_guard) = state.vault_error.lock() {
        *err_guard = None;
    }

    let needs_mesh_start = state.p2p_mesh.read().await.is_none();
    if needs_mesh_start {
        let relay_cfg = state.p2p_relay_config.read().await.clone();
        let res = start_p2p_mesh_with_key(
            app,
            Arc::clone(&state.p2p_mesh),
            Arc::clone(&state.p2p_mesh_error),
            Arc::clone(&state.connection_registry),
            Arc::clone(&state.verifier),
            Arc::clone(&state.store),
            relay_cfg,
            key_copy,
        )
        .await;
        key_copy.zeroize();
        res?;
    } else {
        key_copy.zeroize();
    }
    Ok(true)
}

fn remove_file_if_exists(path: &Path) -> Result<(), String> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => {
            let name = path
                .file_name()
                .and_then(|value| value.to_str())
                .unwrap_or("workspace file");
            Err(format!("Unable to remove {name} during account reset: {err}"))
        }
    }
}

fn remove_dir_if_exists(path: &Path) -> Result<(), String> {
    match std::fs::remove_dir_all(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => {
            let name = path
                .file_name()
                .and_then(|value| value.to_str())
                .unwrap_or("workspace directory");
            Err(format!("Unable to remove {name} during account reset: {err}"))
        }
    }
}

struct AndroidResetHooks<'a> {
    remove_file: &'a mut (dyn FnMut(&Path) -> Result<(), String> + Send),
    remove_dir: &'a mut (dyn FnMut(&Path) -> Result<(), String> + Send),
    delete_keystore_dek: &'a mut (dyn FnMut() -> Result<bool, String> + Send),
    open_store: &'a mut (dyn FnMut(&Path) -> Result<LocalStore, String> + Send),
    load_or_create_key: &'a mut (dyn FnMut(&Path) -> Result<ZeroizedP2pSecret, String> + Send),
    close_mesh: &'a mut (dyn FnMut() -> Pin<Box<dyn Future<Output = bool> + Send>> + Send),
    start_mesh: &'a mut (dyn FnMut([u8; 32]) -> Pin<Box<dyn Future<Output = Result<String, String>> + Send>> + Send),
}

fn record_reset_failure(
    reset_status: &Mutex<AccountResetStatus>,
    stage: &str,
    detail: String,
    rollback_attempted: bool,
    rollback_restored: bool,
) -> String {
    let tagged = format!("[reset_stage:{stage}] {detail}");
    if let Ok(mut guard) = reset_status.lock() {
        *guard = AccountResetStatus::FailedRecoverable {
            stage: stage.to_string(),
            detail: tagged.clone(),
            rollback_attempted,
            rollback_restored,
        };
    }
    tagged
}

#[allow(clippy::too_many_arguments)]
async fn execute_staged_android_reset(
    path: &Path,
    store: &Mutex<Result<LocalStore, String>>,
    verifier: &Mutex<IncomingVerifier>,
    p2p_mesh_error: &RwLock<Option<String>>,
    p2p_secret_key: &Mutex<Option<ZeroizedP2pSecret>>,
    vault_error: &Mutex<Option<String>>,
    reset_status: &Mutex<AccountResetStatus>,
    hooks: &mut AndroidResetHooks<'_>,
) -> Result<(), String> {
    let db_name = path
        .file_name()
        .ok_or_else(|| "Database path has no filename during account reset.".to_string())?
        .to_string_lossy()
        .to_string();
    let previous_key_copy = {
        let guard = p2p_secret_key
            .lock()
            .map_err(|_| "P2P key lock error during reset preparation.".to_string())?;
        guard.as_ref().map(|k| k.0)
    };
    {
        let _store_check = store
            .lock()
            .map_err(|_| "Local store lock error during reset preparation.".to_string())?;
    }

    if let Some(parent) = path.parent() {
        let qdir = parent.join("quarantine");
        if let Err(err) = (hooks.remove_dir)(&qdir) {
            let mut zero_prev = previous_key_copy;
            if let Some(ref mut k) = zero_prev {
                k.zeroize();
            }
            return Err(record_reset_failure(
                reset_status,
                "quarantine_cleanup",
                format!("{err}. Existing workspace and transport remain active."),
                false,
                true,
            ));
        }
    }

    let had_old_mesh = (hooks.close_mesh)().await;
    {
        let mut store_guard = store
            .lock()
            .map_err(|_| "Local store lock error.".to_string())?;
        *store_guard = Err("Workspace recovery reset in progress.".to_string());
    }

    let keystore_res = match (hooks.delete_keystore_dek)() {
        Ok(true) => Ok(()),
        Ok(false) => Err(
            "Android Keystore did not confirm deletion of the previous account key.".to_string(),
        ),
        Err(err) => Err(format!(
            "Unable to delete the Android Keystore vault key during account reset: {err}"
        )),
    };
    if let Err(err) = keystore_res {
        let mut rollback_restored = false;
        if let Ok(restored_store) = (hooks.open_store)(path) {
            if let Ok(mut store_guard) = store.lock() {
                *store_guard = Ok(restored_store);
            }
            if had_old_mesh {
                if let Some(mut prev_key) = previous_key_copy {
                    let mesh_ok = (hooks.start_mesh)(prev_key).await.is_ok();
                    prev_key.zeroize();
                    rollback_restored = mesh_ok;
                }
            } else {
                rollback_restored = true;
            }
        }
        if !rollback_restored {
            if let Ok(mut key_guard) = p2p_secret_key.lock() {
                *key_guard = None;
            }
            if let Ok(mut err_guard) = vault_error.lock() {
                *err_guard = Some(err.clone());
            }
        }
        return Err(record_reset_failure(
            reset_status,
            "keystore_delete",
            err,
            true,
            rollback_restored,
        ));
    }

    let files_to_remove = [
        path.to_path_buf(),
        path.with_file_name(format!("{db_name}-wal")),
        path.with_file_name(format!("{db_name}-shm")),
        path.with_file_name("devchat_p2p.key"),
        path.with_file_name("devchat_p2p.key.tmp"),
    ];
    for candidate in files_to_remove {
        if let Err(err) = (hooks.remove_file)(&candidate) {
            if let Ok(mut key_guard) = p2p_secret_key.lock() {
                *key_guard = None;
            }
            if let Ok(mut err_guard) = vault_error.lock() {
                *err_guard = Some(err.clone());
            }
            let mut zero_prev = previous_key_copy;
            if let Some(ref mut k) = zero_prev {
                k.zeroize();
            }
            return Err(record_reset_failure(
                reset_status,
                "file_cleanup",
                format!("{err}. Retry reset to finish removing leftover workspace files."),
                false,
                false,
            ));
        }
    }
    let mut zero_prev = previous_key_copy;
    if let Some(ref mut k) = zero_prev {
        k.zeroize();
    }

    if let Ok(mut v_guard) = verifier.lock() {
        v_guard.reset_state();
    }
    {
        let mut key_guard = p2p_secret_key
            .lock()
            .map_err(|_| "P2P key lock error.".to_string())?;
        *key_guard = None;
    }

    let reopened = match (hooks.open_store)(path) {
        Ok(s) => s,
        Err(err) => {
            if let Ok(mut err_guard) = vault_error.lock() {
                *err_guard = Some(err.clone());
            }
            return Err(record_reset_failure(
                reset_status,
                "storage_reopen",
                format!("Previous data cleared, but new database failed to open: {err}"),
                false,
                false,
            ));
        }
    };
    {
        let mut guard = store
            .lock()
            .map_err(|_| "Local store lock error.".to_string())?;
        *guard = Ok(reopened);
    }

    let new_key = match (hooks.load_or_create_key)(path) {
        Ok(k) => k,
        Err(err) => {
            if let Ok(mut err_guard) = vault_error.lock() {
                *err_guard = Some(err.clone());
            }
            return Err(record_reset_failure(
                reset_status,
                "p2p_key_create",
                format!("Fresh database opened, but P2P transport key failed to initialize: {err}"),
                false,
                false,
            ));
        }
    };
    let mut key_copy = new_key.0;
    {
        let mut key_guard = p2p_secret_key
            .lock()
            .map_err(|_| "P2P key lock error.".to_string())?;
        *key_guard = Some(new_key);
    }
    if let Ok(mut err_guard) = vault_error.lock() {
        *err_guard = None;
    }

    let mesh_res = (hooks.start_mesh)(key_copy).await;
    key_copy.zeroize();
    if let Err(err) = mesh_res {
        *p2p_mesh_error.write().await = Some(err.clone());
        return Err(record_reset_failure(
            reset_status,
            "p2p_restart",
            format!("Storage reset completed, but P2P transport failed to restart: {err}"),
            false,
            false,
        ));
    }

    if let Ok(mut guard) = reset_status.lock() {
        *guard = AccountResetStatus::Idle;
    }
    Ok(())
}

#[tauri::command]
async fn clear_workspace(app: tauri::AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    let path = {
        let existing = state
            .db_path
            .lock()
            .ok()
            .and_then(|g| g.as_ref().ok().cloned());
        match existing {
            Some(p) => p,
            None => resolve_db_path(&app)?,
        }
    };
    {
        let mut db_guard = state
            .db_path
            .lock()
            .map_err(|_| "Database path lock error.".to_string())?;
        *db_guard = Ok(path.clone());
    }

    let relay_cfg = state.p2p_relay_config.read().await.clone();
    let mut remove_file_fn = remove_file_if_exists;
    let mut remove_dir_fn = remove_dir_if_exists;
    let mut delete_keystore_fn = || -> Result<bool, String> {
        #[cfg(target_os = "android")]
        {
            devchat_crypto::android_keystore::delete_vault_dek()
                .map_err(|err| err.to_string())
        }
        #[cfg(not(target_os = "android"))]
        {
            Ok(true)
        }
    };
    let mut open_store_fn = |p: &Path| LocalStore::open(p).map_err(|e| e.to_string());
    let mut load_or_create_key_fn = load_or_create_p2p_secret_key;

    let mesh_for_close = Arc::clone(&state.p2p_mesh);
    let mut close_mesh_fn = || -> Pin<Box<dyn Future<Output = bool> + Send>> {
        let mesh = Arc::clone(&mesh_for_close);
        Box::pin(async move {
            if let Some(old_mesh) = mesh.write().await.take() {
                old_mesh.close().await;
                true
            } else {
                false
            }
        })
    };

    let app_for_start = app.clone();
    let p2p_mesh_for_start = Arc::clone(&state.p2p_mesh);
    let p2p_err_for_start = Arc::clone(&state.p2p_mesh_error);
    let reg_for_start = Arc::clone(&state.connection_registry);
    let verifier_for_start = Arc::clone(&state.verifier);
    let store_for_start = Arc::clone(&state.store);
    let mut start_mesh_fn = |key_copy: [u8; 32]| -> Pin<Box<dyn Future<Output = Result<String, String>> + Send>> {
        let app_c = app_for_start.clone();
        let mesh_c = Arc::clone(&p2p_mesh_for_start);
        let err_c = Arc::clone(&p2p_err_for_start);
        let reg_c = Arc::clone(&reg_for_start);
        let ver_c = Arc::clone(&verifier_for_start);
        let store_c = Arc::clone(&store_for_start);
        let relay_c = relay_cfg.clone();
        Box::pin(async move {
            start_p2p_mesh_with_key(
                app_c, mesh_c, err_c, reg_c, ver_c, store_c, relay_c, key_copy,
            )
            .await
        })
    };

    let mut hooks = AndroidResetHooks {
        remove_file: &mut remove_file_fn,
        remove_dir: &mut remove_dir_fn,
        delete_keystore_dek: &mut delete_keystore_fn,
        open_store: &mut open_store_fn,
        load_or_create_key: &mut load_or_create_key_fn,
        close_mesh: &mut close_mesh_fn,
        start_mesh: &mut start_mesh_fn,
    };

    execute_staged_android_reset(
        &path,
        &state.store,
        &state.verifier,
        &state.p2p_mesh_error,
        &state.p2p_secret_key,
        &state.vault_error,
        &state.reset_status,
        &mut hooks,
    )
    .await
}

#[tauri::command]
fn get_account_reset_status(state: State<'_, AppState>) -> AccountResetStatus {
    state
        .reset_status
        .lock()
        .map(|g| g.clone())
        .unwrap_or_else(|_| AccountResetStatus::FailedRecoverable {
            stage: "status_lock".to_string(),
            detail: "Reset status lock unavailable".to_string(),
            rollback_attempted: false,
            rollback_restored: false,
        })
}

#[tauri::command]
fn sync_verifier_rooms(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    rooms: Vec<VerifierRoomSnapshot>,
) -> Result<(), String> {
    let backend = StoreBackedReplaySpool(&state.store);
    let mut required_notices_to_persist = Vec::new();
    {
        let mut guard = state
            .verifier
            .lock()
            .map_err(|_| "Verifier lock error.".to_string())?;
        guard.sync_rooms(rooms);
        let drained = guard.drain_reverified_unknown(None, unix_now_ms() as u64, &backend);
        for evt in drained {
            if matches!(evt, VerifiedEvent::Rejected { .. } | VerifiedEvent::UnknownSenderNeedsLogSync { .. }) {
                if matches!(evt, VerifiedEvent::UnknownSenderNeedsLogSync { .. }) {
                    required_notices_to_persist.push(evt.clone());
                }
                if let Err(overflow) = guard.push_notice(evt) {
                    if !matches!(overflow, VerifiedEvent::UnknownSenderNeedsLogSync { .. }) {
                        continue;
                    }
                    if !required_notices_to_persist.iter().any(|existing| matches!(
                        (existing, &overflow),
                        (
                            VerifiedEvent::UnknownSenderNeedsLogSync { room_id: r1, sender_id: s1 },
                            VerifiedEvent::UnknownSenderNeedsLogSync { room_id: r2, sender_id: s2 },
                        ) if r1 == r2 && s1 == s2
                    )) {
                        required_notices_to_persist.push(overflow);
                    }
                }
            }
        }
    }
    for req in required_notices_to_persist {
        if let Err(err) = persist_required_notice_to_store(&state.store, &req) {
            eprintln!("[devchat] failed to persist reverified required notice: {err}");
        }
    }
    flush_verifier_events_to_app(&app, &state.verifier, &state.store);
    Ok(())
}

fn drain_verifier_events_with_store(
    verifier: &Arc<Mutex<IncomingVerifier>>,
    store: &Arc<Mutex<Result<LocalStore, String>>>,
) -> Result<Vec<VerifiedEvent>, String> {
    let durable = {
        let guard = store
            .lock()
            .map_err(|_| "Local store lock error.".to_string())?;
        match guard.as_ref() {
            Ok(db) => db
                .load_pending_sync_notices(64)
                .map_err(|e| format!("Failed to load pending sync notices: {e}"))?,
            Err(e) => return Err(e.clone()),
        }
    };

    let mut out = {
        let mut guard = verifier
            .lock()
            .map_err(|_| "Verifier lock error.".to_string())?;
        let mut items = guard.drain_notices(64);
        items.extend(guard.queue.pop_batch(256));
        items
    };

    let mut seen_sync: std::collections::HashSet<(String, String)> = out
        .iter()
        .filter_map(|evt| match evt {
            VerifiedEvent::UnknownSenderNeedsLogSync { room_id, sender_id } => {
                Some((room_id.clone(), sender_id.clone()))
            }
            _ => None,
        })
        .collect();

    if !durable.is_empty() {
        for (room_id, sender_id) in durable {
            if seen_sync.insert((room_id.clone(), sender_id.clone())) {
                out.push(VerifiedEvent::UnknownSenderNeedsLogSync { room_id, sender_id });
            }
        }
    }
    Ok(out)
}

fn ack_pending_sync_notices_with_store(
    store: &Arc<Mutex<Result<LocalStore, String>>>,
    pairs: Vec<(String, String)>,
) -> Result<usize, String> {
    let guard = store
        .lock()
        .map_err(|_| "Local store lock error.".to_string())?;
    let db = guard.as_ref().map_err(|e| e.clone())?;
    let mut acked = 0usize;
    for (room_id, sender_id) in pairs {
        if db
            .ack_pending_sync_notice(&room_id, &sender_id)
            .map_err(|e| format!("Failed to acknowledge pending sync notice: {e}"))?
        {
            acked += 1;
        }
    }
    Ok(acked)
}

#[tauri::command]
fn ack_pending_sync_notices(
    state: State<'_, AppState>,
    pairs: Vec<(String, String)>,
) -> Result<usize, String> {
    ack_pending_sync_notices_with_store(&state.store, pairs)
}

#[tauri::command]
fn drain_verifier_events(state: State<'_, AppState>) -> Result<Vec<VerifiedEvent>, String> {
    drain_verifier_events_with_store(&state.verifier, &state.store)
}

#[tauri::command]
fn mark_verifier_sync_active(state: State<'_, AppState>, room_id: String) -> Result<(), String> {
    validate_identifier(&room_id, "Room ID")?;
    let mut guard = state
        .verifier
        .lock()
        .map_err(|_| "Verifier lock error.".to_string())?;
    guard.mark_room_sync_active(&room_id, unix_now_ms() as u64);
    Ok(())
}

#[tauri::command]
fn load_spooled_verified_messages(
    state: State<'_, AppState>,
) -> Result<Vec<SpooledVerifiedRecord>, String> {
    with_store(&state, |store| store.load_spooled_messages(256))
}

#[tauri::command]
fn load_spooled_verified_messages_page(
    state: State<'_, AppState>,
    after_ms: Option<i64>,
    after_spool_id: Option<String>,
    limit: Option<usize>,
) -> Result<SpooledLoadPage, String> {
    if let Some(ref sid) = after_spool_id {
        validate_identifier(sid, "Spool cursor ID")?;
    }
    with_store(&state, |store| {
        store.load_spooled_messages_page(after_ms, after_spool_id.as_deref(), limit.unwrap_or(256))
    })
}

#[tauri::command]
fn prune_expired_spooled_verified_messages(
    state: State<'_, AppState>,
    max_age_ms: i64,
) -> Result<usize, String> {
    with_store(&state, |store| store.prune_expired_spooled_messages(max_age_ms, unix_now_ms()))
}

#[tauri::command]
fn ack_spooled_verified_message(
    state: State<'_, AppState>,
    spool_id: String,
) -> Result<bool, String> {
    validate_identifier(&spool_id, "Spool ID")?;
    with_store(&state, |store| store.ack_spooled_message(&spool_id))
}

#[tauri::command]
fn record_verifier_seen_message(
    state: State<'_, AppState>,
    room_id: String,
    sender_id: String,
    message_id: String,
) -> Result<bool, String> {
    validate_identifier(&room_id, "Room ID")?;
    validate_identifier(&sender_id, "Sender ID")?;
    validate_identifier(&message_id, "Message ID")?;
    with_store(&state, |store| {
        store.record_seen_message(&room_id, &sender_id, &message_id, unix_now_ms())
    })
}

#[tauri::command]
fn index_message_fts(
    state: State<'_, AppState>,
    message_id: String,
    room_id: String,
    author_name: String,
    body: String,
) -> Result<(), String> {
    validate_identifier(&message_id, "Message ID")?;
    validate_identifier(&room_id, "Room ID")?;
    validate_author_name(&author_name)?;
    validate_fts_body(&body)?;
    with_store(&state, |store| {
        store.index_message(&message_id, &room_id, &author_name, &body)
    })
}

#[tauri::command]
fn search_room_fts(
    state: State<'_, AppState>,
    room_id: String,
    query: String,
    limit: Option<usize>,
) -> Result<Vec<FtsSearchHit>, String> {
    validate_identifier(&room_id, "Room ID")?;
    validate_search_query(&query)?;
    let bounded_limit = limit.unwrap_or(50).clamp(1, MAX_FTS_SEARCH_LIMIT);
    with_store(&state, |store| {
        store.search_room_fts(&room_id, &query, bounded_limit)
    })
}

#[tauri::command]
fn delete_room_fts(state: State<'_, AppState>, room_id: String) -> Result<(), String> {
    validate_identifier(&room_id, "Room ID")?;
    with_store(&state, |store| store.delete_room_messages(&room_id))
}

#[tauri::command]
fn get_workspace_revision(state: State<'_, AppState>) -> Result<i64, String> {
    with_store(&state, |store| store.get_workspace_revision())
}

#[tauri::command]
fn commit_workspace_with_acks(
    state: State<'_, AppState>,
    workspace_json: String,
    expected_revision: Option<i64>,
    account_id: String,
    account_generation: i64,
    candidates: Vec<CommitMessageCandidate>,
) -> Result<CommitWorkspaceResult, String> {
    validate_workspace_payload(&workspace_json)?;
    validate_identifier(&account_id, "Account ID")?;
    if account_generation < 0 {
        return Err("Account generation must be non-negative.".to_string());
    }
    with_store(&state, |store| {
        store.commit_workspace_and_ack_intents(
            &workspace_json,
            expected_revision,
            &account_id,
            account_generation,
            &candidates,
            unix_now_ms(),
        )
    })
}

#[tauri::command]
fn is_message_committed_for_account(
    state: State<'_, AppState>,
    room_id: String,
    author_id: String,
    message_id: String,
    commitment_hex: String,
    account_id: String,
) -> Result<bool, String> {
    validate_identifier(&room_id, "Room ID")?;
    validate_identifier(&author_id, "Author ID")?;
    validate_identifier(&message_id, "Message ID")?;
    validate_identifier(&account_id, "Account ID")?;
    with_store(&state, |store| {
        store.is_message_committed_for_account(
            &room_id,
            &author_id,
            &message_id,
            &commitment_hex,
            &account_id,
        )
    })
}

#[tauri::command]
fn load_due_ack_intents(
    state: State<'_, AppState>,
    account_id: String,
    now_ms: Option<i64>,
    limit: Option<usize>,
) -> Result<Vec<PendingAckIntent>, String> {
    validate_identifier(&account_id, "Account ID")?;
    let effective_now = now_ms.unwrap_or_else(unix_now_ms);
    with_store(&state, |store| {
        store.load_due_ack_intents(&account_id, effective_now, limit.unwrap_or(64))
    })
}

#[tauri::command]
fn update_ack_intent(
    state: State<'_, AppState>,
    intent_key: String,
    account_id: String,
    delivered: bool,
    expired: bool,
    next_retry_at_ms: i64,
    last_error: Option<String>,
) -> Result<bool, String> {
    validate_identifier(&account_id, "Account ID")?;
    if intent_key.is_empty() || intent_key.len() > 512 {
        return Err("ACK intent key out of bounds.".to_string());
    }
    with_store(&state, |store| {
        store.mark_ack_intent_attempt(
            &intent_key,
            &account_id,
            delivered,
            expired,
            next_retry_at_ms,
            last_error.as_deref(),
        )
    })
}

#[tauri::command]
fn enqueue_verified_reack_intent(
    state: State<'_, AppState>,
    room_id: String,
    author_id: String,
    message_id: String,
    commitment_hex: String,
    account_id: String,
    account_generation: i64,
) -> Result<bool, String> {
    validate_identifier(&room_id, "Room ID")?;
    validate_identifier(&author_id, "Author ID")?;
    validate_identifier(&message_id, "Message ID")?;
    validate_identifier(&account_id, "Account ID")?;
    if account_generation < 0 {
        return Err("Account generation must be non-negative.".to_string());
    }
    with_store(&state, |store| {
        store.enqueue_reack_intent_if_committed(
            &room_id,
            &author_id,
            &message_id,
            &commitment_hex,
            &account_id,
            account_generation,
            unix_now_ms(),
        )
    })
}

#[tauri::command]
fn delete_room_state_for_account(
    state: State<'_, AppState>,
    room_id: String,
    account_id: Option<String>,
) -> Result<(), String> {
    validate_identifier(&room_id, "Room ID")?;
    if let Some(ref acct) = account_id {
        if !acct.is_empty() {
            validate_identifier(acct, "Account ID")?;
        }
    }
    with_store(&state, |store| {
        store.delete_room_state_for_account(&room_id, account_id.as_deref())
    })
}

#[tauri::command]
async fn broadcast_lan_packet(
    state: State<'_, AppState>,
    packet_json: String,
) -> Result<(), String> {
    let validated = validate_outbound_lan_json(&packet_json)?;
    let guard = state.lan_mesh.read().await;
    if let Some(handle) = guard.as_ref() {
        handle
            .broadcast_json(validated)
            .await
            .map_err(|e| e.to_string())
    } else {
        let err_guard = state.lan_mesh_error.read().await.clone();
        Err(err_guard.unwrap_or_else(|| "LAN UDP transport is not ready.".to_string()))
    }
}

#[tauri::command]
async fn send_unicast_lan_packet(
    state: State<'_, AppState>,
    target_addr: String,
    packet_json: String,
) -> Result<(), String> {
    let addr = validate_lan_udp_target(&target_addr)?;
    let validated = validate_outbound_lan_json(&packet_json)?;
    let guard = state.lan_mesh.read().await;
    if let Some(handle) = guard.as_ref() {
        handle
            .send_unicast_json(addr, validated)
            .await
            .map_err(|e| e.to_string())
    } else {
        let err_guard = state.lan_mesh_error.read().await.clone();
        Err(err_guard.unwrap_or_else(|| "LAN UDP transport is not ready.".to_string()))
    }
}

#[tauri::command]
fn get_peer_connections(state: State<'_, AppState>) -> Vec<PeerTransportSnapshot> {
    state.connection_registry.snapshots()
}

#[tauri::command]
fn set_resource_profile(
    state: State<'_, AppState>,
    profile: ResourceProfile,
) -> AdaptiveNetworkBudget {
    state.connection_registry.set_resource_profile(profile)
}

fn copy_unlocked_p2p_secret(state: &AppState) -> Result<[u8; 32], String> {
    let key_opt = state
        .p2p_secret_key
        .lock()
        .map_err(|_| "P2P identity key lock error.".to_string())?
        .as_ref()
        .map(|k| k.0);
    if let Some(bytes) = key_opt {
        return Ok(bytes);
    }
    let vault_err = state.vault_error.lock().ok().and_then(|g| g.clone());
    Err(vault_err.unwrap_or_else(|| {
        "Persistent P2P identity key is locked or unavailable; retry unlock before connecting."
            .to_string()
    }))
}

#[tauri::command]
async fn connect_and_send_p2p_packet(
    state: State<'_, AppState>,
    author_id: String,
    endpoint_id: String,
    direct_addrs: Vec<String>,
    relay_url: Option<String>,
    relayed_addr: Option<String>,
    lane: TrafficLane,
    packet_json: String,
) -> Result<TransportPathKind, String> {
    validate_identifier(&author_id, "Author ID")?;
    let validated = match lane {
        TrafficLane::Control => validate_outbound_lan_json(&packet_json)?,
        TrafficLane::Bulk => validate_outbound_bulk_tcp_json(&packet_json)?,
    };
    let parsed_raw: Vec<SocketAddr> = direct_addrs
        .iter()
        .take(16)
        .filter_map(|raw| raw.trim().parse::<SocketAddr>().ok())
        .collect();
    let parsed_addrs = collect_valid_direct_addrs(parsed_raw);
    let mut addr = build_endpoint_addr(&endpoint_id, &parsed_addrs, relay_url.as_deref())
        .map_err(|e| e.to_string())?;
    if let Some(raw_relayed) = relayed_addr {
        if let Ok(sa) = raw_relayed.trim().parse::<SocketAddr>() {
            if devchat_net::validate_external_direct_addr(sa) {
                addr.relayed_addr = Some(sa);
            }
        }
    }
    let guard = state.p2p_mesh.read().await;
    if let Some(handle) = guard.as_ref() {
        handle
            .connect_and_send_json(&author_id, addr, lane, &validated)
            .await
            .map_err(|e| e.to_string())
    } else {
        let vault_err = state.vault_error.lock().ok().and_then(|g| g.clone());
        let p2p_err = state.p2p_mesh_error.read().await.clone();
        Err(vault_err.or(p2p_err).unwrap_or_else(|| {
            "Cross-network P2P transport is initializing or unavailable.".to_string()
        }))
    }
}

#[tauri::command]
async fn punch_p2p_peer(
    state: State<'_, AppState>,
    direct_addrs: Vec<String>,
) -> Result<usize, String> {
    let parsed_raw: Vec<SocketAddr> = direct_addrs
        .iter()
        .take(12)
        .filter_map(|raw| raw.trim().parse::<SocketAddr>().ok())
        .collect();
    let parsed_addrs = collect_valid_direct_addrs(parsed_raw);
    if parsed_addrs.is_empty() {
        return Ok(0);
    }
    let guard = state.p2p_mesh.read().await;
    if let Some(handle) = guard.as_ref() {
        Ok(handle.send_hole_punch_probes(&parsed_addrs))
    } else {
        Ok(0)
    }
}

#[tauri::command]
async fn coordinate_p2p_punch_session(
    state: State<'_, AppState>,
    session_id: String,
    direct_addrs: Vec<String>,
    start_delay_ms: u64,
    duration_ms: u64,
) -> Result<usize, String> {
    validate_identifier(&session_id, "Punch session ID")?;
    let parsed_raw: Vec<SocketAddr> = direct_addrs
        .iter()
        .take(12)
        .filter_map(|raw| raw.trim().parse::<SocketAddr>().ok())
        .collect();
    let parsed_addrs = collect_valid_direct_addrs(parsed_raw);
    if parsed_addrs.is_empty() {
        return Ok(0);
    }
    let guard = state.p2p_mesh.read().await;
    if let Some(handle) = guard.as_ref() {
        handle
            .coordinate_punch_session(&session_id, &parsed_addrs, start_delay_ms, duration_ms)
            .map_err(|e| e.to_string())
    } else {
        Ok(0)
    }
}

#[tauri::command]
async fn cancel_p2p_punch_session(
    state: State<'_, AppState>,
    session_id: String,
) -> Result<bool, String> {
    validate_identifier(&session_id, "Punch session ID")?;
    let guard = state.p2p_mesh.read().await;
    if let Some(handle) = guard.as_ref() {
        Ok(handle.cancel_punch_session(&session_id))
    } else {
        Ok(false)
    }
}

#[tauri::command]
async fn disconnect_p2p_peer(
    state: State<'_, AppState>,
    endpoint_id: String,
    author_id: String,
) -> Result<(), String> {
    validate_identifier(&author_id, "Author ID")?;
    let guard = state.p2p_mesh.read().await;
    if let Some(handle) = guard.as_ref() {
        handle.disconnect_peer(&endpoint_id, &author_id).await;
    } else {
        state.connection_registry.remove_peer(&author_id);
    }
    Ok(())
}

#[tauri::command]
async fn configure_p2p_relay(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    relay_config: RelayConfig,
) -> Result<Option<String>, String> {
    validate_relay_config(&relay_config)?;
    let key_copy = copy_unlocked_p2p_secret(&state)?;
    {
        let mut cfg_guard = state.p2p_relay_config.write().await;
        *cfg_guard = relay_config.clone();
    }
    if let Some(old) = state.p2p_mesh.write().await.take() {
        old.close().await;
    }
    let reg = Arc::clone(&state.connection_registry);
    let eid = start_p2p_mesh_with_key(
        app,
        Arc::clone(&state.p2p_mesh),
        Arc::clone(&state.p2p_mesh_error),
        reg,
        Arc::clone(&state.verifier),
        Arc::clone(&state.store),
        relay_config,
        key_copy,
    )
    .await?;
    Ok(Some(eid))
}

#[tauri::command]
fn sync_peer_relay_room_members(
    state: State<'_, AppState>,
    room_id: String,
    active_member_ids: Vec<String>,
) -> Result<(), String> {
    validate_identifier(&room_id, "Room ID")?;
    state
        .peer_relay
        .set_room_members(&room_id, &active_member_ids);
    Ok(())
}

#[tauri::command]
fn evaluate_peer_relay(
    state: State<'_, AppState>,
    envelope_json: String,
    local_peer_id: String,
    profile: ResourceProfile,
) -> Result<Option<String>, String> {
    use devchat_net::{PeerRelayEnvelope, RelayDecision};

    let envelope: PeerRelayEnvelope =
        serde_json::from_str(&envelope_json).map_err(|e| format!("invalid relay envelope: {e}"))?;

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);

    let decision = state
        .peer_relay
        .evaluate_forward(&envelope, &local_peer_id, profile, now_ms);

    match decision {
        RelayDecision::Forward(forwarded) => Ok(Some(forwarded.opaque_payload_json)),
        RelayDecision::Reject(_) => Ok(None),
    }
}

#[tauri::command]
async fn send_bulk_tcp_packet(
    state: State<'_, AppState>,
    target_addr: String,
    packet_json: String,
) -> Result<(), String> {
    let addr = validate_bulk_tcp_target(&target_addr)?;
    let validated = validate_outbound_bulk_tcp_json(&packet_json)?;
    let guard = state.bulk_tcp.read().await;
    if let Some(handle) = guard.as_ref() {
        handle
            .send_json(addr, validated)
            .await
            .map_err(|e| e.to_string())
    } else {
        Err("Bulk TCP transport is unavailable.".to_string())
    }
}

#[tauri::command]
fn take_cli_staged_file(request_id: String) -> Result<CliStagedFilePayload, String> {
    validate_identifier(&request_id, "CLI Request ID")?;
    Err("CLI staged file bridge is only supported on desktop.".to_string())
}

#[tauri::command]
async fn validate_localhost_share(
    port: u16,
    duration_minutes: u32,
    bind_all_interfaces: bool,
    approved: bool,
) -> Result<bool, String> {
    #[cfg(target_os = "android")]
    {
        let _ = (port, duration_minutes, bind_all_interfaces, approved);
        return Err(
            "Localhost port sharing requires a desktop loopback dev server and is unavailable on Android."
                .to_string(),
        );
    }
    #[cfg(not(target_os = "android"))]
    {
        validate_localhost_share_config(port, duration_minutes, bind_all_interfaces, approved)?;
        let connect = tokio::time::timeout(
            std::time::Duration::from_millis(600),
            TcpStream::connect(("127.0.0.1", port)),
        )
        .await;
        match connect {
            Ok(Ok(_stream)) => Ok(true),
            _ => Err(format!(
                "No local development server responded on 127.0.0.1:{port}."
            )),
        }
    }
}

fn validate_rendezvous_server_input(server_addr: &str) -> Result<String, String> {
    let trimmed = server_addr.trim();
    if trimmed.is_empty() || trimmed.len() > 255 {
        return Err("Rendezvous server address length is out of bounds.".to_string());
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '?' | '#' | '@' | '\\'))
    {
        return Err(
            "Rendezvous server must be a clean https://host[:port] or host:port address."
                .to_string(),
        );
    }
    if let Some(rest) = trimmed.strip_prefix("https://") {
        if rest.contains('/') {
            return Err("Rendezvous server HTTPS endpoint must not contain a path.".to_string());
        }
    } else if trimmed.contains("://") || trimmed.contains('/') {
        return Err("Rendezvous server must use https:// or host:port over TLS.".to_string());
    }
    devchat_net::parse_rendezvous_endpoint(trimmed).map_err(|e| e.to_string())?;
    Ok(trimmed.to_string())
}

#[tauri::command]
async fn announce_rendezvous(
    state: State<'_, AppState>,
    server_addr: String,
    author_id: String,
    direct_addrs: Vec<String>,
    room_tags: Vec<String>,
    ttl_ms: Option<u64>,
    custom_ca_pem: Option<String>,
) -> Result<SignedPeerAnnouncement, String> {
    validate_identifier(&author_id, "Author ID")?;
    let clean_server = validate_rendezvous_server_input(&server_addr)?;
    let (live_addrs, live_relays, live_relayed_addr) = {
        let guard = state.p2p_mesh.read().await;
        if let Some(handle) = guard.as_ref() {
            (
                handle.local_direct_addrs(),
                handle.local_relay_urls(),
                handle.local_relayed_addr(),
            )
        } else {
            (Vec::new(), Vec::new(), None)
        }
    };
    let combined_raw: Vec<SocketAddr> = direct_addrs
        .iter()
        .chain(live_addrs.iter())
        .filter_map(|raw| raw.trim().parse::<SocketAddr>().ok())
        .collect();
    let sanitized_addrs: Vec<String> = collect_valid_direct_addrs(combined_raw)
        .into_iter()
        .map(|sa| sa.to_string())
        .collect();
    // Never leak local TURN credentials into signaling announcements.
    let relay_url = {
        let cfg = state.p2p_relay_config.read().await;
        match cfg.mode {
            RelayConfigMode::Disabled => None,
            RelayConfigMode::Custom => cfg
                .custom_relay_urls
                .iter()
                .find(|u| u.trim().starts_with("https://"))
                .cloned()
                .or_else(|| live_relays.into_iter().find(|u| u.starts_with("https://"))),
            RelayConfigMode::DefaultPublic => live_relays
                .into_iter()
                .find(|u| u.starts_with("https://")),
        }
    };
    let mut p2p_seed = copy_unlocked_p2p_secret(&state)?;
    let mut rnd = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut rnd);
    let nonce = hex::encode(rnd);
    let issued_at = unix_now_ms().max(0) as u64;
    let sign_res = SignedPeerAnnouncement::sign_new_with_seed(
        &p2p_seed,
        author_id,
        relay_url,
        live_relayed_addr,
        sanitized_addrs,
        room_tags.into_iter().take(16).collect(),
        issued_at,
        ttl_ms.unwrap_or(180_000),
        nonce,
    );
    p2p_seed.zeroize();
    let ann = sign_res.map_err(|e| e.to_string())?;
    RendezvousClient::connect_configured(&clean_server, custom_ca_pem.as_deref())
        .await
        .map_err(|e| e.to_string())?
        .announce(&ann)
        .await
        .map_err(|e| e.to_string())?;
    Ok(ann)
}

#[tauri::command]
async fn lookup_rendezvous_peer(
    server_addr: String,
    endpoint_id: String,
    custom_ca_pem: Option<String>,
) -> Result<Option<SignedPeerAnnouncement>, String> {
    let clean_server = validate_rendezvous_server_input(&server_addr)?;
    RendezvousClient::connect_configured(&clean_server, custom_ca_pem.as_deref())
        .await
        .map_err(|e| e.to_string())?
        .lookup_peer(endpoint_id.trim())
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn lookup_rendezvous_author(
    server_addr: String,
    author_id: String,
    custom_ca_pem: Option<String>,
) -> Result<Option<SignedPeerAnnouncement>, String> {
    let clean_server = validate_rendezvous_server_input(&server_addr)?;
    RendezvousClient::connect_configured(&clean_server, custom_ca_pem.as_deref())
        .await
        .map_err(|e| e.to_string())?
        .lookup_peer_by_author(author_id.trim())
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn lookup_rendezvous_room(
    server_addr: String,
    room_tag: String,
    custom_ca_pem: Option<String>,
) -> Result<Vec<SignedPeerAnnouncement>, String> {
    let clean_server = validate_rendezvous_server_input(&server_addr)?;
    RendezvousClient::connect_configured(&clean_server, custom_ca_pem.as_deref())
        .await
        .map_err(|e| e.to_string())?
        .lookup_room_tag(room_tag.trim())
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn check_rendezvous_health(
    server_addr: String,
    custom_ca_pem: Option<String>,
) -> Result<(), String> {
    let clean_server = validate_rendezvous_server_input(&server_addr)?;
    RendezvousClient::connect_configured(&clean_server, custom_ca_pem.as_deref())
        .await
        .map_err(|e| e.to_string())?
        .healthcheck()
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn notify_network_changed(
    state: State<'_, AppState>,
    app: tauri::AppHandle,
) -> Result<(), String> {
    #[cfg(target_os = "android")]
    let monitor_error = android_bridge::start_network_monitor()
        .err()
        .or_else(android_bridge::last_network_monitor_error);
    #[cfg(not(target_os = "android"))]
    let monitor_error: Option<String> = None;

    let (direct_addrs, relay_urls) = if let Some(handle) = state.p2p_mesh.read().await.as_ref() {
        handle.reset_paths_on_network_change().await;
        (handle.local_direct_addrs(), handle.local_relay_urls())
    } else {
        (Vec::new(), Vec::new())
    };
    let _ = app.emit(
        "devchat://network-changed",
        serde_json::json!({
            "interfaces": enumerate_lan_interfaces(),
            "directAddrs": direct_addrs,
            "relayUrls": relay_urls,
            "monitorError": monitor_error,
        }),
    );
    Ok(())
}

#[tauri::command]
fn acquire_lan_multicast_lock(acquire: bool) -> Result<bool, String> {
    #[cfg(target_os = "android")]
    {
        android_bridge::set_lan_multicast_lock(acquire)
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = acquire;
        Ok(false)
    }
}

#[tauri::command]
async fn scan_qr_code() -> Result<Option<String>, String> {
    #[cfg(target_os = "android")]
    {
        android_bridge::start_qr_scanner().await
    }
    #[cfg(not(target_os = "android"))]
    {
        Err("Native camera QR scanner is only available on Android.".to_string())
    }
}

const MAX_SAF_EXPORT_BYTES: usize = 100 * 1024 * 1024;

fn quarantine_dir_from_state(state: &State<'_, AppState>) -> Result<PathBuf, String> {
    let guard = state
        .db_path
        .lock()
        .map_err(|_| "DB path lock error.".to_string())?;
    let db_path = guard.as_ref().map_err(|e| e.clone())?;
    let parent = db_path
        .parent()
        .ok_or_else(|| "Workspace directory unavailable for quarantine.".to_string())?;
    Ok(parent.join("quarantine"))
}

fn store_quarantined_bytes_with_vault(
    quarantine_dir: &Path,
    file_id: &str,
    expected_sha256_hex: &str,
    sanitized_filename: &str,
    bytes: &[u8],
    vault: &dyn devchat_crypto::vault::SecretVault,
) -> Result<PathBuf, String> {
    if bytes.is_empty() || bytes.len() > MAX_SAF_EXPORT_BYTES {
        return Err("Quarantine payload size is empty or exceeds 100 MiB limit.".to_string());
    }
    if is_blocked_executable_filename(sanitized_filename) {
        return Err("Executable/script file types are blocked from quarantine.".to_string());
    }
    if let Some(kind) = inspect_executable_magic_bytes(bytes) {
        return Err(format!(
            "Blocked executable payload detected ({kind}) despite benign filename."
        ));
    }
    let clean_expected = expected_sha256_hex.trim().to_ascii_lowercase();
    if clean_expected.len() != 64 || !clean_expected.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("Invalid expected SHA-256 hash.".to_string());
    }
    let actual_hex = hex::encode(Sha256::digest(bytes));
    if actual_hex != clean_expected {
        return Err("Quarantine SHA-256 integrity mismatch.".to_string());
    }
    let target = quarantine_resolve_safe_path(quarantine_dir, file_id)?;
    let sealed = vault
        .protect(bytes)
        .map_err(|e| format!("Failed to seal quarantined file: {e}"))?;
    let tmp = target.with_extension("qtmp");
    std::fs::write(&tmp, &sealed).map_err(|e| format!("Failed to stage quarantine file: {e}"))?;
    if let Err(e) = std::fs::rename(&tmp, &target) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("Failed to finalize quarantine file: {e}"));
    }
    Ok(target)
}

fn load_quarantined_bytes_with_vault(
    quarantine_dir: &Path,
    file_id: &str,
    vault: &dyn devchat_crypto::vault::SecretVault,
) -> Result<Vec<u8>, String> {
    let target = quarantine_resolve_safe_path(quarantine_dir, file_id)?;
    let sealed = std::fs::read(&target).map_err(|e| format!("Quarantined file not found: {e}"))?;
    let plain = vault
        .unprotect(&sealed)
        .map_err(|e| format!("Failed to unseal quarantined file: {e}"))?;
    if let Some(kind) = inspect_executable_magic_bytes(&plain) {
        return Err(format!("Blocked executable payload detected in quarantine ({kind})."));
    }
    Ok(plain)
}

fn store_quarantined_bytes_in_dir(
    quarantine_dir: &Path,
    file_id: &str,
    expected_sha256_hex: &str,
    sanitized_filename: &str,
    bytes: &[u8],
) -> Result<PathBuf, String> {
    let vault = platform_default_vault();
    store_quarantined_bytes_with_vault(
        quarantine_dir,
        file_id,
        expected_sha256_hex,
        sanitized_filename,
        bytes,
        vault.as_ref(),
    )
}

fn load_quarantined_bytes_in_dir(
    quarantine_dir: &Path,
    file_id: &str,
) -> Result<Vec<u8>, String> {
    let vault = platform_default_vault();
    load_quarantined_bytes_with_vault(quarantine_dir, file_id, vault.as_ref())
}

#[tauri::command]
fn quarantine_store_file(
    state: State<'_, AppState>,
    file_id: String,
    expected_sha256_hex: String,
    sanitized_filename: String,
    bytes_base64: String,
) -> Result<String, String> {
    let qdir = quarantine_dir_from_state(&state)?;
    let bytes = BASE64
        .decode(bytes_base64.trim())
        .map_err(|_| "Invalid base64 payload for quarantine.".to_string())?;
    let stored = store_quarantined_bytes_in_dir(
        &qdir,
        &file_id,
        &expected_sha256_hex,
        &sanitized_filename,
        &bytes,
    )?;
    Ok(stored
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("quarantined.qbin")
        .to_string())
}

#[tauri::command]
fn quarantine_read_for_save(
    state: State<'_, AppState>,
    file_id: String,
) -> Result<String, String> {
    let qdir = quarantine_dir_from_state(&state)?;
    let plain = load_quarantined_bytes_in_dir(&qdir, &file_id)?;
    Ok(BASE64.encode(plain))
}

#[tauri::command]
async fn quarantine_export_saf(
    state: State<'_, AppState>,
    file_id: String,
    sanitized_filename: String,
    mime_type: String,
) -> Result<bool, String> {
    let qdir = quarantine_dir_from_state(&state)?;
    let safe_name = sanitize_windows_filename(&sanitized_filename);
    if is_blocked_executable_filename(&safe_name) {
        return Err("Executable/script file types are blocked from export.".to_string());
    }
    let clean_mime = if mime_type.trim().is_empty()
        || mime_type.len() > 128
        || mime_type
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        "application/octet-stream".to_string()
    } else {
        mime_type.trim().to_string()
    };
    let bytes = load_quarantined_bytes_in_dir(&qdir, &file_id)?;
    #[cfg(target_os = "android")]
    {
        android_bridge::save_file_via_saf(safe_name, clean_mime, bytes).await
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = (safe_name, clean_mime, bytes);
        Err("Android Storage Access Framework export is only available on Android.".to_string())
    }
}

#[tauri::command]
fn quarantine_delete_file(
    state: State<'_, AppState>,
    file_id: String,
) -> Result<bool, String> {
    let qdir = quarantine_dir_from_state(&state)?;
    let target = quarantine_resolve_safe_path(&qdir, &file_id)?;
    if !target.exists() {
        return Ok(false);
    }
    std::fs::remove_file(&target).map_err(|e| format!("Failed to delete quarantined file: {e}"))?;
    Ok(true)
}

#[tauri::command]
async fn save_file_saf(
    filename: String,
    mime_type: String,
    bytes_base64: String,
) -> Result<bool, String> {
    let safe_name = sanitize_windows_filename(&filename);
    if safe_name.is_empty() || safe_name.len() > 180 {
        return Err("Invalid export filename.".to_string());
    }
    let clean_mime = if mime_type.trim().is_empty()
        || mime_type.len() > 128
        || mime_type
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        "application/octet-stream".to_string()
    } else {
        mime_type.trim().to_string()
    };
    let bytes = BASE64
        .decode(bytes_base64.trim())
        .map_err(|_| "Invalid base64 payload for file export.".to_string())?;
    if bytes.is_empty() || bytes.len() > MAX_SAF_EXPORT_BYTES {
        return Err("Export payload size is empty or exceeds 100 MiB limit.".to_string());
    }
    #[cfg(target_os = "android")]
    {
        android_bridge::save_file_via_saf(safe_name, clean_mime, bytes).await
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = (safe_name, clean_mime, bytes);
        Err("Android Storage Access Framework export is only available on Android.".to_string())
    }
}

#[tauri::command]
fn show_android_notification(
    notification_id: i32,
    title: String,
    body: String,
    channel: Option<String>,
) -> Result<(), String> {
    let safe_title: String = title
        .chars()
        .filter(|c| !c.is_control())
        .take(120)
        .collect();
    let safe_body: String = body.chars().filter(|c| !c.is_control()).take(240).collect();
    if safe_title.trim().is_empty() {
        return Err("Notification title cannot be empty.".to_string());
    }
    let clean_channel = match channel.as_deref() {
        Some("transfers") => "transfers",
        _ => "messages",
    };
    #[cfg(target_os = "android")]
    {
        android_bridge::show_notification(notification_id, &safe_title, &safe_body, clean_channel)
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = (notification_id, safe_title, safe_body, clean_channel);
        Ok(())
    }
}

#[tauri::command]
fn set_transfer_foreground_service(
    active: bool,
    title: String,
    progress_text: String,
    progress_pct: Option<i32>,
) -> Result<(), String> {
    let safe_title: String = title
        .chars()
        .filter(|c| !c.is_control())
        .take(100)
        .collect();
    let safe_text: String = progress_text
        .chars()
        .filter(|c| !c.is_control())
        .take(140)
        .collect();
    #[cfg(target_os = "android")]
    {
        android_bridge::set_transfer_foreground_service(
            active,
            &safe_title,
            &safe_text,
            progress_pct,
        )
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = (active, safe_title, safe_text, progress_pct);
        Ok(())
    }
}

#[cfg(target_os = "android")]
fn install_android_panic_hook() {
    static HOOK_ONCE: std::sync::Once = std::sync::Once::new();
    HOOK_ONCE.call_once(|| {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            eprintln!("[devchat-android] Rust panic: {info}");
            prev(info);
        }));
    });
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    #[cfg(target_os = "android")]
    install_android_panic_hook();

    let lan_mesh = Arc::new(RwLock::new(None));
    let lan_mesh_setup = Arc::clone(&lan_mesh);
    let lan_mesh_error = Arc::new(RwLock::new(None));
    let lan_mesh_error_setup = Arc::clone(&lan_mesh_error);
    let bulk_tcp = Arc::new(RwLock::new(None));
    let bulk_tcp_setup = Arc::clone(&bulk_tcp);
    let p2p_mesh = Arc::new(RwLock::new(None));
    let p2p_mesh_setup = Arc::clone(&p2p_mesh);
    let p2p_mesh_error = Arc::new(RwLock::new(None));
    let p2p_mesh_error_setup = Arc::clone(&p2p_mesh_error);
    let p2p_relay_config = Arc::new(RwLock::new(RelayConfig::default()));
    let peer_relay = Arc::new(PeerRelayService::new(false, cfg!(target_os = "android")));
    let connection_registry = Arc::new(ConnectionRegistry::default());
    let reg_setup = Arc::clone(&connection_registry);
    let verifier = Arc::new(Mutex::new(IncomingVerifier::new(
        QueueLimits::platform_default(),
    )));
    let verifier_setup = Arc::clone(&verifier);

    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .setup(move |app| {
            let app_handle = app.handle().clone();
            let db_path_res = resolve_db_path(&app_handle);
            let (store_res, p2p_key_opt, p2p_key_copy, initial_vault_error) = match &db_path_res {
                Ok(db_path) => {
                    let store_res = LocalStore::open(db_path)
                        .map_err(|e| format!("Failed to open protected local database: {e}"));
                    let key_res = load_or_create_p2p_secret_key(db_path);
                    let store_err = store_res.as_ref().err().cloned();
                    match key_res {
                        Ok(secret) => {
                            let bytes = secret.0;
                            (store_res, Some(secret), Some(bytes), store_err)
                        }
                        Err(key_err) => (store_res, None, None, store_err.or(Some(key_err))),
                    }
                }
                Err(path_err) => (Err(path_err.clone()), None, None, Some(path_err.clone())),
            };

            let shared_store = Arc::new(Mutex::new(store_res));
            let store_for_p2p = Arc::clone(&shared_store);
            let store_for_tcp = Arc::clone(&shared_store);
            let store_for_lan = Arc::clone(&shared_store);
            let verifier_for_p2p = Arc::clone(&verifier_setup);
            let verifier_for_tcp = Arc::clone(&verifier_setup);
            let verifier_for_lan = Arc::clone(&verifier_setup);

            app.manage(AppState {
                store: shared_store,
                db_path: Mutex::new(db_path_res),
                vault_error: Mutex::new(initial_vault_error.clone()),
                lan_mesh,
                lan_mesh_error,
                bulk_tcp,
                p2p_mesh,
                p2p_mesh_error,
                p2p_secret_key: Mutex::new(p2p_key_opt),
                p2p_relay_config,
                peer_relay,
                connection_registry,
                verifier,
                reset_status: Arc::new(Mutex::new(AccountResetStatus::Idle)),
            });

            #[cfg(target_os = "android")]
            android_bridge::register_android_runtime(
                app_handle.clone(),
                Arc::clone(&p2p_mesh_setup),
            );

            if let Some(key_bytes) = p2p_key_copy {
                let p2p_app_handle = app_handle.clone();
                let p2p_err_handle = Arc::clone(&p2p_mesh_error_setup);
                tauri::async_runtime::spawn(async move {
                    if let Err(err) = start_p2p_mesh_with_key(
                        p2p_app_handle,
                        p2p_mesh_setup,
                        p2p_err_handle.clone(),
                        reg_setup,
                        verifier_for_p2p,
                        store_for_p2p,
                        RelayConfig::default(),
                        key_bytes,
                    )
                    .await
                    {
                        *p2p_err_handle.write().await = Some(err);
                    }
                });
            } else if let Some(vault_err) = initial_vault_error {
                let p2p_err_handle = Arc::clone(&p2p_mesh_error_setup);
                tauri::async_runtime::spawn(async move {
                    *p2p_err_handle.write().await = Some(vault_err);
                });
            }
            let tcp_app_handle = app_handle.clone();
            tauri::async_runtime::spawn(async move {
                let emitter = tcp_app_handle;
                if let Ok(handle) = BulkTcpHandle::start(move |packet_json, source_addr| {
                    let ctx = IngressContext {
                        source_addr: source_addr.to_string(),
                        lane: TrafficLane::Bulk,
                        path_kind: TransportPathKind::LanDirect,
                        sender_endpoint_id: None,
                        now_ms: unix_now_ms() as u64,
                        is_sync_replay: false,
                    };
                    process_inbound_with_verifier(&emitter, &verifier_for_tcp, &store_for_tcp, &packet_json, ctx);
                })
                .await
                {
                    let mut guard = bulk_tcp_setup.write().await;
                    *guard = Some(handle);
                }
            });
            tauri::async_runtime::spawn(async move {
                let emitter = app_handle.clone();
                match LanMeshHandle::start(move |packet_json, source_addr| {
                    let ctx = IngressContext {
                        source_addr: source_addr.to_string(),
                        lane: TrafficLane::Control,
                        path_kind: TransportPathKind::LanDirect,
                        sender_endpoint_id: None,
                        now_ms: unix_now_ms() as u64,
                        is_sync_replay: false,
                    };
                    process_inbound_with_verifier(&emitter, &verifier_for_lan, &store_for_lan, &packet_json, ctx);
                })
                .await
                {
                    Ok(handle) => {
                        let mut guard = lan_mesh_setup.write().await;
                        *guard = Some(handle);
                    }
                    Err(err) => {
                        let mut err_guard = lan_mesh_error_setup.write().await;
                        *err_guard = Some(format!("LAN UDP socket unavailable: {err}"));
                    }
                }
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_runtime_info,
            list_windows_adapters,
            load_workspace,
            save_workspace,
            clear_workspace,
            get_account_reset_status,
            retry_vault_unlock,
            sync_verifier_rooms,
            drain_verifier_events,
            mark_verifier_sync_active,
            load_spooled_verified_messages,
            load_spooled_verified_messages_page,
            prune_expired_spooled_verified_messages,
            ack_spooled_verified_message,
            record_verifier_seen_message,
            index_message_fts,
            search_room_fts,
            delete_room_fts,
            ack_pending_sync_notices,
            get_workspace_revision,
            commit_workspace_with_acks,
            is_message_committed_for_account,
            load_due_ack_intents,
            update_ack_intent,
            enqueue_verified_reack_intent,
            delete_room_state_for_account,
            broadcast_lan_packet,
            send_unicast_lan_packet,
            send_bulk_tcp_packet,
            get_peer_connections,
            set_resource_profile,
            connect_and_send_p2p_packet,
            punch_p2p_peer,
            coordinate_p2p_punch_session,
            cancel_p2p_punch_session,
            disconnect_p2p_peer,
            configure_p2p_relay,
            sync_peer_relay_room_members,
            evaluate_peer_relay,
            take_cli_staged_file,
            validate_localhost_share,
            announce_rendezvous,
            lookup_rendezvous_peer,
            lookup_rendezvous_author,
            lookup_rendezvous_room,
            check_rendezvous_health,
            notify_network_changed,
            acquire_lan_multicast_lock,
            scan_qr_code,
            save_file_saf,
            quarantine_store_file,
            quarantine_read_for_save,
            quarantine_export_saf,
            quarantine_delete_file,
            show_android_notification,
            set_transfer_foreground_service
        ])
        .run(tauri::generate_context!())
        .expect("error while running DevChat Windows desktop application");
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestAeadVault {
        key_base64: String,
        deleted: std::sync::atomic::AtomicBool,
    }

    impl TestAeadVault {
        fn random() -> Self {
            Self {
                key_base64: devchat_crypto::generate_room_key_base64(),
                deleted: std::sync::atomic::AtomicBool::new(false),
            }
        }

        fn delete_key(&self) {
            self.deleted.store(true, std::sync::atomic::Ordering::SeqCst);
        }

        fn is_deleted(&self) -> bool {
            self.deleted.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl devchat_crypto::vault::SecretVault for TestAeadVault {
        fn backend_name(&self) -> &'static str {
            "test-xchacha20-poly1305"
        }

        fn is_os_backed(&self) -> bool {
            false
        }

        fn protect(&self, plaintext: &[u8]) -> Result<Vec<u8>, devchat_crypto::CryptoError> {
            if self.is_deleted() {
                return Err(devchat_crypto::CryptoError::InvalidKey);
            }
            let ct = devchat_crypto::encrypt_room_payload(
                &self.key_base64,
                b"devchat-test-aead-vault-v1",
                plaintext,
            )?;
            Ok(ct.into_bytes())
        }

        fn unprotect(&self, ciphertext: &[u8]) -> Result<Vec<u8>, devchat_crypto::CryptoError> {
            if self.is_deleted() {
                return Err(devchat_crypto::CryptoError::DecryptionFailed);
            }
            let hex_str = std::str::from_utf8(ciphertext)
                .map_err(|_| devchat_crypto::CryptoError::DecryptionFailed)?;
            devchat_crypto::decrypt_room_payload(
                &self.key_base64,
                b"devchat-test-aead-vault-v1",
                hex_str,
            )
        }
    }

    #[test]
    fn redacts_full_db_path_to_filename() {
        for (raw, expected) in [
            (r"C:\Users\secret_user\AppData\Local\DevChat\devchat.db", "devchat.db"),
            ("C:/Users/secret_user/AppData/Local/DevChat/devchat.db", "devchat.db"),
            ("/home/user/.local/share/devchat/devchat.db", "devchat.db"),
            ("devchat.db", "devchat.db"),
            ("", "devchat.db"),
            (r"C:\Users\secret_user\AppData\Local\DevChat\devchat.db\", "devchat.db"),
            ("/home/user/.local/share/devchat/devchat.db/", "devchat.db"),
            (r"C:\", "devchat.db"),
            ("/", "devchat.db"),
        ] {
            let p = PathBuf::from(raw);
            let redacted = redacted_db_filename(&p);
            assert_eq!(redacted, expected, "input={raw}");
            assert!(!redacted.contains('\\') && !redacted.contains('/'));
        }
    }

    #[test]
    fn validates_workspace_payload_boundary() {
        assert!(validate_workspace_payload(r#"{"version":2}"#).is_ok());
        assert!(validate_workspace_payload("").is_err());
        assert!(validate_workspace_payload("[]").is_err());
        assert!(validate_workspace_payload("{not json}").is_err());
        let oversized = format!(
            r#"{{"pad":"{}"}}"#,
            "x".repeat(MAX_WORKSPACE_JSON_BYTES + 1)
        );
        assert!(validate_workspace_payload(&oversized).is_err());
        assert!(validate_workspace_payload(
            r#"{"identity":{"authorId":"a","displayName":"Alice","publicKeyJwk":{"kty":"EC","crv":"P-256","x":"x1","y":"y1"},"privateKeyJwk":{"kty":"EC","crv":"P-256","x":"x1","y":"y1","d":"d1"}}}"#
        )
        .is_ok());
        assert!(validate_workspace_payload(
            r#"{"identity":{"authorId":"a","displayName":"Alice","publicKeyJwk":{"x":"x1","y":"y1"},"privateKeyJwk":{"x":"x2","y":"y1","d":"d1"}}}"#
        )
        .is_err());
    }

    #[test]
    fn validates_fts_and_identifier_inputs() {
        assert!(validate_identifier("alice:1", "Message ID").is_ok());
        assert!(validate_identifier("", "Message ID").is_err());
        assert!(validate_identifier("alice\0:1", "Message ID").is_err());
        assert!(validate_identifier(&"a".repeat(MAX_IDENTIFIER_BYTES + 1), "Message ID").is_err());

        assert!(validate_author_name("Alice").is_ok());
        assert!(validate_author_name("   ").is_err());
        assert!(validate_author_name("Alice\n").is_err());

        assert!(validate_fts_body("hello").is_ok());
        assert!(validate_fts_body("a\0b").is_err());
        assert!(validate_fts_body(&"x".repeat(MAX_FTS_BODY_BYTES + 1)).is_err());

        assert!(validate_search_query("alice").is_ok());
        assert!(validate_search_query("a\x07b").is_err());
        assert!(validate_search_query(&"q".repeat(MAX_SEARCH_QUERY_BYTES + 1)).is_err());
    }

    #[test]
    fn validates_outbound_lan_json_boundary() {
        assert!(validate_outbound_lan_json(r#"{"type":"hello","senderId":"a"}"#).is_ok());
        assert!(validate_outbound_lan_json("").is_err());
        assert!(validate_outbound_lan_json("[]").is_err());
        assert!(validate_outbound_lan_json(r#"{"senderId":"a"}"#).is_err());
        assert!(validate_outbound_lan_json(r#"{"type":""}"#).is_err());
        let oversized = format!(
            r#"{{"type":"hello","pad":"{}"}}"#,
            "x".repeat(MAX_UDP_PACKET_BYTES)
        );
        assert!(validate_outbound_lan_json(&oversized).is_err());
    }

    #[test]
    fn enforces_cli_constant_time_token_and_localhost_share_bounds() {
        assert!(constant_time_eq(b"secret-token-123", b"secret-token-123"));
        assert!(!constant_time_eq(b"secret-token-123", b"secret-token-124"));
        assert!(!constant_time_eq(b"short", b"longer"));

        assert!(validate_localhost_share_config(3000, 15, false, true).is_ok());
        assert!(validate_localhost_share_config(80, 15, false, true).is_err());
        assert!(validate_localhost_share_config(3000, 0, false, true).is_err());
        assert!(validate_localhost_share_config(3000, 180, false, true).is_err());
        assert!(validate_localhost_share_config(3000, 15, true, true).is_err());
        assert!(validate_localhost_share_config(3000, 15, false, false).is_err());
    }

    #[test]
    fn validates_bulk_tcp_targets_and_frames() {
        assert!(validate_bulk_tcp_target("192.168.1.42:41740").is_ok());
        assert!(validate_bulk_tcp_target("127.0.0.1:41740").is_ok());
        assert!(validate_bulk_tcp_target("0.0.0.0:41740").is_err());
        assert!(validate_bulk_tcp_target("224.0.0.1:41740").is_err());
        assert!(validate_bulk_tcp_target("192.168.1.42:0").is_err());
        assert!(validate_lan_udp_target("192.168.1.42:41739").is_ok());
        assert!(validate_lan_udp_target("[2001:db8::1]:41739").is_ok());
        assert!(validate_lan_udp_target("0.0.0.0:41739").is_err());
        assert!(validate_lan_udp_target("192.168.1.42:0").is_err());
        assert!(validate_outbound_bulk_tcp_json(r#"{"type":"file_chunk","chunkIndex":1}"#).is_ok());
        assert!(validate_outbound_bulk_tcp_json(r#"{"type":"data","body":"hi"}"#).is_err());
    }

    #[test]
    fn validates_rendezvous_server_input_bounds() {
        assert_eq!(
            validate_rendezvous_server_input("192.168.1.10:8787").unwrap(),
            "192.168.1.10:8787"
        );
        assert!(validate_rendezvous_server_input("rendezvous.devchat.example:8787").is_ok());
        assert!(validate_rendezvous_server_input("https://rendezvous.devchat.example").is_ok());
        assert!(
            validate_rendezvous_server_input("https://rendezvous.devchat.example:8443").is_ok()
        );
        assert!(
            validate_rendezvous_server_input("http://rendezvous.devchat.example:8787").is_err()
        );
        assert!(validate_rendezvous_server_input("no-port").is_err());
        assert!(validate_rendezvous_server_input("https://host:8787/path").is_err());
        assert!(validate_rendezvous_server_input("bad\nhost:8787").is_err());
    }

    #[test]
    fn preserves_corrupted_p2p_key_file_instead_of_overwriting_with_ephemeral() {
        let unique = format!(
            "devchat-p2p-key-test-{}-{}",
            std::process::id(),
            unix_now_ms()
        );
        let dir = std::env::temp_dir().join(unique);
        std::fs::create_dir_all(&dir).expect("create temp test dir");
        let db_path = dir.join("devchat.db");
        let key_path = dir.join("devchat_p2p.key");
        let sentinel = b"corrupted-or-unsealable-key-bytes".to_vec();
        std::fs::write(&key_path, &sentinel).expect("write sentinel sealed key");

        let res = load_or_create_p2p_secret_key(&db_path);
        assert!(
            res.is_err(),
            "corrupted key must fail instead of returning ephemeral key"
        );
        assert_eq!(
            std::fs::read(&key_path).expect("sealed key file preserved"),
            sentinel
        );
        assert!(!dir.join("devchat_p2p.key.tmp").exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ensure_private_db_dir_creates_directory_and_rejects_file_parent() {
        let unique = format!(
            "devchat-db-dir-test-{}-{}",
            std::process::id(),
            unix_now_ms()
        );
        let dir = std::env::temp_dir().join(unique);
        std::fs::create_dir_all(&dir).expect("create temp test dir");

        let ok_path = ensure_private_db_dir(&dir).expect("should create DevChat dir");
        assert_eq!(ok_path, dir.join("DevChat").join("devchat.db"));
        assert!(dir.join("DevChat").is_dir());

        let conflict_dir = dir.join("conflict");
        std::fs::create_dir_all(&conflict_dir).expect("create conflict dir");
        std::fs::write(conflict_dir.join("DevChat"), b"not-a-dir").expect("create blocking file");
        assert!(ensure_private_db_dir(&conflict_dir).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn p2p_key_first_creation_persists_reloads_and_preserves_on_tampering() {
        if !platform_default_vault().is_os_backed() {
            return;
        }
        let unique = format!(
            "devchat-p2p-roundtrip-test-{}-{}",
            std::process::id(),
            unix_now_ms()
        );
        let dir = std::env::temp_dir().join(unique);
        let db_path = ensure_private_db_dir(&dir).expect("create DevChat test dir");
        let key_path = db_path.with_file_name("devchat_p2p.key");

        let created = load_or_create_p2p_secret_key(&db_path).expect("first-time key creation");
        assert!(key_path.is_file(), "sealed key file must be persisted");
        assert!(!db_path.with_file_name("devchat_p2p.key.tmp").exists());

        let reloaded = load_or_create_p2p_secret_key(&db_path).expect("reload existing key");
        assert_eq!(
            created.0, reloaded.0,
            "reloaded key must match original identity"
        );

        // Tamper with sealed bytes; recovery must fail closed and preserve the file on disk.
        let mut sealed = std::fs::read(&key_path).expect("read sealed key");
        assert!(!sealed.is_empty());
        let last = sealed.len() - 1;
        sealed[last] ^= 0x5A;
        std::fs::write(&key_path, &sealed).expect("write tampered sealed key");

        assert!(
            load_or_create_p2p_secret_key(&db_path).is_err(),
            "tampered key file must fail without replacement"
        );
        assert_eq!(
            std::fs::read(&key_path).expect("tampered sealed key file remains untouched"),
            sealed
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn validates_relay_config_rejects_empty_custom_and_accepts_default_public() {
        assert!(validate_relay_config(&RelayConfig::default()).is_ok());
        assert!(validate_relay_config(&RelayConfig {
            mode: RelayConfigMode::Disabled,
            custom_relay_urls: vec![],
            insecure_skip_relay_cert_verify: false,
        })
        .is_ok());
        assert!(validate_relay_config(&RelayConfig {
            mode: RelayConfigMode::Custom,
            custom_relay_urls: vec![],
            insecure_skip_relay_cert_verify: false,
        })
        .is_err());
        assert!(validate_relay_config(&RelayConfig {
            mode: RelayConfigMode::Custom,
            custom_relay_urls: vec!["http://insecure.example".to_string()],
            insecure_skip_relay_cert_verify: false,
        })
        .is_err());
        assert!(validate_relay_config(&RelayConfig {
            mode: RelayConfigMode::Custom,
            custom_relay_urls: vec!["https://relay.example.com".to_string()],
            insecure_skip_relay_cert_verify: false,
        })
        .is_ok());
        assert!(validate_relay_config(&RelayConfig {
            mode: RelayConfigMode::Custom,
            custom_relay_urls: vec![
                "turn:turn.example.com:3478?username=alice&password=secret".to_string()
            ],
            insecure_skip_relay_cert_verify: false,
        })
        .is_ok());
        assert!(validate_relay_config(&RelayConfig {
            mode: RelayConfigMode::Custom,
            custom_relay_urls: vec!["turn:alice:secret@turn.example.com:3478".to_string()],
            insecure_skip_relay_cert_verify: false,
        })
        .is_err());
    }

    #[test]
    fn enforces_quarantine_hash_magic_bytes_and_sealed_roundtrip() {
        let unique = format!("devchat-qtest-{}-{}", std::process::id(), unix_now_ms());
        let qdir = std::env::temp_dir().join(unique);
        let payload = b"Safe documentation content for DevChat.".to_vec();
        let hash_hex = hex::encode(Sha256::digest(&payload));

        let test_vault = TestAeadVault::random();
        let wrong_vault = TestAeadVault::random();

        assert!(store_quarantined_bytes_with_vault(
            &qdir,
            "file_exec01",
            &hash_hex,
            "malware.exe",
            &payload,
            &test_vault,
        )
        .is_err());

        let fake_exe = b"MZ\x90\x00not_a_text_file".to_vec();
        let fake_hash = hex::encode(Sha256::digest(&fake_exe));
        assert!(store_quarantined_bytes_with_vault(
            &qdir,
            "file_mztest01",
            &fake_hash,
            "readme.txt",
            &fake_exe,
            &test_vault,
        )
        .is_err());

        assert!(store_quarantined_bytes_with_vault(
            &qdir,
            "../evil",
            &hash_hex,
            "notes.txt",
            &payload,
            &test_vault,
        )
        .is_err());

        assert!(store_quarantined_bytes_with_vault(
            &qdir,
            "file_good0001",
            &"0".repeat(64),
            "notes.txt",
            &payload,
            &test_vault,
        )
        .is_err());

        let stored_path = store_quarantined_bytes_with_vault(
            &qdir,
            "file_good0001",
            &hash_hex,
            "../../notes.txt",
            &payload,
            &test_vault,
        )
        .expect("store valid file into quarantine");
        assert!(stored_path.ends_with("file_good0001.qbin"));
        let loaded = load_quarantined_bytes_with_vault(&qdir, "file_good0001", &test_vault)
            .expect("load unsealed file");
        assert_eq!(loaded, payload);

        // Wrong AEAD key must fail cleanly.
        assert!(load_quarantined_bytes_with_vault(&qdir, "file_good0001", &wrong_vault).is_err());

        // Tampered ciphertext must fail authentication.
        let original_sealed = std::fs::read(&stored_path).unwrap();
        let mut tampered = original_sealed.clone();
        let last = tampered.len() - 1;
        tampered[last] = if tampered[last] == b'0' { b'1' } else { b'0' };
        std::fs::write(&stored_path, &tampered).unwrap();
        assert!(load_quarantined_bytes_with_vault(&qdir, "file_good0001", &test_vault).is_err());

        // Truncated/corrupted payload must fail cleanly.
        std::fs::write(&stored_path, b"corrupt").unwrap();
        assert!(load_quarantined_bytes_with_vault(&qdir, "file_good0001", &test_vault).is_err());

        let _ = std::fs::remove_dir_all(&qdir);
    }

    #[test]
    fn reset_file_cleanup_removes_existing_files_and_accepts_missing_files() {
        let temp = std::env::temp_dir().join(format!(
            "devchat-reset-cleanup-{}-{}.tmp",
            std::process::id(),
            unix_now_ms()
        ));
        std::fs::write(&temp, b"test").expect("create test file");
        remove_file_if_exists(&temp).expect("remove existing file");
        assert!(!temp.exists());
        remove_file_if_exists(&temp).expect("missing file should be harmless");
    }

    #[test]
    fn reset_sidecar_names_follow_the_actual_database_filename() {
        let db_path = std::path::Path::new("/tmp/custom-devchat.sqlite");
        let db_name = db_path.file_name().unwrap().to_string_lossy();
        assert_eq!(
            db_path.with_file_name(format!("{db_name}-wal")),
            std::path::PathBuf::from("/tmp/custom-devchat.sqlite-wal")
        );
        assert_eq!(
            db_path.with_file_name(format!("{db_name}-shm")),
            std::path::PathBuf::from("/tmp/custom-devchat.sqlite-shm")
        );
    }

    #[test]
    fn failed_notice_emit_preserves_required_notices_and_recovers_via_retry_and_durable_spool() {
        let store = Arc::new(Mutex::new(Ok(LocalStore::open_in_memory().unwrap())));
        let verifier = Arc::new(Mutex::new(devchat_net::verifier::IncomingVerifier::new(
            devchat_net::verifier::QueueLimits::android(),
        )));

        {
            let mut guard = verifier.lock().unwrap();
            for i in 0..(devchat_net::verifier::MAX_REQUIRED_SYNC_NOTICES + 2) {
                let evt = VerifiedEvent::UnknownSenderNeedsLogSync {
                    room_id: "room-sync".to_string(),
                    sender_id: format!("peer-{i}"),
                };
                if let Err(overflow) = guard.push_notice(evt) {
                    persist_required_notice_to_store(&store, &overflow).unwrap();
                }
            }
        }

        // First flush fails on the very first event -> requeues cleanly and keeps remaining notices safe
        let mut attempt = 0usize;
        let needs_retry = flush_verifier_events_with_emitter(&verifier, &store, |_| {
            attempt += 1;
            Err("webview unavailable".to_string())
        });
        assert!(needs_retry);
        assert_eq!(attempt, 1);

        // Next retry succeeds -> delivers all in-memory required notices AND all overflow durable notices cleanly
        let mut delivered_senders = Vec::new();
        let still_needs_retry = flush_verifier_events_with_emitter(&verifier, &store, |evt| {
            if let VerifiedEvent::UnknownSenderNeedsLogSync { sender_id, .. } = evt {
                delivered_senders.push(sender_id.clone());
            }
            Ok(())
        });
        assert!(!still_needs_retry);
        assert_eq!(
            delivered_senders.len(),
            devchat_net::verifier::MAX_REQUIRED_SYNC_NOTICES + 2
        );
        assert!(delivered_senders.contains(&"peer-0".to_string()));
        assert!(delivered_senders.contains(&format!("peer-{}", devchat_net::verifier::MAX_REQUIRED_SYNC_NOTICES + 1)));
    }

    #[test]
    fn durable_notices_handle_db_write_read_ack_errors_restart_and_duplicates() {
        let locked_store: Arc<Mutex<Result<LocalStore, String>>> =
            Arc::new(Mutex::new(Err("disk io error".to_string())));
        let evt = VerifiedEvent::UnknownSenderNeedsLogSync {
            room_id: "r-err".to_string(),
            sender_id: "p-err".to_string(),
        };
        assert!(persist_required_notice_to_store(&locked_store, &evt).is_err());

        let verifier = Arc::new(Mutex::new(devchat_net::verifier::IncomingVerifier::new(
            devchat_net::verifier::QueueLimits::android(),
        )));
        let read_fail_retry = flush_verifier_events_with_ops(
            &verifier,
            |_| Ok(()),
            |_| Err("sqlite read busy".to_string()),
            |_, _| Ok(true),
            |_| Ok(()),
        );
        assert!(read_fail_retry);

        verifier.lock().unwrap().push_notice(evt.clone()).unwrap();
        let mut ack_fail_delivered = 0usize;
        let ack_fail_retry = flush_verifier_events_with_ops(
            &verifier,
            |_| Ok(()),
            |_| Ok(vec![("r-err".to_string(), "p-err".to_string())]),
            |_, _| Err("sqlite ack locked".to_string()),
            |_| {
                ack_fail_delivered += 1;
                Ok(())
            },
        );
        assert!(ack_fail_retry);
        assert_eq!(ack_fail_delivered, 1);

        let db_path = std::env::temp_dir().join(format!(
            "devchat-and-notice-restart-{}-{}.db",
            std::process::id(),
            unix_now_ms()
        ));
        {
            let opened = Arc::new(Mutex::new(Ok(LocalStore::open(&db_path).unwrap())));
            persist_required_notice_to_store(&opened, &evt).unwrap();
            persist_required_notice_to_store(&opened, &evt).unwrap();
        }
        let reopened_store = Arc::new(Mutex::new(Ok(LocalStore::open(&db_path).unwrap())));
        let fresh_verifier = Arc::new(Mutex::new(devchat_net::verifier::IncomingVerifier::new(
            devchat_net::verifier::QueueLimits::android(),
        )));
        fresh_verifier.lock().unwrap().push_notice(evt.clone()).unwrap();
        let drained = drain_verifier_events_with_store(&fresh_verifier, &reopened_store).unwrap();
        assert_eq!(drained.len(), 1);
        assert!(matches!(
            &drained[0],
            VerifiedEvent::UnknownSenderNeedsLogSync { room_id, sender_id }
                if room_id == "r-err" && sender_id == "p-err"
        ));
        // Before explicit ACK, durable notice remains safely queued across repeated drains.
        assert_eq!(
            drain_verifier_events_with_store(&fresh_verifier, &reopened_store)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            ack_pending_sync_notices_with_store(
                &reopened_store,
                vec![("r-err".to_string(), "p-err".to_string())],
            )
            .unwrap(),
            1
        );
        assert!(drain_verifier_events_with_store(&fresh_verifier, &reopened_store)
            .unwrap()
            .is_empty());

        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_file(db_path.with_file_name(format!(
            "{}-wal",
            db_path.file_name().unwrap().to_string_lossy()
        )));
        let _ = std::fs::remove_file(db_path.with_file_name(format!(
            "{}-shm",
            db_path.file_name().unwrap().to_string_lossy()
        )));
    }

    #[test]
    fn android_reset_recovers_and_rolls_back_across_all_injected_failure_stages() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let dir = std::env::temp_dir().join(format!(
                "devchat-and-reset-{}-{}",
                std::process::id(),
                unix_now_ms()
            ));
            std::fs::create_dir_all(dir.join("quarantine")).unwrap();
            let db_path = dir.join("devchat.db");

            let old_key = [11u8; 32];
            let new_key = [22u8; 32];
            let active_vault = Arc::new(Mutex::new(Arc::new(TestAeadVault::random())));
            let init_store = {
                let v = Arc::clone(&*active_vault.lock().unwrap());
                LocalStore::open_in_memory_with_vault(v).unwrap()
            };
            init_store
                .save_workspace_json(r#"{"identity":{"authorId":"old-a"}}"#, 1000)
                .unwrap();

            let store = Mutex::new(Ok(init_store));
            let verifier = Mutex::new(devchat_net::verifier::IncomingVerifier::new(
                devchat_net::verifier::QueueLimits::android(),
            ));
            verifier
                .lock()
                .unwrap()
                .push_notice(VerifiedEvent::UnknownSenderNeedsLogSync {
                    room_id: "r1".to_string(),
                    sender_id: "p1".to_string(),
                })
                .unwrap();
            let p2p_mesh_error = RwLock::new(None);
            let p2p_secret_key = Mutex::new(Some(ZeroizedP2pSecret(old_key)));
            let vault_error = Mutex::new(None);
            let reset_status = Mutex::new(AccountResetStatus::Idle);
            let active_mesh_key = Arc::new(Mutex::new(Some(old_key)));

            async fn invoke_stage(
                db_path: &Path,
                store: &Mutex<Result<LocalStore, String>>,
                verifier: &Mutex<IncomingVerifier>,
                p2p_mesh_error: &RwLock<Option<String>>,
                p2p_secret_key: &Mutex<Option<ZeroizedP2pSecret>>,
                vault_error: &Mutex<Option<String>>,
                reset_status: &Mutex<AccountResetStatus>,
                active_mesh_key: &Arc<Mutex<Option<[u8; 32]>>>,
                active_vault: &Arc<Mutex<Arc<TestAeadVault>>>,
                new_key: [u8; 32],
                fail_qdir: bool,
                fail_keystore: bool,
                fail_file: bool,
                fail_reopen: bool,
                fail_mesh: bool,
            ) -> Result<(), String> {
                let mut rm_file = move |_: &Path| {
                    if fail_file {
                        Err("injected file unlink error".to_string())
                    } else {
                        Ok(())
                    }
                };
                let mut rm_dir = move |_: &Path| {
                    if fail_qdir {
                        Err("injected quarantine dir error".to_string())
                    } else {
                        Ok(())
                    }
                };
                let vault_del = Arc::clone(active_vault);
                let mut del_ks = move || {
                    if fail_keystore {
                        Err("injected Keystore error".to_string())
                    } else {
                        let mut guard = vault_del.lock().unwrap();
                        guard.delete_key();
                        *guard = Arc::new(TestAeadVault::random());
                        Ok(true)
                    }
                };
                let vault_open = Arc::clone(active_vault);
                let mut open_st = move |_: &Path| {
                    if fail_reopen && !fail_keystore {
                        Err("injected storage reopen error".to_string())
                    } else {
                        let v = Arc::clone(&*vault_open.lock().unwrap());
                        let s = LocalStore::open_in_memory_with_vault(v).unwrap();
                        if fail_keystore {
                            s.save_workspace_json(r#"{"identity":{"authorId":"old-a"}}"#, 1000)
                                .unwrap();
                        }
                        Ok(s)
                    }
                };
                let mut load_key = move |_: &Path| Ok(ZeroizedP2pSecret(new_key));
                let mesh_close = Arc::clone(active_mesh_key);
                let mut close_m = move || -> Pin<Box<dyn Future<Output = bool> + Send>> {
                    let m = Arc::clone(&mesh_close);
                    Box::pin(async move { m.lock().unwrap().take().is_some() })
                };
                let mesh_start = Arc::clone(active_mesh_key);
                let mut start_m = move |k: [u8; 32]| -> Pin<Box<dyn Future<Output = Result<String, String>> + Send>> {
                    let m = Arc::clone(&mesh_start);
                    Box::pin(async move {
                        if fail_mesh {
                            Err("injected P2P bind error".to_string())
                        } else {
                            *m.lock().unwrap() = Some(k);
                            Ok("new-eid".to_string())
                        }
                    })
                };
                let mut hooks = AndroidResetHooks {
                    remove_file: &mut rm_file,
                    remove_dir: &mut rm_dir,
                    delete_keystore_dek: &mut del_ks,
                    open_store: &mut open_st,
                    load_or_create_key: &mut load_key,
                    close_mesh: &mut close_m,
                    start_mesh: &mut start_m,
                };
                execute_staged_android_reset(
                    db_path,
                    store,
                    verifier,
                    p2p_mesh_error,
                    p2p_secret_key,
                    vault_error,
                    reset_status,
                    &mut hooks,
                )
                .await
            }

            // 1. Quarantine deletion fails -> old runtime untouched!
            let e1 = invoke_stage(&db_path, &store, &verifier, &p2p_mesh_error, &p2p_secret_key, &vault_error, &reset_status, &active_mesh_key, &active_vault, new_key, true, false, false, false, false).await.unwrap_err();
            assert!(e1.contains("quarantine_cleanup"));
            assert_eq!(*active_mesh_key.lock().unwrap(), Some(old_key));
            assert!(store.lock().unwrap().is_ok());

            // 2. Keystore deletion fails -> rolls back store AND old P2P mesh cleanly!
            let e2 = invoke_stage(&db_path, &store, &verifier, &p2p_mesh_error, &p2p_secret_key, &vault_error, &reset_status, &active_mesh_key, &active_vault, new_key, false, true, false, false, false).await.unwrap_err();
            assert!(e2.contains("keystore_delete"));
            assert_eq!(*active_mesh_key.lock().unwrap(), Some(old_key));
            assert!(store.lock().unwrap().as_ref().unwrap().load_workspace_json().unwrap().is_some());
            assert!(matches!(
                *reset_status.lock().unwrap(),
                AccountResetStatus::FailedRecoverable { rollback_restored: true, .. }
            ));

            // 3. File deletion fails -> enters FailedRecoverable, wipes secret key cleanly!
            let e3 = invoke_stage(&db_path, &store, &verifier, &p2p_mesh_error, &p2p_secret_key, &vault_error, &reset_status, &active_mesh_key, &active_vault, new_key, false, false, true, false, false).await.unwrap_err();
            assert!(e3.contains("file_cleanup"));
            assert!(p2p_secret_key.lock().unwrap().is_none());
            assert!(store.lock().unwrap().is_err());

            // 4. Storage reopen fails -> enters FailedRecoverable!
            let e4 = invoke_stage(&db_path, &store, &verifier, &p2p_mesh_error, &p2p_secret_key, &vault_error, &reset_status, &active_mesh_key, &active_vault, new_key, false, false, false, true, false).await.unwrap_err();
            assert!(e4.contains("storage_reopen"));
            assert!(p2p_secret_key.lock().unwrap().is_none());

            // 5. P2P restart fails -> storage ready, no stale mesh running, enters FailedRecoverable!
            let e5 = invoke_stage(&db_path, &store, &verifier, &p2p_mesh_error, &p2p_secret_key, &vault_error, &reset_status, &active_mesh_key, &active_vault, new_key, false, false, false, false, true).await.unwrap_err();
            assert!(e5.contains("p2p_restart"));
            assert!(active_mesh_key.lock().unwrap().is_none());
            assert!(store.lock().unwrap().is_ok());

            // 6. Clean retry completes recovery with brand-new identity key and never reuses old_key!
            invoke_stage(&db_path, &store, &verifier, &p2p_mesh_error, &p2p_secret_key, &vault_error, &reset_status, &active_mesh_key, &active_vault, new_key, false, false, false, false, false).await.unwrap();
            assert_eq!(*reset_status.lock().unwrap(), AccountResetStatus::Idle);
            assert_eq!(*active_mesh_key.lock().unwrap(), Some(new_key));
            assert_ne!(p2p_secret_key.lock().unwrap().as_ref().unwrap().0, old_key);
            assert_eq!(verifier.lock().unwrap().required_notice_len(), 0);

            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn route_verifier_immediate_event_enqueues_duplicates_and_required_notices() {
        let mut verifier = IncomingVerifier::new(QueueLimits::platform_default());
        let dup_msg = VerifiedMessage {
            spool_id: "sp-dup".to_string(),
            message_id: "bob:1".to_string(),
            room_id: "room-1".to_string(),
            epoch: 1,
            author_id: "bob".to_string(),
            author_name: "Bob".to_string(),
            sequence: 1,
            hlc: devchat_net::verifier::HlcValue {
                physical_ms: 1000,
                logical: 0,
            },
            kind_json: "{\"type\":\"text\"}".to_string(),
            reply_to_json: None,
            plaintext_body: "hi".to_string(),
            ciphertext_hex: "aa".to_string(),
            signature_hex: "bb".to_string(),
            commitment_hex: "c".repeat(64),
            source_addr: "127.0.0.1:41739".to_string(),
            path_kind: TransportPathKind::LanDirect,
            sender_endpoint_id: None,
        };
        let (p1, o1) = route_verifier_immediate_event(
            &mut verifier,
            VerifiedEvent::DuplicateCommitted(dup_msg.clone()),
            256,
        );
        assert!(p1.is_none() && o1.is_none());
        let (p2, o2) = route_verifier_immediate_event(
            &mut verifier,
            VerifiedEvent::DuplicateSpooled(dup_msg),
            256,
        );
        assert!(p2.is_none() && o2.is_none());
        let batch = verifier.queue.pop_batch(10);
        assert_eq!(batch.len(), 2);
        assert!(matches!(batch[0], VerifiedEvent::DuplicateCommitted(_)));
        assert!(matches!(batch[1], VerifiedEvent::DuplicateSpooled(_)));

        let (p3, o3) = route_verifier_immediate_event(
            &mut verifier,
            VerifiedEvent::UnknownSenderNeedsLogSync {
                room_id: "room-1".to_string(),
                sender_id: "charlie".to_string(),
            },
            128,
        );
        assert!(matches!(p3, Some(VerifiedEvent::UnknownSenderNeedsLogSync { .. })));
        assert!(o3.is_none());
        assert_eq!(verifier.required_notice_len(), 1);
    }
}
