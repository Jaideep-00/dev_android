#[cfg(target_os = "android")]
mod android_bridge;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use devchat_core::safety::sanitize_windows_filename;
use devchat_core::transport::{
    AdaptiveNetworkBudget, PeerTransportSnapshot, ResourceProfile, TrafficLane, TransportPathKind,
};
use devchat_core::types::NetworkInterfaceCandidate;
use devchat_crypto::dpapi::is_dpapi_active;
use devchat_crypto::vault::platform_default_vault;
use devchat_net::{
    build_endpoint_addr, enumerate_lan_interfaces, selected_lan_interface,
    validate_bulk_tcp_frame_with_type, validate_inbound_udp_frame, BulkTcpHandle,
    ConnectionRegistry, IrohMeshHandle, LanMeshHandle, PeerRelayService, RelayConfig,
    RelayConfigMode, RendezvousClient, SignedPeerAnnouncement, MAX_BULK_TCP_PACKET_BYTES,
    MAX_UDP_PACKET_BYTES,
};
use devchat_store::{FtsSearchHit, LocalStore, MAX_FTS_SEARCH_LIMIT};
use rand::RngCore;
use serde::Serialize;
use tauri::{Emitter, Manager, State};
#[cfg(not(target_os = "android"))]
use tokio::net::TcpStream;
use tokio::sync::RwLock;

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

struct AppState {
    store: Mutex<Result<LocalStore, String>>,
    db_path: PathBuf,
    vault_error: Mutex<Option<String>>,
    lan_mesh: Arc<RwLock<Option<LanMeshHandle>>>,
    lan_mesh_error: Arc<RwLock<Option<String>>>,
    bulk_tcp: Arc<RwLock<Option<BulkTcpHandle>>>,
    p2p_mesh: Arc<RwLock<Option<IrohMeshHandle>>>,
    p2p_secret_key: [u8; 32],
    p2p_relay_config: Arc<RwLock<RelayConfig>>,
    peer_relay: Arc<PeerRelayService>,
    connection_registry: Arc<ConnectionRegistry>,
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
    db_path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("devchat.db")
        .to_string()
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
    if !parsed.is_object() {
        return Err("Workspace payload must deserialize to a JSON object.".to_string());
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
    let addr: SocketAddr = target_addr
        .trim()
        .parse()
        .map_err(|_| "Invalid peer UDP endpoint address (expected IP:port or [IPv6]:port).".to_string())?;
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
        .ok_or_else(|| {
            "Bulk TCP packet must be an authenticated file transfer frame.".to_string()
        })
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
    relay_mode: RelayConfigMode,
    relay_urls: Vec<String>,
    lan_listening: bool,
    lan_error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct IncomingLanEvent {
    packet_json: String,
    source_addr: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct IncomingP2pEvent {
    packet_json: String,
    sender_endpoint_id: String,
    lane: TrafficLane,
    path_kind: TransportPathKind,
    source_addr: String,
}

fn load_or_create_p2p_secret_key(db_path: &Path) -> ([u8; 32], Option<String>) {
    let key_path = db_path.with_file_name("devchat_p2p.key");
    let vault = platform_default_vault();
    if key_path.exists() {
        match std::fs::read(&key_path) {
            Ok(sealed) => match vault.unprotect(&sealed) {
                Ok(raw) => match <[u8; 32]>::try_from(raw.as_slice()) {
                    Ok(arr) => return (arr, None),
                    Err(_) => {
                        let mut ephemeral = [0u8; 32];
                        rand::thread_rng().fill_bytes(&mut ephemeral);
                        return (
                            ephemeral,
                            Some("Sealed P2P transport key has invalid length; existing key file preserved.".to_string()),
                        );
                    }
                },
                Err(e) => {
                    let mut ephemeral = [0u8; 32];
                    rand::thread_rng().fill_bytes(&mut ephemeral);
                    return (
                        ephemeral,
                        Some(format!("Unable to unlock sealed P2P transport key ({e}); existing key preserved.")),
                    );
                }
            },
            Err(e) => {
                let mut ephemeral = [0u8; 32];
                rand::thread_rng().fill_bytes(&mut ephemeral);
                return (
                    ephemeral,
                    Some(format!("Unable to read P2P transport key ({e}).")),
                );
            }
        }
    }

    let mut fresh = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut fresh);
    if !vault.is_os_backed() {
        return (
            fresh,
            Some("OS-backed Keystore/DPAPI vault unavailable; P2P key is ephemeral.".to_string()),
        );
    }
    match vault.protect(&fresh) {
        Ok(sealed) => {
            if let Some(parent) = key_path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let tmp_path = key_path.with_file_name("devchat_p2p.key.tmp");
            if let Err(e) = std::fs::write(&tmp_path, &sealed)
                .and_then(|_| std::fs::rename(&tmp_path, &key_path).or_else(|_| std::fs::write(&key_path, &sealed)))
            {
                let _ = std::fs::remove_file(&tmp_path);
                return (
                    fresh,
                    Some(format!("Unable to persist sealed P2P transport key ({e}).")),
                );
            }
            (fresh, None)
        }
        Err(e) => (
            fresh,
            Some(format!("Unable to seal P2P transport key via OS vault ({e}).")),
        ),
    }
}

fn validate_relay_config(cfg: &RelayConfig) -> Result<(), String> {
    if cfg.custom_relay_urls.len() > 8 {
        return Err("Too many custom relay URLs (max 8).".to_string());
    }
    for url in &cfg.custom_relay_urls {
        if !devchat_net::signaling::validate_https_relay_url(url.trim()) {
            return Err(format!("Invalid HTTPS relay URL: {url}"));
        }
    }
    Ok(())
}

#[cfg(not(target_os = "android"))]
fn resolve_db_path(_app: &tauri::AppHandle) -> PathBuf {
    let base = dirs::data_local_dir().unwrap_or_else(|| PathBuf::from("."));
    base.join("DevChat").join("devchat.db")
}

#[cfg(target_os = "android")]
fn resolve_db_path(app: &tauri::AppHandle) -> PathBuf {
    let base = app
        .path()
        .app_local_data_dir()
        .or_else(|_| app.path().app_data_dir())
        .unwrap_or_else(|_| PathBuf::from("/data/local/tmp/devchat"));
    base.join("DevChat").join("devchat.db")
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
    let endpoint_id = {
        let guard = state.p2p_mesh.read().await;
        guard.as_ref().map(|h| h.endpoint_id_string())
    };
    let relay_cfg = state.p2p_relay_config.read().await.clone();
    let vault = platform_default_vault();
    let vault_error = state
        .vault_error
        .lock()
        .ok()
        .and_then(|g| g.clone());

    Ok(RuntimeInfo {
        platform: std::env::consts::OS.to_string(),
        rust_backend: true,
        dpapi_enabled: is_dpapi_active(),
        os_vault_enabled: vault.is_os_backed(),
        vault_backend: vault.backend_name().to_string(),
        vault_error,
        db_path: redacted_db_filename(&state.db_path),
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
        relay_mode: relay_cfg.mode,
        relay_urls: relay_cfg.custom_relay_urls,
        lan_listening,
        lan_error,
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

#[tauri::command]
fn clear_workspace(state: State<'_, AppState>) -> Result<(), String> {
    let mut guard = state
        .store
        .lock()
        .map_err(|_| "Local store lock error.".to_string())?;
    match guard.as_ref() {
        Ok(store) => store.clear_workspace().map_err(|e| e.to_string()),
        Err(_) => {
            for candidate in [
                state.db_path.clone(),
                state.db_path.with_file_name("devchat.db-wal"),
                state.db_path.with_file_name("devchat.db-shm"),
                state.db_path.with_file_name("devchat_p2p.key"),
            ] {
                if candidate.exists() {
                    let _ = std::fs::remove_file(&candidate);
                }
            }
            #[cfg(target_os = "android")]
            {
                let _ = devchat_crypto::android_keystore::delete_vault_dek();
            }
            let reopened = LocalStore::open(&state.db_path).map_err(|e| e.to_string())?;
            *guard = Ok(reopened);
            if let Ok(mut err_guard) = state.vault_error.lock() {
                *err_guard = None;
            }
            Ok(())
        }
    }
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

#[tauri::command]
async fn connect_and_send_p2p_packet(
    state: State<'_, AppState>,
    author_id: String,
    endpoint_id: String,
    direct_addrs: Vec<String>,
    relay_url: Option<String>,
    lane: TrafficLane,
    packet_json: String,
) -> Result<TransportPathKind, String> {
    validate_identifier(&author_id, "Author ID")?;
    let validated = match lane {
        TrafficLane::Control => validate_outbound_lan_json(&packet_json)?,
        TrafficLane::Bulk => validate_outbound_bulk_tcp_json(&packet_json)?,
    };
    let mut parsed_addrs = Vec::new();
    for raw in direct_addrs.iter().take(8) {
        if let Ok(sa) = raw.trim().parse::<SocketAddr>() {
            if sa.port() > 0 && !sa.ip().is_unspecified() && !sa.ip().is_multicast() {
                parsed_addrs.push(sa);
            }
        }
    }
    let addr = build_endpoint_addr(&endpoint_id, &parsed_addrs, relay_url.as_deref())
        .map_err(|e| e.to_string())?;
    let guard = state.p2p_mesh.read().await;
    if let Some(handle) = guard.as_ref() {
        handle
            .connect_and_send_json(&author_id, addr, lane, &validated)
            .await
            .map_err(|e| e.to_string())
    } else {
        Err("Cross-network P2P transport is initializing or unavailable.".to_string())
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
    {
        let mut cfg_guard = state.p2p_relay_config.write().await;
        *cfg_guard = relay_config.clone();
    }
    if let Some(old) = state.p2p_mesh.write().await.take() {
        old.close().await;
    }
    let reg = Arc::clone(&state.connection_registry);
    let emitter = app.clone();
    let new_handle = IrohMeshHandle::start(
        Some(state.p2p_secret_key),
        relay_config,
        reg,
        move |pkt| {
            let _ = emitter.emit(
                "devchat://p2p-packet",
                IncomingP2pEvent {
                    packet_json: pkt.packet_json,
                    sender_endpoint_id: pkt.sender_endpoint_id,
                    lane: pkt.lane,
                    path_kind: pkt.path_kind,
                    source_addr: pkt.source_addr,
                },
            );
        },
    )
    .await
    .map_err(|e| e.to_string())?;
    let eid = Some(new_handle.endpoint_id_string());
    *state.p2p_mesh.write().await = Some(new_handle);
    Ok(eid)
}

#[tauri::command]
fn sync_peer_relay_room_members(
    state: State<'_, AppState>,
    room_id: String,
    active_member_ids: Vec<String>,
) -> Result<(), String> {
    validate_identifier(&room_id, "Room ID")?;
    state.peer_relay.set_room_members(&room_id, &active_member_ids);
    Ok(())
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
        .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '/' | '?' | '#' | '@'))
    {
        return Err("Rendezvous server must be a clean host:port address.".to_string());
    }
    if !trimmed.contains(':') {
        return Err("Rendezvous server address must include a TCP port (host:port).".to_string());
    }
    Ok(trimmed.to_string())
}

async fn resolve_rendezvous_addr(server_addr: &str) -> Result<SocketAddr, String> {
    let clean = validate_rendezvous_server_input(server_addr)?;
    if let Ok(sock) = clean.parse::<SocketAddr>() {
        if sock.port() == 0 || sock.ip().is_unspecified() || sock.ip().is_multicast() {
            return Err("Refusing unspecified, multicast, or zero-port rendezvous address.".to_string());
        }
        return Ok(sock);
    }
    let resolved = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        tokio::net::lookup_host(&clean),
    )
    .await
    .map_err(|_| "Rendezvous DNS lookup timed out.".to_string())?
    .map_err(|e| format!("Rendezvous DNS lookup failed: {e}"))?
    .find(|addr| addr.port() > 0 && !addr.ip().is_unspecified() && !addr.ip().is_multicast());
    resolved.ok_or_else(|| "Unable to resolve a usable rendezvous host address.".to_string())
}

#[tauri::command]
async fn announce_rendezvous(
    state: State<'_, AppState>,
    server_addr: String,
    author_id: String,
    direct_addrs: Vec<String>,
    room_tags: Vec<String>,
    ttl_ms: Option<u64>,
) -> Result<SignedPeerAnnouncement, String> {
    validate_identifier(&author_id, "Author ID")?;
    let resolved = resolve_rendezvous_addr(&server_addr).await?;
    let relay_url = {
        let cfg = state.p2p_relay_config.read().await;
        match cfg.mode {
            RelayConfigMode::Custom => cfg.custom_relay_urls.first().cloned(),
            _ => None,
        }
    };
    let mut rnd = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut rnd);
    let nonce = hex::encode(rnd);
    let issued_at = unix_now_ms().max(0) as u64;
    let ann = SignedPeerAnnouncement::sign_new_with_seed(
        &state.p2p_secret_key,
        author_id,
        relay_url,
        direct_addrs.into_iter().take(8).collect(),
        room_tags.into_iter().take(16).collect(),
        issued_at,
        ttl_ms.unwrap_or(180_000),
        nonce,
    )
    .map_err(|e| e.to_string())?;
    RendezvousClient::new(resolved)
        .announce(&ann)
        .await
        .map_err(|e| e.to_string())?;
    Ok(ann)
}

#[tauri::command]
async fn lookup_rendezvous_peer(
    server_addr: String,
    endpoint_id: String,
) -> Result<Option<SignedPeerAnnouncement>, String> {
    let resolved = resolve_rendezvous_addr(&server_addr).await?;
    RendezvousClient::new(resolved)
        .lookup_peer(endpoint_id.trim())
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn lookup_rendezvous_room(
    server_addr: String,
    room_tag: String,
) -> Result<Vec<SignedPeerAnnouncement>, String> {
    let resolved = resolve_rendezvous_addr(&server_addr).await?;
    RendezvousClient::new(resolved)
        .lookup_room_tag(room_tag.trim())
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn notify_network_changed(
    state: State<'_, AppState>,
    app: tauri::AppHandle,
) -> Result<(), String> {
    if let Some(handle) = state.p2p_mesh.read().await.as_ref() {
        handle.reset_paths_on_network_change().await;
    }
    let _ = app.emit("devchat://network-changed", serde_json::json!({ "interfaces": enumerate_lan_interfaces() }));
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
        || mime_type.chars().any(|c| c.is_control() || c.is_whitespace())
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
    let safe_body: String = body
        .chars()
        .filter(|c| !c.is_control())
        .take(240)
        .collect();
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
    let safe_title: String = title.chars().filter(|c| !c.is_control()).take(100).collect();
    let safe_text: String = progress_text
        .chars()
        .filter(|c| !c.is_control())
        .take(140)
        .collect();
    #[cfg(target_os = "android")]
    {
        android_bridge::set_transfer_foreground_service(active, &safe_title, &safe_text, progress_pct)
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = (active, safe_title, safe_text, progress_pct);
        Ok(())
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let lan_mesh = Arc::new(RwLock::new(None));
    let lan_mesh_setup = Arc::clone(&lan_mesh);
    let lan_mesh_error = Arc::new(RwLock::new(None));
    let lan_mesh_error_setup = Arc::clone(&lan_mesh_error);
    let bulk_tcp = Arc::new(RwLock::new(None));
    let bulk_tcp_setup = Arc::clone(&bulk_tcp);
    let p2p_mesh = Arc::new(RwLock::new(None));
    let p2p_mesh_setup = Arc::clone(&p2p_mesh);
    let p2p_relay_config = Arc::new(RwLock::new(RelayConfig::default()));
    let peer_relay = Arc::new(PeerRelayService::new(false, cfg!(target_os = "android")));
    let connection_registry = Arc::new(ConnectionRegistry::default());
    let reg_setup = Arc::clone(&connection_registry);

    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .setup(move |app| {
            let app_handle = app.handle().clone();
            let db_path = resolve_db_path(&app_handle);
            let (p2p_secret_key, p2p_vault_error) = load_or_create_p2p_secret_key(&db_path);
            let store = LocalStore::open(&db_path)
                .map_err(|e| format!("Failed to open protected local database: {e}"));
            let initial_vault_error = store
                .as_ref()
                .err()
                .cloned()
                .or(p2p_vault_error);

            app.manage(AppState {
                store: Mutex::new(store),
                db_path,
                vault_error: Mutex::new(initial_vault_error),
                lan_mesh,
                lan_mesh_error,
                bulk_tcp,
                p2p_mesh,
                p2p_secret_key,
                p2p_relay_config,
                peer_relay,
                connection_registry,
            });

            #[cfg(target_os = "android")]
            android_bridge::register_android_runtime(
                app_handle.clone(),
                Arc::clone(&p2p_mesh_setup),
            );

            let p2p_app_handle = app_handle.clone();
            tauri::async_runtime::spawn(async move {
                if let Ok(handle) = IrohMeshHandle::start(
                    Some(p2p_secret_key),
                    RelayConfig::default(),
                    reg_setup,
                    move |pkt| {
                        let _ = p2p_app_handle.emit(
                            "devchat://p2p-packet",
                            IncomingP2pEvent {
                                packet_json: pkt.packet_json,
                                sender_endpoint_id: pkt.sender_endpoint_id,
                                lane: pkt.lane,
                                path_kind: pkt.path_kind,
                                source_addr: pkt.source_addr,
                            },
                        );
                    },
                )
                .await
                {
                    let mut guard = p2p_mesh_setup.write().await;
                    *guard = Some(handle);
                }
            });
            let tcp_app_handle = app_handle.clone();
            tauri::async_runtime::spawn(async move {
                let emitter = tcp_app_handle;
                if let Ok(handle) = BulkTcpHandle::start(move |packet_json, source_addr| {
                    let _ = emitter.emit(
                        "devchat://bulk-packet",
                        IncomingLanEvent {
                            packet_json,
                            source_addr: source_addr.to_string(),
                        },
                    );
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
                    let _ = emitter.emit(
                        "devchat://lan-packet",
                        IncomingLanEvent {
                            packet_json,
                            source_addr: source_addr.to_string(),
                        },
                    );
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
            index_message_fts,
            search_room_fts,
            delete_room_fts,
            broadcast_lan_packet,
            send_unicast_lan_packet,
            send_bulk_tcp_packet,
            get_peer_connections,
            set_resource_profile,
            connect_and_send_p2p_packet,
            disconnect_p2p_peer,
            configure_p2p_relay,
            sync_peer_relay_room_members,
            take_cli_staged_file,
            validate_localhost_share,
            announce_rendezvous,
            lookup_rendezvous_peer,
            lookup_rendezvous_room,
            notify_network_changed,
            acquire_lan_multicast_lock,
            scan_qr_code,
            save_file_saf,
            show_android_notification,
            set_transfer_foreground_service
        ])
        .run(tauri::generate_context!())
        .expect("error while running DevChat Windows desktop application");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_full_db_path_to_filename() {
        let p = PathBuf::from(r"C:\Users\secret_user\AppData\Local\DevChat\devchat.db");
        assert_eq!(redacted_db_filename(&p), "devchat.db");
    }

    #[test]
    fn validates_workspace_payload_boundary() {
        assert!(validate_workspace_payload(r#"{"version":2}"#).is_ok());
        assert!(validate_workspace_payload("").is_err());
        assert!(validate_workspace_payload("[]").is_err());
        assert!(validate_workspace_payload("{not json}").is_err());
        let oversized = format!(r#"{{"pad":"{}"}}"#, "x".repeat(MAX_WORKSPACE_JSON_BYTES + 1));
        assert!(validate_workspace_payload(&oversized).is_err());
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
        assert!(validate_rendezvous_server_input("no-port").is_err());
        assert!(validate_rendezvous_server_input("https://host:8787/path").is_err());
        assert!(validate_rendezvous_server_input("bad\nhost:8787").is_err());
    }
}
