use devchat_crypto::{ed25519_public_key_from_seed, sign_ed25519_bytes, verify_ed25519_bytes};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::RwLock;

pub const MAX_SIGNALING_TTL_MS: u64 = 10 * 60_000;
pub const MIN_SIGNALING_TTL_MS: u64 = 5_000;
pub const MAX_CLOCK_SKEW_MS: u64 = 120_000;
pub const MAX_DIRECTORY_PEERS: usize = 2_048;
pub const MAX_DIRECT_ADDRS: usize = 8;
pub const MAX_ROOM_TAGS: usize = 16;
pub const MAX_RELAY_URL_LEN: usize = 256;
pub const MAX_SIGNALING_HTTP_BYTES: usize = 16 * 1024;
const SIGNALING_HTTP_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Debug, Error)]
pub enum SignalingError {
    #[error("invalid announcement format: {0}")]
    InvalidFormat(&'static str),
    #[error("invalid or forged Ed25519 announcement signature")]
    InvalidSignature,
    #[error("announcement is expired or outside allowed clock skew")]
    ExpiredOrSkewed,
    #[error("stale announcement replay detected")]
    StaleReplay,
    #[error("signaling transport error: {0}")]
    Io(#[from] std::io::Error),
    #[error("signaling HTTP protocol error: {0}")]
    Protocol(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedPeerAnnouncement {
    pub version: u8,
    pub author_id: String,
    pub endpoint_id: String,
    #[serde(default)]
    pub relay_url: Option<String>,
    #[serde(default)]
    pub direct_addrs: Vec<String>,
    #[serde(default)]
    pub room_tags: Vec<String>,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub nonce: String,
    pub signature_hex: String,
}

fn canonical_announcement_payload(ann: &SignedPeerAnnouncement) -> String {
    format!(
        "devchat:signaling:v{}:{}:{}:{}:{}:{}:{}:{}:{}",
        ann.version,
        ann.author_id,
        ann.endpoint_id,
        ann.relay_url.as_deref().unwrap_or(""),
        ann.direct_addrs.join(","),
        ann.room_tags.join(","),
        ann.issued_at_ms,
        ann.expires_at_ms,
        ann.nonce,
    )
}

pub fn validate_https_relay_url(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > MAX_RELAY_URL_LEN {
        return false;
    }
    if raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return false;
    }
    let Some(rest) = raw.strip_prefix("https://") else {
        return false;
    };
    if rest.is_empty() || rest.contains('@') || rest.contains('?') || rest.contains('#') {
        return false;
    }
    let host_part = rest.split('/').next().unwrap_or("");
    let host_only = host_part.split(':').next().unwrap_or("");
    !host_only.is_empty() && (host_only.contains('.') || host_only == "localhost")
}

fn is_valid_hex_len(raw: &str, expected_bytes: usize) -> bool {
    raw.len() == expected_bytes * 2 && raw.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_valid_room_tag(tag: &str) -> bool {
    (16..=64).contains(&tag.len()) && tag.bytes().all(|b| b.is_ascii_hexdigit())
}

impl SignedPeerAnnouncement {
    #[allow(clippy::too_many_arguments)]
    pub fn sign_new_with_seed(
        secret_key: &[u8; 32],
        author_id: String,
        relay_url: Option<String>,
        direct_addrs: Vec<String>,
        room_tags: Vec<String>,
        issued_at_ms: u64,
        ttl_ms: u64,
        nonce: String,
    ) -> Result<Self, SignalingError> {
        let public_key = ed25519_public_key_from_seed(secret_key);
        Self::sign_new(
            secret_key,
            &public_key,
            author_id,
            relay_url,
            direct_addrs,
            room_tags,
            issued_at_ms,
            ttl_ms,
            nonce,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn sign_new(
        secret_key: &[u8; 32],
        public_key: &[u8; 32],
        author_id: String,
        relay_url: Option<String>,
        direct_addrs: Vec<String>,
        room_tags: Vec<String>,
        issued_at_ms: u64,
        ttl_ms: u64,
        nonce: String,
    ) -> Result<Self, SignalingError> {
        let clamped_ttl = ttl_ms.clamp(MIN_SIGNALING_TTL_MS, MAX_SIGNALING_TTL_MS);
        let mut ann = Self {
            version: 1,
            author_id,
            endpoint_id: hex::encode(public_key),
            relay_url,
            direct_addrs,
            room_tags,
            issued_at_ms,
            expires_at_ms: issued_at_ms.saturating_add(clamped_ttl),
            nonce,
            signature_hex: String::new(),
        };
        ann.validate_syntax()?;
        let msg = canonical_announcement_payload(&ann);
        let sig = sign_ed25519_bytes(secret_key, msg.as_bytes());
        ann.signature_hex = hex::encode(sig);
        Ok(ann)
    }

    pub fn validate_syntax(&self) -> Result<(), SignalingError> {
        if self.version != 1 {
            return Err(SignalingError::InvalidFormat("unsupported version"));
        }
        if self.author_id.is_empty()
            || self.author_id.len() > 64
            || self.author_id.chars().any(|c| c.is_control())
        {
            return Err(SignalingError::InvalidFormat("invalid authorId"));
        }
        if !is_valid_hex_len(&self.endpoint_id, 32) {
            return Err(SignalingError::InvalidFormat("endpointId must be 64 hex chars"));
        }
        if let Some(ref relay) = self.relay_url {
            if !validate_https_relay_url(relay) {
                return Err(SignalingError::InvalidFormat("relayUrl must be clean https URL"));
            }
        }
        if self.direct_addrs.len() > MAX_DIRECT_ADDRS {
            return Err(SignalingError::InvalidFormat("too many directAddrs"));
        }
        for addr_str in &self.direct_addrs {
            let parsed: SocketAddr = addr_str
                .parse()
                .map_err(|_| SignalingError::InvalidFormat("malformed socket address"))?;
            if !crate::p2p::validate_external_direct_addr(parsed) {
                return Err(SignalingError::InvalidFormat("unusable candidate IP/port"));
            }
        }
        if self.room_tags.len() > MAX_ROOM_TAGS {
            return Err(SignalingError::InvalidFormat("too many roomTags"));
        }
        for tag in &self.room_tags {
            if !is_valid_room_tag(tag) {
                return Err(SignalingError::InvalidFormat("invalid blinded roomTag"));
            }
        }
        if self.nonce.is_empty() || self.nonce.len() > 64 || self.nonce.chars().any(|c| c.is_control()) {
            return Err(SignalingError::InvalidFormat("invalid nonce"));
        }
        let ttl = self.expires_at_ms.saturating_sub(self.issued_at_ms);
        if self.expires_at_ms <= self.issued_at_ms || !(MIN_SIGNALING_TTL_MS..=MAX_SIGNALING_TTL_MS).contains(&ttl) {
            return Err(SignalingError::InvalidFormat("TTL out of bounds"));
        }
        Ok(())
    }

    pub fn verify(&self, now_ms: u64) -> Result<(), SignalingError> {
        self.validate_syntax()?;
        if !is_valid_hex_len(&self.signature_hex, 64) {
            return Err(SignalingError::InvalidSignature);
        }
        if self.expires_at_ms <= now_ms || self.issued_at_ms > now_ms.saturating_add(MAX_CLOCK_SKEW_MS) {
            return Err(SignalingError::ExpiredOrSkewed);
        }
        let pub_vec = hex::decode(&self.endpoint_id).map_err(|_| SignalingError::InvalidSignature)?;
        let pub_arr: [u8; 32] = pub_vec
            .as_slice()
            .try_into()
            .map_err(|_| SignalingError::InvalidSignature)?;
        let sig_vec = hex::decode(&self.signature_hex).map_err(|_| SignalingError::InvalidSignature)?;
        let sig_arr: [u8; 64] = sig_vec
            .as_slice()
            .try_into()
            .map_err(|_| SignalingError::InvalidSignature)?;

        let payload = canonical_announcement_payload(self);
        if !verify_ed25519_bytes(&pub_arr, payload.as_bytes(), &sig_arr) {
            return Err(SignalingError::InvalidSignature);
        }
        Ok(())
    }
}

/// Stateless TTL-only in-memory rendezvous directory.
/// Holds ephemeral endpoint hints for NAT traversal coordination only — never messages,
/// files, room keys, join codes, or permanent social graphs.
#[derive(Default)]
pub struct RendezvousDirectory {
    entries: HashMap<String, SignedPeerAnnouncement>,
    seen_nonces: HashSet<String>,
}

impl RendezvousDirectory {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn evict_expired(&mut self, now_ms: u64) {
        self.entries.retain(|_, ann| ann.expires_at_ms > now_ms);
        if self.seen_nonces.len() > MAX_DIRECTORY_PEERS * 4 {
            self.seen_nonces.clear();
        }
    }

    pub fn upsert(&mut self, ann: SignedPeerAnnouncement, now_ms: u64) -> Result<(), SignalingError> {
        ann.verify(now_ms)?;
        self.evict_expired(now_ms);

        let nonce_key = format!("{}:{}", ann.endpoint_id, ann.nonce);
        if self.seen_nonces.contains(&nonce_key) {
            return Err(SignalingError::StaleReplay);
        }

        if let Some(prev) = self.entries.get(&ann.endpoint_id) {
            if ann.issued_at_ms < prev.issued_at_ms {
                return Err(SignalingError::StaleReplay);
            }
        }

        if self.entries.len() >= MAX_DIRECTORY_PEERS && !self.entries.contains_key(&ann.endpoint_id) {
            if let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, a)| a.expires_at_ms)
                .map(|(k, _)| k.clone())
            {
                self.entries.remove(&oldest);
            }
        }

        self.seen_nonces.insert(nonce_key);
        self.entries.insert(ann.endpoint_id.clone(), ann);
        Ok(())
    }

    pub fn lookup_endpoint(
        &mut self,
        endpoint_id: &str,
        now_ms: u64,
    ) -> Option<SignedPeerAnnouncement> {
        self.evict_expired(now_ms);
        self.entries.get(endpoint_id).cloned()
    }

    pub fn lookup_by_author(
        &mut self,
        author_id: &str,
        now_ms: u64,
    ) -> Option<SignedPeerAnnouncement> {
        self.evict_expired(now_ms);
        self.entries
            .values()
            .filter(|a| a.author_id == author_id)
            .max_by_key(|a| a.issued_at_ms)
            .cloned()
    }

    pub fn lookup_room_tag(
        &mut self,
        room_tag: &str,
        now_ms: u64,
    ) -> Vec<SignedPeerAnnouncement> {
        self.evict_expired(now_ms);
        if !is_valid_room_tag(room_tag) {
            return Vec::new();
        }
        self.entries
            .values()
            .filter(|a| a.room_tags.iter().any(|t| t == room_tag))
            .cloned()
            .collect()
    }

    pub fn active_count(&mut self, now_ms: u64) -> usize {
        self.evict_expired(now_ms);
        self.entries.len()
    }
}

fn unix_now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Lightweight self-hostable HTTP/1.1 rendezvous service backed exclusively by [`RendezvousDirectory`].
pub struct RendezvousServerHandle {
    pub local_addr: SocketAddr,
    directory: Arc<RwLock<RendezvousDirectory>>,
}

impl RendezvousServerHandle {
    pub async fn start(bind_addr: &str) -> Result<Self, SignalingError> {
        let listener = TcpListener::bind(bind_addr).await?;
        let local_addr = listener.local_addr()?;
        let directory = Arc::new(RwLock::new(RendezvousDirectory::new()));
        let dir_clone = Arc::clone(&directory);

        tokio::spawn(async move {
            while let Ok((stream, _src)) = listener.accept().await {
                let dir = Arc::clone(&dir_clone);
                tokio::spawn(async move {
                    let _ = tokio::time::timeout(
                        SIGNALING_HTTP_TIMEOUT,
                        handle_rendezvous_http(stream, dir),
                    )
                    .await;
                });
            }
        });

        Ok(Self {
            local_addr,
            directory,
        })
    }

    pub async fn active_peer_count(&self) -> usize {
        self.directory.write().await.active_count(unix_now_ms())
    }
}

async fn handle_rendezvous_http(
    mut stream: TcpStream,
    dir: Arc<RwLock<RendezvousDirectory>>,
) -> Result<(), SignalingError> {
    let mut buf_reader = BufReader::new(&mut stream);
    let mut request_line = String::new();
    if buf_reader.read_line(&mut request_line).await? == 0 {
        return Ok(());
    }
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");

    let mut content_len = 0usize;
    loop {
        let mut header_line = String::new();
        let n = buf_reader.read_line(&mut header_line).await?;
        if n == 0 || header_line == "\r\n" || header_line == "\n" {
            break;
        }
        if let Some((k, v)) = header_line.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse::<usize>().unwrap_or(usize::MAX);
            }
        }
    }

    if content_len > MAX_SIGNALING_HTTP_BYTES {
        write_http_json(&mut stream, 413, r#"{"error":"payload too large"}"#).await?;
        return Ok(());
    }

    let now_ms = unix_now_ms();
    match (method, path) {
        ("GET", "/healthz") => {
            write_http_json(&mut stream, 200, r#"{"ok":true}"#).await?;
        }
        ("PUT", "/v1/announce") | ("POST", "/v1/announce") => {
            let mut body = vec![0u8; content_len];
            buf_reader.read_exact(&mut body).await?;
            // Reject unexpected message/file/private-key fields explicitly so the server
            // can never accidentally act as a message or secret store.
            let raw_val: serde_json::Value = match serde_json::from_slice(&body) {
                Ok(v) => v,
                Err(_) => {
                    write_http_json(&mut stream, 400, r#"{"error":"invalid json"}"#).await?;
                    return Ok(());
                }
            };
            if raw_val.get("messages").is_some()
                || raw_val.get("body").is_some()
                || raw_val.get("privateKeyJwk").is_some()
                || raw_val.get("keys").is_some()
            {
                write_http_json(&mut stream, 400, r#"{"error":"forbidden message or secret field"}"#).await?;
                return Ok(());
            }
            let Ok(ann) = serde_json::from_value::<SignedPeerAnnouncement>(raw_val) else {
                write_http_json(&mut stream, 400, r#"{"error":"malformed announcement"}"#).await?;
                return Ok(());
            };
            match dir.write().await.upsert(ann, now_ms) {
                Ok(()) => write_http_json(&mut stream, 200, r#"{"ok":true}"#).await?,
                Err(err) => {
                    let body = serde_json::json!({ "error": err.to_string() }).to_string();
                    write_http_json(&mut stream, 400, &body).await?;
                }
            }
        }
        ("GET", p) if p.starts_with("/v1/peer/") => {
            let eid = p.trim_start_matches("/v1/peer/");
            let found = dir.write().await.lookup_endpoint(eid, now_ms);
            match found {
                Some(ann) => {
                    let json = serde_json::to_string(&ann).unwrap_or_else(|_| "{}".to_string());
                    write_http_json(&mut stream, 200, &json).await?;
                }
                None => write_http_json(&mut stream, 404, r#"{"error":"peer offline or expired"}"#).await?,
            }
        }
        ("GET", p) if p.starts_with("/v1/room/") => {
            let tag = p.trim_start_matches("/v1/room/");
            let peers = dir.write().await.lookup_room_tag(tag, now_ms);
            let json = serde_json::to_string(&peers).unwrap_or_else(|_| "[]".to_string());
            write_http_json(&mut stream, 200, &json).await?;
        }
        _ => write_http_json(&mut stream, 404, r#"{"error":"not found"}"#).await?,
    }
    Ok(())
}

async fn write_http_json(stream: &mut TcpStream, status: u16, json_body: &str) -> Result<(), SignalingError> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        413 => "Payload Too Large",
        _ => "Error",
    };
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        json_body.len(),
        json_body
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await?;
    Ok(())
}

/// Asynchronous rendezvous HTTP client connecting to a configured DevChat rendezvous host (`host:port`).
pub struct RendezvousClient {
    server_addr: SocketAddr,
}

impl RendezvousClient {
    pub fn new(server_addr: SocketAddr) -> Self {
        Self { server_addr }
    }

    pub async fn announce(&self, ann: &SignedPeerAnnouncement) -> Result<(), SignalingError> {
        let body = serde_json::to_string(ann).map_err(|e| SignalingError::Protocol(e.to_string()))?;
        let (status, _) = self.request("PUT", "/v1/announce", Some(&body)).await?;
        if status == 200 {
            Ok(())
        } else {
            Err(SignalingError::Protocol(format!("announce rejected with status {status}")))
        }
    }

    pub async fn lookup_peer(&self, endpoint_id: &str) -> Result<Option<SignedPeerAnnouncement>, SignalingError> {
        if !is_valid_hex_len(endpoint_id, 32) {
            return Err(SignalingError::InvalidFormat("invalid endpointId"));
        }
        let (status, body) = self.request("GET", &format!("/v1/peer/{endpoint_id}"), None).await?;
        if status == 404 {
            return Ok(None);
        }
        if status != 200 {
            return Err(SignalingError::Protocol(format!("lookup failed with status {status}")));
        }
        let ann: SignedPeerAnnouncement =
            serde_json::from_str(&body).map_err(|e| SignalingError::Protocol(e.to_string()))?;
        ann.verify(unix_now_ms())?;
        Ok(Some(ann))
    }

    pub async fn lookup_room_tag(&self, room_tag: &str) -> Result<Vec<SignedPeerAnnouncement>, SignalingError> {
        if !is_valid_room_tag(room_tag) {
            return Err(SignalingError::InvalidFormat("invalid room tag"));
        }
        let (status, body) = self.request("GET", &format!("/v1/room/{room_tag}"), None).await?;
        if status != 200 {
            return Err(SignalingError::Protocol(format!("room lookup failed with status {status}")));
        }
        let list: Vec<SignedPeerAnnouncement> =
            serde_json::from_str(&body).map_err(|e| SignalingError::Protocol(e.to_string()))?;
        let now = unix_now_ms();
        Ok(list.into_iter().filter(|a| a.verify(now).is_ok()).collect())
    }

    async fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&str>,
    ) -> Result<(u16, String), SignalingError> {
        let mut stream = tokio::time::timeout(SIGNALING_HTTP_TIMEOUT, TcpStream::connect(self.server_addr))
            .await
            .map_err(|_| SignalingError::Protocol("rendezvous connect timeout".into()))??;
        let payload = body.unwrap_or("");
        let req = if body.is_some() {
            format!(
                "{method} {path} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                self.server_addr,
                payload.len(),
                payload
            )
        } else {
            format!(
                "{method} {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                self.server_addr
            )
        };
        stream.write_all(req.as_bytes()).await?;
        stream.flush().await?;

        let mut raw = Vec::new();
        tokio::time::timeout(SIGNALING_HTTP_TIMEOUT, stream.take(MAX_SIGNALING_HTTP_BYTES as u64).read_to_end(&mut raw))
            .await
            .map_err(|_| SignalingError::Protocol("rendezvous read timeout".into()))??;
        let text = String::from_utf8(raw).map_err(|_| SignalingError::Protocol("non-utf8 response".into()))?;
        let (head, body_part) = text
            .split_once("\r\n\r\n")
            .ok_or_else(|| SignalingError::Protocol("malformed HTTP response".into()))?;
        let status_line = head.lines().next().unwrap_or("");
        let status = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or_else(|| SignalingError::Protocol("missing HTTP status".into()))?;
        Ok((status, body_part.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_ed25519_pair() -> ([u8; 32], [u8; 32]) {
        let kp = devchat_crypto::generate_identity_keypair();
        let pub_bytes = hex::decode(kp.public_key_hex).unwrap();
        let sec_bytes = hex::decode(kp.secret_key_hex).unwrap();
        (sec_bytes.try_into().unwrap(), pub_bytes.try_into().unwrap())
    }

    #[test]
    fn validates_signed_announcements_rejects_forgery_expiry_and_bad_candidates() {
        let (sk, pk) = test_ed25519_pair();
        let now = 1_750_000_000_000u64;
        let ann = SignedPeerAnnouncement::sign_new(
            &sk,
            &pk,
            "alice-author-1234".into(),
            Some("https://relay.devchat.example".into()),
            vec!["203.0.113.10:41739".into(), "[2001:db8::10]:41739".into()],
            vec!["0123456789abcdef0123456789abcdef".into()],
            now,
            60_000,
            "nonce-1".into(),
        )
        .unwrap();

        let mut dir = RendezvousDirectory::new();
        assert!(dir.upsert(ann.clone(), now + 100).is_ok());
        assert_eq!(
            dir.lookup_room_tag("0123456789abcdef0123456789abcdef", now + 200)
                .len(),
            1
        );

        // Tampered address candidate fails signature verification
        let mut forged = ann.clone();
        forged.direct_addrs = vec!["198.51.100.99:41739".into()];
        assert!(matches!(
            dir.upsert(forged, now + 300),
            Err(SignalingError::InvalidSignature)
        ));

        // Non-HTTPS relay URL fails syntax validation
        let bad_relay = SignedPeerAnnouncement::sign_new(
            &sk,
            &pk,
            "alice-author-1234".into(),
            Some("http://insecure-relay.local".into()),
            vec![],
            vec![],
            now,
            60_000,
            "nonce-bad".into(),
        );
        assert!(matches!(bad_relay, Err(SignalingError::InvalidFormat(_))));

        // Offline / unknown peer returns None and expiry evicts stale entries
        assert!(dir.lookup_endpoint(&"ff".repeat(32), now + 500).is_none());
        assert!(dir.lookup_endpoint(&ann.endpoint_id, now + 61_000).is_none());
        assert_eq!(dir.active_count(now + 61_000), 0);
    }

    #[tokio::test]
    async fn rendezvous_http_service_exchanges_ephemeral_candidates_over_loopback() {
        let srv = RendezvousServerHandle::start("127.0.0.1:0")
            .await
            .expect("rendezvous server binds loopback");
        let client = RendezvousClient::new(srv.local_addr);

        let (sk, pk) = test_ed25519_pair();
        let now = unix_now_ms();
        let ann = SignedPeerAnnouncement::sign_new(
            &sk,
            &pk,
            "bob-author-5678".into(),
            Some("https://relay.devchat.example".into()),
            vec!["198.51.100.44:41740".into()],
            vec!["fedcba9876543210fedcba9876543210".into()],
            now,
            60_000,
            "nonce-live-1".into(),
        )
        .unwrap();

        client.announce(&ann).await.expect("announce accepted");
        let fetched = client
            .lookup_peer(&ann.endpoint_id)
            .await
            .expect("lookup succeeds")
            .expect("peer present");
        assert_eq!(fetched.author_id, "bob-author-5678");
        assert_eq!(fetched.direct_addrs, vec!["198.51.100.44:41740"]);

        let room_peers = client
            .lookup_room_tag("fedcba9876543210fedcba9876543210")
            .await
            .unwrap();
        assert_eq!(room_peers.len(), 1);
    }

    #[test]
    fn rejects_loopback_link_local_and_privileged_port_direct_candidates() {
        let (sk, pk) = test_ed25519_pair();
        let now = 1_750_000_000_000u64;
        for bad_addr in [
            "127.0.0.1:41739",
            "[::1]:41739",
            "169.254.10.2:41739",
            "[fe80::1]:41739",
            "203.0.113.10:443",
        ] {
            let res = SignedPeerAnnouncement::sign_new(
                &sk,
                &pk,
                "alice-author-1234".into(),
                None,
                vec![bad_addr.into()],
                vec![],
                now,
                60_000,
                "nonce-bad-addr".into(),
            );
            assert!(
                matches!(res, Err(SignalingError::InvalidFormat(_))),
                "expected InvalidFormat for {bad_addr}"
            );
        }
    }
}
