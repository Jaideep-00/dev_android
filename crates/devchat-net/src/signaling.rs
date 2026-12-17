use devchat_crypto::{ed25519_public_key_from_seed, sign_ed25519_bytes, verify_ed25519_bytes};
use rustls_pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer, ServerName};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, RwLock};
use tokio_rustls::{TlsAcceptor, TlsConnector};

pub const MAX_SIGNALING_TTL_MS: u64 = 10 * 60_000;
pub const MIN_SIGNALING_TTL_MS: u64 = 5_000;
pub const MAX_CLOCK_SKEW_MS: u64 = 120_000;
pub const MAX_DIRECTORY_PEERS: usize = 2_048;
pub const MAX_DIRECT_ADDRS: usize = 8;
pub const MAX_ROOM_TAGS: usize = 16;
pub const MAX_RELAY_URL_LEN: usize = 256;
pub const MAX_SIGNALING_HTTP_BYTES: usize = 16 * 1024;
pub const MAX_CUSTOM_CA_PEM_BYTES: usize = 32 * 1024;
const SIGNALING_HTTP_TIMEOUT: Duration = Duration::from_secs(5);

fn ensure_rustls_provider() {
    static PROVIDER_INIT: OnceLock<()> = OnceLock::new();
    PROVIDER_INIT.get_or_init(|| {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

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
    #[error("signaling TLS certificate or handshake error: {0}")]
    Tls(String),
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
    pub relayed_addr: Option<String>,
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
        "devchat:signaling:v{}:{}:{}:{}:{}:{}:{}:{}:{}:{}",
        ann.version,
        ann.author_id,
        ann.endpoint_id,
        ann.relay_url.as_deref().unwrap_or(""),
        ann.relayed_addr.as_deref().unwrap_or(""),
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

/// Validates a custom relay configuration URL supplied locally (`https://` or `turn:`/`turns:` with query credentials).
/// Note: credentials are ONLY allowed locally in relay config and must NEVER be advertised to rendezvous.
pub fn validate_relay_config_url(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_RELAY_URL_LEN {
        return false;
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace() || c == '#') {
        return false;
    }
    if trimmed.starts_with("https://") {
        return validate_https_relay_url(trimmed);
    }
    let rest = if let Some(r) = trimmed.strip_prefix("turn:") {
        r
    } else if let Some(r) = trimmed.strip_prefix("turns:") {
        r
    } else {
        return false;
    };
    if rest.contains('@') {
        return false;
    }
    let (host_port, query) = match rest.split_once('?') {
        Some((hp, q)) => (hp, q),
        None => return false,
    };
    let (host, port_str) = if let Some(after_open) = host_port.strip_prefix('[') {
        let Some(close_idx) = after_open.find(']') else {
            return false;
        };
        let h = &after_open[..close_idx];
        let Some(p_str) = after_open[close_idx + 1..].strip_prefix(':') else {
            return false;
        };
        (h, p_str)
    } else if let Some((h, p_str)) = host_port.rsplit_once(':') {
        if h.contains(':') {
            return false;
        }
        (h, p_str)
    } else {
        return false;
    };
    if host.is_empty() || host.contains('/') {
        return false;
    }
    if !matches!(port_str.parse::<u16>(), Ok(p) if p > 0) {
        return false;
    }
    let mut has_user = false;
    let mut has_pass = false;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            match k {
                "username" if !v.is_empty() => has_user = true,
                "password" if !v.is_empty() => has_pass = true,
                _ => {}
            }
        }
    }
    has_user && has_pass
}

fn is_valid_hex_len(raw: &str, expected_bytes: usize) -> bool {
    raw.len() == expected_bytes * 2 && raw.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_valid_room_tag(tag: &str) -> bool {
    (16..=64).contains(&tag.len()) && tag.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_valid_author_id(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 64
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

impl SignedPeerAnnouncement {
    #[allow(clippy::too_many_arguments)]
    pub fn sign_new_with_seed(
        secret_key: &[u8; 32],
        author_id: String,
        relay_url: Option<String>,
        relayed_addr: Option<String>,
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
            relayed_addr,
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
        relayed_addr: Option<String>,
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
            relayed_addr,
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
            return Err(SignalingError::InvalidFormat(
                "endpointId must be 64 hex chars",
            ));
        }
        if let Some(ref relay) = self.relay_url {
            if !validate_https_relay_url(relay) {
                return Err(SignalingError::InvalidFormat(
                    "relayUrl must be clean https URL",
                ));
            }
        }
        if let Some(ref relayed) = self.relayed_addr {
            let parsed: SocketAddr = relayed
                .parse()
                .map_err(|_| SignalingError::InvalidFormat("malformed relayedAddr"))?;
            if !crate::p2p::validate_external_direct_addr(parsed) {
                return Err(SignalingError::InvalidFormat(
                    "unusable relayedAddr IP/port",
                ));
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
        if self.nonce.is_empty()
            || self.nonce.len() > 64
            || self.nonce.chars().any(|c| c.is_control())
        {
            return Err(SignalingError::InvalidFormat("invalid nonce"));
        }
        let ttl = self.expires_at_ms.saturating_sub(self.issued_at_ms);
        if self.expires_at_ms <= self.issued_at_ms
            || !(MIN_SIGNALING_TTL_MS..=MAX_SIGNALING_TTL_MS).contains(&ttl)
        {
            return Err(SignalingError::InvalidFormat("TTL out of bounds"));
        }
        Ok(())
    }

    pub fn verify(&self, now_ms: u64) -> Result<(), SignalingError> {
        self.validate_syntax()?;
        if !is_valid_hex_len(&self.signature_hex, 64) {
            return Err(SignalingError::InvalidSignature);
        }
        if self.expires_at_ms <= now_ms
            || self.issued_at_ms > now_ms.saturating_add(MAX_CLOCK_SKEW_MS)
        {
            return Err(SignalingError::ExpiredOrSkewed);
        }
        let pub_vec =
            hex::decode(&self.endpoint_id).map_err(|_| SignalingError::InvalidSignature)?;
        let pub_arr: [u8; 32] = pub_vec
            .as_slice()
            .try_into()
            .map_err(|_| SignalingError::InvalidSignature)?;
        let sig_vec =
            hex::decode(&self.signature_hex).map_err(|_| SignalingError::InvalidSignature)?;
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

    pub fn upsert(
        &mut self,
        ann: SignedPeerAnnouncement,
        now_ms: u64,
    ) -> Result<(), SignalingError> {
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

        if self.entries.len() >= MAX_DIRECTORY_PEERS && !self.entries.contains_key(&ann.endpoint_id)
        {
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

    pub fn lookup_room_tag(&mut self, room_tag: &str, now_ms: u64) -> Vec<SignedPeerAnnouncement> {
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RendezvousEndpoint {
    pub server_name: String,
    pub connect_host: String,
    pub port: u16,
    pub base_path: String,
}

impl RendezvousEndpoint {
    pub fn lookup_host_port(&self) -> String {
        if self.connect_host.contains(':') {
            format!("[{}]:{}", self.connect_host, self.port)
        } else {
            format!("{}:{}", self.connect_host, self.port)
        }
    }

    pub fn host_header(&self) -> String {
        if self.port == 443 {
            if self.server_name.contains(':') {
                format!("[{}]", self.server_name)
            } else {
                self.server_name.clone()
            }
        } else if self.server_name.contains(':') {
            format!("[{}]:{}", self.server_name, self.port)
        } else {
            format!("{}:{}", self.server_name, self.port)
        }
    }
}

/// Parses and validates an authenticated TLS rendezvous endpoint (`https://host[:port][/prefix]`
/// or `host:port`), rejecting plaintext `http://`, embedded credentials, queries, fragments,
/// control characters, or invalid ports.
pub fn parse_rendezvous_endpoint(raw: &str) -> Result<RendezvousEndpoint, SignalingError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_RELAY_URL_LEN {
        return Err(SignalingError::InvalidFormat(
            "rendezvous endpoint length is out of bounds",
        ));
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '@' | '?' | '#' | '\\'))
    {
        return Err(SignalingError::InvalidFormat(
            "rendezvous endpoint contains disallowed characters",
        ));
    }

    let (authority, base_path) = if let Some(rest) = trimmed.strip_prefix("https://") {
        let (auth, path_part) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, ""),
        };
        let clean_path = path_part.trim_end_matches('/');
        if clean_path.contains("..") {
            return Err(SignalingError::InvalidFormat(
                "rendezvous path must not contain '..'",
            ));
        }
        if !clean_path.is_empty()
            && !clean_path
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'))
        {
            return Err(SignalingError::InvalidFormat(
                "rendezvous path contains unsupported characters",
            ));
        }
        (auth, clean_path.to_string())
    } else {
        if trimmed.contains("://") || trimmed.contains('/') {
            return Err(SignalingError::InvalidFormat(
                "rendezvous must use https:// or clean host:port over TLS",
            ));
        }
        (trimmed, String::new())
    };

    if authority.is_empty() {
        return Err(SignalingError::InvalidFormat("empty rendezvous host"));
    }

    let (host, port) = if authority.starts_with('[') {
        let close = authority
            .find(']')
            .ok_or(SignalingError::InvalidFormat("unclosed IPv6 bracket"))?;
        let inner = &authority[1..close];
        let rem = &authority[close + 1..];
        let p = if rem.is_empty() {
            if trimmed.starts_with("https://") {
                443
            } else {
                return Err(SignalingError::InvalidFormat(
                    "rendezvous host:port must include an explicit TCP port",
                ));
            }
        } else if let Some(port_str) = rem.strip_prefix(':') {
            port_str
                .parse::<u16>()
                .map_err(|_| SignalingError::InvalidFormat("invalid rendezvous port"))?
        } else {
            return Err(SignalingError::InvalidFormat(
                "invalid IPv6 rendezvous authority",
            ));
        };
        (inner.to_string(), p)
    } else if let Some(colon_idx) = authority.rfind(':') {
        let h = &authority[..colon_idx];
        let port_str = &authority[colon_idx + 1..];
        if h.contains(':') {
            return Err(SignalingError::InvalidFormat(
                "IPv6 rendezvous addresses must be bracketed",
            ));
        }
        let p = port_str
            .parse::<u16>()
            .map_err(|_| SignalingError::InvalidFormat("invalid rendezvous port"))?;
        (h.to_string(), p)
    } else if trimmed.starts_with("https://") {
        (authority.to_string(), 443)
    } else {
        return Err(SignalingError::InvalidFormat(
            "rendezvous endpoint must specify https:// or host:port",
        ));
    };

    if host.is_empty() || port == 0 {
        return Err(SignalingError::InvalidFormat(
            "rendezvous host and port must be non-empty and > 0",
        ));
    }

    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        if ip.is_unspecified() || ip.is_multicast() {
            return Err(SignalingError::InvalidFormat(
                "refusing unspecified or multicast rendezvous IP",
            ));
        }
    }

    ServerName::try_from(host.clone())
        .map_err(|_| SignalingError::InvalidFormat("invalid TLS server hostname or IP"))?;

    Ok(RendezvousEndpoint {
        server_name: host.clone(),
        connect_host: host,
        port,
        base_path,
    })
}

/// Builds a strict rustls 1.2/1.3 TLS client configuration using embedded Mozilla roots
/// (`webpki-roots`, identical on Android & Windows) plus optional explicit custom Root CA PEM.
pub fn build_tls_client_config(
    custom_ca_pem: Option<&str>,
) -> Result<Arc<rustls::ClientConfig>, SignalingError> {
    ensure_rustls_provider();
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    if let Some(raw_pem) = custom_ca_pem.map(str::trim).filter(|s| !s.is_empty()) {
        if raw_pem.len() > MAX_CUSTOM_CA_PEM_BYTES {
            return Err(SignalingError::InvalidFormat(
                "custom CA PEM exceeds size limit",
            ));
        }
        let mut added = 0usize;
        for cert_res in CertificateDer::pem_slice_iter(raw_pem.as_bytes()) {
            let cert = cert_res.map_err(|e| {
                SignalingError::Tls(format!("invalid custom root CA PEM certificate: {e}"))
            })?;
            roots
                .add(cert)
                .map_err(|e| SignalingError::Tls(format!("rejected custom root CA cert: {e}")))?;
            added += 1;
        }
        if added == 0 {
            return Err(SignalingError::Tls(
                "custom CA PEM contained no valid X.509 certificate".into(),
            ));
        }
    }

    let cfg = rustls::ClientConfig::builder_with_protocol_versions(&[
        &rustls::version::TLS13,
        &rustls::version::TLS12,
    ])
    .with_root_certificates(roots)
    .with_no_client_auth();
    Ok(Arc::new(cfg))
}

fn build_tls_server_config(
    cert_chain_pem: &str,
    key_pem: &str,
) -> Result<Arc<rustls::ServerConfig>, SignalingError> {
    ensure_rustls_provider();
    let mut certs = Vec::new();
    for item in CertificateDer::pem_slice_iter(cert_chain_pem.as_bytes()) {
        certs.push(item.map_err(|e| SignalingError::Tls(format!("invalid server cert PEM: {e}")))?);
    }
    if certs.is_empty() {
        return Err(SignalingError::Tls(
            "server certificate chain PEM is empty".into(),
        ));
    }
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
        .map_err(|e| SignalingError::Tls(format!("invalid server private key PEM: {e}")))?;
    let cfg = rustls::ServerConfig::builder_with_protocol_versions(&[
        &rustls::version::TLS13,
        &rustls::version::TLS12,
    ])
    .with_no_client_auth()
    .with_single_cert(certs, key)
    .map_err(|e| SignalingError::Tls(format!("server TLS configuration error: {e}")))?;
    Ok(Arc::new(cfg))
}

/// Self-hostable ephemeral rendezvous service backed exclusively by [`RendezvousDirectory`].
/// Supports direct TLS 1.2/1.3 (`start_tls`) or running behind a TLS reverse proxy (`start`).
pub struct RendezvousServerHandle {
    pub local_addr: SocketAddr,
    directory: Arc<RwLock<RendezvousDirectory>>,
    shutdown_tx: watch::Sender<bool>,
}

impl RendezvousServerHandle {
    /// Starts an HTTP/1.1 listener suitable for unit tests or running behind a TLS reverse proxy.
    pub async fn start(bind_addr: &str) -> Result<Self, SignalingError> {
        let listener = TcpListener::bind(bind_addr).await?;
        let local_addr = listener.local_addr()?;
        let directory = Arc::new(RwLock::new(RendezvousDirectory::new()));
        let dir_clone = Arc::clone(&directory);
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((stream, _src)) = accepted else {
                            break;
                        };
                        let dir = Arc::clone(&dir_clone);
                        tokio::spawn(async move {
                            let _ = tokio::time::timeout(
                                SIGNALING_HTTP_TIMEOUT,
                                handle_rendezvous_http(stream, dir),
                            )
                            .await;
                        });
                    }
                }
            }
        });

        Ok(Self {
            local_addr,
            directory,
            shutdown_tx,
        })
    }

    /// Starts an authenticated TLS 1.2/1.3 HTTPS rendezvous server using X.509 cert + private key PEM.
    pub async fn start_tls(
        bind_addr: &str,
        cert_chain_pem: &str,
        key_pem: &str,
    ) -> Result<Self, SignalingError> {
        let tls_cfg = build_tls_server_config(cert_chain_pem, key_pem)?;
        let acceptor = TlsAcceptor::from(tls_cfg);
        let listener = TcpListener::bind(bind_addr).await?;
        let local_addr = listener.local_addr()?;
        let directory = Arc::new(RwLock::new(RendezvousDirectory::new()));
        let dir_clone = Arc::clone(&directory);
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((tcp_stream, _src)) = accepted else {
                            break;
                        };
                        let acc = acceptor.clone();
                        let dir = Arc::clone(&dir_clone);
                        tokio::spawn(async move {
                            let Ok(Ok(tls_stream)) = tokio::time::timeout(
                                SIGNALING_HTTP_TIMEOUT,
                                acc.accept(tcp_stream),
                            )
                            .await else {
                                return;
                            };
                            let _ = tokio::time::timeout(
                                SIGNALING_HTTP_TIMEOUT,
                                handle_rendezvous_http(tls_stream, dir),
                            )
                            .await;
                        });
                    }
                }
            }
        });

        Ok(Self {
            local_addr,
            directory,
            shutdown_tx,
        })
    }

    pub async fn active_peer_count(&self) -> usize {
        self.directory.write().await.active_count(unix_now_ms())
    }

    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

impl Drop for RendezvousServerHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

async fn handle_rendezvous_http<S>(
    mut stream: S,
    dir: Arc<RwLock<RendezvousDirectory>>,
) -> Result<(), SignalingError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut buf_reader = BufReader::new(&mut stream);
    let mut request_line = String::new();
    if buf_reader.read_line(&mut request_line).await? == 0 {
        return Ok(());
    }
    if request_line.len() > 1024 {
        write_http_json(&mut stream, 400, r#"{"error":"request line too long"}"#).await?;
        return Ok(());
    }
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_path = parts.next().unwrap_or("");
    let path = raw_path.split('?').next().unwrap_or(raw_path);

    let mut content_len = 0usize;
    let mut header_count = 0usize;
    loop {
        header_count += 1;
        if header_count > 64 {
            write_http_json(&mut stream, 400, r#"{"error":"too many headers"}"#).await?;
            return Ok(());
        }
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
                || raw_val.get("fileData").is_some()
                || raw_val.get("ciphertextHex").is_some()
            {
                write_http_json(
                    &mut stream,
                    400,
                    r#"{"error":"forbidden message or secret field"}"#,
                )
                .await?;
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
                None => {
                    write_http_json(&mut stream, 404, r#"{"error":"peer offline or expired"}"#)
                        .await?
                }
            }
        }
        ("GET", p) if p.starts_with("/v1/author/") => {
            let author_id = p.trim_start_matches("/v1/author/");
            if !is_valid_author_id(author_id) {
                write_http_json(&mut stream, 400, r#"{"error":"invalid authorId"}"#).await?;
                return Ok(());
            }
            let found = dir.write().await.lookup_by_author(author_id, now_ms);
            match found {
                Some(ann) => {
                    let json = serde_json::to_string(&ann).unwrap_or_else(|_| "{}".to_string());
                    write_http_json(&mut stream, 200, &json).await?;
                }
                None => {
                    write_http_json(&mut stream, 404, r#"{"error":"author offline or expired"}"#)
                        .await?
                }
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

async fn write_http_json<S>(
    stream: &mut S,
    status: u16,
    json_body: &str,
) -> Result<(), SignalingError>
where
    S: AsyncWrite + Unpin,
{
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
    let _ = stream.shutdown().await;
    Ok(())
}

#[derive(Default)]
struct ClientReplayTracker {
    seen_nonces: HashSet<String>,
    nonce_order: VecDeque<String>,
    latest_issued_by_endpoint: HashMap<String, u64>,
}

impl ClientReplayTracker {
    fn check_and_record(&mut self, ann: &SignedPeerAnnouncement) -> bool {
        let key = format!("{}:{}", ann.endpoint_id, ann.nonce);
        if self.seen_nonces.contains(&key) {
            return false;
        }
        if let Some(prev_issued) = self.latest_issued_by_endpoint.get(&ann.endpoint_id) {
            if ann.issued_at_ms < *prev_issued {
                return false;
            }
        }
        if self.seen_nonces.len() >= MAX_DIRECTORY_PEERS * 4 {
            while let Some(oldest) = self.nonce_order.pop_front() {
                self.seen_nonces.remove(&oldest);
                if self.seen_nonces.len() < MAX_DIRECTORY_PEERS * 2 {
                    break;
                }
            }
        }
        self.seen_nonces.insert(key.clone());
        self.nonce_order.push_back(key);
        self.latest_issued_by_endpoint
            .insert(ann.endpoint_id.clone(), ann.issued_at_ms);
        true
    }
}

fn decode_chunked_body(raw_body: &str) -> Result<String, SignalingError> {
    let mut cursor = raw_body;
    let mut out = String::new();
    loop {
        let (size_line, rest) = cursor
            .split_once("\r\n")
            .ok_or_else(|| SignalingError::Protocol("malformed chunked response header".into()))?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|_| SignalingError::Protocol("invalid chunked response length".into()))?;
        if chunk_len == 0 {
            break;
        }
        if rest.len() < chunk_len + 2
            || out.len().saturating_add(chunk_len) > MAX_SIGNALING_HTTP_BYTES
        {
            return Err(SignalingError::Protocol(
                "truncated or oversized chunked response body".into(),
            ));
        }
        out.push_str(&rest[..chunk_len]);
        cursor = &rest[chunk_len + 2..];
    }
    Ok(out)
}

/// Authenticated TLS 1.2/1.3 rendezvous client connecting over HTTPS with certificate &
/// hostname verification and independent Ed25519 signature + replay verification.
pub struct RendezvousClient {
    server_addr: SocketAddr,
    server_name: String,
    host_header: String,
    base_path: String,
    tls_connector: TlsConnector,
}

impl RendezvousClient {
    pub fn new_tls(
        server_addr: SocketAddr,
        server_name: impl Into<String>,
        host_header: Option<String>,
        base_path: String,
        custom_ca_pem: Option<&str>,
    ) -> Result<Self, SignalingError> {
        let server_name = server_name.into();
        ServerName::try_from(server_name.clone())
            .map_err(|_| SignalingError::InvalidFormat("invalid TLS server name"))?;
        let tls_cfg = build_tls_client_config(custom_ca_pem)?;
        let hh = host_header.unwrap_or_else(|| {
            if server_addr.port() == 443 {
                server_name.clone()
            } else if server_name.contains(':') {
                format!("[{server_name}]:{}", server_addr.port())
            } else {
                format!("{server_name}:{}", server_addr.port())
            }
        });
        Ok(Self {
            server_addr,
            server_name,
            host_header: hh,
            base_path,
            tls_connector: TlsConnector::from(tls_cfg),
        })
    }

    pub async fn connect_configured(
        raw_endpoint: &str,
        custom_ca_pem: Option<&str>,
    ) -> Result<Self, SignalingError> {
        let parsed = parse_rendezvous_endpoint(raw_endpoint)?;
        let lookup_target = parsed.lookup_host_port();
        let resolved = tokio::time::timeout(
            Duration::from_secs(3),
            tokio::net::lookup_host(&lookup_target),
        )
        .await
        .map_err(|_| SignalingError::Protocol("rendezvous DNS lookup timed out".into()))??
        .find(|sa| sa.port() > 0 && !sa.ip().is_unspecified() && !sa.ip().is_multicast())
        .ok_or_else(|| {
            SignalingError::Protocol("unable to resolve a usable rendezvous server address".into())
        })?;
        let host_header = parsed.host_header();
        Self::new_tls(
            resolved,
            parsed.server_name,
            Some(host_header),
            parsed.base_path,
            custom_ca_pem,
        )
    }

    pub async fn healthcheck(&self) -> Result<(), SignalingError> {
        let (status, _) = self.request("GET", "/healthz", None).await?;
        if status == 200 {
            Ok(())
        } else {
            Err(SignalingError::Protocol(format!(
                "rendezvous healthcheck returned status {status}"
            )))
        }
    }

    pub async fn announce(&self, ann: &SignedPeerAnnouncement) -> Result<(), SignalingError> {
        ann.validate_syntax()?;
        let body =
            serde_json::to_string(ann).map_err(|e| SignalingError::Protocol(e.to_string()))?;
        if body.len() > MAX_SIGNALING_HTTP_BYTES {
            return Err(SignalingError::InvalidFormat(
                "announcement exceeds HTTP body bound",
            ));
        }
        let (status, _) = self.request("PUT", "/v1/announce", Some(&body)).await?;
        if status == 200 {
            Ok(())
        } else {
            Err(SignalingError::Protocol(format!(
                "announce rejected with status {status}"
            )))
        }
    }

    pub async fn lookup_peer(
        &self,
        endpoint_id: &str,
    ) -> Result<Option<SignedPeerAnnouncement>, SignalingError> {
        if !is_valid_hex_len(endpoint_id, 32) {
            return Err(SignalingError::InvalidFormat("invalid endpointId"));
        }
        let (status, body) = self
            .request("GET", &format!("/v1/peer/{endpoint_id}"), None)
            .await?;
        if status == 404 {
            return Ok(None);
        }
        if status != 200 {
            return Err(SignalingError::Protocol(format!(
                "lookup failed with status {status}"
            )));
        }
        let ann: SignedPeerAnnouncement =
            serde_json::from_str(&body).map_err(|e| SignalingError::Protocol(e.to_string()))?;
        ann.verify(unix_now_ms())?;
        if !ann.endpoint_id.eq_ignore_ascii_case(endpoint_id.trim()) {
            return Err(SignalingError::InvalidFormat(
                "returned peer announcement endpointId mismatched request",
            ));
        }
        Ok(Some(ann))
    }

    pub async fn lookup_peer_by_author(
        &self,
        author_id: &str,
    ) -> Result<Option<SignedPeerAnnouncement>, SignalingError> {
        let trimmed = author_id.trim();
        if !is_valid_author_id(trimmed) {
            return Err(SignalingError::InvalidFormat("invalid authorId"));
        }
        let (status, body) = self
            .request("GET", &format!("/v1/author/{trimmed}"), None)
            .await?;
        if status == 404 {
            return Ok(None);
        }
        if status != 200 {
            return Err(SignalingError::Protocol(format!(
                "author lookup failed with status {status}"
            )));
        }
        let ann: SignedPeerAnnouncement =
            serde_json::from_str(&body).map_err(|e| SignalingError::Protocol(e.to_string()))?;
        ann.verify(unix_now_ms())?;
        if ann.author_id != trimmed {
            return Err(SignalingError::InvalidFormat(
                "returned peer announcement authorId mismatched request",
            ));
        }
        Ok(Some(ann))
    }

    pub async fn lookup_room_tag(
        &self,
        room_tag: &str,
    ) -> Result<Vec<SignedPeerAnnouncement>, SignalingError> {
        if !is_valid_room_tag(room_tag) {
            return Err(SignalingError::InvalidFormat("invalid room tag"));
        }
        let (status, body) = self
            .request("GET", &format!("/v1/room/{room_tag}"), None)
            .await?;
        if status != 200 {
            return Err(SignalingError::Protocol(format!(
                "room lookup failed with status {status}"
            )));
        }
        let list: Vec<SignedPeerAnnouncement> =
            serde_json::from_str(&body).map_err(|e| SignalingError::Protocol(e.to_string()))?;
        let now = unix_now_ms();
        let mut replay_guard = ClientReplayTracker::default();
        Ok(list
            .into_iter()
            .filter(|a| {
                a.verify(now).is_ok()
                    && a.room_tags.iter().any(|t| t == room_tag)
                    && replay_guard.check_and_record(a)
            })
            .collect())
    }

    async fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&str>,
    ) -> Result<(u16, String), SignalingError> {
        let tcp_stream =
            tokio::time::timeout(SIGNALING_HTTP_TIMEOUT, TcpStream::connect(self.server_addr))
                .await
                .map_err(|_| SignalingError::Protocol("rendezvous TCP connect timeout".into()))??;

        let sni = ServerName::try_from(self.server_name.clone())
            .map_err(|_| SignalingError::Tls("invalid TLS SNI server name".into()))?;
        let mut tls_stream = tokio::time::timeout(
            SIGNALING_HTTP_TIMEOUT,
            self.tls_connector.connect(sni, tcp_stream),
        )
        .await
        .map_err(|_| SignalingError::Tls("rendezvous TLS handshake timed out".into()))?
        .map_err(|e| SignalingError::Tls(format!("TLS handshake/certificate failed: {e}")))?;

        let full_path = if self.base_path.is_empty() {
            path.to_string()
        } else {
            format!("{}{path}", self.base_path)
        };
        let payload = body.unwrap_or("");
        let req = if body.is_some() {
            format!(
                "{method} {full_path} HTTP/1.1\r\nHost: {}\r\nUser-Agent: devchat/1.0\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                self.host_header,
                payload.len(),
                payload
            )
        } else {
            format!(
                "{method} {full_path} HTTP/1.1\r\nHost: {}\r\nUser-Agent: devchat/1.0\r\nConnection: close\r\n\r\n",
                self.host_header
            )
        };
        tokio::time::timeout(SIGNALING_HTTP_TIMEOUT, async {
            tls_stream.write_all(req.as_bytes()).await?;
            tls_stream.flush().await
        })
        .await
        .map_err(|_| SignalingError::Protocol("rendezvous request write timeout".into()))??;

        let mut raw = Vec::new();
        let read_res = tokio::time::timeout(
            SIGNALING_HTTP_TIMEOUT,
            (&mut tls_stream)
                .take((MAX_SIGNALING_HTTP_BYTES + 1) as u64)
                .read_to_end(&mut raw),
        )
        .await
        .map_err(|_| SignalingError::Protocol("rendezvous read timeout".into()))?;
        let mut saw_unclean_eof = false;
        if let Err(err) = read_res {
            if err.kind() == std::io::ErrorKind::UnexpectedEof && !raw.is_empty() {
                saw_unclean_eof = true;
            } else {
                return Err(SignalingError::Io(err));
            }
        }
        if raw.len() > MAX_SIGNALING_HTTP_BYTES {
            return Err(SignalingError::Protocol(
                "rendezvous response exceeded size limit".into(),
            ));
        }

        let text = String::from_utf8(raw)
            .map_err(|_| SignalingError::Protocol("non-utf8 response".into()))?;
        let (head, body_part) = text
            .split_once("\r\n\r\n")
            .ok_or_else(|| SignalingError::Protocol("malformed HTTP response".into()))?;
        let mut head_lines = head.lines();
        let status_line = head_lines.next().unwrap_or("");
        if !status_line.starts_with("HTTP/1.") {
            return Err(SignalingError::Protocol(
                "invalid HTTP version header".into(),
            ));
        }
        let status = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or_else(|| SignalingError::Protocol("missing HTTP status".into()))?;

        let mut is_chunked = false;
        let mut expected_content_len: Option<usize> = None;
        for line in head_lines {
            if let Some((k, v)) = line.split_once(':') {
                let key = k.trim();
                let val = v.trim();
                if key.eq_ignore_ascii_case("transfer-encoding")
                    && val.to_ascii_lowercase().contains("chunked")
                {
                    is_chunked = true;
                } else if key.eq_ignore_ascii_case("content-length") {
                    expected_content_len = val.parse::<usize>().ok();
                }
            }
        }
        let decoded_body = if is_chunked {
            decode_chunked_body(body_part)?
        } else {
            if let Some(expected_len) = expected_content_len {
                if body_part.len() < expected_len {
                    return Err(SignalingError::Protocol(
                        "truncated HTTP response body".into(),
                    ));
                }
            } else if saw_unclean_eof {
                return Err(SignalingError::Protocol(
                    "unframed TLS EOF without Content-Length or close_notify".into(),
                ));
            }
            body_part.to_string()
        };
        Ok((status, decoded_body))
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
            None,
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
            None,
            vec![],
            vec![],
            now,
            60_000,
            "nonce-bad".into(),
        );
        assert!(matches!(bad_relay, Err(SignalingError::InvalidFormat(_))));

        // Offline / unknown peer returns None and expiry evicts stale entries
        assert!(dir.lookup_endpoint(&"ff".repeat(32), now + 500).is_none());
        assert!(dir
            .lookup_endpoint(&ann.endpoint_id, now + 61_000)
            .is_none());
        assert_eq!(dir.active_count(now + 61_000), 0);
    }

    fn generate_test_ca_and_leaf(
        dns_names: Vec<String>,
        expired: bool,
    ) -> (String, String, String) {
        let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let ca_issuer = rcgen::CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();

        let mut leaf_params = rcgen::CertificateParams::new(dns_names).unwrap();
        if expired {
            leaf_params.not_before = rcgen::date_time_ymd(2020, 1, 1);
            leaf_params.not_after = rcgen::date_time_ymd(2021, 1, 1);
        } else {
            leaf_params.not_before = rcgen::date_time_ymd(2025, 1, 1);
            leaf_params.not_after = rcgen::date_time_ymd(2030, 1, 1);
        }
        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_issuer).unwrap();

        let ca_pem = ca_issuer.as_ref().pem();
        let chain_pem = format!("{}{}", leaf_cert.pem(), ca_pem);
        (ca_pem, chain_pem, leaf_key.serialize_pem())
    }

    #[tokio::test]
    async fn rendezvous_http_service_exchanges_ephemeral_candidates_over_loopback() {
        let (ca_pem, chain_pem, leaf_key_pem) = generate_test_ca_and_leaf(
            vec![
                "rendezvous.devchat.test".to_string(),
                "127.0.0.1".to_string(),
            ],
            false,
        );
        let srv = RendezvousServerHandle::start_tls("127.0.0.1:0", &chain_pem, &leaf_key_pem)
            .await
            .expect("TLS rendezvous server binds loopback");
        let client = RendezvousClient::new_tls(
            srv.local_addr,
            "rendezvous.devchat.test",
            None,
            String::new(),
            Some(&ca_pem),
        )
        .expect("TLS client config builds");

        let (sk, pk) = test_ed25519_pair();
        let now = unix_now_ms();
        let ann = SignedPeerAnnouncement::sign_new(
            &sk,
            &pk,
            "bob-author-5678".into(),
            Some("https://relay.devchat.example".into()),
            None,
            vec!["198.51.100.44:41740".into()],
            vec!["fedcba9876543210fedcba9876543210".into()],
            now,
            60_000,
            "nonce-live-1".into(),
        )
        .unwrap();

        client.announce(&ann).await.expect("TLS announce accepted");
        let fetched = client
            .lookup_peer(&ann.endpoint_id)
            .await
            .expect("TLS lookup succeeds")
            .expect("peer present");
        assert_eq!(fetched.author_id, "bob-author-5678");
        assert_eq!(fetched.direct_addrs, vec!["198.51.100.44:41740"]);

        let fetched_by_author = client
            .lookup_peer_by_author("bob-author-5678")
            .await
            .expect("TLS author lookup succeeds")
            .expect("author present");
        assert_eq!(fetched_by_author.endpoint_id, ann.endpoint_id);
        assert!(client
            .lookup_peer_by_author("missing-author-9999")
            .await
            .expect("unknown author returns None")
            .is_none());
        assert!(matches!(
            client.lookup_peer_by_author(":host").await,
            Err(SignalingError::InvalidFormat(_))
        ));

        let room_peers = client
            .lookup_room_tag("fedcba9876543210fedcba9876543210")
            .await
            .unwrap();
        assert_eq!(room_peers.len(), 1);
    }

    #[tokio::test]
    async fn tls_client_rejects_untrusted_self_signed_hostname_mismatch_and_expired_certs() {
        let (ca_pem, chain_pem, key_pem) =
            generate_test_ca_and_leaf(vec!["valid.devchat.test".to_string()], false);
        let srv = RendezvousServerHandle::start_tls("127.0.0.1:0", &chain_pem, &key_pem)
            .await
            .expect("TLS server binds");

        let (sk, pk) = test_ed25519_pair();
        let now = unix_now_ms();
        let ann = SignedPeerAnnouncement::sign_new(
            &sk,
            &pk,
            "alice-author-1234".into(),
            Some("https://relay.devchat.example".into()),
            None,
            vec!["198.51.100.11:41739".into()],
            vec!["0123456789abcdef0123456789abcdef".into()],
            now,
            60_000,
            "nonce-tls-test".into(),
        )
        .unwrap();

        // 1. Default trust store rejects private/self-signed CA
        let untrusted = RendezvousClient::new_tls(
            srv.local_addr,
            "valid.devchat.test",
            None,
            String::new(),
            None,
        )
        .unwrap();
        assert!(matches!(
            untrusted.announce(&ann).await,
            Err(SignalingError::Tls(_))
        ));

        // 2. Mismatched SNI hostname rejects even with trusted CA
        let wrong_host = RendezvousClient::new_tls(
            srv.local_addr,
            "evil.devchat.test",
            None,
            String::new(),
            Some(&ca_pem),
        )
        .unwrap();
        assert!(matches!(
            wrong_host.announce(&ann).await,
            Err(SignalingError::Tls(_))
        ));

        // 3. Expired leaf certificate rejects
        let (exp_ca, exp_chain, exp_key) =
            generate_test_ca_and_leaf(vec!["expired.devchat.test".to_string()], true);
        let exp_srv = RendezvousServerHandle::start_tls("127.0.0.1:0", &exp_chain, &exp_key)
            .await
            .unwrap();
        let exp_client = RendezvousClient::new_tls(
            exp_srv.local_addr,
            "expired.devchat.test",
            None,
            String::new(),
            Some(&exp_ca),
        )
        .unwrap();
        assert!(matches!(
            exp_client.announce(&ann).await,
            Err(SignalingError::Tls(_))
        ));
    }

    #[tokio::test]
    async fn tls_client_handles_malformed_and_oversized_responses_and_endpoint_parser_enforces_https(
    ) {
        assert!(parse_rendezvous_endpoint("http://rendezvous.example.com:8787").is_err());
        assert!(parse_rendezvous_endpoint("rendezvous.example.com").is_err());
        assert!(parse_rendezvous_endpoint("https://user:pass@rendezvous.example.com").is_err());
        assert!(parse_rendezvous_endpoint("0.0.0.0:8787").is_err());
        let ep = parse_rendezvous_endpoint("https://rendezvous.example.com/signaling").unwrap();
        assert_eq!(ep.port, 443);
        assert_eq!(ep.server_name, "rendezvous.example.com");
        assert_eq!(ep.base_path, "/signaling");

        let (ca_pem, chain_pem, key_pem) =
            generate_test_ca_and_leaf(vec!["badresp.devchat.test".to_string()], false);
        let tls_cfg = build_tls_server_config(&chain_pem, &key_pem).unwrap();
        let acceptor = TlsAcceptor::from(tls_cfg);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            // Serve 1: malformed non-HTTP garbage; Serve 2: oversized body
            for i in 0..2 {
                if let Ok((tcp, _)) = listener.accept().await {
                    let acc = acceptor.clone();
                    tokio::spawn(async move {
                        if let Ok(mut tls) = acc.accept(tcp).await {
                            let mut discard = [0u8; 512];
                            let _ = tls.read(&mut discard).await;
                            if i == 0 {
                                let _ = tls.write_all(b"NOT_HTTP_GARBAGE\r\n").await;
                            } else {
                                let huge = "X".repeat(MAX_SIGNALING_HTTP_BYTES + 256);
                                let resp = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{huge}",
                                    huge.len()
                                );
                                let _ = tls.write_all(resp.as_bytes()).await;
                            }
                            let _ = tls.flush().await;
                            let _ = tls.shutdown().await;
                        }
                    });
                }
            }
        });

        let client = RendezvousClient::new_tls(
            addr,
            "badresp.devchat.test",
            None,
            String::new(),
            Some(&ca_pem),
        )
        .unwrap();
        assert!(matches!(
            client.lookup_peer(&"aa".repeat(32)).await,
            Err(SignalingError::Protocol(_))
        ));
        assert!(matches!(
            client.lookup_peer(&"aa".repeat(32)).await,
            Err(SignalingError::Protocol(_))
        ));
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
