use devchat_crypto::{ed25519_public_key_from_seed, sign_ed25519_bytes, verify_ed25519_bytes};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::RwLock;
use tokio_rustls::{TlsAcceptor, TlsConnector};

pub const MAX_SIGNALING_TTL_MS: u64 = 10 * 60_000;
pub const MIN_SIGNALING_TTL_MS: u64 = 5_000;
pub const MAX_CLOCK_SKEW_MS: u64 = 120_000;
pub const MAX_DIRECTORY_PEERS: usize = 2_048;
pub const MAX_DIRECT_ADDRS: usize = 8;
pub const MAX_ROOM_TAGS: usize = 16;
pub const MAX_RELAY_URL_LEN: usize = 256;
pub const MAX_SIGNALING_HTTP_BYTES: usize = 16 * 1024;
const SIGNALING_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const SIGNALING_HTTP_TIMEOUT: Duration = Duration::from_secs(5);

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
    #[error("signaling TLS/HTTP protocol error: {0}")]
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
    seen_nonces: HashMap<String, u64>,
}

impl RendezvousDirectory {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn evict_expired(&mut self, now_ms: u64) {
        self.entries.retain(|_, ann| ann.expires_at_ms > now_ms);
        self.seen_nonces
            .retain(|_, expires_at| *expires_at > now_ms);
        if self.seen_nonces.len() > MAX_DIRECTORY_PEERS * 4 {
            while self.seen_nonces.len() > MAX_DIRECTORY_PEERS * 4 {
                if let Some(oldest_key) = self
                    .seen_nonces
                    .iter()
                    .min_by_key(|(_, exp)| *exp)
                    .map(|(k, _)| k.clone())
                {
                    self.seen_nonces.remove(&oldest_key);
                } else {
                    break;
                }
            }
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
        if self.seen_nonces.contains_key(&nonce_key) {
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

        self.seen_nonces.insert(nonce_key, ann.expires_at_ms);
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

/// Parsed and validated DevChat rendezvous server endpoint supporting TLS (`host:port` or `https://host[:port]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RendezvousEndpoint {
    pub host: String,
    pub port: u16,
}

impl RendezvousEndpoint {
    pub fn canonical(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    pub fn host_header(&self) -> String {
        let host_disp = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == 443 {
            host_disp
        } else {
            format!("{host_disp}:{}", self.port)
        }
    }
}

pub fn parse_rendezvous_endpoint(raw: &str) -> Result<RendezvousEndpoint, SignalingError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 255 {
        return Err(SignalingError::InvalidFormat(
            "rendezvous endpoint length out of bounds",
        ));
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '?' | '#' | '@' | '\\'))
    {
        return Err(SignalingError::InvalidFormat(
            "rendezvous endpoint contains forbidden characters",
        ));
    }

    let (without_scheme, had_https) = if let Some(rest) = trimmed.strip_prefix("https://") {
        (rest.trim_end_matches('/'), true)
    } else if trimmed.contains("://") {
        return Err(SignalingError::InvalidFormat(
            "only https:// or host:port TLS rendezvous endpoints are supported",
        ));
    } else {
        (trimmed, false)
    };

    if without_scheme.is_empty() || without_scheme.contains('/') {
        return Err(SignalingError::InvalidFormat(
            "rendezvous endpoint must not include a URL path",
        ));
    }

    let (host, port) = if let Some(after_open) = without_scheme.strip_prefix('[') {
        let Some(close_idx) = after_open.find(']') else {
            return Err(SignalingError::InvalidFormat(
                "unclosed IPv6 bracket in rendezvous endpoint",
            ));
        };
        let ip_part = &after_open[..close_idx];
        let rest = &after_open[close_idx + 1..];
        let port = if rest.is_empty() {
            if had_https {
                443
            } else {
                return Err(SignalingError::InvalidFormat(
                    "rendezvous endpoint requires explicit port or https:// scheme",
                ));
            }
        } else if let Some(port_str) = rest.strip_prefix(':') {
            port_str
                .parse::<u16>()
                .ok()
                .filter(|&p| p > 0)
                .ok_or(SignalingError::InvalidFormat("invalid rendezvous port"))?
        } else {
            return Err(SignalingError::InvalidFormat(
                "malformed IPv6 rendezvous endpoint",
            ));
        };
        (ip_part.to_string(), port)
    } else if let Some((h, p_str)) = without_scheme.rsplit_once(':') {
        if h.contains(':') {
            return Err(SignalingError::InvalidFormat(
                "unbracketed IPv6 host in rendezvous endpoint",
            ));
        }
        let port = p_str
            .parse::<u16>()
            .ok()
            .filter(|&p| p > 0)
            .ok_or(SignalingError::InvalidFormat("invalid rendezvous port"))?;
        (h.to_string(), port)
    } else if had_https {
        (without_scheme.to_string(), 443)
    } else {
        return Err(SignalingError::InvalidFormat(
            "rendezvous endpoint requires host:port or https://host",
        ));
    };

    if host.is_empty() {
        return Err(SignalingError::InvalidFormat("empty rendezvous host"));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        if ip.is_unspecified() || ip.is_multicast() {
            return Err(SignalingError::InvalidFormat(
                "unspecified or multicast rendezvous IP rejected",
            ));
        }
    }
    ServerName::try_from(host.as_str())
        .map_err(|_| SignalingError::InvalidFormat("invalid rendezvous DNS hostname or IP"))?;

    Ok(RendezvousEndpoint { host, port })
}

/// Builds the default production `RootCertStore` from bundled WebPKI CAs and OS trust store certificates.
pub fn build_default_root_store() -> RootCertStore {
    let mut store = RootCertStore::empty();
    store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let native = rustls_native_certs::load_native_certs();
    for cert in native.certs {
        let _ = store.add(cert);
    }
    store
}

const MAX_CUSTOM_CA_PEM_BYTES: usize = 64 * 1024;

/// Builds the default production `RootCertStore` plus an optional explicit custom Root CA PEM chain.
/// Never disables TLS certificate validation or SAN hostname/IP verification.
pub fn build_root_store_with_custom_ca(
    custom_ca_pem: Option<&str>,
) -> Result<RootCertStore, SignalingError> {
    use rustls::pki_types::pem::PemObject;
    let mut store = build_default_root_store();
    if let Some(raw_pem) = custom_ca_pem.map(str::trim).filter(|s| !s.is_empty()) {
        if raw_pem.len() > MAX_CUSTOM_CA_PEM_BYTES {
            return Err(SignalingError::InvalidFormat(
                "custom CA PEM exceeds size limit",
            ));
        }
        let mut added = 0usize;
        for cert_res in CertificateDer::pem_slice_iter(raw_pem.as_bytes()) {
            let cert = cert_res.map_err(|e| {
                SignalingError::Protocol(format!("invalid custom root CA PEM certificate: {e}"))
            })?;
            store.add(cert).map_err(|e| {
                SignalingError::Protocol(format!("rejected custom root CA cert: {e}"))
            })?;
            added += 1;
        }
        if added == 0 {
            return Err(SignalingError::Protocol(
                "custom CA PEM contained no valid X.509 certificate".into(),
            ));
        }
    }
    Ok(store)
}

pub fn load_tls_identity_from_pem(
    cert_pem: &[u8],
    key_pem: &[u8],
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), SignalingError> {
    use rustls::pki_types::pem::PemObject;
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| SignalingError::Protocol(format!("invalid TLS certificate PEM: {e}")))?;
    if certs.is_empty() {
        return Err(SignalingError::Protocol(
            "no certificates found in TLS PEM".into(),
        ));
    }
    let key = PrivateKeyDer::from_pem_slice(key_pem)
        .map_err(|e| SignalingError::Protocol(format!("invalid TLS private key PEM: {e}")))?;
    Ok((certs, key))
}

/// Returns the *ring*-backed crypto provider used for DevChat signaling TLS.
///
/// DevChat deliberately stays on `ring` to match Iroh's `tls-ring` configuration
/// and avoid mixing crypto backends in one process. `ring` has no post-quantum
/// key exchange, so rustls 0.23.48 deprecated `ring::default_provider()`.
/// Switching to `aws-lc-rs` would change the TLS stack, so the existing provider
/// is retained and the deprecation acknowledged here.
#[allow(deprecated)]
fn signaling_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn build_tls_client_config(root_store: RootCertStore) -> Result<Arc<ClientConfig>, SignalingError> {
    let cfg = ClientConfig::builder_with_provider(signaling_crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| SignalingError::Protocol(format!("TLS protocol version config failed: {e}")))?
        .with_root_certificates(root_store)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// Lightweight self-hostable HTTP/1.1 rendezvous service backed exclusively by [`RendezvousDirectory`].
/// Supports native TLS 1.2/1.3 serving (`start_tls`) or loopback reverse-proxy termination (`start`).
pub struct RendezvousServerHandle {
    pub local_addr: SocketAddr,
    directory: Arc<RwLock<RendezvousDirectory>>,
}

impl RendezvousServerHandle {
    pub async fn start_tls(
        bind_addr: &str,
        cert_chain: Vec<CertificateDer<'static>>,
        private_key: PrivateKeyDer<'static>,
    ) -> Result<Self, SignalingError> {
        let server_cfg = ServerConfig::builder_with_provider(signaling_crypto_provider())
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(|e| {
                SignalingError::Protocol(format!("TLS server version config failed: {e}"))
            })?
            .with_no_client_auth()
            .with_single_cert(cert_chain, private_key)
            .map_err(|e| SignalingError::Protocol(format!("TLS server cert setup failed: {e}")))?;
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

        let listener = TcpListener::bind(bind_addr).await?;
        let local_addr = listener.local_addr()?;
        let directory = Arc::new(RwLock::new(RendezvousDirectory::new()));
        let dir_clone = Arc::clone(&directory);

        tokio::spawn(async move {
            while let Ok((tcp_stream, _src)) = listener.accept().await {
                let dir = Arc::clone(&dir_clone);
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let _ = tokio::time::timeout(SIGNALING_HTTP_TIMEOUT, async move {
                        if let Ok(mut tls_stream) = acceptor.accept(tcp_stream).await {
                            let _ = handle_rendezvous_http_stream(&mut tls_stream, dir).await;
                            let _ = tls_stream.shutdown().await;
                        }
                    })
                    .await;
                });
            }
        });

        Ok(Self {
            local_addr,
            directory,
        })
    }

    pub async fn start(bind_addr: &str) -> Result<Self, SignalingError> {
        let listener = TcpListener::bind(bind_addr).await?;
        let local_addr = listener.local_addr()?;
        let directory = Arc::new(RwLock::new(RendezvousDirectory::new()));
        let dir_clone = Arc::clone(&directory);

        tokio::spawn(async move {
            while let Ok((mut stream, _src)) = listener.accept().await {
                let dir = Arc::clone(&dir_clone);
                tokio::spawn(async move {
                    let _ = tokio::time::timeout(
                        SIGNALING_HTTP_TIMEOUT,
                        handle_rendezvous_http_stream(&mut stream, dir),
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

async fn handle_rendezvous_http_stream<S>(
    stream: &mut S,
    dir: Arc<RwLock<RendezvousDirectory>>,
) -> Result<(), SignalingError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut buf_reader = BufReader::new(stream);
    let mut request_line = String::new();
    if buf_reader.read_line(&mut request_line).await? == 0 {
        return Ok(());
    }
    if request_line.len() > 2048 {
        let inner = buf_reader.into_inner();
        write_http_json(inner, 400, r#"{"error":"request line too long"}"#).await?;
        return Ok(());
    }
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");

    let mut content_len = 0usize;
    let mut header_bytes = 0usize;
    loop {
        let mut header_line = String::new();
        let n = buf_reader.read_line(&mut header_line).await?;
        header_bytes = header_bytes.saturating_add(n);
        if header_bytes > MAX_SIGNALING_HTTP_BYTES {
            let inner = buf_reader.into_inner();
            write_http_json(inner, 413, r#"{"error":"headers too large"}"#).await?;
            return Ok(());
        }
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
        let inner = buf_reader.into_inner();
        write_http_json(inner, 413, r#"{"error":"payload too large"}"#).await?;
        return Ok(());
    }

    let mut body = vec![0u8; content_len];
    if content_len > 0 {
        buf_reader.read_exact(&mut body).await?;
    }
    let inner = buf_reader.into_inner();

    let now_ms = unix_now_ms();
    match (method, path) {
        ("GET", "/healthz") => {
            write_http_json(inner, 200, r#"{"ok":true}"#).await?;
        }
        ("PUT", "/v1/announce") | ("POST", "/v1/announce") => {
            // Reject unexpected message/file/private-key fields explicitly so the server
            // can never accidentally act as a message or secret store.
            let raw_val: serde_json::Value = match serde_json::from_slice(&body) {
                Ok(v) => v,
                Err(_) => {
                    write_http_json(inner, 400, r#"{"error":"invalid json"}"#).await?;
                    return Ok(());
                }
            };
            if raw_val.get("messages").is_some()
                || raw_val.get("body").is_some()
                || raw_val.get("privateKeyJwk").is_some()
                || raw_val.get("keys").is_some()
            {
                write_http_json(
                    inner,
                    400,
                    r#"{"error":"forbidden message or secret field"}"#,
                )
                .await?;
                return Ok(());
            }
            let Ok(ann) = serde_json::from_value::<SignedPeerAnnouncement>(raw_val) else {
                write_http_json(inner, 400, r#"{"error":"malformed announcement"}"#).await?;
                return Ok(());
            };
            match dir.write().await.upsert(ann, now_ms) {
                Ok(()) => write_http_json(inner, 200, r#"{"ok":true}"#).await?,
                Err(err) => {
                    let err_body = serde_json::json!({ "error": err.to_string() }).to_string();
                    write_http_json(inner, 400, &err_body).await?;
                }
            }
        }
        ("GET", p) if p.starts_with("/v1/peer/") => {
            let eid = p.trim_start_matches("/v1/peer/");
            let found = dir.write().await.lookup_endpoint(eid, now_ms);
            match found {
                Some(ann) => {
                    let json = serde_json::to_string(&ann).unwrap_or_else(|_| "{}".to_string());
                    write_http_json(inner, 200, &json).await?;
                }
                None => {
                    write_http_json(inner, 404, r#"{"error":"peer offline or expired"}"#).await?
                }
            }
        }
        ("GET", p) if p.starts_with("/v1/author/") => {
            let author_id = p.trim_start_matches("/v1/author/");
            if !is_valid_author_id(author_id) {
                write_http_json(inner, 400, r#"{"error":"invalid authorId"}"#).await?;
                return Ok(());
            }
            let found = dir.write().await.lookup_by_author(author_id, now_ms);
            match found {
                Some(ann) => {
                    let json = serde_json::to_string(&ann).unwrap_or_else(|_| "{}".to_string());
                    write_http_json(inner, 200, &json).await?;
                }
                None => {
                    write_http_json(inner, 404, r#"{"error":"author offline or expired"}"#)
                        .await?
                }
            }
        }
        ("GET", p) if p.starts_with("/v1/room/") => {
            let tag = p.trim_start_matches("/v1/room/");
            let peers = dir.write().await.lookup_room_tag(tag, now_ms);
            let json = serde_json::to_string(&peers).unwrap_or_else(|_| "[]".to_string());
            write_http_json(inner, 200, &json).await?;
        }
        _ => write_http_json(inner, 404, r#"{"error":"not found"}"#).await?,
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
    Ok(())
}

/// Authenticated TLS 1.2/1.3 HTTPS rendezvous client connecting to a configured DevChat endpoint.
/// Enforces server certificate chain validity, expiration checks, and X.509 SAN hostname/IP verification.
pub struct RendezvousClient {
    endpoint: RendezvousEndpoint,
    connect_override: Option<SocketAddr>,
    tls_connector: TlsConnector,
}

impl RendezvousClient {
    pub fn from_endpoint(raw_endpoint: &str) -> Result<Self, SignalingError> {
        Self::from_endpoint_with_ca(raw_endpoint, None)
    }

    pub fn from_endpoint_with_ca(
        raw_endpoint: &str,
        custom_ca_pem: Option<&str>,
    ) -> Result<Self, SignalingError> {
        let endpoint = parse_rendezvous_endpoint(raw_endpoint)?;
        let root_store = build_root_store_with_custom_ca(custom_ca_pem)?;
        Self::with_root_store(endpoint, root_store, None)
    }

    pub fn with_root_store(
        endpoint: RendezvousEndpoint,
        root_store: RootCertStore,
        connect_override: Option<SocketAddr>,
    ) -> Result<Self, SignalingError> {
        let client_cfg = build_tls_client_config(root_store)?;
        Ok(Self {
            endpoint,
            connect_override,
            tls_connector: TlsConnector::from(client_cfg),
        })
    }

    pub async fn healthcheck(&self) -> Result<(), SignalingError> {
        let (status, _, _) = self.request_with_meta("GET", "/healthz", None).await?;
        if status == 200 {
            Ok(())
        } else {
            Err(SignalingError::Protocol(format!(
                "rendezvous healthcheck returned status {status}"
            )))
        }
    }

    pub async fn announce(&self, ann: &SignedPeerAnnouncement) -> Result<(), SignalingError> {
        let body =
            serde_json::to_string(ann).map_err(|e| SignalingError::Protocol(e.to_string()))?;
        if body.len() > MAX_SIGNALING_HTTP_BYTES {
            return Err(SignalingError::InvalidFormat(
                "announcement exceeds size limit",
            ));
        }
        let (status, _, _) = self
            .request_with_meta("PUT", "/v1/announce", Some(&body))
            .await?;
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
        let (status, body, _) = self
            .request_with_meta("GET", &format!("/v1/peer/{endpoint_id}"), None)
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
        let (status, body, _) = self
            .request_with_meta("GET", &format!("/v1/author/{trimmed}"), None)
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
        let (status, body, _) = self
            .request_with_meta("GET", &format!("/v1/room/{room_tag}"), None)
            .await?;
        if status != 200 {
            return Err(SignalingError::Protocol(format!(
                "room lookup failed with status {status}"
            )));
        }
        let list: Vec<SignedPeerAnnouncement> =
            serde_json::from_str(&body).map_err(|e| SignalingError::Protocol(e.to_string()))?;
        let now = unix_now_ms();
        Ok(list.into_iter().filter(|a| a.verify(now).is_ok()).collect())
    }

    async fn resolve_target_socket(&self) -> Result<SocketAddr, SignalingError> {
        if let Some(sock) = self.connect_override {
            return Ok(sock);
        }
        let target_str = self.endpoint.canonical();
        let resolved = tokio::time::timeout(
            SIGNALING_CONNECT_TIMEOUT,
            tokio::net::lookup_host(&target_str),
        )
        .await
        .map_err(|_| SignalingError::Protocol("rendezvous DNS lookup timed out".into()))?
        .map_err(|e| SignalingError::Protocol(format!("rendezvous DNS lookup failed: {e}")))?
        .find(|addr| addr.port() > 0 && !addr.ip().is_unspecified() && !addr.ip().is_multicast());
        resolved.ok_or_else(|| {
            SignalingError::Protocol("unable to resolve usable rendezvous IP address".into())
        })
    }

    async fn request_with_meta(
        &self,
        method: &str,
        path: &str,
        body: Option<&str>,
    ) -> Result<(u16, String, Option<rustls::ProtocolVersion>), SignalingError> {
        let payload = body.unwrap_or("");
        if payload.len() > MAX_SIGNALING_HTTP_BYTES {
            return Err(SignalingError::Protocol(
                "outbound rendezvous payload too large".into(),
            ));
        }

        let target_sock = self.resolve_target_socket().await?;
        let tcp_stream =
            tokio::time::timeout(SIGNALING_CONNECT_TIMEOUT, TcpStream::connect(target_sock))
                .await
                .map_err(|_| SignalingError::Protocol("rendezvous TCP connect timeout".into()))??;

        let server_name = ServerName::try_from(self.endpoint.host.clone())
            .map_err(|_| SignalingError::InvalidFormat("invalid rendezvous TLS server name"))?;
        let mut tls_stream = tokio::time::timeout(
            SIGNALING_CONNECT_TIMEOUT,
            self.tls_connector.connect(server_name, tcp_stream),
        )
        .await
        .map_err(|_| SignalingError::Protocol("rendezvous TLS handshake timeout".into()))?
        .map_err(|e| {
            SignalingError::Protocol(format!("rendezvous TLS verification failed: {e}"))
        })?;

        let negotiated_version = tls_stream.get_ref().1.protocol_version();
        let host_header = self.endpoint.host_header();
        let req = if body.is_some() {
            format!(
                "{method} {path} HTTP/1.1\r\nHost: {host_header}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                payload.len(),
            )
        } else {
            format!("{method} {path} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n\r\n")
        };

        tokio::time::timeout(SIGNALING_HTTP_TIMEOUT, async {
            tls_stream.write_all(req.as_bytes()).await?;
            tls_stream.flush().await
        })
        .await
        .map_err(|_| SignalingError::Protocol("rendezvous TLS write timeout".into()))??;

        let mut raw = Vec::new();
        let read_res = tokio::time::timeout(SIGNALING_HTTP_TIMEOUT, async {
            let mut limited = tls_stream.take((MAX_SIGNALING_HTTP_BYTES + 1) as u64);
            limited.read_to_end(&mut raw).await
        })
        .await
        .map_err(|_| SignalingError::Protocol("rendezvous TLS read timeout".into()))?;

        if let Err(err) = read_res {
            if err.kind() != std::io::ErrorKind::UnexpectedEof || raw.is_empty() {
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
        let status_line = head.lines().next().unwrap_or("");
        if !status_line.starts_with("HTTP/1.") {
            return Err(SignalingError::Protocol(
                "invalid HTTP response version".into(),
            ));
        }
        let status = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or_else(|| SignalingError::Protocol("missing HTTP status".into()))?;

        let mut declared_content_len: Option<usize> = None;
        for line in head.lines().skip(1) {
            if let Some((k, v)) = line.split_once(':') {
                if k.eq_ignore_ascii_case("transfer-encoding")
                    && v.to_ascii_lowercase().contains("chunked")
                {
                    return Err(SignalingError::Protocol(
                        "unsupported chunked transfer encoding".into(),
                    ));
                }
                if k.eq_ignore_ascii_case("content-length") {
                    let parsed = v.trim().parse::<usize>().map_err(|_| {
                        SignalingError::Protocol("malformed Content-Length header".into())
                    })?;
                    declared_content_len = Some(parsed);
                }
            }
        }
        if let Some(expected_len) = declared_content_len {
            if expected_len > MAX_SIGNALING_HTTP_BYTES {
                return Err(SignalingError::Protocol(
                    "declared Content-Length exceeds limit".into(),
                ));
            }
            if body_part.len() < expected_len {
                return Err(SignalingError::Protocol(
                    "truncated HTTP response body".into(),
                ));
            }
            return Ok((
                status,
                body_part[..expected_len].to_string(),
                negotiated_version,
            ));
        }

        Ok((status, body_part.to_string(), negotiated_version))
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

    fn build_test_tls_cert(
        san: &str,
        expired: bool,
    ) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
        let mut params = rcgen::CertificateParams::new(vec![san.to_string()]).unwrap();
        if expired {
            params.not_before = rcgen::date_time_ymd(2020, 1, 1);
            params.not_after = rcgen::date_time_ymd(2021, 1, 1);
        }
        let signing_key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&signing_key).unwrap();
        let cert_der = cert.der().clone();
        let key_der = PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
            signing_key.serialize_der(),
        ));
        (cert_der, key_der)
    }

    #[test]
    fn parses_rendezvous_endpoints_strictly() {
        let ep1 = parse_rendezvous_endpoint("https://rendezvous.devchat.example").unwrap();
        assert_eq!(ep1.host, "rendezvous.devchat.example");
        assert_eq!(ep1.port, 443);

        let ep2 = parse_rendezvous_endpoint("rendezvous.devchat.example:8443").unwrap();
        assert_eq!(ep2.host, "rendezvous.devchat.example");
        assert_eq!(ep2.port, 8443);

        let ep3 = parse_rendezvous_endpoint("https://[2001:db8::1]:9443/").unwrap();
        assert_eq!(ep3.host, "2001:db8::1");
        assert_eq!(ep3.port, 9443);

        for bad in [
            "http://rendezvous.example.com:8787",
            "ws://rendezvous.example.com:8787",
            "https://rendezvous.example.com/v1",
            "https://user@rendezvous.example.com",
            "rendezvous.example.com",
            "0.0.0.0:8443",
            "bad\nhost:8443",
        ] {
            assert!(
                parse_rendezvous_endpoint(bad).is_err(),
                "expected error for {bad}"
            );
        }
    }

    #[tokio::test]
    async fn rendezvous_tls_service_verifies_cert_and_exchanges_signed_announcements() {
        let (cert_der, key_der) = build_test_tls_cert("rendezvous.devchat.test", false);
        let srv = RendezvousServerHandle::start_tls("127.0.0.1:0", vec![cert_der.clone()], key_der)
            .await
            .expect("TLS rendezvous server binds loopback");

        let mut roots = RootCertStore::empty();
        roots.add(cert_der).unwrap();
        let ep = RendezvousEndpoint {
            host: "rendezvous.devchat.test".to_string(),
            port: srv.local_addr.port(),
        };
        let client = RendezvousClient::with_root_store(ep, roots, Some(srv.local_addr))
            .expect("TLS client builds");

        client.healthcheck().await.expect("TLS healthz passes");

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
    async fn rendezvous_tls_rejects_wrong_hostname_untrusted_expired_and_plaintext() {
        // 1. Mismatched hostname certificate must fail SAN verification
        let (cert_der, key_der) = build_test_tls_cert("wrong-host.devchat.test", false);
        let srv_wrong_name =
            RendezvousServerHandle::start_tls("127.0.0.1:0", vec![cert_der.clone()], key_der)
                .await
                .unwrap();
        let mut trusted_roots = RootCertStore::empty();
        trusted_roots.add(cert_der).unwrap();
        let wrong_name_client = RendezvousClient::with_root_store(
            RendezvousEndpoint {
                host: "rendezvous.devchat.test".to_string(),
                port: srv_wrong_name.local_addr.port(),
            },
            trusted_roots,
            Some(srv_wrong_name.local_addr),
        )
        .unwrap();
        let err_mismatch = wrong_name_client.healthcheck().await.unwrap_err();
        assert!(err_mismatch.to_string().contains("TLS"));

        // 2. Untrusted self-signed cert must fail certificate validation
        let (untrusted_cert, untrusted_key) = build_test_tls_cert("rendezvous.devchat.test", false);
        let srv_untrusted =
            RendezvousServerHandle::start_tls("127.0.0.1:0", vec![untrusted_cert], untrusted_key)
                .await
                .unwrap();
        let untrusted_client = RendezvousClient::with_root_store(
            RendezvousEndpoint {
                host: "rendezvous.devchat.test".to_string(),
                port: srv_untrusted.local_addr.port(),
            },
            build_default_root_store(),
            Some(srv_untrusted.local_addr),
        )
        .unwrap();
        assert!(untrusted_client.healthcheck().await.is_err());

        // 3. Expired certificate must fail even when explicitly trusted in RootCertStore
        let (expired_cert, expired_key) = build_test_tls_cert("rendezvous.devchat.test", true);
        let srv_expired = RendezvousServerHandle::start_tls(
            "127.0.0.1:0",
            vec![expired_cert.clone()],
            expired_key,
        )
        .await
        .unwrap();
        let mut exp_roots = RootCertStore::empty();
        exp_roots.add(expired_cert).unwrap();
        let expired_client = RendezvousClient::with_root_store(
            RendezvousEndpoint {
                host: "rendezvous.devchat.test".to_string(),
                port: srv_expired.local_addr.port(),
            },
            exp_roots,
            Some(srv_expired.local_addr),
        )
        .unwrap();
        assert!(expired_client.healthcheck().await.is_err());

        // 4. Plaintext TCP server must fail TLS handshake instead of downgrading
        let srv_plain = RendezvousServerHandle::start("127.0.0.1:0").await.unwrap();
        let tls_only_client = RendezvousClient::with_root_store(
            RendezvousEndpoint {
                host: "rendezvous.devchat.test".to_string(),
                port: srv_plain.local_addr.port(),
            },
            build_default_root_store(),
            Some(srv_plain.local_addr),
        )
        .unwrap();
        assert!(tls_only_client.healthcheck().await.is_err());
    }

    #[tokio::test]
    async fn rendezvous_tls_rejects_oversized_and_malformed_responses() {
        let (cert_der, key_der) = build_test_tls_cert("rendezvous.devchat.test", false);
        let server_cfg = ServerConfig::builder_with_provider(signaling_crypto_provider())
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key_der)
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            for idx in 0..2 {
                if let Ok((tcp, _)) = listener.accept().await {
                    let acceptor = acceptor.clone();
                    tokio::spawn(async move {
                        if let Ok(mut tls) = acceptor.accept(tcp).await {
                            let mut buf = [0u8; 512];
                            let _ = tls.read(&mut buf).await;
                            let resp = if idx == 0 {
                                format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                    MAX_SIGNALING_HTTP_BYTES + 256,
                                    "x".repeat(MAX_SIGNALING_HTTP_BYTES + 256)
                                )
                            } else {
                                "NOT_HTTP_RESPONSE\r\n\r\nbad".to_string()
                            };
                            let _ = tls.write_all(resp.as_bytes()).await;
                            let _ = tls.shutdown().await;
                        }
                    });
                }
            }
        });

        let mut roots = RootCertStore::empty();
        roots.add(cert_der).unwrap();
        let client = RendezvousClient::with_root_store(
            RendezvousEndpoint {
                host: "rendezvous.devchat.test".to_string(),
                port: addr.port(),
            },
            roots,
            Some(addr),
        )
        .unwrap();

        assert!(client.healthcheck().await.is_err());
        assert!(client.healthcheck().await.is_err());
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

    #[cfg(feature = "quinn")]
    #[tokio::test]
    async fn sign_new_with_seed_matches_transport_endpoint_id() {
        let seed = [7u8; 32];
        let reg = Arc::new(crate::transport::ConnectionRegistry::new(false));
        let handle = crate::QuinnTransport::start(
            &seed,
            crate::p2p::RelayConfig {
                mode: crate::p2p::RelayConfigMode::Disabled,
                custom_relay_urls: vec![],
                insecure_skip_relay_cert_verify: false,
            },
            reg,
            |_| {},
        )
        .await
        .expect("endpoint starts");

        let ann = SignedPeerAnnouncement::sign_new_with_seed(
            &seed,
            "alice-author".into(),
            None,
            None,
            vec!["198.51.100.12:41739".into()],
            vec!["0123456789abcdef0123456789abcdef".into()],
            unix_now_ms(),
            60_000,
            "nonce-seed-1".into(),
        )
        .expect("announcement signed with seed");
        assert_eq!(ann.endpoint_id, handle.endpoint_id_string());
        assert!(ann.verify(unix_now_ms()).is_ok());

        handle.close().await;
    }

    #[tokio::test]
    async fn custom_ca_pem_accepts_trusted_root_and_rejects_malformed_pem() {
        let certified =
            rcgen::generate_simple_self_signed(vec!["rendezvous.devchat.test".to_string()])
                .unwrap();
        let cert_pem = certified.cert.pem();
        let key_pem = certified.signing_key.serialize_pem();
        let (cert_chain, private_key) =
            load_tls_identity_from_pem(cert_pem.as_bytes(), key_pem.as_bytes()).unwrap();

        let server = RendezvousServerHandle::start_tls("127.0.0.1:0", cert_chain, private_key)
            .await
            .unwrap();
        let client_trusted = RendezvousClient::from_endpoint_with_ca(
            &format!(
                "https://rendezvous.devchat.test:{}",
                server.local_addr.port()
            ),
            Some(&cert_pem),
        );
        // Should construct successfully with valid PEM and reject malformed/oversized inputs.
        assert!(client_trusted.is_ok());
        assert!(build_root_store_with_custom_ca(Some("not-a-pem")).is_err());
        let oversized = "A".repeat(MAX_CUSTOM_CA_PEM_BYTES + 1);
        assert!(matches!(
            build_root_store_with_custom_ca(Some(&oversized)),
            Err(SignalingError::InvalidFormat(_))
        ));
    }
}
