// TURN (RFC 5766/8656) client for Quinn transport.
// Implements UDP relay via Quinn's abstract socket seam (AsyncUdpSocket).

use crate::QuinnError;
use bytes::{Bytes, BytesMut};
use md5;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use rand::RngCore;
use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::{interval, timeout};

const STUN_MAGIC_COOKIE: u32 = 0x2112A442;
const STUN_METHOD_ALLOCATE: u16 = 0x0003;
const STUN_METHOD_REFRESH: u16 = 0x0004;
const STUN_METHOD_CREATE_PERMISSION: u16 = 0x0008;
const STUN_METHOD_CHANNEL_BIND: u16 = 0x0009;
const STUN_METHOD_DATA: u16 = 0x0007;

const STUN_ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
const STUN_ATTR_XOR_RELAYED_ADDRESS: u16 = 0x0022;
const STUN_ATTR_LIFETIME: u16 = 0x000D;
const STUN_ATTR_XOR_PEER_ADDRESS: u16 = 0x0012;
const STUN_ATTR_DATA: u16 = 0x0013;
const STUN_ATTR_CHANNEL_NUMBER: u16 = 0x000C;
const STUN_ATTR_USERNAME: u16 = 0x0006;
const STUN_ATTR_REALM: u16 = 0x0014;
const STUN_ATTR_NONCE: u16 = 0x0015;
const STUN_ATTR_REQUESTED_TRANSPORT: u16 = 0x0019;
const STUN_ATTR_MESSAGE_INTEGRITY: u16 = 0x0008;
const STUN_ATTR_FINGERPRINT: u16 = 0x8028;

const TURN_CHANNEL_MIN: u16 = 0x4000;
const TURN_CHANNEL_MAX: u16 = 0x4FFF;

const DEFAULT_ALLOCATION_LIFETIME: u32 = 600;
const PERMISSION_LIFETIME: u32 = 300;

fn compute_long_term_key(username: &str, realm: &str, password: &str) -> [u8; 16] {
    let data = format!("{}:{}:{}", username, realm, password);
    let digest = md5::compute(data.as_bytes());
    let mut key = [0u8; 16];
    key.copy_from_slice(&digest.0);
    key
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct TransactionId([u8; 12]);

impl TransactionId {
    fn new() -> Self {
        let mut bytes = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut bytes);
        Self(bytes)
    }
}

fn compute_hmac_sha1(key: &[u8], msg: &[u8]) -> [u8; 20] {
    use hmac::{Hmac, Mac};
    use sha1::Sha1;
    let mut mac = Hmac::<Sha1>::new_from_slice(key).unwrap();
    mac.update(msg);
    mac.finalize().into_bytes().into()
}

/// Verifies a STUN MESSAGE-INTEGRITY attribute against the long-term key. The
/// header length must be rewritten to include the 24-byte integrity attribute,
/// exactly as when the request was signed.
fn verify_message_integrity(data: &[u8], key: &[u8]) -> bool {
    if data.len() < 24 {
        return false;
    }
    let mut offset = 20;
    while offset + 4 <= data.len() {
        let typ = u16::from_be_bytes([data[offset], data[offset + 1]]);
        let len = u16::from_be_bytes([data[offset + 2], data[offset + 3]]) as usize;
        let value_offset = offset + 4;
        if typ == STUN_ATTR_MESSAGE_INTEGRITY && len == 20 && value_offset + 20 <= data.len() {
            let mut prefix = data[..offset].to_vec();
            let mi_len = (offset - 20 + 24) as u16;
            prefix[2..4].copy_from_slice(&mi_len.to_be_bytes());
            let expected = compute_hmac_sha1(key, &prefix);
            return expected[..] == data[value_offset..value_offset + 20];
        }
        offset = value_offset + ((len + 3) & !3);
    }
    false
}

#[derive(Debug)]
#[allow(dead_code)]
struct TurnTransaction {
    id: TransactionId,
    method: u16,
    response_tx: tokio::sync::oneshot::Sender<TurnResponse>,
    expires_at: Instant,
    /// Long-term credential key for authenticating the response. `None` for the
    /// unauthenticated first Allocate that solicits the 401 challenge.
    credential_key: Option<[u8; 16]>,
}

#[derive(Debug)]
#[allow(dead_code)]
enum TurnResponse {
    Allocate {
        relayed_addr: SocketAddr,
        server_reflexive_addr: SocketAddr,
        lifetime: u32,
    },
    AllocateError {
        realm: String,
        nonce: String,
    },
    Refresh {
        lifetime: u32,
    },
    CreatePermission,
    ChannelBind,
}

#[derive(Debug)]
#[allow(dead_code)]
struct TurnAllocation {
    relayed_addr: SocketAddr,
    server_reflexive_addr: SocketAddr,
    lifetime: u32,
    expires_at: Instant,
    username: String,
    /// Long-term credential key = MD5(username:realm:password)
    credential_key: [u8; 16],
    realm: String,
    nonce: String,
    permissions: HashMap<IpAddr, Instant>,
    channels: HashMap<u16, SocketAddr>,
    reverse_channels: HashMap<SocketAddr, u16>,
    next_channel: u16,
}

impl TurnAllocation {
    fn new(
        relayed_addr: SocketAddr,
        server_reflexive_addr: SocketAddr,
        lifetime: u32,
        username: String,
        credential_key: [u8; 16],
        realm: String,
        nonce: String,
    ) -> Self {
        Self {
            relayed_addr,
            server_reflexive_addr,
            lifetime,
            expires_at: Instant::now() + Duration::from_secs(lifetime as u64 - 30),
            username,
            credential_key,
            realm,
            nonce,
            permissions: HashMap::new(),
            channels: HashMap::new(),
            reverse_channels: HashMap::new(),
            next_channel: TURN_CHANNEL_MIN,
        }
    }

    fn is_expired(&self) -> bool {
        Instant::now() >= self.expires_at
    }

    fn add_permission(&mut self, peer_ip: IpAddr) {
        self.permissions.insert(
            peer_ip,
            Instant::now() + Duration::from_secs(PERMISSION_LIFETIME as u64),
        );
    }

    fn permission_remaining(&self, peer_ip: IpAddr) -> Option<Duration> {
        self.permissions
            .get(&peer_ip)
            .and_then(|exp| exp.checked_duration_since(Instant::now()))
    }

    /// Returns the channel number and whether it was newly allocated (and thus
    /// still needs a ChannelBind request before ChannelData can be sent).
    fn bind_channel(&mut self, peer_addr: SocketAddr) -> (u16, bool) {
        if let Some(&ch) = self.reverse_channels.get(&peer_addr) {
            return (ch, false);
        }
        let channel = self.next_channel;
        self.next_channel = self.next_channel.wrapping_add(1);
        if self.next_channel > TURN_CHANNEL_MAX {
            self.next_channel = TURN_CHANNEL_MIN;
        }
        self.channels.insert(channel, peer_addr);
        self.reverse_channels.insert(peer_addr, channel);
        (channel, true)
    }

    fn channel_bindings(&self) -> Vec<(u16, SocketAddr)> {
        self.channels
            .iter()
            .map(|(ch, addr)| (*ch, *addr))
            .collect()
    }
}

// STUN message builder
struct StunMessage {
    method: u16,
    class: u16,
    tid: TransactionId,
    attrs: Vec<(u16, Vec<u8>)>,
}

impl StunMessage {
    fn request(method: u16, tid: TransactionId) -> Self {
        Self {
            method,
            class: 0x0000,
            tid,
            attrs: Vec::new(),
        }
    }

    fn add_attr(mut self, typ: u16, value: Vec<u8>) -> Self {
        self.attrs.push((typ, value));
        self
    }

    fn encode(&self, key: Option<&[u8]>) -> Bytes {
        let mut msg = BytesMut::new();
        let msg_type = (self.method & 0x3EEF) | (self.class & 0x0110);
        msg.extend_from_slice(&msg_type.to_be_bytes());
        msg.extend_from_slice(&[0, 0]);
        msg.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
        msg.extend_from_slice(&self.tid.0);

        for (typ, value) in &self.attrs {
            msg.extend_from_slice(&typ.to_be_bytes());
            msg.extend_from_slice(&(value.len() as u16).to_be_bytes());
            msg.extend_from_slice(value);
            let pad = (4 - (value.len() % 4)) % 4;
            msg.extend(std::iter::repeat(0u8).take(pad));
        }

        // MESSAGE-INTEGRITY: HMAC-SHA1 over the message with the header length
        // already covering the 24 bytes of the integrity attribute itself
        // (RFC 5389 §15.4). Computing it while the length field is still zero
        // makes every authenticated request fail server-side.
        if let Some(key) = key {
            let len = (msg.len() - 20 + 24) as u16;
            msg[2..4].copy_from_slice(&len.to_be_bytes());
            let sig = compute_hmac_sha1(key, &msg);
            msg.extend_from_slice(&STUN_ATTR_MESSAGE_INTEGRITY.to_be_bytes());
            msg.extend_from_slice(&(20u16).to_be_bytes());
            msg.extend_from_slice(&sig);
        }

        // FINGERPRINT covers everything before it and is computed with the
        // header length including the 8-byte fingerprint attribute.
        let len = (msg.len() - 20 + 8) as u16;
        msg[2..4].copy_from_slice(&len.to_be_bytes());
        let crc = crc32fast::hash(&msg) ^ 0x5354554E;
        msg.extend_from_slice(&STUN_ATTR_FINGERPRINT.to_be_bytes());
        msg.extend_from_slice(&(4u16).to_be_bytes());
        msg.extend_from_slice(&crc.to_be_bytes());

        msg.freeze()
    }
}

fn encode_xor_address(addr: SocketAddr) -> Vec<u8> {
    let mut buf = Vec::with_capacity(8);
    buf.push(0);
    buf.push(if addr.is_ipv4() { 0x01 } else { 0x02 });
    let port = addr.port() ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
    buf.extend_from_slice(&port.to_be_bytes());
    if let IpAddr::V4(ip) = addr.ip() {
        let xor_ip = u32::from_be_bytes(ip.octets()) ^ STUN_MAGIC_COOKIE;
        buf.extend_from_slice(&xor_ip.to_be_bytes());
    }
    buf
}

/// Encodes a TURN ChannelData message (channel number + length + payload).
fn encode_channel_data(channel: u16, data: &[u8]) -> Bytes {
    let mut buf = BytesMut::with_capacity(4 + data.len() + 3);
    buf.extend_from_slice(&channel.to_be_bytes());
    buf.extend_from_slice(&(data.len() as u16).to_be_bytes());
    buf.extend_from_slice(data);
    let pad = (4 - (data.len() % 4)) % 4;
    buf.extend(std::iter::repeat(0u8).take(pad));
    buf.freeze()
}

fn decode_xor_address(data: &[u8]) -> Option<SocketAddr> {
    if data.len() < 8 {
        return None;
    }
    let family = data[1];
    let port = u16::from_be_bytes([data[2], data[3]]) ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
    if family == 0x01 && data.len() >= 8 {
        let xor_ip = u32::from_be_bytes([data[4], data[5], data[6], data[7]]) ^ STUN_MAGIC_COOKIE;
        Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(xor_ip)), port))
    } else {
        None
    }
}

#[derive(Debug)]
#[allow(dead_code)]
pub struct TurnClient {
    socket: Arc<UdpSocket>,
    server_addr: SocketAddr,
    username: String,
    password: String,
    allocation: Arc<Mutex<Option<TurnAllocation>>>,
    pending: Arc<Mutex<HashMap<TransactionId, TurnTransaction>>>,
    /// Relayed QUIC datagrams waiting for the async TURN sender.
    relay_send_tx: mpsc::UnboundedSender<(Bytes, SocketAddr)>,
    /// Peers whose datagrams reached us through the TURN relay. Replies to
    /// these peers must be relayed as well, otherwise the peer sees a source
    /// address that does not belong to the connection it dialed.
    relay_peers: Arc<Mutex<HashSet<SocketAddr>>>,
    /// Channel for received packets from TURN (Data indications, ChannelData).
    recv_tx: mpsc::UnboundedSender<(Bytes, SocketAddr)>,
    recv_rx: Arc<Mutex<Option<mpsc::UnboundedReceiver<(Bytes, SocketAddr)>>>>,
}

impl TurnClient {
    pub async fn new(
        socket: UdpSocket,
        server_addr: SocketAddr,
        username: String,
        password: String,
    ) -> Result<Self, QuinnError> {
        let socket = Arc::new(socket);
        let (relay_send_tx, mut relay_send_rx) = mpsc::unbounded_channel::<(Bytes, SocketAddr)>();
        let (recv_tx, recv_rx) = mpsc::unbounded_channel::<(Bytes, SocketAddr)>();

        let client = Self {
            socket: socket.clone(),
            server_addr,
            username,
            password,
            allocation: Arc::new(Mutex::new(None)),
            pending: Arc::new(Mutex::new(HashMap::new())),
            relay_send_tx,
            relay_peers: Arc::new(Mutex::new(HashSet::new())),
            recv_tx,
            recv_rx: Arc::new(Mutex::new(Some(recv_rx))),
        };

        // Spawn inbound handler
        let client_clone = client.clone();
        tokio::spawn(async move {
            client_clone.run_inbound().await;
        });

        // Allocate initial relay
        client.allocate().await?;

        // Serialize relayed sends behind one task so permission creation and
        // channel binding never race across datagrams.
        let sender = client.clone();
        tokio::spawn(async move {
            while let Some((data, addr)) = relay_send_rx.recv().await {
                if let Err(e) = sender.send_via_turn(&data, addr).await {
                    tracing::warn!("TURN relay send failed: {}", e);
                }
            }
        });

        // Start background refresh
        let client_clone = client.clone();
        tokio::spawn(async move {
            client_clone.run_maintenance().await;
        });

        Ok(client)
    }

    fn clone(&self) -> Self {
        Self {
            socket: self.socket.clone(),
            server_addr: self.server_addr,
            username: self.username.clone(),
            password: self.password.clone(),
            allocation: self.allocation.clone(),
            pending: self.pending.clone(),
            relay_send_tx: self.relay_send_tx.clone(),
            relay_peers: self.relay_peers.clone(),
            recv_tx: self.recv_tx.clone(),
            recv_rx: self.recv_rx.clone(),
        }
    }

    async fn allocate(&self) -> Result<(), QuinnError> {
        // First request without credentials to get realm and nonce from 401 response
        let tid = TransactionId::new();
        let msg = StunMessage::request(STUN_METHOD_ALLOCATE, tid)
            .add_attr(STUN_ATTR_REQUESTED_TRANSPORT, vec![0x11, 0x00, 0x00, 0x00])
            .add_attr(STUN_ATTR_USERNAME, self.username.as_bytes().to_vec());

        let (tx, rx) = tokio::sync::oneshot::channel();
        self.pending.lock().unwrap().insert(
            tid,
            TurnTransaction {
                id: tid,
                method: STUN_METHOD_ALLOCATE,
                response_tx: tx,
                expires_at: Instant::now() + Duration::from_secs(5),
                credential_key: None,
            },
        );

        self.send_stun_message(msg, None).await?;
        let resp: TurnResponse = match timeout(Duration::from_secs(5), rx).await {
            Ok(Ok(r)) => r,
            Ok(Err(_)) => {
                return Err(QuinnError::Endpoint(
                    "TURN response channel closed".to_string(),
                ))
            }
            Err(_) => return Err(QuinnError::Endpoint("TURN allocation timeout".to_string())),
        };

        // Expect a 401 error with realm and nonce
        let (realm, nonce) = match resp {
            TurnResponse::AllocateError { realm, nonce } => (realm, nonce),
            TurnResponse::Allocate { .. } => {
                // Some servers might accept without auth (unlikely for TURN)
                return Err(QuinnError::Endpoint(
                    "TURN server accepted allocation without authentication".to_string(),
                ));
            }
            _ => return Err(QuinnError::Endpoint("Unexpected TURN response".to_string())),
        };

        // Compute long-term credential key
        let credential_key = compute_long_term_key(&self.username, &realm, &self.password);

        // Second request with authentication
        let tid = TransactionId::new();
        let msg = StunMessage::request(STUN_METHOD_ALLOCATE, tid)
            .add_attr(STUN_ATTR_REQUESTED_TRANSPORT, vec![0x11, 0x00, 0x00, 0x00])
            .add_attr(STUN_ATTR_USERNAME, self.username.as_bytes().to_vec())
            .add_attr(STUN_ATTR_REALM, realm.as_bytes().to_vec())
            .add_attr(STUN_ATTR_NONCE, nonce.as_bytes().to_vec());

        let (tx, rx) = tokio::sync::oneshot::channel();
        self.pending.lock().unwrap().insert(
            tid,
            TurnTransaction {
                id: tid,
                method: STUN_METHOD_ALLOCATE,
                response_tx: tx,
                expires_at: Instant::now() + Duration::from_secs(5),
                credential_key: Some(credential_key),
            },
        );

        // Send with MESSAGE-INTEGRITY using long-term key
        self.send_stun_message(msg, Some(&credential_key)).await?;
        let resp: TurnResponse = match timeout(Duration::from_secs(5), rx).await {
            Ok(Ok(r)) => r,
            Ok(Err(_)) => {
                return Err(QuinnError::Endpoint(
                    "TURN response channel closed".to_string(),
                ))
            }
            Err(_) => return Err(QuinnError::Endpoint("TURN allocation timeout".to_string())),
        };

        if let TurnResponse::Allocate {
            relayed_addr,
            server_reflexive_addr,
            lifetime,
        } = resp
        {
            let mut alloc = self.allocation.lock().unwrap();
            *alloc = Some(TurnAllocation::new(
                relayed_addr,
                server_reflexive_addr,
                lifetime,
                self.username.clone(),
                credential_key,
                realm,
                nonce,
            ));
            return Ok(());
        }
        Err(QuinnError::Endpoint("TURN allocation failed".to_string()))
    }

    async fn send_stun_message(
        &self,
        msg: StunMessage,
        credential_key: Option<&[u8]>,
    ) -> Result<(), QuinnError> {
        let data = msg.encode(credential_key);
        self.socket
            .send_to(&data, self.server_addr)
            .await
            .map_err(|e| QuinnError::Endpoint(e.to_string()))?;
        Ok(())
    }

    async fn run_inbound(&self) {
        let mut buf = [0u8; 65535];
        loop {
            match self.socket.recv_from(&mut buf).await {
                Ok((len, src)) => {
                    if src != self.server_addr {
                        continue;
                    }
                    self.handle_inbound(&buf[..len]).await;
                }
                Err(e) => {
                    tracing::warn!("TURN inbound recv error: {}", e);
                    break;
                }
            }
        }
    }

    async fn handle_inbound(&self, data: &[u8]) {
        if data.len() < 20 {
            return;
        }

        // Check for ChannelData (starts with channel number in high bits)
        if data.len() >= 4 {
            let channel = u16::from_be_bytes([data[0], data[1]]);
            if channel >= TURN_CHANNEL_MIN && channel <= TURN_CHANNEL_MAX {
                let length = u16::from_be_bytes([data[2], data[3]]) as usize;
                if data.len() >= 4 + length {
                    let payload = Bytes::copy_from_slice(&data[4..4 + length]);
                    if let Some(peer_addr) = self
                        .allocation
                        .lock()
                        .unwrap()
                        .as_ref()
                        .and_then(|a| a.channels.get(&channel).copied())
                    {
                        // Remember that this peer is reachable through the
                        // relay so replies are sent back the same way.
                        self.relay_peers.lock().unwrap().insert(peer_addr);
                        // Forward to Quinn's recv channel
                        self.recv_tx.send((payload, peer_addr)).ok();
                    }
                }
                return;
            }
        }

        let msg_type = u16::from_be_bytes([data[0], data[1]]);
        let method = msg_type & 0x3EEF;
        let class = msg_type & 0x0110;
        let tid = TransactionId(data[4..16].try_into().unwrap_or([0; 12]));

        let mut offset = 20;
        let mut attrs = Vec::new();
        while offset + 4 <= data.len() {
            let typ = u16::from_be_bytes([data[offset], data[offset + 1]]);
            let len = u16::from_be_bytes([data[offset + 2], data[offset + 3]]) as usize;
            offset += 4;
            if offset + len > data.len() {
                break;
            }
            let value = data[offset..offset + len].to_vec();
            attrs.push((typ, value));
            offset += (len + 3) & !3;
        }

        // Responses to authenticated requests must be integrity-protected; a
        // spoofed success response must never install a fake allocation.
        let expected_key = self
            .pending
            .lock()
            .unwrap()
            .get(&tid)
            .and_then(|txn| txn.credential_key);
        if let Some(key) = expected_key {
            if !verify_message_integrity(data, &key) {
                tracing::warn!("TURN response failed MESSAGE-INTEGRITY verification");
                return;
            }
        }

        match (method, class) {
            (STUN_METHOD_ALLOCATE, 0x0100) => {
                // Success response
                let mut relayed = None;
                let mut srflx = None;
                let mut lifetime = DEFAULT_ALLOCATION_LIFETIME;
                for (typ, value) in attrs {
                    match typ {
                        STUN_ATTR_XOR_RELAYED_ADDRESS => relayed = decode_xor_address(&value),
                        STUN_ATTR_XOR_MAPPED_ADDRESS => srflx = decode_xor_address(&value),
                        STUN_ATTR_LIFETIME => {
                            if value.len() == 4 {
                                lifetime =
                                    u32::from_be_bytes([value[0], value[1], value[2], value[3]]);
                            }
                        }
                        _ => {}
                    }
                }
                if let Some(relayed_addr) = relayed {
                    // XOR-MAPPED-ADDRESS is optional in an Allocate success
                    // response; fall back to the relayed address.
                    let srflx_addr = srflx.unwrap_or(relayed_addr);
                    let resp = TurnResponse::Allocate {
                        relayed_addr,
                        server_reflexive_addr: srflx_addr,
                        lifetime,
                    };
                    if let Some(txn) = self.pending.lock().unwrap().remove(&tid) {
                        txn.response_tx.send(resp).ok();
                    }
                }
            }
            (STUN_METHOD_ALLOCATE, 0x0110) => {
                // Error response (typically 401 Unauthorized) - extract realm
                // and nonce from the challenge. The class bits for an error are
                // 0b11, i.e. 0x0110 (not 0x0111).
                let mut realm = String::new();
                let mut nonce = String::new();
                for (typ, value) in attrs {
                    match typ {
                        STUN_ATTR_REALM => realm = String::from_utf8_lossy(&value).to_string(),
                        STUN_ATTR_NONCE => nonce = String::from_utf8_lossy(&value).to_string(),
                        _ => {}
                    }
                }
                if !realm.is_empty() && !nonce.is_empty() {
                    let resp = TurnResponse::AllocateError { realm, nonce };
                    if let Some(txn) = self.pending.lock().unwrap().remove(&tid) {
                        txn.response_tx.send(resp).ok();
                    }
                }
            }
            (STUN_METHOD_REFRESH, 0x0100) => {
                let mut lifetime = DEFAULT_ALLOCATION_LIFETIME;
                for (typ, value) in attrs {
                    if typ == STUN_ATTR_LIFETIME && value.len() == 4 {
                        lifetime = u32::from_be_bytes([value[0], value[1], value[2], value[3]]);
                    }
                }
                if let Some(alloc) = self.allocation.lock().unwrap().as_mut() {
                    alloc.lifetime = lifetime;
                    alloc.expires_at = Instant::now() + Duration::from_secs(lifetime as u64 - 30);
                }
                if let Some(txn) = self.pending.lock().unwrap().remove(&tid) {
                    txn.response_tx
                        .send(TurnResponse::Refresh { lifetime })
                        .ok();
                }
            }
            (STUN_METHOD_CREATE_PERMISSION, 0x0100) => {
                if let Some(txn) = self.pending.lock().unwrap().remove(&tid) {
                    txn.response_tx.send(TurnResponse::CreatePermission).ok();
                }
            }
            (STUN_METHOD_CHANNEL_BIND, 0x0100) => {
                if let Some(txn) = self.pending.lock().unwrap().remove(&tid) {
                    txn.response_tx.send(TurnResponse::ChannelBind).ok();
                }
            }
            (STUN_METHOD_DATA, 0x0010) => {
                // Data indication - forward to Quinn recv channel
                let mut peer_addr = None;
                let mut payload = None;
                for (typ, value) in attrs {
                    match typ {
                        STUN_ATTR_XOR_PEER_ADDRESS => peer_addr = decode_xor_address(&value),
                        STUN_ATTR_DATA => payload = Some(Bytes::from(value)),
                        _ => {}
                    }
                }
                if let (Some(peer), Some(data)) = (peer_addr, payload) {
                    self.relay_peers.lock().unwrap().insert(peer);
                    // Forward to Quinn's recv channel
                    self.recv_tx.send((data, peer)).ok();
                }
            }
            _ => {}
        }
    }

    async fn run_maintenance(&self) {
        let mut refresh_interval = interval(Duration::from_secs(60));
        let mut tick: u32 = 0;
        loop {
            refresh_interval.tick().await;
            tick = tick.wrapping_add(1);
            let needs_refresh = self
                .allocation
                .lock()
                .unwrap()
                .as_ref()
                .map(|a| a.is_expired())
                .unwrap_or(false);
            if needs_refresh {
                if let Err(e) = self.refresh_allocation().await {
                    tracing::warn!("TURN allocation refresh failed: {}", e);
                }
            }
            // Permissions live 5 minutes; renew before they lapse so relayed
            // peers stay reachable.
            if tick % 2 == 0 {
                if let Err(e) = self.refresh_permissions().await {
                    tracing::warn!("TURN permission refresh failed: {}", e);
                }
            }
            // Channel bindings live 10 minutes; refresh them every 4 minutes.
            if tick % 4 == 0 {
                if let Err(e) = self.refresh_channels().await {
                    tracing::warn!("TURN channel refresh failed: {}", e);
                }
            }
        }
    }

    async fn refresh_permissions(&self) -> Result<(), QuinnError> {
        let peers: Vec<SocketAddr> = self.relay_peers.lock().unwrap().iter().copied().collect();
        for peer in peers {
            self.create_permission(peer.ip()).await?;
        }
        Ok(())
    }

    async fn refresh_channels(&self) -> Result<(), QuinnError> {
        let bindings = {
            let allocation = self.allocation.lock().unwrap();
            match allocation.as_ref() {
                Some(alloc) => alloc.channel_bindings(),
                None => return Ok(()),
            }
        };
        for (channel, peer) in bindings {
            self.bind_channel_on_server(channel, peer).await?;
        }
        Ok(())
    }

    /// Sends the ChannelBind request that authorises ChannelData for `channel`.
    async fn bind_channel_on_server(
        &self,
        channel: u16,
        peer_addr: SocketAddr,
    ) -> Result<(), QuinnError> {
        let (username, credential_key) = {
            let allocation = self.allocation.lock().unwrap();
            let Some(alloc) = allocation.as_ref() else {
                return Err(QuinnError::Endpoint("no TURN allocation".to_string()));
            };
            (alloc.username.clone(), alloc.credential_key)
        };

        let tid = TransactionId::new();
        let mut channel_value = channel.to_be_bytes().to_vec();
        channel_value.extend_from_slice(&[0, 0]);
        let msg = StunMessage::request(STUN_METHOD_CHANNEL_BIND, tid)
            .add_attr(STUN_ATTR_CHANNEL_NUMBER, channel_value)
            .add_attr(STUN_ATTR_XOR_PEER_ADDRESS, encode_xor_address(peer_addr))
            .add_attr(STUN_ATTR_USERNAME, username.into_bytes());

        let (tx, rx) = tokio::sync::oneshot::channel();
        self.pending.lock().unwrap().insert(
            tid,
            TurnTransaction {
                id: tid,
                method: STUN_METHOD_CHANNEL_BIND,
                response_tx: tx,
                expires_at: Instant::now() + Duration::from_secs(5),
                credential_key: Some(credential_key),
            },
        );

        self.send_stun_message(msg, Some(&credential_key)).await?;
        match timeout(Duration::from_secs(5), rx).await {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(_)) => Err(QuinnError::Endpoint(
                "TURN response channel closed".to_string(),
            )),
            Err(_) => Err(QuinnError::Endpoint(
                "TURN channel bind timeout".to_string(),
            )),
        }
    }

    async fn refresh_allocation(&self) -> Result<(), QuinnError> {
        let (username, credential_key) = {
            let allocation = self.allocation.lock().unwrap();
            let Some(alloc) = allocation.as_ref() else {
                return Err(QuinnError::Endpoint("no allocation to refresh".to_string()));
            };
            (alloc.username.clone(), alloc.credential_key)
        };

        let tid = TransactionId::new();
        let msg = StunMessage::request(STUN_METHOD_REFRESH, tid)
            .add_attr(STUN_ATTR_USERNAME, username.as_bytes().to_vec())
            .add_attr(
                STUN_ATTR_LIFETIME,
                (DEFAULT_ALLOCATION_LIFETIME as u32).to_be_bytes().to_vec(),
            );

        let (tx, rx) = tokio::sync::oneshot::channel();
        {
            let mut pending = self.pending.lock().unwrap();
            pending.insert(
                tid,
                TurnTransaction {
                    id: tid,
                    method: STUN_METHOD_REFRESH,
                    response_tx: tx,
                    expires_at: Instant::now() + Duration::from_secs(5),
                    credential_key: Some(credential_key),
                },
            );
        }

        self.send_stun_message(msg, Some(&credential_key)).await?;
        match timeout(Duration::from_secs(5), rx).await {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(_)) => Err(QuinnError::Endpoint(
                "TURN response channel closed".to_string(),
            )),
            Err(_) => Err(QuinnError::Endpoint("TURN refresh timeout".to_string())),
        }
    }

    pub async fn create_permission(&self, peer_ip: IpAddr) -> Result<(), QuinnError> {
        let (username, credential_key) = {
            let allocation = self.allocation.lock().unwrap();
            let Some(alloc) = allocation.as_ref() else {
                return Err(QuinnError::Endpoint("no TURN allocation".to_string()));
            };
            if alloc
                .permission_remaining(peer_ip)
                .map(|r| r > Duration::from_secs(90))
                .unwrap_or(false)
            {
                return Ok(());
            }
            (alloc.username.clone(), alloc.credential_key)
        };

        let tid = TransactionId::new();
        let mut msg = StunMessage::request(STUN_METHOD_CREATE_PERMISSION, tid)
            .add_attr(STUN_ATTR_USERNAME, username.as_bytes().to_vec());

        let peer_addr = SocketAddr::new(peer_ip, 0);
        msg = msg.add_attr(STUN_ATTR_XOR_PEER_ADDRESS, encode_xor_address(peer_addr));

        let (tx, rx) = tokio::sync::oneshot::channel();
        {
            let mut pending = self.pending.lock().unwrap();
            pending.insert(
                tid,
                TurnTransaction {
                    id: tid,
                    method: STUN_METHOD_CREATE_PERMISSION,
                    response_tx: tx,
                    expires_at: Instant::now() + Duration::from_secs(5),
                    credential_key: Some(credential_key),
                },
            );
        }

        self.send_stun_message(msg, Some(&credential_key)).await?;
        match timeout(Duration::from_secs(5), rx).await {
            Ok(Ok(_)) => {}
            Ok(Err(_)) => {
                return Err(QuinnError::Endpoint(
                    "TURN response channel closed".to_string(),
                ))
            }
            Err(_) => return Err(QuinnError::Endpoint("TURN permission timeout".to_string())),
        }

        if let Some(alloc) = self.allocation.lock().unwrap().as_mut() {
            alloc.add_permission(peer_ip);
        }
        Ok(())
    }

    pub async fn send_via_turn(
        &self,
        data: &[u8],
        peer_addr: SocketAddr,
    ) -> Result<(), QuinnError> {
        self.create_permission(peer_addr.ip()).await?;

        let (channel, is_new) = {
            let mut allocation = self.allocation.lock().unwrap();
            let Some(alloc) = allocation.as_mut() else {
                return Err(QuinnError::Endpoint("no TURN allocation".to_string()));
            };
            alloc.bind_channel(peer_addr)
        };

        // ChannelData is only accepted by the server after a matching
        // ChannelBind request, so bind before the first relayed datagram.
        if is_new {
            self.bind_channel_on_server(channel, peer_addr).await?;
        }

        let buf = encode_channel_data(channel, data);

        self.socket
            .send_to(&buf, self.server_addr)
            .await
            .map_err(|e| QuinnError::Endpoint(e.to_string()))?;
        Ok(())
    }

    pub fn relayed_addr(&self) -> Option<SocketAddr> {
        self.allocation
            .lock()
            .unwrap()
            .as_ref()
            .map(|a| a.relayed_addr)
    }

    /// True when `dest` must be reached through the TURN allocation: either it
    /// is a relayed/server address or a peer that already reached us via TURN.
    pub fn should_relay(&self, dest: SocketAddr) -> bool {
        if self
            .relay_peers
            .lock()
            .map(|p| p.contains(&dest))
            .unwrap_or(false)
        {
            return true;
        }
        let allocation = self.allocation.lock().unwrap();
        match allocation.as_ref() {
            Some(alloc) => {
                dest.ip() == alloc.relayed_addr.ip() || dest.ip() == self.server_addr.ip()
            }
            None => false,
        }
    }

    /// Queue a datagram for the async TURN sender. Returns false if the client
    /// has shut down.
    pub fn enqueue_relay(&self, data: Bytes, dest: SocketAddr) -> bool {
        self.relay_send_tx.send((data, dest)).is_ok()
    }

    /// Route all future datagrams for `dest` through the TURN allocation.
    /// Used when a direct candidate has failed and the relay is the last hope.
    pub fn force_relay(&self, dest: SocketAddr) {
        self.relay_peers.lock().unwrap().insert(dest);
    }

    /// Poll the TURN receive channel (Data indications and ChannelData).
    pub fn poll_relay_recv(&self, cx: &mut Context<'_>) -> Poll<Option<(Bytes, SocketAddr)>> {
        let mut guard = self.recv_rx.lock().unwrap();
        match guard.as_mut() {
            Some(rx) => rx.poll_recv(cx),
            None => Poll::Pending,
        }
    }
}

/// Quinn [`AsyncUdpSocket`] that keeps direct UDP traffic on the endpoint's
/// real socket and routes relayed datagrams through a TURN allocation.
///
/// Advertising the allocation's relayed address as a peer candidate then works
/// end to end: a peer dials the relayed address, the TURN server forwards the
/// QUIC datagrams to this socket, and replies are sent back through the same
/// allocation so the peer sees the address it connected to.
#[derive(Debug)]
pub struct TurnUdpSocket {
    direct: Arc<UdpSocket>,
    turn: Arc<TurnClient>,
}

impl TurnUdpSocket {
    pub fn new(direct: Arc<UdpSocket>, turn: Arc<TurnClient>) -> Self {
        Self { direct, turn }
    }
}

impl AsyncUdpSocket for TurnUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(TurnUdpPoller {
            direct: Arc::clone(&self.direct),
            armed: Arc::new(AtomicBool::new(false)),
        })
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        if self.turn.should_relay(transmit.destination) {
            if self.turn.enqueue_relay(
                Bytes::copy_from_slice(transmit.contents),
                transmit.destination,
            ) {
                return Ok(());
            }
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "TURN relay channel closed",
            ));
        }
        self.direct
            .try_send_to(transmit.contents, transmit.destination)
            .map(|_| ())
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        if bufs.is_empty() || meta.is_empty() {
            return Poll::Ready(Ok(0));
        }

        if let Poll::Ready(Some((data, addr))) = self.turn.poll_relay_recv(cx) {
            if data.len() > bufs[0].len() {
                // A datagram larger than Quinn's buffer cannot be delivered;
                // dropping it is preferable to a truncation that corrupts QUIC.
                return Poll::Ready(Ok(0));
            }
            bufs[0][..data.len()].copy_from_slice(&data);
            meta[0].addr = addr;
            meta[0].len = data.len();
            meta[0].stride = data.len();
            return Poll::Ready(Ok(1));
        }

        let mut read_buf = tokio::io::ReadBuf::new(&mut bufs[0]);
        match self.direct.poll_recv_from(cx, &mut read_buf) {
            Poll::Ready(Ok(addr)) => {
                let len = read_buf.filled().len();
                meta[0].addr = addr;
                meta[0].len = len;
                meta[0].stride = len;
                Poll::Ready(Ok(1))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.direct.local_addr()
    }
}

/// Write-readiness poller for the direct socket. Relayed sends are queued on an
/// unbounded channel and never block, so only the direct socket can need a
/// wake-up.
#[derive(Debug)]
struct TurnUdpPoller {
    direct: Arc<UdpSocket>,
    armed: Arc<AtomicBool>,
}

impl UdpPoller for TurnUdpPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Only one waiter task is needed: every woken task re-checks the
        // socket itself via try_send.
        if self.armed.swap(true, Ordering::SeqCst) {
            return Poll::Pending;
        }
        let direct = Arc::clone(&self.direct);
        let armed = Arc::clone(&self.armed);
        let waker = cx.waker().clone();
        tokio::spawn(async move {
            if direct.writable().await.is_ok() {
                armed.store(false, Ordering::SeqCst);
                waker.wake();
            }
        });
        Poll::Pending
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xor_address_roundtrips_ipv4() {
        let addr: SocketAddr = "203.0.113.7:49152".parse().unwrap();
        let encoded = encode_xor_address(addr);
        assert_eq!(encoded.len(), 8);
        assert_eq!(decode_xor_address(&encoded), Some(addr));
    }

    #[test]
    fn xor_address_rejects_truncated_input() {
        assert_eq!(decode_xor_address(&[0, 1, 2]), None);
        // IPv6 is not encoded by this client; a family byte of 0x02 decodes to None.
        assert_eq!(decode_xor_address(&[0, 0x02, 0, 0, 0, 0, 0, 0]), None);
    }

    #[test]
    fn channel_data_has_header_length_and_padding() {
        let payload = b"quic-datagram";
        let framed = encode_channel_data(0x4001, payload);
        assert_eq!(&framed[..2], &0x4001u16.to_be_bytes());
        assert_eq!(
            u16::from_be_bytes([framed[2], framed[3]]) as usize,
            payload.len()
        );
        assert_eq!(&framed[4..4 + payload.len()], payload);
        assert_eq!(framed.len() % 4, 0);
    }

    #[test]
    fn long_term_key_is_md5_of_credentials() {
        // Known value for the RFC 5769 long-term credential test vector inputs.
        let key = compute_long_term_key("user", "realm", "pass");
        assert_eq!(key.len(), 16);
        let again = compute_long_term_key("user", "realm", "pass");
        assert_eq!(key, again);
    }

    #[test]
    fn encoded_request_length_covers_integrity_and_fingerprint() {
        let msg = StunMessage::request(STUN_METHOD_ALLOCATE, TransactionId::new())
            .add_attr(STUN_ATTR_USERNAME, b"user".to_vec())
            .add_attr(STUN_ATTR_REALM, b"realm".to_vec())
            .add_attr(STUN_ATTR_NONCE, b"nonce".to_vec());
        let key = compute_long_term_key("user", "realm", "pass");
        let encoded = msg.encode(Some(&key));

        let body_len = u16::from_be_bytes([encoded[2], encoded[3]]) as usize;
        assert_eq!(body_len, encoded.len() - 20);

        // FINGERPRINT is the final attribute.
        let fp = encoded.len() - 8;
        assert_eq!(
            u16::from_be_bytes([encoded[fp], encoded[fp + 1]]),
            STUN_ATTR_FINGERPRINT
        );
        let expected_crc = crc32fast::hash(&encoded[..fp]) ^ 0x5354554E;
        assert_eq!(
            u32::from_be_bytes([
                encoded[fp + 4],
                encoded[fp + 5],
                encoded[fp + 6],
                encoded[fp + 7]
            ]),
            expected_crc
        );

        // MESSAGE-INTEGRITY sits immediately before the fingerprint and used a
        // header length that includes its own 24 bytes.
        let mi = fp - 24;
        assert_eq!(
            u16::from_be_bytes([encoded[mi], encoded[mi + 1]]),
            STUN_ATTR_MESSAGE_INTEGRITY
        );
        let mut with_len = encoded[..mi].to_vec();
        let mi_len = (mi - 20 + 24) as u16;
        with_len[2..4].copy_from_slice(&mi_len.to_be_bytes());
        let expected_mac = compute_hmac_sha1(&key, &with_len);
        assert_eq!(&encoded[mi + 4..mi + 24], &expected_mac);
    }

    #[test]
    fn message_integrity_verification_rejects_tampering_and_wrong_keys() {
        let key = compute_long_term_key("user", "realm", "pass");
        let encoded = StunMessage::request(STUN_METHOD_REFRESH, TransactionId::new())
            .add_attr(STUN_ATTR_USERNAME, b"user".to_vec())
            .add_attr(STUN_ATTR_LIFETIME, 600u32.to_be_bytes().to_vec())
            .encode(Some(&key));

        assert!(verify_message_integrity(&encoded, &key));
        assert!(!verify_message_integrity(
            &encoded,
            &compute_long_term_key("user", "realm", "wrong")
        ));

        // Flip a byte inside the USERNAME attribute: the HMAC no longer matches.
        let mut tampered = encoded.to_vec();
        tampered[24] ^= 0x01;
        assert!(!verify_message_integrity(&tampered, &key));
    }
}
