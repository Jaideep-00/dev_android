# DevChat TLS Rendezvous Deployment & Windows (`Jaideep-00/dev`) Compatibility

This document specifies how the ephemeral TLS rendezvous service operates and what the Windows desktop repository (`Jaideep-00/dev`) must keep aligned for cross-platform compatibility.

## 1. Rendezvous Deployment & Configuration

`RendezvousServerHandle` (`crates/devchat-net/src/signaling.rs`) holds only **in-memory** short-lived signed peer endpoint hints (`SignedPeerAnnouncement`). It is intentionally **not** auto-started inside end-user apps and stores zero messages, files, room keys, or private identity keys.

### Running the Standalone Service

Build and run the standalone server binary from `crates/devchat-net`:

```bash
# Option A: Direct TLS 1.2 / 1.3 (recommended when terminating TLS directly)
cargo run --release -p devchat-net --bin devchat-rendezvous -- \
  --bind 0.0.0.0:8443 \
  --tls-cert /etc/letsencrypt/live/rendezvous.example.com/fullchain.pem \
  --tls-key /etc/letsencrypt/live/rendezvous.example.com/privkey.pem

# Option B: Behind a TLS reverse proxy (Caddy / Nginx / Cloudflare Origin) on loopback
cargo run --release -p devchat-net --bin devchat-rendezvous -- \
  --bind 127.0.0.1:8787 \
  --behind-tls-proxy
```

Health check endpoint: `GET /healthz` -> `200 OK {"ok":true}`.

### Configuring DevChat Clients

1. **Runtime configuration (no rebuild required):**
   Open **Security & Diagnostics -> Rendezvous TLS endpoint** and enter the public TLS endpoint:
   - `https://rendezvous.example.com` (uses TLS port `443` by default), or
   - `rendezvous.example.com:8443` / `https://rendezvous.example.com:8443`
2. **Optional custom Root CA PEM:**
   For private/self-hosted internal PKI certificates not chained to Mozilla roots (`webpki-roots`), paste the Root CA PEM (`-----BEGIN CERTIFICATE-----`) in **Custom Root CA PEM**. Certificate and hostname verification remain **always enabled**.
3. **Optional centrally distributed build default:**
   Set `VITE_DEVCHAT_RENDEZVOUS_URL=https://rendezvous.example.com` at Vite build time. Leave unset when operating LAN / Direct / N0-Relay-only without a dedicated directory host.

## 2. TLS Policy (Android & Windows Parity)

Both Android and Windows clients must use identical TLS authentication rules (`build_tls_client_config` + `RendezvousClient` in `crates/devchat-net/src/signaling.rs`):

- TLS 1.2 or TLS 1.3 via `rustls` (`ring` crypto provider + `webpki-roots`).
- Server X.509 certificate signature chain **and** SAN hostname/IP verification via `ServerName::try_from(server_name)` on every connection.
- Plaintext `http://` URLs rejected cleanly (`InvalidFormat`).
- 5-second timeouts across TCP connect, TLS handshake, HTTP write, and body read.
- Request/response bodies bounded to `MAX_SIGNALING_HTTP_BYTES` (`16 KiB`).

## 3. Wire Format & Windows (`Jaideep-00/dev`) Alignment Requirements

To stay wire-compatible between Android (`dev_android`) and Windows (`dev`):

1. **HTTPS Rendezvous Endpoints:**
   - `PUT /v1/announce` (JSON `SignedPeerAnnouncement`; server rejects `messages`, `body`, `privateKeyJwk`, `keys`, `fileData`, `ciphertextHex` with `400`).
   - `GET /v1/peer/<64-hex-endpointId>` -> single `SignedPeerAnnouncement` or `404`.
   - `GET /v1/room/<32-hex-blinded-room-tag>` -> JSON array of `SignedPeerAnnouncement`.
2. **Blinded Room Tag Derivation:**
   - SHA-256 of UTF-8 `"devchat-room-tag:v1:<roomId>"`, lowercase hex of first 16 bytes (32 hex chars).
3. **Signed Announcement Payload & Replay Checks:**
   - Canonical Ed25519 message:
     `devchat:signaling:v{version}:{authorId}:{endpointId}:{relayUrl}:{directAddrs.join(",")}:{roomTags.join(",")}:{issuedAtMs}:{expiresAtMs}:{nonce}`
   - Independent Ed25519 signature verification (`SignedPeerAnnouncement::verify`) and non-replay/monotonic `issuedAtMs` checks on both client and server regardless of TLS transport.
4. **LAN `hello` Extension (`src/engine/lanChannel.ts`):**
   - Optional `directAddrs?: string[]` field on `hello` packets (bounded to <= 8 valid `ip:port` / `[ipv6]:port` addresses with `port >= 1024`; older Windows peers omitting `directAddrs` remain accepted).
5. **Default Relay & Live `watch_addr()` Parity:**
   - `RelayConfig::default()` should use `RelayConfigMode::DefaultPublic` (`presets::N0`) rather than `Disabled` so Windows peers can receive external relay connections when Android is behind symmetric NAT / cellular CGNAT.
   - Windows Tauri backend should use `IrohMeshHandle::start_with_addr_watcher` so `watch_addr()` candidate updates also propagate live on desktop network transitions.
