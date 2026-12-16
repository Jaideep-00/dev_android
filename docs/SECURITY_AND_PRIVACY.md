# Security & Privacy Overview (`DevChat 1.0.0`)

## 1. Local-First Privacy Guarantees

- **Zero External Telemetry or Servers:** DevChat operates over your local network without cloud accounts, analytics, or external relays.
- **On-Device Secret & `.env` Warning:** Secret pattern checks (`AKIA`, `ghp_`, `sk-`, JWTs, PEM blocks, `.env` filenames) run strictly in-memory on your machine and never upload text or files to external scanners. Because regex/filename heuristics cannot detect every credential format, always verify sensitive files manually before sharing.
- **Desktop Notifications:** Notification previews default to `showPreview: false` so plaintext message contents are hidden from lock screens and OS toasts unless you explicitly enable previews.

## 2. Cryptographic Design

| Domain | Mechanism | Details |
|---|---|---|
| Identity & Authorship | **ECDSA P-256 (`SHA-256`)** | Every identity derives a deterministic 128-bit `authorId` from its SHA-256 public-key fingerprint (`deriveAuthorId`). Messages and control packets verify both signature validity and public-key-to-author binding. |
| Room Confidentiality | **AES-256-GCM** | Every message and every `24 KiB` file chunk uses a fresh 96-bit random IV and authenticated additional data (`roomId:epoch:senderId:seq` or chunk metadata binding). Plaintext messages over `28 KiB` are rejected pre-encryption so encrypted UDP frames stay within `65,000` bytes. |
| Key Exchange & Removal | **ECDH P-256 + HKDF-SHA256 / AES-256-GCM** | Room keys never cross the wire in plaintext. Host approvals bind `roomId`, `requestId`, `requesterId`, and `epoch`, require join-code HMAC proof + host fingerprint check, and exclude removed members permanently on epoch rotation or emergency re-key. |
| At-Rest Storage | **Android Keystore / Windows DPAPI + SQLite FTS5** | Local workspace state is sealed via Android Keystore (`AES-256-GCM`, app-private `devchat.db`) on Android or Windows DPAPI per-user protection on Desktop. Browser fallback uses AES-GCM wrapping. |
| Terminal CLI Bridge | **Loopback TCP + Constant-Time Token** | `devchat-cli` communicates exclusively with `127.0.0.1`, verifies a 64-hex token in constant time, and still requires explicit desktop confirmation inside an active room. |

## 3. Safe File & Localhost Sharing Rules

- **Encrypted File Transfers:** Files (`<= 100 MiB`) are verified via full-file SHA-256 digest before enabling **Save file…**, sanitized against Windows path traversal and reserved device names, saved strictly through an explicit destination picker, and **never automatically opened or executed** (including Git `.patch`/`.diff` files).
- **Scoped Localhost Sharing:** Sharing requires explicit peer approval, enforces unprivileged TCP ports (`1024..65535`) and finite durations (`1..120` minutes), blocks `0.0.0.0` wildcard exposure by default, and supports immediate **Stop / Revoke**.
- **Desktop Sandbox (Tauri CSP & Capabilities):** Script execution is restricted to `'self'`, frames/objects/forms are locked down (`object-src 'none'; frame-ancestors 'none'`), and external links (`opener:allow-open-url`) are scoped strictly to `https://github.com/*`.
