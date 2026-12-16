# DevChat Phase 11 — Hub Mode Architecture Design (Design Only)

> Status: **Design specification only (not implemented in this release).**
> Applies to large rooms (~50+ members) where full direct-mesh fanout becomes bandwidth- and battery-prohibitive on mobile clients. Small rooms remain strictly direct P2P mesh.

---

## 1. Core Principles & Trust Model

1. **No DevChat-operated central infrastructure**: Hubs are self-hosted by a room owner or delegate (Windows desktop node, Raspberry Pi on always-on LAN/fiber, or owner-rented VPS). Zero shared DevChat cloud database or SaaS relay.
2. **Untrusted content-blind forwarding**:
   - Hub stores and forwards **signed ciphertext packets only** (`LanWireMessage` / control log entries).
   - Hub **never** receives room AES-256-GCM encryption keys, PAKE secrets, or member private keys.
   - Hub **cannot forge messages or membership entries**: recipients pass every forwarded frame through the exact same `IncomingVerifier` (sender ECDSA P-256 signature verification, AEAD decryption with local epoch key, replay/sequence check, and hash-linked `MemberLogEntry` verification).
3. **Honest threat model**:
   - The Hub CAN observe timing/size/sender-recipient metadata and CAN delay or omit deliveries.
   - Recipients detect omissions deterministically via per-sender sequence gaps (`authorId#N` missing before `authorId#(N+1)`) and fallback peer `have`/`want` comparison against other online members.

---

## 2. Host-Signed Hub Appointment & Failover

- Hub authorization lives exclusively in the hash-linked signed **Member Log** (`MemberLogEntry` operations `add_hub` / `remove_hub` — future Phase 11 log ops):
  - Fields: `hubPeerId` (Ed25519 endpoint ID), `hubPublicKeyJwk` (optional for receipt signing), `priority` (`1` = primary, `2+` = backup), `endpoints[]`, `validUntilMs`.
  - Signed by the **Host** (`actorRole === 'owner'`), preventing ordinary members or compromised nodes from injecting rogue hubs.
- **Multiple backup hubs & failover**:
  - Clients maintain ordered hub candidates sorted by `priority`.
  - If primary hub ACKs stall beyond failover threshold or transport enters `Unreachable`, clients rotate seamlessly to Backup Hub #2, then #3, or fall back to remaining direct P2P / TURN peers.

---

## 3. Protocol Flow (Messages vs. Files)

1. **Outbound Message**:
   - Sender encrypts & signs message identically (`A#seq`), persists in local outbox (`Pending`), pushes to active Primary Hub over Quinn QUIC (or fallback direct P2P).
   - Hub returns a signed `hub_spool_receipt` (meaning **hub accepted storage**, NOT delivered to recipients). UI never marks `Delivered` from hub receipts; `Delivered` advances solely on per-recipient signed `message_ack`.
2. **Recipient Pull / Push**:
   - Online recipients receive forwarded `data` frames directly via subscribed stream.
   - Offline recipients reconnect, send `have` per-sender sequence watermarks to the Hub (and online backup peers), receive missed ciphertext batches (`want`), verify inside Rust `IncomingVerifier`, persist locally, and emit `message_ack`.
3. **Retention & Bounded Cleanup**:
   - Hub enforces hard storage bounds: max retention TTL (e.g., 7 days) AND max room spool quota (e.g., 256 MiB FIFO eviction of oldest entries).
   - Once all currently active members in the verified Member Log epoch have issued valid `message_ack` for `(authorId, seq)`, Hub eagerly prunes that spooled ciphertext record.
4. **Files Remain Strictly P2P**:
   - Hubs **reject** `file_chunk` bulk payloads (`MAX_HUB_FORWARD_BYTES = 64 KiB` packet cap).
   - Only small signed `file_offer` metadata pointers traverse Hub Mode; actual encrypted chunks stream peer-to-peer (Direct P2P / TURN) into each recipient's local `quarantine/` directory.
