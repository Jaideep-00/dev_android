# DevChat Receiving System Repair & Hardening Report

**Baseline commits inspected:**
- Windows (`D:\project\devchat_windows`): `10fd7639a4f3196d969077c8fd20e621241299bc` (`fix core`)
- Android (`D:\project\dev_android`): `777bfa008abbe7c0a9716650106025d8c59dcdc6` (`fix core`)

**Date:** 2026-12-23
**Status:** Code changes implemented and locally verified via automated tests and release/debug builds; physical multi-device/WAN tests (`NOT RUN`) and remote GitHub Actions CI runs (`NOT VERIFIED` — `gh` CLI unauthenticated). No git commits or pushes were run by the agent; the 10 modified code/workflow files were externally committed as `529c01d` (`dev_android`) / `d5e953b` (`devchat_windows`) at 00:18 during test execution, leaving the 1-line `crates/devchat-store/src/lib.rs` test assertion fix and the two new `docs/` files uncommitted.

---

## 1. Confirmed Defects Repaired

1. **Unvalidated atomic commit candidates (`crates/devchat-store/src/lib.rs`)**
   - *Before:* `commit_workspace_and_ack_intents` allowed missing spool records, did not verify `workspace_json` root/identity ownership or message fields, did not decrypt `verified_message_spool.protected_payload` or recompute the canonical SHA-256 commitment, and skipped mismatched candidates instead of rolling back.
   - *Fix:* Added `StoreError::MissingSpoolRecord`, `StoreError::AccountMismatch`, `MAX_COMMIT_CANDIDATES_PER_BATCH = 512`, and required `epoch: u64` on `CommitMessageCandidate`. Every candidate is strictly validated **before** any SQLite write inside the transaction: non-negative `account_generation`, `workspace_json.identity.authorId == account_id`, active `workspace_state` account match, duplicate `spool_id`/`(room_id, author_id, message_id)` rejection, `epoch > 0 && epoch <= u32::MAX`, `sequence > 0`, `message_id == "{author_id}:{sequence}"`, lowercase 64-hex `commitment_hex`, required spool row existence, decryption of `protected_payload`, recomputed SHA-256 commitment check against candidate/column/payload, exact match with `workspace_json.rooms[roomId].messages[messageId]`, and cross-account/conflict rejection on `committed_messages`. Any failure rolls back the entire transaction atomically. Added read-only `is_message_committed_for_account` for safe lost-IPC reconciliation.

2. **Silent drop of duplicate verifier events (`src-tauri/src/lib.rs`)**
   - *Before:* `process_inbound_with_verifier` only pushed `UnknownSenderNeedsLogSync` and `Rejected` into `guard.push_notice`, silently dropping `VerifiedEvent::DuplicateCommitted` and `VerifiedEvent::DuplicateSpooled` before they reached TypeScript.
   - *Fix:* Extracted `route_verifier_immediate_event`, pushing `DuplicateCommitted` and `DuplicateSpooled` into the bounded round-robin `guard.queue` (logging backpressure without evicting unread messages). Also returned `Err(e.clone())` in `drain_verifier_events_with_store` when the store is in an error state, validated `account_generation >= 0` in `commit_workspace_with_acks` and `enqueue_verified_reack_intent`, and registered `is_message_committed_for_account`.

3. **Silent error swallowing across Tauri IPC (`src/engine/tauriBridge.ts`, `src/engine/lanChannel.ts`, `src/engine/delivery.ts`)**
   - *Before:* `loadDueNativeAckIntents` returned `[]`, `updateNativeAckIntent`/`enqueueNativeVerifiedReackIntent`/`ackNativeSpooledMessage` returned `false`, `getNativeWorkspaceRevision` returned `null`, `ackNativePendingSyncNotices` returned `0`, `drainNativeVerifierEvents` returned `[]`, and `deleteNativeRoomStateForAccount` swallowed failures.
   - *Fix:* Introduced `NativeErrorKind` and discriminated union `NativeResult<T>` (`{ ok: true; value: T } | { ok: false; kind; error }`) across all receiving/commit/ACK/sync-notice commands, plus `isNativeMessageCommittedForAccount`. `subscribeNativeVerifiedEvents` reports drain errors via `onDrainError` without dropping the listener. `lanChannel.ts` only acknowledges `unknown_sender_needs_log_sync` when the handler exists and does not throw, and logs ACK failures.

4. **Cross-restart `accountGeneration` skip bug & target reachability (`src/engine/delivery.ts`, `src/App.tsx`)**
   - *Before:* `processDueAckIntentsBatch` skipped intents with `intent.accountGeneration > params.accountGeneration`, which dropped legitimate persisted ACK intents from a prior process session after restart resets `accountGenerationRef` to `1`. `flushDurableAckIntents` checked `getConnectedPeerCount(room) > 0` instead of target-author reachability, risking broadcasting Bob's ACK when only Charlie was connected.
   - *Fix:* Removed the cross-restart `accountGeneration >` skip while keeping strict `intent.accountId === params.accountId` and in-process `isActiveAccount()`. `processDueAckIntentsBatch` now passes `(roomId, authorId)` to `hasOnlinePeers`, and `App.tsx` checks `target.status === 'active' && target.presence === 'connected'`. Storage/update failures populate `storageError`, `fatalStorageError`, `updateFailures`, and `lastUpdateError` and schedule bounded retries instead of silently succeeding.

5. **Account isolation & UTF-8 panic in SQLite helpers (`crates/devchat-store/src/lib.rs`)**
   - *Fix:* Added `verify_active_workspace_account` checks to `load_due_ack_intents`, `mark_ack_intent_attempt`, `enqueue_reack_intent_if_committed`, `is_message_committed_for_account`, and scoped `delete_room_state_for_account`. Scoped `enqueue_reack_intent_if_committed` lookup by `AND account_id = ?4`. Kept shared room tables (`pending_sync_notices`, `verified_message_spool`, `seen_message_ids`, `protected_message_index`, `messages_fts`) intact when another account still owns rows for the room. Fixed byte-slicing UTF-8 panic in `mark_ack_intent_attempt` using `.chars().take(512).collect::<String>()`.

6. **Commit-before-display & strict duplicate checks (`src/App.tsx`, `src/engine/spoolRecovery.ts`)**
   - *Before:* `onVerifiedMessage` and `applySpooledRecoveryPass` mutated React UI (`setRooms`) and indexed FTS before `commitNativeWorkspaceWithAcks` succeeded; `onDuplicateCommitted` skipped commitment comparison if `vm.commitmentHex` was empty; `onVerifiedMessage` duplicate branch queued into `pendingCommitCandidatesRef` without checking commitment; `ackNativeSpooledMessage(badId)` ran inside a `setDiagnostics` updater.
   - *Fix:* In Tauri mode, both `onVerifiedMessage` and `applySpooledRecoveryPass` serialize onto `persistQueueRef.current`, commit atomically to SQLite **before** calling `setRooms` or `indexNativeMessageFts`, preserve spool rows and surface diagnostics on failure, reconcile `missing_spool` via read-only `isNativeMessageCommittedForAccount`, require lowercase 64-hex matching `commitmentHex` in `onDuplicateCommitted` and `onVerifiedMessage` duplicate branch (calling `enqueueNativeVerifiedReackIntent` instead of fabricating spool candidates), skip redundant writes when `serialized === lastCommittedWorkspaceJsonRef.current && eligibleCandidates.length === 0`, and moved `ackNativeSpooledMessage` outside `setDiagnostics`. `selectEligibleCommitCandidates` now requires valid `epoch` matching `msg.epoch` and deduplicates `(roomId, authorId, messageId)`.

7. **CI Node version & flaky tamper tests (`.github/workflows/*.yml`, `src/engine/crypto.test.ts`)**
   - Upgraded `node-version: 20` to `node-version: 22` in both `.github/workflows/windows.yml` and `.github/workflows/android.yml` to satisfy Vite `8.3.8` (`^20.19.0 || >=22.12.0`) and Vitest `5.1.2`.
   - Fixed both 1-in-256 flaky tamper tests in `src/engine/crypto.test.ts` (`rejects tampered ciphertext` and `rejects tampered signature`) by XORing the last byte with `0xff` instead of overwriting with `'ff'`.

---

## 2. Receiving Pipeline State Guarantees

1. **Network packet received** — bounded transport ingress (`LanMeshHandle` / `BulkTcpHandle` / `QuinnTransport`).
2. **Authenticated & verified** — `IncomingVerifier::verify_and_enqueue_bytes` checks signature, membership, epoch, decryption, and commitment.
3. **Durably staged** — atomic `record_seen_and_spool_verified_message_with_commitment` into `seen_message_ids` + encrypted `verified_message_spool`.
4. **Selected for commit** — `selectEligibleCommitCandidates` checks room/message/author/epoch/sequence/commitment match.
5. **Workspace committed** — atomic SQLite transaction (`commit_workspace_and_ack_intents`) validates spool & workspace correspondence, writes `workspace_state`, inserts `committed_messages`, records `pending_ack_intents`, retires exact spool row, bumps revision.
6. **UI updated & FTS indexed** — in Tauri mode, runs only after step 5 succeeds (or read-only `is_message_committed_for_account` confirms exact prior commit).
7. **ACK delivery attempted** — `processDueAckIntentsBatch` checks `accountId` and author-specific reachability, signs `message_ack`, transmits to `intent.authorId`, records failure/backoff or retires intent on transport send success.
8. **ACK confirmed (protocol note)** — DevChat's wire protocol intentionally has no ACK-of-ACK frame. If a sender does not receive the recipient's `message_ack`, the sender's retry triggers an idempotent `DuplicateCommitted` event on the recipient, which re-enqueues a durable re-ACK intent after verifying exact commitment match.

---

## 3. Known Limitations & Out-of-Scope Notes

- **Remote GitHub Actions CI:** Not verified remotely because `gh` CLI is not authenticated in this environment (`gh auth login` / `GH_TOKEN` required). Workflow files were updated locally to `node-version: 22`.
- **Physical multi-device / WAN tests:** Marked `NOT RUN` (see `docs/DEVCHAT_RECEIVING_TEST_MATRIX.md`).
- **UDP port fallback:** `LanMeshHandle::start` silent fallback to ephemeral port `0` when `41739` is busy was left unchanged as out-of-scope transport behavior.
- **File transfer:** Untouched as required.
- **No central server / no key exposure:** All history, membership, outbox, spool, and pending ACK intents remain solely on local devices; existing ECDSA P-256 / AES-GCM / DPAPI / Android Keystore boundaries are unchanged.
