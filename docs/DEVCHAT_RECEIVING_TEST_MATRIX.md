# DevChat Receiving System Test Matrix

**Date:** 2026-12-23
**Legend:** `PASS` = executed and observed passing · `NOT VERIFIED` = blocked by environment/auth · `NOT RUN` = requires physical multi-device/network testbed.

---

## 1. Automated Verification Results

| Area | Command / Suite | Windows (`devchat_windows`) | Android (`dev_android`) | Status |
|---|---|---|---|---|
| TypeScript typecheck | `npm run lint` (`tsc --noEmit`) | Passed | Passed | `PASS` |
| Frontend unit/security tests | `npm test` (`vitest run --maxWorkers=2`) | 38 files / 349 tests passed | 38 files / 349 tests passed | `PASS` |
| Receiving repair unit tests | `src/engine/receivingRepair.test.ts` | 8/8 passed | 8/8 passed | `PASS` |
| Deterministic crypto tamper tests | `src/engine/crypto.test.ts` (XOR last byte) | 27/27 passed | 27/27 passed | `PASS` |
| Frontend production bundle | `npm run build` (`vite build`) | `dist/assets/index-DVTNgDjG.js` (886.75 kB) | `dist/assets/index-1pCT7GNq.js` (897.40 kB) | `PASS` |
| Rust workspace check | `cargo check --workspace` | Passed (59.12s) | Passed (35.45s) | `PASS` |
| Rust workspace unit tests | `cargo test --workspace` | 99 passed, 0 failed, 0 ignored | 102 passed, 0 failed, 0 ignored | `PASS` |
| Store atomic validation tests | `devchat-store` (17 tests incl. new negative/isolation suite) | 17/17 passed | 17/17 passed | `PASS` |
| Tauri immediate duplicate routing | `route_verifier_immediate_event_enqueues_duplicates_and_required_notices` | Passed (`devchat-desktop` 13/13) | Passed (`devchat-desktop` 20/20) | `PASS` |
| Android debug APK build | `scripts\build-android-apk.ps1 -Profile debug -Abis arm64-v8a` | N/A | `app-arm64-debug.apk` (693,622,314 bytes / 661.49 MB) | `PASS` |
| Android Gradle JVM unit tests | `gradlew.bat testArm64DebugUnitTest -x rustBuildArm64Debug` | N/A | `BUILD SUCCESSFUL` (58 up-to-date tasks) | `PASS` |
| Windows Tauri release binary | `npx tauri build --no-bundle` | `target\release\devchat-desktop.exe` (13,170,688 bytes) | N/A | `PASS` |
| Remote GitHub Actions CI | `gh run list` | `gh` CLI unauthenticated | `gh` CLI unauthenticated | `NOT VERIFIED` |

### Per-Crate Rust Test Breakdown

- **Windows (`99 passed, 0 failed`):** `devchat-cli` (2), `devchat-core` (11), `devchat-crypto` (6), `devchat-desktop` (13), `devchat-identity` (2), `devchat-net` (27), `devchat-quinn` (21), `devchat-store` (17).
- **Android (`102 passed, 0 failed`):** `devchat-core` (11), `devchat-crypto` (7), `devchat-desktop` (20), `devchat-identity` (2), `devchat-net` (24), `devchat-quinn` (21), `devchat-store` (17).

---

## 2. Invariant Coverage Mapping

| Invariant | Verification Level | Evidence |
|---|---|---|
| Fabricated / missing-spool candidate rolls back atomically | Unit-tested | `devchat-store::commit_rejects_missing_fabricated_mismatched_and_cross_account_candidates` (`MissingSpoolRecord`) |
| Wrong room/message/author/epoch/sequence/commitment/tampered ciphertext rolls back batch | Unit-tested | `devchat-store::atomic_commit_retires_matching_spool_enqueues_ack_intents_and_enforces_revisions` + negative suite |
| Legacy empty `commitment_hex` spool row still verified by payload recomputation | Unit-tested | `devchat-store::commit_rejects_missing_fabricated_mismatched_and_cross_account_candidates` |
| Cross-account isolation on commit/load/mark/enqueue/delete/read-only check | Unit-tested | `devchat-store` (`AccountMismatch`) + `receivingRepair.test.ts` |
| Scoped room deletion preserves sibling accounts' rows and shared tables | Unit-tested | `devchat-store::commit_rejects_missing_fabricated_mismatched_and_cross_account_candidates` |
| Multi-byte UTF-8 `last_error` truncation does not panic | Unit-tested | `devchat-store::atomic_commit_retires_matching_spool_enqueues_ack_intents_and_enforces_revisions` |
| `DuplicateCommitted` and `DuplicateSpooled` routed into queue (not dropped) | Unit-tested | `src-tauri::tests::route_verifier_immediate_event_enqueues_duplicates_and_required_notices` |
| Storage/IPC errors never converted to empty ACK arrays | Unit-tested | `receivingRepair.test.ts` (`loadDue` `db_error`, `updateIntent` `account_mismatch`) |
| Prior-session higher `accountGeneration` processed for matching `accountId` | Unit-tested | `receivingRepair.test.ts` (`accountGeneration: 9` processed under session `gen: 1`) |
| Target-author reachability skips offline Bob when only Charlie is online | Unit-tested | `receivingRepair.test.ts` |
| Malformed spool record isolated without dropping valid sibling | Unit-tested | `receivingRepair.test.ts` |
| Commit-before-display in Tauri mode (`onVerifiedMessage`, `applySpooledRecoveryPass`) | Implemented (code-inspected, typechecked, built) | Not yet exercised end-to-end under live Tauri runtime IPC fault injection (`NOT RUN`) |
| Live `devchat-desktop.exe` ↔ `app-arm64-debug.apk` runtime exchange | Not executed | Physical testbed required (`NOT RUN`) |

---

## 3. Physical / Multi-Device Test Matrix (Not Run)

| # | Scenario | Status |
|---|---|---|
| 1 | Windows → Android live text message over same Wi-Fi (LAN) | `NOT RUN` |
| 2 | Android → Windows live text message over same Wi-Fi (LAN) | `NOT RUN` |
| 3 | Windows ↔ Android across different Wi-Fi / mobile hotspot | `NOT RUN` |
| 4 | Crash/force-stop after spool write, before UI commit, then reopen | `NOT RUN` |
| 5 | Crash/force-stop after SQLite commit, before ACK send, then reopen | `NOT RUN` |
| 6 | Sender offline while peer C is online in same room (verify Bob's ACK waits) | `NOT RUN` |
| 7 | Sender retries unACKed message → recipient emits idempotent re-ACK (`DuplicateCommitted`) | `NOT RUN` |
| 8 | Offline B reconnects after A accepts C and exchanges messages (A-B-C sync) | `NOT RUN` |
| 9 | Rapid burst (50+ messages) verifying no UI display before durable commit and zero duplicates | `NOT RUN` |
| 10 | Network transition (Wi-Fi → cellular → Wi-Fi) with queued messages and ACKs | `NOT RUN` |
| 11 | Account reset / second-account isolation on physical Android device | `NOT RUN` |
