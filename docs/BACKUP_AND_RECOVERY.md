# Backup & Recovery Guide (`DevChat 1.0.0`)

## 1. Encrypted Identity Backups

DevChat never exports unencrypted private keys to plain files.

- **Current Backup Format (`devchat-identity-backup-v2`):**
  - Key derivation: **PBKDF2-SHA256** (`600,000` iterations, random 16-byte salt).
  - Encryption: **AES-256-GCM** (random 12-byte IV, authenticated additional data `devchat-identity-backup-v2`).
  - Binding check: Restore validates JSON schema, salt/IV/cipher parameters, and verifies `deriveAuthorId(publicKeyJwk) === authorId`.
- **Legacy Compatibility (`devchat-identity-backup-v1`):**
  - Existing v1 backups (`120,000` PBKDF2-SHA256 iterations) can still be restored cleanly. Exporting again upgrades the backup file to v2.
- **Wrong Passwords / Corrupted Files:**
  - Failed restores reject cleanly without modifying the currently loaded identity or workspace database.

### Exporting & Restoring

1. Open **Settings -> Identity Backup**.
2. Choose a strong passphrase (never stored locally) and click **Export encrypted backup**.
3. Store the JSON backup on offline/encrypted media.
4. On a fresh device or recovery screen, click **Import encrypted backup**, select the JSON file, and enter the passphrase.

## 2. Native Local Vault (`devchat.db` / `devchat.sqlite3` + OS Key Vault)

- **Android (`devchat.db` + Android Keystore):** Android workspace state is stored inside the app-private SQLite database (`devchat.db`, `workspace_state` table) encrypted using a hardware/OS-backed AES-256-GCM key (`DevChatVaultKey_v1`) managed by `AndroidKeystoreVault.kt`. Auto-backup excludes private vault/key data (`data_extraction_rules.xml`), and staged reset (`execute_staged_android_reset`) tracks recoverable failures via `get_account_reset_status`.
- **Desktop (`devchat.sqlite3` + Windows DPAPI):** Desktop workspace state is stored inside `%LOCALAPPDATA%\DevChat\devchat.sqlite3` (`workspace_state` table) encrypted using **Windows DPAPI** (`CryptProtectData` with `CRYPTPROTECT_UI_FORBIDDEN`).
- **Crash / Interrupted Write Protection:** Saves execute inside SQLite transactions (`save_workspace_json`) and fail closed before modifying committed state if payload validation (`> 16 MiB`) or vault sealing fails. Uncommitted partial writes roll back automatically on restart, and `reconcileWorkspaceOnRestart` resets in-flight `'sending'` states to retryable `'pending'` without duplicating sequences.
- **Corrupted Vault Handling:** If stored workspace data is damaged or tampered with outside DevChat, startup enters explicit recovery mode (`storageRecovery`) preserving the damaged vault instead of silently overwriting it.

## 3. Room Key Loss & Emergency Re-Keying

- **Suspected Compromise / Member Removal:** Room owners can click **Remove** next to any member or run **Emergency Re-Key** in **Room Settings**. DevChat immediately generates a fresh 256-bit room key, advances the room epoch, resets the join code, wraps the new key strictly for currently authorized active members, and rejects subsequent old-epoch messages.
- **Missed Key Rotation Recovery:** If a peer was offline during an epoch increment, reconnect on the LAN or click **Request Epoch Catch-Up** in **Room Settings** so authorized peers replay missed wrapped `key_rotate` packets for active members only.
