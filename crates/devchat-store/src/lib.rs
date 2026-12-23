use devchat_crypto::vault::{platform_default_vault, SecretVault};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

pub const MAX_WORKSPACE_JSON_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_INDEX_ID_BYTES: usize = 128;
pub const MAX_INDEX_AUTHOR_BYTES: usize = 128;
pub const MAX_INDEX_BODY_BYTES: usize = 64 * 1024;
pub const MAX_FTS_QUERY_BYTES: usize = 256;
pub const MAX_FTS_SEARCH_LIMIT: usize = 200;

/// Escapes user search input into safe FTS5 quoted literal terms so punctuation,
/// hyphens, colons, quotes, or Unicode terms cannot trigger FTS5 syntax errors.
fn format_safe_fts_query(trimmed: &str) -> String {
    let terms: Vec<String> = trimmed
        .split_whitespace()
        .filter(|t| !t.is_empty())
        .map(|term| format!("\"{}\"", term.replace('"', "\"\"")))
        .collect();
    terms.join(" ")
}

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("crypto error: {0}")]
    Crypto(#[from] devchat_crypto::CryptoError),
    #[error("invalid protected payload encoding")]
    InvalidPayload,
    #[error("invalid store input: {0}")]
    InvalidInput(&'static str),
    #[error("utf-8 decode error: {0}")]
    Utf8(#[from] std::string::FromUtf8Error),
    #[error("workspace revision conflict (expected {expected}, actual {actual})")]
    RevisionConflict { expected: i64, actual: i64 },
    #[error("missing staged spool record for commit candidate")]
    MissingSpoolRecord,
    #[error("account identity mismatch with active workspace")]
    AccountMismatch,
    #[error("validation failed: {0}")]
    ValidationFailed(&'static str),
}

pub const DEFAULT_ACK_INTENT_TTL_MS: i64 = 7 * 24 * 60 * 60 * 1000;
pub const MAX_COMMIT_CANDIDATES_PER_BATCH: usize = 512;

fn is_lower_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_non_empty_hex(value: &str) -> bool {
    !value.is_empty()
        && value.len() % 2 == 0
        && value.bytes().all(|b| b.is_ascii_hexdigit())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DuplicateCheckState {
    NotSeen,
    ExactCommitted,
    ExactSpooled,
    LegacySeen,
    Conflicting,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommitMessageCandidate {
    pub spool_id: String,
    pub room_id: String,
    pub message_id: String,
    pub author_id: String,
    pub epoch: u64,
    pub sequence: u64,
    pub commitment_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommitWorkspaceResult {
    pub new_revision: i64,
    pub acked_spool_ids: Vec<String>,
    pub mismatched_spool_ids: Vec<String>,
    pub queued_ack_intent_keys: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingAckIntent {
    pub intent_key: String,
    pub room_id: String,
    pub author_id: String,
    pub message_id: String,
    pub commitment_hex: String,
    pub account_id: String,
    pub account_generation: i64,
    pub attempts: i64,
    pub next_retry_at_ms: i64,
    pub created_at_ms: i64,
    pub expires_at_ms: i64,
    pub last_error: Option<String>,
}

/// Computes a deterministic SHA-256 commitment binding room, message ID, epoch,
/// sequence, AEAD ciphertext, and author signature.
pub fn compute_message_commitment_hex(
    room_id: &str,
    message_id: &str,
    epoch: u32,
    sequence: u64,
    ciphertext_hex: &str,
    signature_hex: &str,
) -> String {
    let canonical = format!(
        "devchat:msg-commit:v1:{room_id}:{message_id}:{epoch}:{sequence}:{ciphertext_hex}:{signature_hex}"
    );
    devchat_crypto::sha256_hex(canonical.as_bytes())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FtsSearchHit {
    pub message_id: String,
    pub room_id: String,
    pub author_name: String,
    pub body: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpooledVerifiedRecord {
    pub spool_id: String,
    pub room_id: String,
    pub message_id: String,
    pub author_id: String,
    pub verified_json: String,
    pub received_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpooledLoadPage {
    pub records: Vec<SpooledVerifiedRecord>,
    pub unreadable_spool_ids: Vec<String>,
    pub has_more: bool,
    pub next_cursor_ms: Option<i64>,
    pub next_cursor_id: Option<String>,
}

const REPLAY_SPOOL_RECONCILE_V1_KEY: &str = "replay_spool_reconcile_v1";

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReplayReconcileReport {
    pub already_migrated: bool,
    pub skipped_locked_workspace: bool,
    pub kept_delivered_count: usize,
    pub kept_spooled_count: usize,
    pub repaired_lost_spool_count: usize,
    pub quarantined_count: usize,
    pub fixed_swapped_spool_count: usize,
}

fn store_unix_now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn parse_seen_dedup_key(dedup_key: &str, room_id: &str) -> Result<(String, String), &'static str> {
    if room_id.is_empty() || room_id.len() > MAX_INDEX_ID_BYTES {
        return Err("invalid_room_id");
    }
    let Some(rest) = dedup_key.strip_prefix(room_id).and_then(|s| s.strip_prefix(':')) else {
        return Err("room_prefix_mismatch");
    };
    let Some((sender_id, message_id)) = rest.split_once(':') else {
        return Err("missing_message_delimiter");
    };
    if sender_id.is_empty()
        || sender_id.len() > MAX_INDEX_AUTHOR_BYTES
        || message_id.is_empty()
        || message_id.len() > MAX_INDEX_ID_BYTES
        || sender_id.chars().any(|c| c.is_control() || c.is_whitespace())
        || message_id.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err("malformed_sender_or_message_id");
    }
    if let Some((msg_author, seq_str)) = message_id.split_once(':') {
        let valid_seq = seq_str.parse::<u64>().map(|n| n > 0).unwrap_or(false);
        if msg_author != sender_id || !valid_seq {
            return Err("inconsistent_author_message_id");
        }
    }
    Ok((sender_id.to_string(), message_id.to_string()))
}

fn encode_protected_payload(author_name: &str, body: &str) -> Result<Vec<u8>, StoreError> {
    let author_bytes = author_name.as_bytes();
    let author_len = u32::try_from(author_bytes.len()).map_err(|_| StoreError::InvalidPayload)?;
    let mut out = Vec::with_capacity(4 + author_bytes.len() + body.len());
    out.extend_from_slice(&author_len.to_le_bytes());
    out.extend_from_slice(author_bytes);
    out.extend_from_slice(body.as_bytes());
    Ok(out)
}

fn decode_protected_payload(raw: &[u8]) -> Result<(String, String), StoreError> {
    if raw.len() < 4 {
        return Err(StoreError::InvalidPayload);
    }
    let author_len = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
    let end = 4usize
        .checked_add(author_len)
        .ok_or(StoreError::InvalidPayload)?;
    if end > raw.len() {
        return Err(StoreError::InvalidPayload);
    }
    let author_name = String::from_utf8(raw[4..end].to_vec())?;
    let body = String::from_utf8(raw[end..].to_vec())?;
    Ok((author_name, body))
}

/// Local persistence store.
///
/// On disk (`conn`), both workspace state and indexed message payloads are
/// encrypted at rest via the configured [`SecretVault`] (Windows DPAPI on desktop,
/// or Android Keystore on mobile). Full-text search (`fts_conn`) lives strictly
/// in memory and is hydrated from the protected index on startup so plaintext
/// message bodies and FTS shadow tables never touch disk.
pub struct LocalStore {
    conn: Connection,
    fts_conn: Connection,
    vault: Arc<dyn SecretVault>,
}

impl LocalStore {
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        Self::open_with_vault(path, platform_default_vault())
    }

    pub fn open_with_vault(path: &Path, vault: Arc<dyn SecretVault>) -> Result<Self, StoreError> {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let conn = Connection::open(path)?;
        let fts_conn = Connection::open_in_memory()?;
        let mut store = Self {
            conn,
            fts_conn,
            vault,
        };
        store.init_schema()?;
        store.migrate_legacy_plaintext_index()?;
        store.reconcile_legacy_replay_markers(store_unix_now_ms())?;
        store.hydrate_memory_fts()?;
        Ok(store)
    }

    pub fn open_in_memory() -> Result<Self, StoreError> {
        Self::open_in_memory_with_vault(platform_default_vault())
    }

    pub fn open_in_memory_with_vault(vault: Arc<dyn SecretVault>) -> Result<Self, StoreError> {
        let conn = Connection::open_in_memory()?;
        let fts_conn = Connection::open_in_memory()?;
        let mut store = Self {
            conn,
            fts_conn,
            vault,
        };
        store.init_schema()?;
        store.migrate_legacy_plaintext_index()?;
        store.reconcile_legacy_replay_markers(store_unix_now_ms())?;
        store.hydrate_memory_fts()?;
        Ok(store)
    }

    fn init_schema(&self) -> Result<(), StoreError> {
        self.conn.execute_batch(
            r#"
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = FULL;
            PRAGMA busy_timeout = 5000;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS workspace_state (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                protected_blob BLOB NOT NULL,
                updated_at_ms INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS protected_message_index (
                message_id TEXT PRIMARY KEY,
                room_id TEXT NOT NULL,
                protected_payload BLOB NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_protected_message_room
                ON protected_message_index(room_id);

            CREATE TABLE IF NOT EXISTS verified_message_spool (
                spool_id TEXT PRIMARY KEY,
                room_id TEXT NOT NULL,
                message_id TEXT NOT NULL UNIQUE,
                author_id TEXT NOT NULL,
                protected_payload BLOB NOT NULL,
                received_at_ms INTEGER NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_spool_room
                ON verified_message_spool(room_id);

            CREATE INDEX IF NOT EXISTS idx_spool_received_at
                ON verified_message_spool(received_at_ms, spool_id);

            CREATE TABLE IF NOT EXISTS seen_message_ids (
                dedup_key TEXT PRIMARY KEY,
                room_id TEXT NOT NULL,
                first_seen_ms INTEGER NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_seen_room
                ON seen_message_ids(room_id);

            CREATE TABLE IF NOT EXISTS store_meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS quarantined_replay_markers (
                dedup_key TEXT PRIMARY KEY,
                room_id TEXT NOT NULL,
                sender_id TEXT,
                message_id TEXT,
                first_seen_ms INTEGER NOT NULL,
                status TEXT NOT NULL,
                reason TEXT NOT NULL,
                quarantined_at_ms INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS pending_sync_notices (
                notice_key TEXT PRIMARY KEY,
                room_id TEXT NOT NULL,
                sender_id TEXT NOT NULL,
                created_at_ms INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS committed_messages (
                room_id TEXT NOT NULL,
                message_id TEXT NOT NULL,
                author_id TEXT NOT NULL,
                sequence INTEGER NOT NULL DEFAULT 0,
                commitment_hex TEXT NOT NULL,
                account_id TEXT NOT NULL DEFAULT '',
                committed_at_ms INTEGER NOT NULL,
                PRIMARY KEY (room_id, author_id, message_id)
            );

            CREATE INDEX IF NOT EXISTS idx_committed_room
                ON committed_messages(room_id);

            CREATE TABLE IF NOT EXISTS pending_ack_intents (
                intent_key TEXT PRIMARY KEY,
                room_id TEXT NOT NULL,
                author_id TEXT NOT NULL,
                message_id TEXT NOT NULL,
                commitment_hex TEXT NOT NULL,
                account_id TEXT NOT NULL,
                account_generation INTEGER NOT NULL DEFAULT 0,
                attempts INTEGER NOT NULL DEFAULT 0,
                next_retry_at_ms INTEGER NOT NULL,
                created_at_ms INTEGER NOT NULL,
                expires_at_ms INTEGER NOT NULL,
                last_error TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_ack_intents_due
                ON pending_ack_intents(next_retry_at_ms, created_at_ms);

            INSERT OR IGNORE INTO store_meta (key, value)
                VALUES ('workspace_revision', '0');
            "#,
        )?;

        let mut has_spool_commitment = false;
        {
            let mut stmt = self
                .conn
                .prepare("PRAGMA table_info(verified_message_spool)")?;
            let cols = stmt.query_map([], |row| row.get::<_, String>(1))?;
            for col in cols {
                if col? == "commitment_hex" {
                    has_spool_commitment = true;
                    break;
                }
            }
        }
        if !has_spool_commitment {
            self.conn.execute(
                "ALTER TABLE verified_message_spool ADD COLUMN commitment_hex TEXT NOT NULL DEFAULT ''",
                [],
            )?;
        }

        self.fts_conn.execute_batch(
            r#"
            CREATE VIRTUAL TABLE IF NOT EXISTS messages_fts USING fts5(
                message_id UNINDEXED,
                room_id UNINDEXED,
                author_name,
                body
            );
            "#,
        )?;
        Ok(())
    }

    fn table_exists(&self, name: &str) -> Result<bool, StoreError> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE (type = 'table' OR type = 'view') AND name = ?1",
            params![name],
            |row| row.get(0),
        )?;
        Ok(count > 0)
    }

    /// Atomically migrates any legacy plaintext `message_index` rows into
    /// DPAPI-protected `protected_message_index` without deleting user data,
    /// then drops the plaintext `message_index` and `messages_fts` tables from
    /// disk and vacuums. If encryption fails on any row, the transaction rolls
    /// back and legacy data remains intact.
    fn migrate_legacy_plaintext_index(&mut self) -> Result<(), StoreError> {
        let has_legacy_index = self.table_exists("message_index")?;
        let has_legacy_fts = self.table_exists("messages_fts")?;

        if !has_legacy_index && !has_legacy_fts {
            return Ok(());
        }

        let tx = self.conn.transaction()?;
        if has_legacy_index {
            let mut stmt =
                tx.prepare("SELECT message_id, room_id, author_name, body FROM message_index")?;
            let rows = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                ))
            })?;

            let mut migrated = Vec::new();
            for row in rows {
                migrated.push(row?);
            }
            drop(stmt);

            for (message_id, room_id, author_name, body) in migrated {
                let payload_bytes = encode_protected_payload(&author_name, &body)?;
                let protected = self.vault.protect(&payload_bytes)?;
                tx.execute(
                    r#"
                    INSERT OR IGNORE INTO protected_message_index (message_id, room_id, protected_payload)
                    VALUES (?1, ?2, ?3)
                    "#,
                    params![message_id, room_id, protected],
                )?;
            }
        }

        tx.execute_batch(
            r#"
            DROP TABLE IF EXISTS messages_fts;
            DROP TABLE IF EXISTS message_index;
            "#,
        )?;
        tx.commit()?;

        self.conn.execute_batch(
            r#"
            PRAGMA wal_checkpoint(TRUNCATE);
            VACUUM;
            "#,
        )?;
        Ok(())
    }

    fn hydrate_memory_fts(&self) -> Result<(), StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT message_id, room_id, protected_payload FROM protected_message_index",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Vec<u8>>(2)?,
            ))
        })?;

        for row in rows {
            let (message_id, room_id, blob) = row?;
            let raw = match self.vault.unprotect(&blob) {
                Ok(bytes) => bytes,
                Err(err @ devchat_crypto::CryptoError::UnsupportedPlatform) => {
                    return Err(StoreError::Crypto(err));
                }
                Err(_) => continue,
            };
            let Ok((author_name, body)) = decode_protected_payload(&raw) else {
                continue;
            };
            self.fts_conn.execute(
                "INSERT INTO messages_fts (message_id, room_id, author_name, body) VALUES (?1, ?2, ?3, ?4)",
                params![message_id, room_id, author_name, body],
            )?;
        }
        Ok(())
    }

    /// Saves the full workspace JSON encrypted via the active [`SecretVault`]
    /// inside an ACID SQLite transaction so interrupted writes roll back safely.
    pub fn save_workspace_json(&self, workspace_json: &str, now_ms: i64) -> Result<(), StoreError> {
        if workspace_json.is_empty() || workspace_json.len() > MAX_WORKSPACE_JSON_BYTES {
            return Err(StoreError::InvalidInput(
                "workspace JSON length out of bounds",
            ));
        }
        let protected = self.vault.protect(workspace_json.as_bytes())?;
        let tx = self.conn.unchecked_transaction()?;
        let current_rev = Self::read_workspace_revision_in_tx(&tx)?;
        tx.execute(
            r#"
            INSERT INTO workspace_state (id, protected_blob, updated_at_ms)
            VALUES (1, ?1, ?2)
            ON CONFLICT(id) DO UPDATE SET
                protected_blob = excluded.protected_blob,
                updated_at_ms = excluded.updated_at_ms
            "#,
            params![protected, now_ms],
        )?;
        tx.execute(
            "INSERT OR REPLACE INTO store_meta (key, value) VALUES ('workspace_revision', ?1)",
            params![(current_rev + 1).to_string()],
        )?;
        tx.commit()?;
        Ok(())
    }

    fn read_workspace_revision_in_tx(tx: &rusqlite::Transaction<'_>) -> Result<i64, StoreError> {
        let rev_str: Option<String> = tx
            .query_row(
                "SELECT value FROM store_meta WHERE key = 'workspace_revision'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        Ok(rev_str
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(0)
            .max(0))
    }

    pub fn get_workspace_revision(&self) -> Result<i64, StoreError> {
        let rev_str: Option<String> = self
            .conn
            .query_row(
                "SELECT value FROM store_meta WHERE key = 'workspace_revision'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        Ok(rev_str
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(0)
            .max(0))
    }

    /// Loads and DPAPI-unprotects the stored workspace JSON, if present.
    pub fn load_workspace_json(&self) -> Result<Option<String>, StoreError> {
        let blob: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT protected_blob FROM workspace_state WHERE id = 1",
                [],
                |row| row.get(0),
            )
            .optional()?;

        match blob {
            Some(bytes) => {
                let raw = self.vault.unprotect(&bytes)?;
                Ok(Some(String::from_utf8(raw)?))
            }
            None => Ok(None),
        }
    }

    /// Indexes a message using DPAPI-protected on-disk storage and an in-memory FTS5 index.
    pub fn index_message(
        &self,
        message_id: &str,
        room_id: &str,
        author_name: &str,
        body: &str,
    ) -> Result<(), StoreError> {
        if message_id.is_empty() || message_id.len() > MAX_INDEX_ID_BYTES {
            return Err(StoreError::InvalidInput("message id length out of bounds"));
        }
        if room_id.is_empty() || room_id.len() > MAX_INDEX_ID_BYTES {
            return Err(StoreError::InvalidInput("room id length out of bounds"));
        }
        if author_name.is_empty() || author_name.len() > MAX_INDEX_AUTHOR_BYTES {
            return Err(StoreError::InvalidInput("author name length out of bounds"));
        }
        if body.len() > MAX_INDEX_BODY_BYTES {
            return Err(StoreError::InvalidInput(
                "message body exceeds index ceiling",
            ));
        }
        let payload_bytes = encode_protected_payload(author_name, body)?;
        let protected = self.vault.protect(&payload_bytes)?;
        self.conn.execute(
            r#"
            INSERT OR REPLACE INTO protected_message_index (message_id, room_id, protected_payload)
            VALUES (?1, ?2, ?3)
            "#,
            params![message_id, room_id, protected],
        )?;

        self.fts_conn.execute(
            "DELETE FROM messages_fts WHERE message_id = ?1",
            params![message_id],
        )?;
        self.fts_conn.execute(
            "INSERT INTO messages_fts (message_id, room_id, author_name, body) VALUES (?1, ?2, ?3, ?4)",
            params![message_id, room_id, author_name, body],
        )?;
        Ok(())
    }

    /// Executes an instant SQLite FTS5 search within a room using the in-memory index.
    pub fn search_room_fts(
        &self,
        room_id: &str,
        query: &str,
        limit: usize,
    ) -> Result<Vec<FtsSearchHit>, StoreError> {
        if room_id.is_empty() || room_id.len() > MAX_INDEX_ID_BYTES {
            return Err(StoreError::InvalidInput("room id length out of bounds"));
        }
        let trimmed = query.trim();
        if trimmed.is_empty() || limit == 0 {
            return Ok(Vec::new());
        }
        if trimmed.len() > MAX_FTS_QUERY_BYTES {
            return Err(StoreError::InvalidInput("search query too long"));
        }
        let capped_limit = limit.clamp(1, MAX_FTS_SEARCH_LIMIT);
        let safe_query = format_safe_fts_query(trimmed);
        if safe_query.is_empty() {
            return Ok(Vec::new());
        }

        let mut stmt = self.fts_conn.prepare(
            r#"
            SELECT message_id, room_id, author_name, body
            FROM messages_fts
            WHERE room_id = ?1 AND messages_fts MATCH ?2
            LIMIT ?3
            "#,
        )?;

        let rows = stmt.query_map(params![room_id, safe_query, capped_limit as i64], |row| {
            Ok(FtsSearchHit {
                message_id: row.get(0)?,
                room_id: row.get(1)?,
                author_name: row.get(2)?,
                body: row.get(3)?,
            })
        })?;

        let mut hits = Vec::new();
        for hit in rows {
            hits.push(hit?);
        }
        Ok(hits)
    }

    /// Deletes indexed history for a specific room from both disk and memory.
    pub fn delete_room_messages(&self, room_id: &str) -> Result<(), StoreError> {
        self.delete_room_state_for_account(room_id, None)
    }

    fn active_workspace_author_id(&self) -> Result<Option<String>, StoreError> {
        let blob: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT protected_blob FROM workspace_state WHERE id = 1",
                [],
                |row| row.get(0),
            )
            .optional()?;
        let Some(bytes) = blob else {
            return Ok(None);
        };
        let raw = self.vault.unprotect(&bytes)?;
        let ws_val: serde_json::Value =
            serde_json::from_slice(&raw).map_err(|_| StoreError::InvalidPayload)?;
        Ok(ws_val
            .get("identity")
            .and_then(|i| i.get("authorId"))
            .and_then(|a| a.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string))
    }

    fn verify_active_workspace_account(&self, account_id: &str) -> Result<(), StoreError> {
        if let Some(active_id) = self.active_workspace_author_id()? {
            if active_id != account_id {
                return Err(StoreError::AccountMismatch);
            }
        }
        Ok(())
    }

    /// Deletes persisted room state (and optionally account-scoped ACK/committed rows) atomically.
    /// Shared single-workspace room tables (`protected_message_index`, `verified_message_spool`,
    /// `seen_message_ids`, `pending_sync_notices`, `messages_fts`) are only deleted when no other
    /// account owns rows for `room_id`, and scoped calls fail closed if the active workspace
    /// belongs to a different account.
    pub fn delete_room_state_for_account(
        &self,
        room_id: &str,
        account_id: Option<&str>,
    ) -> Result<(), StoreError> {
        if room_id.is_empty() || room_id.len() > MAX_INDEX_ID_BYTES {
            return Err(StoreError::InvalidInput("room id length out of bounds"));
        }
        let scoped_account = account_id.filter(|a| !a.is_empty());
        if let Some(acct) = scoped_account {
            self.verify_active_workspace_account(acct)?;
        }
        let tx = self.conn.unchecked_transaction()?;
        let clear_shared_room_tables = if let Some(acct) = scoped_account {
            tx.execute(
                "DELETE FROM committed_messages WHERE room_id = ?1 AND account_id = ?2",
                params![room_id, acct],
            )?;
            tx.execute(
                "DELETE FROM pending_ack_intents WHERE room_id = ?1 AND account_id = ?2",
                params![room_id, acct],
            )?;
            let other_committed: i64 = tx.query_row(
                "SELECT COUNT(*) FROM committed_messages WHERE room_id = ?1 AND account_id != ?2 AND account_id != ''",
                params![room_id, acct],
                |row| row.get(0),
            )?;
            let other_acks: i64 = tx.query_row(
                "SELECT COUNT(*) FROM pending_ack_intents WHERE room_id = ?1 AND account_id != ?2",
                params![room_id, acct],
                |row| row.get(0),
            )?;
            other_committed == 0 && other_acks == 0
        } else {
            tx.execute(
                "DELETE FROM committed_messages WHERE room_id = ?1",
                params![room_id],
            )?;
            tx.execute(
                "DELETE FROM pending_ack_intents WHERE room_id = ?1",
                params![room_id],
            )?;
            true
        };

        if clear_shared_room_tables {
            tx.execute(
                "DELETE FROM protected_message_index WHERE room_id = ?1",
                params![room_id],
            )?;
            tx.execute(
                "DELETE FROM verified_message_spool WHERE room_id = ?1",
                params![room_id],
            )?;
            tx.execute(
                "DELETE FROM seen_message_ids WHERE room_id = ?1",
                params![room_id],
            )?;
            tx.execute(
                "DELETE FROM pending_sync_notices WHERE room_id = ?1",
                params![room_id],
            )?;
        }
        tx.commit()?;
        if clear_shared_room_tables {
            self.fts_conn.execute(
                "DELETE FROM messages_fts WHERE room_id = ?1",
                params![room_id],
            )?;
        }
        Ok(())
    }

    pub fn clear_workspace(&self) -> Result<(), StoreError> {
        self.conn.execute_batch(
            r#"
            DELETE FROM workspace_state;
            DELETE FROM protected_message_index;
            DELETE FROM verified_message_spool;
            DELETE FROM seen_message_ids;
            DELETE FROM quarantined_replay_markers;
            DELETE FROM pending_sync_notices;
            DELETE FROM committed_messages;
            DELETE FROM pending_ack_intents;
            INSERT OR REPLACE INTO store_meta (key, value) VALUES ('workspace_revision', '0');
            PRAGMA wal_checkpoint(TRUNCATE);
            VACUUM;
            "#,
        )?;
        self.fts_conn.execute_batch("DELETE FROM messages_fts;")?;
        Ok(())
    }

    /// Idempotently reconciles legacy `seen_message_ids` rows created before atomic
    /// `record_seen_and_spool_verified_message` transactions.
    ///
    /// - Rows backed by `verified_message_spool` or already persisted in `workspace_state` /
    ///   `protected_message_index` are preserved in `seen_message_ids`.
    /// - Well-formed orphaned replay markers for known rooms whose durable spool write was lost
    ///   (and never delivered) are audit-logged and cleared from `seen_message_ids` so sync can
    ///   re-verify and spool them atomically.
    /// - Malformed or inconsistent markers (and unknown-room orphans when workspace state exists)
    ///   are recorded in `quarantined_replay_markers` while preserving their `seen_message_ids`
    ///   entry so replay protection is never weakened.
    pub fn reconcile_legacy_replay_markers(&self, now_ms: i64) -> Result<ReplayReconcileReport, StoreError> {
        let existing_flag: Option<String> = self
            .conn
            .query_row(
                "SELECT value FROM store_meta WHERE key = ?1",
                params![REPLAY_SPOOL_RECONCILE_V1_KEY],
                |row| row.get(0),
            )
            .optional()?;
        if existing_flag.as_deref() == Some("done") {
            return Ok(ReplayReconcileReport {
                already_migrated: true,
                ..Default::default()
            });
        }

        let ws_blob: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT protected_blob FROM workspace_state WHERE id = 1",
                [],
                |row| row.get(0),
            )
            .optional()?;

        let mut has_workspace_state = false;
        let mut known_rooms: HashSet<String> = HashSet::new();
        let mut delivered_set: HashSet<(String, String)> = HashSet::new();

        if let Some(blob) = ws_blob {
            has_workspace_state = true;
            let raw = match self.vault.unprotect(&blob) {
                Ok(bytes) => bytes,
                Err(err @ devchat_crypto::CryptoError::UnsupportedPlatform) => {
                    return Err(StoreError::Crypto(err));
                }
                Err(_) => {
                    // Vault temporarily unavailable or locked: do not mutate replay markers
                    // or mark reconciliation finished so we retry cleanly after unlock.
                    return Ok(ReplayReconcileReport {
                        skipped_locked_workspace: true,
                        ..Default::default()
                    });
                }
            };
            let Ok(ws_val) = serde_json::from_slice::<serde_json::Value>(&raw) else {
                return Ok(ReplayReconcileReport {
                    skipped_locked_workspace: true,
                    ..Default::default()
                });
            };
            if let Some(rooms_obj) = ws_val.get("rooms").and_then(|v| v.as_object()) {
                for (room_id, room_val) in rooms_obj {
                    known_rooms.insert(room_id.clone());
                    if let Some(msgs) = room_val.get("messages").and_then(|v| v.as_array()) {
                        for m in msgs {
                            if let Some(msg_id) = m.get("id").and_then(|v| v.as_str()) {
                                delivered_set.insert((room_id.clone(), msg_id.to_string()));
                            }
                        }
                    }
                }
            }
        }

        {
            let mut idx_stmt = self
                .conn
                .prepare("SELECT room_id, message_id FROM protected_message_index")?;
            let idx_rows = idx_stmt.query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?;
            for row in idx_rows {
                delivered_set.insert(row?);
            }
        }
        {
            let mut cm_stmt = self
                .conn
                .prepare("SELECT room_id, message_id FROM committed_messages")?;
            let cm_rows = cm_stmt.query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?;
            for row in cm_rows {
                delivered_set.insert(row?);
            }
        }

        let mut spool_set: HashSet<(String, String)> = HashSet::new();
        let mut swapped_spool_fixes: Vec<(String, String, String)> = Vec::new();
        {
            let mut sp_stmt = self.conn.prepare(
                "SELECT spool_id, room_id, message_id, author_id, protected_payload FROM verified_message_spool",
            )?;
            let sp_rows = sp_stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, Vec<u8>>(4)?,
                ))
            })?;
            for row in sp_rows {
                let (spool_id, room_id, message_id, author_id, blob) = row?;
                // Repair legacy Windows builds that swapped message_id / author_id parameters.
                if !message_id.contains(':') && author_id.contains(':') {
                    if let Ok(raw) = self.vault.unprotect(&blob) {
                        if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&raw) {
                            let real_msg_id = val.get("messageId").and_then(|v| v.as_str());
                            let real_author_id = val.get("authorId").and_then(|v| v.as_str());
                            if let (Some(rm), Some(ra)) = (real_msg_id, real_author_id) {
                                if rm == author_id && ra == message_id {
                                    swapped_spool_fixes.push((
                                        spool_id,
                                        rm.to_string(),
                                        ra.to_string(),
                                    ));
                                    spool_set.insert((room_id, rm.to_string()));
                                    continue;
                                }
                            }
                        }
                    }
                }
                spool_set.insert((room_id, message_id));
            }
        }

        let mut seen_rows: Vec<(String, String, i64)> = Vec::new();
        {
            let mut seen_stmt = self
                .conn
                .prepare("SELECT dedup_key, room_id, first_seen_ms FROM seen_message_ids")?;
            let rows = seen_stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            })?;
            for row in rows {
                seen_rows.push(row?);
            }
        }

        let mut report = ReplayReconcileReport::default();
        let tx = self.conn.unchecked_transaction()?;

        for (spool_id, real_msg_id, real_author_id) in swapped_spool_fixes {
            tx.execute(
                "UPDATE verified_message_spool SET message_id = ?1, author_id = ?2 WHERE spool_id = ?3",
                params![real_msg_id, real_author_id, spool_id],
            )?;
            report.fixed_swapped_spool_count += 1;
        }

        for (dedup_key, room_id, first_seen_ms) in seen_rows {
            if first_seen_ms <= 0 {
                tx.execute(
                    r#"
                    INSERT OR IGNORE INTO quarantined_replay_markers
                        (dedup_key, room_id, sender_id, message_id, first_seen_ms, status, reason, quarantined_at_ms)
                    VALUES (?1, ?2, NULL, NULL, ?3, 'quarantined_inconsistent', 'invalid_timestamp', ?4)
                    "#,
                    params![dedup_key, room_id, first_seen_ms, now_ms],
                )?;
                report.quarantined_count += 1;
                continue;
            }

            let parsed = match parse_seen_dedup_key(&dedup_key, &room_id) {
                Ok(pair) => pair,
                Err(reason) => {
                    tx.execute(
                        r#"
                        INSERT OR IGNORE INTO quarantined_replay_markers
                            (dedup_key, room_id, sender_id, message_id, first_seen_ms, status, reason, quarantined_at_ms)
                        VALUES (?1, ?2, NULL, NULL, ?3, 'quarantined_inconsistent', ?4, ?5)
                        "#,
                        params![dedup_key, room_id, first_seen_ms, reason, now_ms],
                    )?;
                    report.quarantined_count += 1;
                    continue;
                }
            };

            let (sender_id, message_id) = parsed;
            let key_pair = (room_id.clone(), message_id.clone());

            if spool_set.contains(&key_pair) {
                report.kept_spooled_count += 1;
                continue;
            }
            if delivered_set.contains(&key_pair) {
                report.kept_delivered_count += 1;
                continue;
            }

            if !has_workspace_state || known_rooms.contains(&room_id) {
                tx.execute(
                    r#"
                    INSERT OR IGNORE INTO quarantined_replay_markers
                        (dedup_key, room_id, sender_id, message_id, first_seen_ms, status, reason, quarantined_at_ms)
                    VALUES (?1, ?2, ?3, ?4, ?5, 'repaired_lost_spool', 'orphaned_seen_marker_without_spool_or_delivery', ?6)
                    "#,
                    params![dedup_key, room_id, sender_id, message_id, first_seen_ms, now_ms],
                )?;
                tx.execute(
                    "DELETE FROM seen_message_ids WHERE dedup_key = ?1",
                    params![dedup_key],
                )?;
                report.repaired_lost_spool_count += 1;
            } else {
                tx.execute(
                    r#"
                    INSERT OR IGNORE INTO quarantined_replay_markers
                        (dedup_key, room_id, sender_id, message_id, first_seen_ms, status, reason, quarantined_at_ms)
                    VALUES (?1, ?2, ?3, ?4, ?5, 'quarantined_inconsistent', 'unknown_room_orphan_marker', ?6)
                    "#,
                    params![dedup_key, room_id, sender_id, message_id, first_seen_ms, now_ms],
                )?;
                report.quarantined_count += 1;
            }
        }

        tx.execute(
            "INSERT OR REPLACE INTO store_meta (key, value) VALUES (?1, 'done')",
            params![REPLAY_SPOOL_RECONCILE_V1_KEY],
        )?;
        tx.commit()?;
        Ok(report)
    }

    pub fn quarantined_replay_marker_count(&self, status_filter: Option<&str>) -> Result<usize, StoreError> {
        let count: i64 = if let Some(status) = status_filter {
            self.conn.query_row(
                "SELECT COUNT(*) FROM quarantined_replay_markers WHERE status = ?1",
                params![status],
                |row| row.get(0),
            )?
        } else {
            self.conn.query_row(
                "SELECT COUNT(*) FROM quarantined_replay_markers",
                [],
                |row| row.get(0),
            )?
        };
        Ok(count.max(0) as usize)
    }

    /// Checks whether `(room_id, author_id, message_id)` is unseen, an exact committed
    /// or spooled retransmission, a legacy seen record, or a conflicting equivocation.
    pub fn check_seen_or_committed_state(
        &self,
        room_id: &str,
        author_id: &str,
        message_id: &str,
        commitment_hex: &str,
    ) -> Result<DuplicateCheckState, StoreError> {
        let committed: Option<String> = self
            .conn
            .query_row(
                "SELECT commitment_hex FROM committed_messages WHERE room_id = ?1 AND author_id = ?2 AND message_id = ?3",
                params![room_id, author_id, message_id],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(stored) = committed {
            if !commitment_hex.is_empty() && !stored.is_empty() && stored != commitment_hex {
                return Ok(DuplicateCheckState::Conflicting);
            }
            return Ok(DuplicateCheckState::ExactCommitted);
        }

        let spooled: Option<(String, Vec<u8>)> = self
            .conn
            .query_row(
                "SELECT commitment_hex, protected_payload FROM verified_message_spool WHERE room_id = ?1 AND author_id = ?2 AND message_id = ?3",
                params![room_id, author_id, message_id],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?)),
            )
            .optional()?;
        if let Some((stored_commitment, payload)) = spooled {
            if !commitment_hex.is_empty() {
                let effective_commitment = if !stored_commitment.is_empty() {
                    Some(stored_commitment)
                } else if let Ok(raw) = self.vault.unprotect(&payload) {
                    if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&raw) {
                        val.get("commitmentHex")
                            .and_then(|v| v.as_str())
                            .map(str::to_string)
                            .or_else(|| {
                                let rid = val.get("roomId").and_then(|v| v.as_str())?;
                                let mid = val.get("messageId").and_then(|v| v.as_str())?;
                                let epoch = val.get("epoch").and_then(|v| v.as_u64())? as u32;
                                let seq = val.get("sequence").and_then(|v| v.as_u64())?;
                                let ct = val.get("ciphertextHex").and_then(|v| v.as_str())?;
                                let sig = val.get("signatureHex").and_then(|v| v.as_str())?;
                                Some(compute_message_commitment_hex(rid, mid, epoch, seq, ct, sig))
                            })
                    } else {
                        None
                    }
                } else {
                    None
                };
                if let Some(existing) = effective_commitment {
                    if existing != commitment_hex {
                        return Ok(DuplicateCheckState::Conflicting);
                    }
                }
            }
            return Ok(DuplicateCheckState::ExactSpooled);
        }

        if self.has_seen_message(room_id, author_id, message_id)? {
            return Ok(DuplicateCheckState::LegacySeen);
        }

        Ok(DuplicateCheckState::NotSeen)
    }

    /// Checks whether `(sender_id, message_id)` has already been verified/seen for `room_id`.
    pub fn has_seen_message(
        &self,
        room_id: &str,
        sender_id: &str,
        message_id: &str,
    ) -> Result<bool, StoreError> {
        let dedup_key = format!("{room_id}:{sender_id}:{message_id}");
        let found: Option<i64> = self
            .conn
            .query_row(
                "SELECT 1 FROM seen_message_ids WHERE dedup_key = ?1",
                params![dedup_key],
                |row| row.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    /// Persistently records `(sender_id, message_id)` for duplicate/replay detection across restarts.
    /// Returns `Ok(true)` if newly inserted, `Ok(false)` if it had already been recorded.
    pub fn record_seen_message(
        &self,
        room_id: &str,
        sender_id: &str,
        message_id: &str,
        now_ms: i64,
    ) -> Result<bool, StoreError> {
        if room_id.is_empty()
            || room_id.len() > MAX_INDEX_ID_BYTES
            || sender_id.is_empty()
            || sender_id.len() > MAX_INDEX_AUTHOR_BYTES
            || message_id.is_empty()
            || message_id.len() > MAX_INDEX_ID_BYTES
        {
            return Err(StoreError::InvalidInput("seen_message_id field out of bounds"));
        }
        let dedup_key = format!("{room_id}:{sender_id}:{message_id}");
        let inserted = self.conn.execute(
            "INSERT OR IGNORE INTO seen_message_ids (dedup_key, room_id, first_seen_ms) VALUES (?1, ?2, ?3)",
            params![dedup_key, room_id, now_ms],
        )?;
        Ok(inserted > 0)
    }

    /// Persists an encrypted verified-but-unacknowledged incoming message to the local spool.
    /// Returns `Ok(true)` if newly spooled, `Ok(false)` if already present.
    pub fn spool_verified_message(
        &self,
        spool_id: &str,
        room_id: &str,
        message_id: &str,
        author_id: &str,
        verified_json: &str,
        now_ms: i64,
    ) -> Result<bool, StoreError> {
        if spool_id.is_empty()
            || spool_id.len() > MAX_INDEX_ID_BYTES
            || room_id.is_empty()
            || room_id.len() > MAX_INDEX_ID_BYTES
            || message_id.is_empty()
            || message_id.len() > MAX_INDEX_ID_BYTES
            || author_id.is_empty()
            || author_id.len() > MAX_INDEX_AUTHOR_BYTES
            || verified_json.is_empty()
            || verified_json.len() > 256 * 1024
        {
            return Err(StoreError::InvalidInput("spool entry field out of bounds"));
        }
        let protected = self.vault.protect(verified_json.as_bytes())?;
        let inserted = self.conn.execute(
            r#"
            INSERT OR IGNORE INTO verified_message_spool
                (spool_id, room_id, message_id, author_id, protected_payload, received_at_ms)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6)
            "#,
            params![spool_id, room_id, message_id, author_id, protected, now_ms],
        )?;
        Ok(inserted > 0)
    }

    /// Atomically records `(sender_id, message_id)` in `seen_message_ids` AND persists
    /// the encrypted verified spool payload in `verified_message_spool` inside one SQLite transaction.
    /// If vault sealing or either insert fails, SQLite rolls back so replay state is never poisoned.
    pub fn record_seen_and_spool_verified_message(
        &self,
        spool_id: &str,
        room_id: &str,
        message_id: &str,
        author_id: &str,
        verified_json: &str,
        now_ms: i64,
    ) -> Result<bool, StoreError> {
        let inferred_commitment = serde_json::from_str::<serde_json::Value>(verified_json)
            .ok()
            .and_then(|v| {
                v.get("commitmentHex")
                    .and_then(|c| c.as_str())
                    .map(str::to_string)
            })
            .unwrap_or_default();
        self.record_seen_and_spool_verified_message_with_commitment(
            spool_id,
            room_id,
            message_id,
            author_id,
            &inferred_commitment,
            verified_json,
            now_ms,
        )
    }

    /// Commitment-aware atomic replay marker + encrypted spool writer.
    pub fn record_seen_and_spool_verified_message_with_commitment(
        &self,
        spool_id: &str,
        room_id: &str,
        message_id: &str,
        author_id: &str,
        commitment_hex: &str,
        verified_json: &str,
        now_ms: i64,
    ) -> Result<bool, StoreError> {
        if spool_id.is_empty()
            || spool_id.len() > MAX_INDEX_ID_BYTES
            || room_id.is_empty()
            || room_id.len() > MAX_INDEX_ID_BYTES
            || message_id.is_empty()
            || message_id.len() > MAX_INDEX_ID_BYTES
            || author_id.is_empty()
            || author_id.len() > MAX_INDEX_AUTHOR_BYTES
            || commitment_hex.len() > MAX_INDEX_ID_BYTES
            || verified_json.is_empty()
            || verified_json.len() > 256 * 1024
        {
            return Err(StoreError::InvalidInput("atomic seen+spool field out of bounds"));
        }
        let protected = self.vault.protect(verified_json.as_bytes())?;
        let dedup_key = format!("{room_id}:{author_id}:{message_id}");

        let tx = self.conn.unchecked_transaction()?;
        let seen_inserted = tx.execute(
            "INSERT OR IGNORE INTO seen_message_ids (dedup_key, room_id, first_seen_ms) VALUES (?1, ?2, ?3)",
            params![dedup_key, room_id, now_ms],
        )?;
        let spool_inserted = tx.execute(
            r#"
            INSERT OR IGNORE INTO verified_message_spool
                (spool_id, room_id, message_id, author_id, protected_payload, received_at_ms, commitment_hex)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
            "#,
            params![
                spool_id,
                room_id,
                message_id,
                author_id,
                protected,
                now_ms,
                commitment_hex
            ],
        )?;
        tx.commit()?;
        Ok(seen_inserted > 0 || spool_inserted > 0)
    }

    /// Atomically commits protected workspace state (guarded by optional optimistic `expected_revision`)
    /// after strictly verifying every candidate against:
    /// 1. the active workspace identity and `workspace_json.identity.authorId == account_id`,
    /// 2. an existing, decryptable `verified_message_spool` row with matching metadata,
    /// 3. the actual message object stored inside `workspace_json`, and
    /// 4. an independently recomputed canonical SHA-256 commitment over the authenticated fields.
    ///
    /// Any validation or persistence error rolls back the entire SQLite transaction so no partial
    /// workspace, committed record, ACK intent, or spool deletion can ever persist.
    pub fn commit_workspace_and_ack_intents(
        &self,
        workspace_json: &str,
        expected_revision: Option<i64>,
        account_id: &str,
        account_generation: i64,
        candidates: &[CommitMessageCandidate],
        now_ms: i64,
    ) -> Result<CommitWorkspaceResult, StoreError> {
        if workspace_json.is_empty() || workspace_json.len() > MAX_WORKSPACE_JSON_BYTES {
            return Err(StoreError::InvalidInput(
                "workspace JSON length out of bounds",
            ));
        }
        if account_id.is_empty() || account_id.len() > MAX_INDEX_AUTHOR_BYTES {
            return Err(StoreError::InvalidInput("account id out of bounds"));
        }
        if account_generation < 0 {
            return Err(StoreError::ValidationFailed("account generation cannot be negative"));
        }
        if candidates.len() > MAX_COMMIT_CANDIDATES_PER_BATCH {
            return Err(StoreError::InvalidInput("too many commit candidates in single batch"));
        }

        let ws_val: serde_json::Value = serde_json::from_str(workspace_json)
            .map_err(|_| StoreError::ValidationFailed("workspace JSON is malformed"))?;
        let ws_obj = ws_val
            .as_object()
            .ok_or(StoreError::ValidationFailed("workspace JSON root must be an object"))?;
        let ws_author_id = ws_obj
            .get("identity")
            .and_then(|v| v.get("authorId"))
            .and_then(|v| v.as_str())
            .ok_or(StoreError::ValidationFailed("workspace JSON missing identity.authorId"))?;
        if ws_author_id != account_id {
            return Err(StoreError::AccountMismatch);
        }

        let mut seen_spool_ids: HashSet<&str> = HashSet::new();
        let mut seen_msg_keys: HashSet<(&str, &str, &str)> = HashSet::new();
        for cand in candidates {
            if cand.spool_id.is_empty()
                || cand.spool_id.len() > MAX_INDEX_ID_BYTES
                || cand.room_id.is_empty()
                || cand.room_id.len() > MAX_INDEX_ID_BYTES
                || cand.message_id.is_empty()
                || cand.message_id.len() > MAX_INDEX_ID_BYTES
                || cand.author_id.is_empty()
                || cand.author_id.len() > MAX_INDEX_AUTHOR_BYTES
                || cand.epoch == 0
                || u32::try_from(cand.epoch).is_err()
                || cand.sequence == 0
                || cand.message_id != format!("{}:{}", cand.author_id, cand.sequence)
                || !is_lower_sha256_hex(&cand.commitment_hex)
            {
                return Err(StoreError::ValidationFailed(
                    "invalid commit candidate metadata or commitment hash",
                ));
            }
            if !seen_spool_ids.insert(cand.spool_id.as_str())
                || !seen_msg_keys.insert((
                    cand.room_id.as_str(),
                    cand.author_id.as_str(),
                    cand.message_id.as_str(),
                ))
            {
                return Err(StoreError::ValidationFailed("duplicate commit candidate in batch"));
            }
        }

        let protected = self.vault.protect(workspace_json.as_bytes())?;
        let tx = self.conn.unchecked_transaction()?;
        let current_rev = Self::read_workspace_revision_in_tx(&tx)?;
        if let Some(expected) = expected_revision {
            if expected != current_rev {
                return Err(StoreError::RevisionConflict {
                    expected,
                    actual: current_rev,
                });
            }
        }

        let existing_ws_blob: Option<Vec<u8>> = tx
            .query_row(
                "SELECT protected_blob FROM workspace_state WHERE id = 1",
                [],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(blob) = existing_ws_blob {
            let existing_raw = self.vault.unprotect(&blob)?;
            if let Ok(existing_val) = serde_json::from_slice::<serde_json::Value>(&existing_raw) {
                if let Some(existing_acct) = existing_val
                    .get("identity")
                    .and_then(|v| v.get("authorId"))
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                {
                    if existing_acct != account_id {
                        return Err(StoreError::AccountMismatch);
                    }
                }
            }
        }

        struct ValidatedCommit<'a> {
            cand: &'a CommitMessageCandidate,
            recomputed_commitment: String,
            already_committed: bool,
        }

        let rooms_obj = if candidates.is_empty() {
            None
        } else {
            Some(
                ws_obj
                    .get("rooms")
                    .and_then(|v| v.as_object())
                    .ok_or(StoreError::ValidationFailed("workspace JSON missing rooms object"))?,
            )
        };

        let mut validated: Vec<ValidatedCommit<'_>> = Vec::with_capacity(candidates.len());
        for cand in candidates {
            let spool_row: Option<(String, String, String, String, Vec<u8>)> = tx
                .query_row(
                    "SELECT room_id, message_id, author_id, commitment_hex, protected_payload FROM verified_message_spool WHERE spool_id = ?1",
                    params![cand.spool_id],
                    |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, String>(2)?,
                            row.get::<_, String>(3)?,
                            row.get::<_, Vec<u8>>(4)?,
                        ))
                    },
                )
                .optional()?;
            let Some((sp_room, sp_msg, sp_author, sp_commit_col, sp_blob)) = spool_row else {
                return Err(StoreError::MissingSpoolRecord);
            };
            if sp_room != cand.room_id || sp_msg != cand.message_id || sp_author != cand.author_id {
                return Err(StoreError::ValidationFailed("spool row metadata mismatch"));
            }

            let sp_raw = self.vault.unprotect(&sp_blob)?;
            let sp_val: serde_json::Value = serde_json::from_slice(&sp_raw)
                .map_err(|_| StoreError::ValidationFailed("spool payload JSON invalid"))?;
            let sp_obj = sp_val
                .as_object()
                .ok_or(StoreError::ValidationFailed("spool payload must be an object"))?;
            if let Some(payload_spool_id) = sp_obj.get("spoolId").and_then(|v| v.as_str()) {
                if payload_spool_id != cand.spool_id {
                    return Err(StoreError::ValidationFailed("spool payload spoolId mismatch"));
                }
            }
            let sp_p_room = sp_obj
                .get("roomId")
                .and_then(|v| v.as_str())
                .ok_or(StoreError::ValidationFailed("spool payload missing roomId"))?;
            let sp_p_msg = sp_obj
                .get("messageId")
                .and_then(|v| v.as_str())
                .ok_or(StoreError::ValidationFailed("spool payload missing messageId"))?;
            let sp_p_author = sp_obj
                .get("authorId")
                .and_then(|v| v.as_str())
                .ok_or(StoreError::ValidationFailed("spool payload missing authorId"))?;
            let sp_p_epoch = sp_obj
                .get("epoch")
                .and_then(|v| v.as_u64())
                .ok_or(StoreError::ValidationFailed("spool payload missing epoch"))?;
            let sp_p_seq = sp_obj
                .get("sequence")
                .and_then(|v| v.as_u64())
                .ok_or(StoreError::ValidationFailed("spool payload missing sequence"))?;
            let sp_p_ct = sp_obj
                .get("ciphertextHex")
                .and_then(|v| v.as_str())
                .ok_or(StoreError::ValidationFailed("spool payload missing ciphertextHex"))?;
            let sp_p_sig = sp_obj
                .get("signatureHex")
                .and_then(|v| v.as_str())
                .ok_or(StoreError::ValidationFailed("spool payload missing signatureHex"))?;

            if sp_p_room != cand.room_id
                || sp_p_msg != cand.message_id
                || sp_p_author != cand.author_id
                || sp_p_epoch != cand.epoch
                || sp_p_seq != cand.sequence
                || !is_non_empty_hex(sp_p_ct)
                || !is_non_empty_hex(sp_p_sig)
            {
                return Err(StoreError::ValidationFailed("spool payload fields mismatch candidate"));
            }

            let recomputed = compute_message_commitment_hex(
                sp_p_room,
                sp_p_msg,
                sp_p_epoch as u32,
                sp_p_seq,
                sp_p_ct,
                sp_p_sig,
            );
            if cand.commitment_hex != recomputed {
                return Err(StoreError::ValidationFailed("candidate commitment mismatch"));
            }
            if !sp_commit_col.is_empty() && sp_commit_col != recomputed {
                return Err(StoreError::ValidationFailed("spool column commitment mismatch"));
            }
            if let Some(payload_commit) = sp_obj
                .get("commitmentHex")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
            {
                if payload_commit != recomputed {
                    return Err(StoreError::ValidationFailed("spool payload commitment mismatch"));
                }
            }

            let ws_msg = rooms_obj
                .and_then(|r| r.get(&cand.room_id))
                .and_then(|r| r.get("messages"))
                .and_then(|m| m.get(&cand.message_id))
                .and_then(|m| m.as_object())
                .ok_or(StoreError::ValidationFailed("candidate message missing from workspace JSON"))?;
            let ws_id = ws_msg.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let ws_room = ws_msg.get("roomId").and_then(|v| v.as_str()).unwrap_or("");
            let ws_author = ws_msg.get("authorId").and_then(|v| v.as_str()).unwrap_or("");
            let ws_epoch = ws_msg.get("epoch").and_then(|v| v.as_u64()).unwrap_or(0);
            let ws_seq = ws_msg.get("sequence").and_then(|v| v.as_u64()).unwrap_or(0);
            let ws_ct = ws_msg.get("ciphertextHex").and_then(|v| v.as_str()).unwrap_or("");
            let ws_sig = ws_msg.get("signatureHex").and_then(|v| v.as_str()).unwrap_or("");

            if ws_id != cand.message_id
                || ws_room != cand.room_id
                || ws_author != cand.author_id
                || ws_epoch != cand.epoch
                || ws_seq != cand.sequence
                || ws_ct != sp_p_ct
                || ws_sig != sp_p_sig
            {
                return Err(StoreError::ValidationFailed("workspace message does not match spool record"));
            }

            let ws_recomputed = compute_message_commitment_hex(
                ws_room,
                ws_id,
                ws_epoch as u32,
                ws_seq,
                ws_ct,
                ws_sig,
            );
            if ws_recomputed != recomputed {
                return Err(StoreError::ValidationFailed("workspace message commitment mismatch"));
            }

            let existing_committed: Option<(String, String)> = tx
                .query_row(
                    "SELECT commitment_hex, account_id FROM committed_messages WHERE room_id = ?1 AND author_id = ?2 AND message_id = ?3",
                    params![cand.room_id, cand.author_id, cand.message_id],
                    |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
                )
                .optional()?;
            let already_committed = if let Some((existing_commit, existing_acct)) = existing_committed {
                if existing_commit != recomputed
                    || (!existing_acct.is_empty() && existing_acct != account_id)
                {
                    return Err(StoreError::ValidationFailed(
                        "conflicting or cross-account committed message",
                    ));
                }
                true
            } else {
                false
            };

            validated.push(ValidatedCommit {
                cand,
                recomputed_commitment: recomputed,
                already_committed,
            });
        }

        // All validations succeeded — execute atomic writes inside this single transaction.
        tx.execute(
            r#"
            INSERT INTO workspace_state (id, protected_blob, updated_at_ms)
            VALUES (1, ?1, ?2)
            ON CONFLICT(id) DO UPDATE SET
                protected_blob = excluded.protected_blob,
                updated_at_ms = excluded.updated_at_ms
            "#,
            params![protected, now_ms],
        )?;

        let mut acked_spool_ids = Vec::with_capacity(validated.len());
        let mut queued_ack_intent_keys = Vec::new();
        for item in validated {
            let cand = item.cand;
            if !item.already_committed {
                tx.execute(
                    r#"
                    INSERT INTO committed_messages
                        (room_id, message_id, author_id, sequence, commitment_hex, account_id, committed_at_ms)
                    VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                    "#,
                    params![
                        cand.room_id,
                        cand.message_id,
                        cand.author_id,
                        cand.sequence as i64,
                        item.recomputed_commitment,
                        account_id,
                        now_ms
                    ],
                )?;
            }

            if cand.author_id != account_id {
                let intent_key = format!(
                    "{}:{}:{}:{}",
                    account_id, cand.room_id, cand.author_id, cand.message_id
                );
                let inserted = tx.execute(
                    r#"
                    INSERT OR IGNORE INTO pending_ack_intents
                        (intent_key, room_id, author_id, message_id, commitment_hex, account_id, account_generation, attempts, next_retry_at_ms, created_at_ms, expires_at_ms, last_error)
                    VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8, ?9, ?10, NULL)
                    "#,
                    params![
                        intent_key,
                        cand.room_id,
                        cand.author_id,
                        cand.message_id,
                        item.recomputed_commitment,
                        account_id,
                        account_generation,
                        now_ms,
                        now_ms,
                        now_ms.saturating_add(DEFAULT_ACK_INTENT_TTL_MS),
                    ],
                )?;
                if inserted > 0 {
                    queued_ack_intent_keys.push(intent_key);
                }
            }

            let deleted = tx.execute(
                "DELETE FROM verified_message_spool WHERE spool_id = ?1",
                params![cand.spool_id],
            )?;
            if deleted != 1 {
                return Err(StoreError::MissingSpoolRecord);
            }
            acked_spool_ids.push(cand.spool_id.clone());
        }

        let new_revision = current_rev + 1;
        tx.execute(
            "INSERT OR REPLACE INTO store_meta (key, value) VALUES ('workspace_revision', ?1)",
            params![new_revision.to_string()],
        )?;

        tx.commit()?;
        Ok(CommitWorkspaceResult {
            new_revision,
            acked_spool_ids,
            mismatched_spool_ids: Vec::new(),
            queued_ack_intent_keys,
        })
    }

    /// Read-only verification whether an exact message commitment is already committed for `account_id`.
    /// Used safely to reconcile lost IPC responses without fabricating commits or ACK intents.
    pub fn is_message_committed_for_account(
        &self,
        room_id: &str,
        author_id: &str,
        message_id: &str,
        commitment_hex: &str,
        account_id: &str,
    ) -> Result<bool, StoreError> {
        if room_id.is_empty()
            || author_id.is_empty()
            || message_id.is_empty()
            || account_id.is_empty()
            || !is_lower_sha256_hex(commitment_hex)
        {
            return Ok(false);
        }
        self.verify_active_workspace_account(account_id)?;
        let stored: Option<String> = self
            .conn
            .query_row(
                "SELECT commitment_hex FROM committed_messages WHERE room_id = ?1 AND author_id = ?2 AND message_id = ?3 AND account_id = ?4",
                params![room_id, author_id, message_id, account_id],
                |row| row.get(0),
            )
            .optional()?;
        Ok(stored.as_deref() == Some(commitment_hex))
    }

    /// Loads durable ACK intents owned by `account_id` whose retry timestamp is due.
    pub fn load_due_ack_intents(
        &self,
        account_id: &str,
        now_ms: i64,
        limit: usize,
    ) -> Result<Vec<PendingAckIntent>, StoreError> {
        if account_id.is_empty() || account_id.len() > MAX_INDEX_AUTHOR_BYTES {
            return Err(StoreError::InvalidInput("account id out of bounds"));
        }
        self.verify_active_workspace_account(account_id)?;
        let capped = limit.clamp(1, 256) as i64;
        let mut stmt = self.conn.prepare(
            r#"
            SELECT intent_key, room_id, author_id, message_id, commitment_hex,
                   account_id, account_generation, attempts, next_retry_at_ms,
                   created_at_ms, expires_at_ms, last_error
            FROM pending_ack_intents
            WHERE account_id = ?1 AND next_retry_at_ms <= ?2
            ORDER BY next_retry_at_ms ASC, created_at_ms ASC
            LIMIT ?3
            "#,
        )?;
        let rows = stmt.query_map(params![account_id, now_ms, capped], |row| {
            Ok(PendingAckIntent {
                intent_key: row.get(0)?,
                room_id: row.get(1)?,
                author_id: row.get(2)?,
                message_id: row.get(3)?,
                commitment_hex: row.get(4)?,
                account_id: row.get(5)?,
                account_generation: row.get(6)?,
                attempts: row.get(7)?,
                next_retry_at_ms: row.get(8)?,
                created_at_ms: row.get(9)?,
                expires_at_ms: row.get(10)?,
                last_error: row.get(11)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Updates or retires a durable ACK intent scoped strictly to `account_id`.
    pub fn mark_ack_intent_attempt(
        &self,
        intent_key: &str,
        account_id: &str,
        delivered: bool,
        expired: bool,
        next_retry_at_ms: i64,
        last_error: Option<&str>,
    ) -> Result<bool, StoreError> {
        if intent_key.is_empty()
            || intent_key.len() > 512
            || account_id.is_empty()
            || account_id.len() > MAX_INDEX_AUTHOR_BYTES
        {
            return Err(StoreError::InvalidInput("ack intent id out of bounds"));
        }
        self.verify_active_workspace_account(account_id)?;
        if delivered || expired {
            let deleted = self.conn.execute(
                "DELETE FROM pending_ack_intents WHERE intent_key = ?1 AND account_id = ?2",
                params![intent_key, account_id],
            )?;
            return Ok(deleted > 0);
        }
        let clipped_err = last_error.map(|e| e.chars().take(512).collect::<String>());
        let updated = self.conn.execute(
            r#"
            UPDATE pending_ack_intents
            SET attempts = attempts + 1,
                next_retry_at_ms = ?3,
                last_error = ?4
            WHERE intent_key = ?1 AND account_id = ?2
            "#,
            params![intent_key, account_id, next_retry_at_ms, clipped_err],
        )?;
        Ok(updated > 0)
    }

    /// Enqueues (or immediately wakes up) a re-ACK intent strictly if an exact committed message
    /// exists in `committed_messages` for `account_id` with matching `commitment_hex` and remote author.
    pub fn enqueue_reack_intent_if_committed(
        &self,
        room_id: &str,
        author_id: &str,
        message_id: &str,
        commitment_hex: &str,
        account_id: &str,
        account_generation: i64,
        now_ms: i64,
    ) -> Result<bool, StoreError> {
        if room_id.is_empty()
            || author_id.is_empty()
            || message_id.is_empty()
            || account_id.is_empty()
            || account_generation < 0
            || !is_lower_sha256_hex(commitment_hex)
            || author_id == account_id
        {
            return Ok(false);
        }
        self.verify_active_workspace_account(account_id)?;
        let stored_commitment: Option<String> = self
            .conn
            .query_row(
                "SELECT commitment_hex FROM committed_messages WHERE room_id = ?1 AND author_id = ?2 AND message_id = ?3 AND account_id = ?4",
                params![room_id, author_id, message_id, account_id],
                |row| row.get(0),
            )
            .optional()?;
        if stored_commitment.as_deref() != Some(commitment_hex) {
            return Ok(false);
        }

        let intent_key = format!("{account_id}:{room_id}:{author_id}:{message_id}");
        let affected = self.conn.execute(
            r#"
            INSERT INTO pending_ack_intents
                (intent_key, room_id, author_id, message_id, commitment_hex, account_id, account_generation, attempts, next_retry_at_ms, created_at_ms, expires_at_ms, last_error)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8, ?9, ?10, NULL)
            ON CONFLICT(intent_key) DO UPDATE SET
                next_retry_at_ms = CASE
                    WHEN excluded.next_retry_at_ms < pending_ack_intents.next_retry_at_ms
                    THEN excluded.next_retry_at_ms
                    ELSE pending_ack_intents.next_retry_at_ms
                END,
                account_generation = excluded.account_generation
            "#,
            params![
                intent_key,
                room_id,
                author_id,
                message_id,
                commitment_hex,
                account_id,
                account_generation,
                now_ms,
                now_ms,
                now_ms.saturating_add(DEFAULT_ACK_INTENT_TTL_MS),
            ],
        )?;
        Ok(affected > 0)
    }

    /// Removes expired spooled entries older than `now_ms - max_age_ms` so stale missing-room records
    /// do not starve newer messages across restarts.
    pub fn prune_expired_spooled_messages(&self, max_age_ms: i64, now_ms: i64) -> Result<usize, StoreError> {
        if max_age_ms <= 0 {
            return Err(StoreError::InvalidInput("max_age_ms must be positive"));
        }
        let cutoff = now_ms.saturating_sub(max_age_ms);
        let deleted = self.conn.execute(
            "DELETE FROM verified_message_spool WHERE received_at_ms <= ?1",
            params![cutoff],
        )?;
        Ok(deleted)
    }

    /// Loads one deterministic cursor-paginated batch of encrypted spooled messages.
    /// Corrupted/undecryptable rows are surfaced explicitly in `unreadable_spool_ids` instead of
    /// silently disappearing or blocking cursor progression.
    pub fn load_spooled_messages_page(
        &self,
        after_ms: Option<i64>,
        after_spool_id: Option<&str>,
        limit: usize,
    ) -> Result<SpooledLoadPage, StoreError> {
        let capped = limit.clamp(1, 512) as i64;
        let query_limit = capped + 1;
        let mut raw_rows: Vec<(String, String, String, String, Vec<u8>, i64)> = Vec::new();
        if let (Some(ms), Some(sid)) = (after_ms, after_spool_id) {
            let mut stmt = self.conn.prepare(
                r#"
                SELECT spool_id, room_id, message_id, author_id, protected_payload, received_at_ms
                FROM verified_message_spool
                WHERE received_at_ms > ?1 OR (received_at_ms = ?1 AND spool_id > ?2)
                ORDER BY received_at_ms ASC, spool_id ASC
                LIMIT ?3
                "#,
            )?;
            let rows = stmt.query_map(params![ms, sid, query_limit], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, Vec<u8>>(4)?,
                    row.get::<_, i64>(5)?,
                ))
            })?;
            for row in rows {
                raw_rows.push(row?);
            }
        } else {
            let mut stmt = self.conn.prepare(
                r#"
                SELECT spool_id, room_id, message_id, author_id, protected_payload, received_at_ms
                FROM verified_message_spool
                ORDER BY received_at_ms ASC, spool_id ASC
                LIMIT ?1
                "#,
            )?;
            let rows = stmt.query_map(params![query_limit], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, Vec<u8>>(4)?,
                    row.get::<_, i64>(5)?,
                ))
            })?;
            for row in rows {
                raw_rows.push(row?);
            }
        }

        let has_more = raw_rows.len() > capped as usize;
        if has_more {
            raw_rows.truncate(capped as usize);
        }
        let next_cursor_ms = raw_rows.last().map(|r| r.5);
        let next_cursor_id = raw_rows.last().map(|r| r.0.clone());

        let mut records = Vec::new();
        let mut unreadable_spool_ids = Vec::new();
        for (spool_id, room_id, message_id, author_id, blob, received_at_ms) in raw_rows {
            let raw = match self.vault.unprotect(&blob) {
                Ok(b) => b,
                Err(err @ devchat_crypto::CryptoError::UnsupportedPlatform) => {
                    return Err(StoreError::Crypto(err));
                }
                Err(_) => {
                    unreadable_spool_ids.push(spool_id);
                    continue;
                }
            };
            let Ok(verified_json) = String::from_utf8(raw) else {
                unreadable_spool_ids.push(spool_id);
                continue;
            };
            records.push(SpooledVerifiedRecord {
                spool_id,
                room_id,
                message_id,
                author_id,
                verified_json,
                received_at_ms,
            });
        }
        Ok(SpooledLoadPage {
            records,
            unreadable_spool_ids,
            has_more,
            next_cursor_ms,
            next_cursor_id,
        })
    }

    /// Loads encrypted spooled messages that were verified before shutdown/crash and not yet ACKed.
    pub fn load_spooled_messages(&self, limit: usize) -> Result<Vec<SpooledVerifiedRecord>, StoreError> {
        Ok(self.load_spooled_messages_page(None, None, limit)?.records)
    }

    /// Removes a spooled entry strictly after the application confirms durable local persistence.
    pub fn ack_spooled_message(&self, spool_id: &str) -> Result<bool, StoreError> {
        if spool_id.is_empty() || spool_id.len() > MAX_INDEX_ID_BYTES {
            return Err(StoreError::InvalidInput("spool id out of bounds"));
        }
        let deleted = self.conn.execute(
            "DELETE FROM verified_message_spool WHERE spool_id = ?1",
            params![spool_id],
        )?;
        Ok(deleted > 0)
    }

    /// Persists an overflow or retry-pending required member-log sync notice (room_id, sender_id)
    /// idempotently without storing any secrets or message contents. Bounds table growth to 512 rows.
    pub fn record_pending_sync_notice(
        &self,
        room_id: &str,
        sender_id: &str,
        now_ms: i64,
    ) -> Result<bool, StoreError> {
        if room_id.is_empty()
            || room_id.len() > MAX_INDEX_ID_BYTES
            || sender_id.is_empty()
            || sender_id.len() > MAX_INDEX_AUTHOR_BYTES
        {
            return Err(StoreError::InvalidInput("sync notice id out of bounds"));
        }
        let notice_key = format!("{room_id}:{sender_id}");
        let exists: Option<i64> = self
            .conn
            .query_row(
                "SELECT 1 FROM pending_sync_notices WHERE notice_key = ?1",
                params![notice_key],
                |row| row.get(0),
            )
            .optional()?;
        if exists.is_some() {
            return Ok(false);
        }
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM pending_sync_notices",
            [],
            |row| row.get(0),
        )?;
        if count >= 512 {
            return Err(StoreError::InvalidInput("pending sync notice limit reached"));
        }
        let inserted = self.conn.execute(
            "INSERT OR IGNORE INTO pending_sync_notices (notice_key, room_id, sender_id, created_at_ms) VALUES (?1, ?2, ?3, ?4)",
            params![notice_key, room_id, sender_id, now_ms],
        )?;
        Ok(inserted > 0)
    }

    /// Loads queued required member-log sync notices in FIFO order without removing them until acknowledged.
    pub fn load_pending_sync_notices(&self, limit: usize) -> Result<Vec<(String, String)>, StoreError> {
        let capped = limit.clamp(1, 256) as i64;
        let mut stmt = self.conn.prepare(
            "SELECT room_id, sender_id FROM pending_sync_notices ORDER BY created_at_ms ASC, notice_key ASC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![capped], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Removes a required sync notice strictly after event emission/delivery succeeded.
    pub fn ack_pending_sync_notice(&self, room_id: &str, sender_id: &str) -> Result<bool, StoreError> {
        let notice_key = format!("{room_id}:{sender_id}");
        let deleted = self.conn.execute(
            "DELETE FROM pending_sync_notices WHERE notice_key = ?1",
            params![notice_key],
        )?;
        Ok(deleted > 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_db_path(label: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("devchat_test_{label}_{nanos}.db"))
    }

    struct TestAeadVault {
        key_base64: String,
    }

    impl TestAeadVault {
        fn random() -> Self {
            Self {
                key_base64: devchat_crypto::generate_room_key_base64(),
            }
        }
    }

    impl SecretVault for TestAeadVault {
        fn backend_name(&self) -> &'static str {
            "test-xchacha20-poly1305"
        }

        fn is_os_backed(&self) -> bool {
            false
        }

        fn protect(&self, plaintext: &[u8]) -> Result<Vec<u8>, devchat_crypto::CryptoError> {
            let ct = devchat_crypto::encrypt_room_payload(
                &self.key_base64,
                b"devchat-store-test-aead-v1",
                plaintext,
            )?;
            Ok(ct.into_bytes())
        }

        fn unprotect(&self, ciphertext: &[u8]) -> Result<Vec<u8>, devchat_crypto::CryptoError> {
            let hex_str = std::str::from_utf8(ciphertext)
                .map_err(|_| devchat_crypto::CryptoError::DecryptionFailed)?;
            devchat_crypto::decrypt_room_payload(
                &self.key_base64,
                b"devchat-store-test-aead-v1",
                hex_str,
            )
        }
    }

    fn test_vault() -> Arc<dyn SecretVault> {
        let default_vault = platform_default_vault();
        if default_vault.is_os_backed() {
            default_vault
        } else {
            Arc::new(TestAeadVault::random())
        }
    }

    #[test]
    fn saves_loads_and_searches_fts5() {
        let store = LocalStore::open_in_memory_with_vault(test_vault()).unwrap();
        store
            .save_workspace_json(r#"{"theme":"dark"}"#, 1_700_000_000_000)
            .unwrap();
        let loaded = store.load_workspace_json().unwrap().unwrap();
        assert_eq!(loaded, r#"{"theme":"dark"}"#);

        store
            .index_message(
                "a:1",
                "room-1",
                "Jaideep",
                "Compiled Rust SQLite FTS5 index cleanly",
            )
            .unwrap();
        let hits = store.search_room_fts("room-1", "SQLite", 10).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].message_id, "a:1");
        assert_eq!(hits[0].body, "Compiled Rust SQLite FTS5 index cleanly");

        store.delete_room_messages("room-1").unwrap();
        assert!(store
            .search_room_fts("room-1", "SQLite", 10)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn stores_no_plaintext_on_disk_and_migrates_legacy_tables() {
        let db_path = unique_temp_db_path("phase5_migrate");

        // Create a legacy plaintext SQLite database with old tables.
        {
            let legacy = Connection::open(&db_path).unwrap();
            legacy
                .execute_batch(
                    r#"
                    CREATE TABLE message_index (
                        message_id TEXT PRIMARY KEY,
                        room_id TEXT NOT NULL,
                        author_name TEXT NOT NULL,
                        body TEXT NOT NULL
                    );
                    CREATE VIRTUAL TABLE messages_fts USING fts5(
                        message_id UNINDEXED,
                        room_id UNINDEXED,
                        author_name,
                        body
                    );
                    INSERT INTO message_index (message_id, room_id, author_name, body)
                    VALUES ('a:1', 'room-legacy', 'Alice', 'LEGACY_PLAINTEXT_SECRET_TOKEN_98765');
                    INSERT INTO messages_fts (message_id, room_id, author_name, body)
                    VALUES ('a:1', 'room-legacy', 'Alice', 'LEGACY_PLAINTEXT_SECRET_TOKEN_98765');
                    "#,
                )
                .unwrap();
        }

        let vault = test_vault();

        // Opening with LocalStore migrates legacy rows, scrubs plaintext tables,
        // and hydrates in-memory FTS5 search.
        {
            let store = LocalStore::open_with_vault(&db_path, Arc::clone(&vault)).unwrap();
            store
                .index_message(
                    "b:2",
                    "room-legacy",
                    "Bob",
                    "NEW_PROTECTED_MESSAGE_TOKEN_12345",
                )
                .unwrap();

            let legacy_hits = store
                .search_room_fts("room-legacy", "LEGACY_PLAINTEXT_SECRET_TOKEN_98765", 10)
                .unwrap();
            assert_eq!(legacy_hits.len(), 1);
            assert_eq!(legacy_hits[0].author_name, "Alice");

            let new_hits = store
                .search_room_fts("room-legacy", "NEW_PROTECTED_MESSAGE_TOKEN_12345", 10)
                .unwrap();
            assert_eq!(new_hits.len(), 1);
            assert_eq!(new_hits[0].author_name, "Bob");
        }

        // Re-opening after restart preserves searchability from protected store.
        {
            let reopened = LocalStore::open_with_vault(&db_path, Arc::clone(&vault)).unwrap();
            assert_eq!(
                reopened
                    .search_room_fts("room-legacy", "NEW_PROTECTED_MESSAGE_TOKEN_12345", 10)
                    .unwrap()
                    .len(),
                1
            );
            assert!(!reopened.table_exists("message_index").unwrap());
            assert!(!reopened.table_exists("messages_fts").unwrap());
        }

        // On Windows (where DPAPI is active), verify raw DB bytes contain zero plaintext message bodies.
        if devchat_crypto::dpapi::is_dpapi_active() {
            let db_bytes = std::fs::read(&db_path).unwrap();
            let as_lossy = String::from_utf8_lossy(&db_bytes);
            assert!(!as_lossy.contains("LEGACY_PLAINTEXT_SECRET_TOKEN_98765"));
            assert!(!as_lossy.contains("NEW_PROTECTED_MESSAGE_TOKEN_12345"));
        }

        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_file(db_path.with_extension("db-wal"));
        let _ = std::fs::remove_file(db_path.with_extension("db-shm"));
    }

    #[test]
    fn corrupted_workspace_blob_fails_closed_with_error() {
        let store = LocalStore::open_in_memory_with_vault(test_vault()).unwrap();
        store
            .conn
            .execute(
                "INSERT INTO workspace_state (id, protected_blob, updated_at_ms) VALUES (1, ?1, 1)",
                params![b"corrupted-not-dpapi-bytes".to_vec()],
            )
            .unwrap();
        assert!(store.load_workspace_json().is_err());
    }

    #[test]
    fn enforces_store_input_and_limit_bounds() {
        let store = LocalStore::open_in_memory_with_vault(test_vault()).unwrap();
        assert!(matches!(
            store.save_workspace_json("", 1),
            Err(StoreError::InvalidInput(_))
        ));
        assert!(matches!(
            store.index_message("", "room-1", "Alice", "hi"),
            Err(StoreError::InvalidInput(_))
        ));
        assert!(matches!(
            store.index_message(
                "a:1",
                "room-1",
                "Alice",
                &"x".repeat(MAX_INDEX_BODY_BYTES + 1)
            ),
            Err(StoreError::InvalidInput(_))
        ));
        assert!(matches!(
            store.search_room_fts("room-1", &"a".repeat(MAX_FTS_QUERY_BYTES + 1), 10),
            Err(StoreError::InvalidInput(_))
        ));
        // usize::MAX must clamp cleanly to MAX_FTS_SEARCH_LIMIT without overflowing to SQLite LIMIT -1
        for i in 1..=(MAX_FTS_SEARCH_LIMIT + 5) {
            store
                .index_message(&format!("a:{i}"), "room-cap", "Alice", "searchterm")
                .unwrap();
        }
        let hits = store
            .search_room_fts("room-cap", "searchterm", usize::MAX)
            .unwrap();
        assert_eq!(hits.len(), MAX_FTS_SEARCH_LIMIT);
    }

    #[test]
    fn preserves_existing_workspace_when_oversized_save_is_rejected() {
        let store = LocalStore::open_in_memory_with_vault(test_vault()).unwrap();
        let original = r#"{"version":2,"rooms":{"r1":"preserved"}}"#;
        store.save_workspace_json(original, 1_000).unwrap();

        // Large legitimate workspace up to exact MAX_WORKSPACE_JSON_BYTES succeeds
        let prefix = r#"{"version":2,"pad":""#;
        let suffix = r#""}"#;
        let large_pad = "a".repeat(MAX_WORKSPACE_JSON_BYTES - prefix.len() - suffix.len());
        let exact_max = format!("{prefix}{large_pad}{suffix}");
        assert_eq!(exact_max.len(), MAX_WORKSPACE_JSON_BYTES);
        store.save_workspace_json(&exact_max, 2_000).unwrap();
        assert_eq!(
            store.load_workspace_json().unwrap().as_deref(),
            Some(exact_max.as_str())
        );

        // Restore small baseline then attempt > MAX_WORKSPACE_JSON_BYTES save
        store.save_workspace_json(original, 3_000).unwrap();
        let oversized = format!(r#"{{"pad":"{}"}}"#, "x".repeat(MAX_WORKSPACE_JSON_BYTES));
        assert!(oversized.len() > MAX_WORKSPACE_JSON_BYTES);
        assert!(matches!(
            store.save_workspace_json(&oversized, 4_000),
            Err(StoreError::InvalidInput(_))
        ));
        // Previously saved workspace remains intact and readable
        assert_eq!(
            store.load_workspace_json().unwrap().as_deref(),
            Some(original)
        );
    }

    #[test]
    fn fts5_handles_unicode_special_chars_isolation_and_deletion_safely() {
        let store = LocalStore::open_in_memory_with_vault(test_vault()).unwrap();

        // Room A has Unicode, hyphenated filenames, code syntax, and a max-length valid message body
        store
            .index_message(
                "a:1",
                "room-a",
                "JÃ¼rgen",
                "CafÃ© rÃ©sumÃ© naÃ¯ve â€” æ—¥æœ¬èªž ðŸš€ dev-chat.rs",
            )
            .unwrap();
        let long_body = format!("{} needle-token-end", "b".repeat(28 * 1024 - 32));
        store
            .index_message("a:2", "room-a", "JÃ¼rgen", &long_body)
            .unwrap();

        // Room B has a distinct message with the same keyword to verify room isolation
        store
            .index_message("b:1", "room-b", "Alice", "CafÃ© discussion in room-b")
            .unwrap();

        // Unicode, punctuation, and unmatched quotes must succeed without FTS5 syntax errors
        assert_eq!(
            store.search_room_fts("room-a", "CafÃ©", 10).unwrap().len(),
            1
        );
        assert_eq!(
            store.search_room_fts("room-a", "æ—¥æœ¬èªž", 10).unwrap().len(),
            1
        );
        assert_eq!(
            store
                .search_room_fts("room-a", "dev-chat.rs", 10)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            store
                .search_room_fts("room-a", "needle-token-end", 10)
                .unwrap()
                .len(),
            1
        );
        assert!(store
            .search_room_fts("room-a", "\"unclosed", 10)
            .unwrap()
            .is_empty());

        // Empty query returns empty safely
        assert!(store
            .search_room_fts("room-a", "   ", 10)
            .unwrap()
            .is_empty());

        // Maximum allowed query length passes cleanly; 1 byte over fails cleanly without hurting index
        let max_q = "a".repeat(MAX_FTS_QUERY_BYTES);
        assert!(store.search_room_fts("room-a", &max_q, 10).is_ok());
        assert!(matches!(
            store.search_room_fts("room-a", &"a".repeat(MAX_FTS_QUERY_BYTES + 1), 10),
            Err(StoreError::InvalidInput(_))
        ));

        // Room isolation
        let room_b_hits = store.search_room_fts("room-b", "CafÃ©", 10).unwrap();
        assert_eq!(room_b_hits.len(), 1);
        assert_eq!(room_b_hits[0].message_id, "b:1");

        // Deleting room-a removes room-a hits while preserving room-b
        store.delete_room_messages("room-a").unwrap();
        assert!(store
            .search_room_fts("room-a", "CafÃ©", 10)
            .unwrap()
            .is_empty());
        assert_eq!(
            store.search_room_fts("room-b", "CafÃ©", 10).unwrap().len(),
            1
        );
    }

    #[test]
    fn interrupted_write_rollback_preserves_previous_workspace_across_reopen() {
        let db_path = unique_temp_db_path("phase9_crash_rollback");
        let original = r#"{"version":2,"rooms":{"r1":{"currentEpoch":2,"localNextSeq":4}}}"#;
        let vault = test_vault();

        {
            let store = LocalStore::open_with_vault(&db_path, Arc::clone(&vault)).unwrap();
            store.save_workspace_json(original, 1_000).unwrap();

            // Simulate an interrupted write transaction that drops before commit.
            {
                let tx = store.conn.unchecked_transaction().unwrap();
                let partial_blob = store.vault.protect(br#"{"corrupt":true}"#).unwrap();
                tx.execute(
                    "UPDATE workspace_state SET protected_blob = ?1, updated_at_ms = 2000 WHERE id = 1",
                    params![partial_blob],
                )
                .unwrap();
                drop(tx);
            }
        }

        // Reopen from disk after simulated crash and verify original committed state survived.
        {
            let reopened = LocalStore::open_with_vault(&db_path, Arc::clone(&vault)).unwrap();
            assert_eq!(
                reopened.load_workspace_json().unwrap().as_deref(),
                Some(original)
            );
        }

        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_file(db_path.with_extension("db-wal"));
        let _ = std::fs::remove_file(db_path.with_extension("db-shm"));
    }

    #[test]
    fn indexes_and_searches_large_message_history_within_bounds() {
        let db_path = unique_temp_db_path("phase13_perf_fts");
        let store = LocalStore::open_with_vault(&db_path, test_vault()).unwrap();

        let index_start = std::time::Instant::now();
        for seq in 1..=1000u32 {
            let msg_id = format!("author-a:{seq}");
            let body = if seq == 950 {
                "Release audit sentinel message for latency benchmark".to_string()
            } else {
                format!("Routine encrypted LAN status update packet sequence #{seq}")
            };
            store
                .index_message(&msg_id, "room-perf", "Alice", &body)
                .unwrap();
        }
        store
            .index_message(
                "author-b:1",
                "room-isolated",
                "Bob",
                "Release audit sentinel should remain isolated",
            )
            .unwrap();
        let index_elapsed = index_start.elapsed();
        assert!(
            index_elapsed.as_secs() < 20,
            "1000-message DPAPI+WAL FTS5 index exceeded latency budget: {index_elapsed:?}"
        );

        let search_start = std::time::Instant::now();
        let hits = store
            .search_room_fts("room-perf", "sentinel benchmark", 25)
            .unwrap();
        let search_elapsed = search_start.elapsed();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].message_id, "author-a:950");
        assert!(
            search_elapsed.as_millis() < 250,
            "FTS5 room query exceeded sub-second latency budget: {search_elapsed:?}"
        );

        let isolated = store
            .search_room_fts("room-isolated", "benchmark", 25)
            .unwrap();
        assert!(isolated.is_empty());

        drop(store);
        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_file(db_path.with_extension("db-wal"));
        let _ = std::fs::remove_file(db_path.with_extension("db-shm"));
    }

    struct XorTestVault;
    impl SecretVault for XorTestVault {
        fn backend_name(&self) -> &'static str {
            "xor-test-vault"
        }
        fn is_os_backed(&self) -> bool {
            false
        }
        fn protect(&self, plaintext: &[u8]) -> Result<Vec<u8>, devchat_crypto::CryptoError> {
            Ok(plaintext.iter().map(|b| b ^ 0x5A).collect())
        }
        fn unprotect(&self, ciphertext: &[u8]) -> Result<Vec<u8>, devchat_crypto::CryptoError> {
            Ok(ciphertext.iter().map(|b| b ^ 0x5A).collect())
        }
    }

    #[test]
    fn supports_pluggable_cross_platform_vault() {
        let vault: Arc<dyn SecretVault> = Arc::new(XorTestVault);
        let store = LocalStore::open_in_memory_with_vault(vault).unwrap();
        store
            .save_workspace_json(r#"{"platform":"android-ready"}"#, 1234)
            .unwrap();
        assert_eq!(
            store.load_workspace_json().unwrap().as_deref(),
            Some(r#"{"platform":"android-ready"}"#)
        );
        store
            .index_message("m:1", "r1", "Aria", "Android Keystore vault compatible")
            .unwrap();
        let hits = store.search_room_fts("r1", "Keystore", 10).unwrap();
        assert_eq!(hits.len(), 1);
    }

    #[test]
    fn spool_and_seen_dedup_survive_restart_until_acknowledged() {
        let db_path = unique_temp_db_path("spool_restart");
        let vault: Arc<dyn SecretVault> = Arc::new(XorTestVault);

        {
            let store = LocalStore::open_with_vault(&db_path, Arc::clone(&vault)).unwrap();
            assert!(store.record_seen_message("r1", "a1", "a1:1", 1000).unwrap());
            assert!(!store.record_seen_message("r1", "a1", "a1:1", 1001).unwrap());
            assert!(
                store
                    .spool_verified_message("sp-1", "r1", "a1:1", "a1", r#"{"body":"hello"}"#, 1000)
                    .unwrap()
            );
            // Duplicate spool is harmless / idempotent.
            assert!(
                !store
                    .spool_verified_message("sp-1b", "r1", "a1:1", "a1", r#"{"body":"hello"}"#, 1001)
                    .unwrap()
            );
        }

        // Reopen DB (simulates app restart before persistence completed)
        {
            let store = LocalStore::open_with_vault(&db_path, Arc::clone(&vault)).unwrap();
            assert!(store.has_seen_message("r1", "a1", "a1:1").unwrap());
            let spooled = store.load_spooled_messages(10).unwrap();
            assert_eq!(spooled.len(), 1);
            assert_eq!(spooled[0].spool_id, "sp-1");
            assert_eq!(spooled[0].verified_json, r#"{"body":"hello"}"#);

            assert!(store.ack_spooled_message("sp-1").unwrap());
            assert!(store.load_spooled_messages(10).unwrap().is_empty());
        }

        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_file(db_path.with_extension("db-wal"));
        let _ = std::fs::remove_file(db_path.with_extension("db-shm"));
    }

    #[test]
    fn atomic_seen_and_spool_rolls_back_on_error() {
        let db_path = unique_temp_db_path("atomic_spool_err");
        let vault: Arc<dyn SecretVault> = Arc::new(XorTestVault);
        let store = LocalStore::open_with_vault(&db_path, Arc::clone(&vault)).unwrap();

        store
            .conn
            .execute_batch(
                r#"
                CREATE TRIGGER fail_spool_insert
                BEFORE INSERT ON verified_message_spool
                BEGIN
                    SELECT RAISE(ABORT, 'simulated disk error on spool');
                END;
                "#,
            )
            .unwrap();

        let err = store.record_seen_and_spool_verified_message(
            "sp-atom-1",
            "r1",
            "a1:1",
            "a1",
            r#"{"body":"hello"}"#,
            1000,
        );
        assert!(err.is_err(), "atomic transaction must fail when spool fails");
        assert!(
            !store.has_seen_message("r1", "a1", "a1:1").unwrap(),
            "seen_message_ids must roll back when spool write fails"
        );

        store.conn.execute_batch("DROP TRIGGER fail_spool_insert;").unwrap();
        assert!(store
            .record_seen_and_spool_verified_message(
                "sp-atom-1",
                "r1",
                "a1:1",
                "a1",
                r#"{"body":"hello"}"#,
                1001,
            )
            .unwrap());
        assert!(store.has_seen_message("r1", "a1", "a1:1").unwrap());
        assert_eq!(store.load_spooled_messages(10).unwrap().len(), 1);

        drop(store);
        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_file(db_path.with_extension("db-wal"));
        let _ = std::fs::remove_file(db_path.with_extension("db-shm"));
    }

    #[test]
    fn paged_spool_load_surfaces_corrupt_rows_and_prunes_expired() {
        let db_path = unique_temp_db_path("spool_paged");
        let vault: Arc<dyn SecretVault> = Arc::new(XorTestVault);
        let store = LocalStore::open_with_vault(&db_path, Arc::clone(&vault)).unwrap();

        store
            .record_seen_and_spool_verified_message("sp-old", "r1", "a1:1", "a1", r#"{"body":"old"}"#, 100)
            .unwrap();
        store
            .record_seen_and_spool_verified_message("sp-mid", "r1", "a1:2", "a1", r#"{"body":"mid"}"#, 5_000)
            .unwrap();
        store
            .record_seen_and_spool_verified_message("sp-new", "r2", "a2:1", "a2", r#"{"body":"new"}"#, 10_000)
            .unwrap();
        store
            .conn
            .execute(
                "INSERT INTO verified_message_spool (spool_id, room_id, message_id, author_id, protected_payload, received_at_ms) VALUES ('sp-bad', 'r1', 'a1:9', 'a1', X'FFFFFF', 6000)",
                [],
            )
            .unwrap();

        let pruned = store.prune_expired_spooled_messages(5_000, 10_000).unwrap();
        assert_eq!(pruned, 2);

        let page1 = store.load_spooled_messages_page(None, None, 1).unwrap();
        assert!(page1.has_more);
        assert_eq!(page1.unreadable_spool_ids, vec!["sp-bad".to_string()]);
        assert!(page1.records.is_empty());

        let page2 = store
            .load_spooled_messages_page(page1.next_cursor_ms, page1.next_cursor_id.as_deref(), 1)
            .unwrap();
        assert!(!page2.has_more);
        assert_eq!(page2.records.len(), 1);
        assert_eq!(page2.records[0].spool_id, "sp-new");

        drop(store);
        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_file(db_path.with_extension("db-wal"));
        let _ = std::fs::remove_file(db_path.with_extension("db-shm"));
    }

    #[test]
    fn legacy_replay_reconciliation_distinguishes_delivered_lost_and_corrupt_and_is_idempotent() {
        let db_path = unique_temp_db_path("reconcile_legacy_seen");
        let vault: Arc<dyn SecretVault> = Arc::new(XorTestVault);

        // Seed a legacy SQLite database without store_meta migration flag.
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                r#"
                CREATE TABLE workspace_state (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    protected_blob BLOB NOT NULL,
                    updated_at_ms INTEGER NOT NULL
                );
                CREATE TABLE protected_message_index (
                    message_id TEXT PRIMARY KEY,
                    room_id TEXT NOT NULL,
                    protected_payload BLOB NOT NULL
                );
                CREATE TABLE verified_message_spool (
                    spool_id TEXT PRIMARY KEY,
                    room_id TEXT NOT NULL,
                    message_id TEXT NOT NULL UNIQUE,
                    author_id TEXT NOT NULL,
                    protected_payload BLOB NOT NULL,
                    received_at_ms INTEGER NOT NULL
                );
                CREATE TABLE seen_message_ids (
                    dedup_key TEXT PRIMARY KEY,
                    room_id TEXT NOT NULL,
                    first_seen_ms INTEGER NOT NULL
                );
                "#,
            )
            .unwrap();

            let ws_json = serde_json::json!({
                "rooms": {
                    "r1": {
                        "messages": [
                            { "id": "a1:1", "body": "already persisted in workspace" }
                        ]
                    }
                }
            })
            .to_string();
            let ws_blob = vault.protect(ws_json.as_bytes()).unwrap();
            conn.execute(
                "INSERT INTO workspace_state (id, protected_blob, updated_at_ms) VALUES (1, ?1, 1000)",
                params![ws_blob],
            )
            .unwrap();

            let idx_blob = vault
                .protect(&encode_protected_payload("Alice", "indexed already").unwrap())
                .unwrap();
            conn.execute(
                "INSERT INTO protected_message_index (message_id, room_id, protected_payload) VALUES ('a1:2', 'r1', ?1)",
                params![idx_blob],
            )
            .unwrap();

            let sp3_blob = vault
                .protect(br#"{"spoolId":"sp-3","messageId":"a1:3","authorId":"a1"}"#)
                .unwrap();
            conn.execute(
                "INSERT INTO verified_message_spool (spool_id, room_id, message_id, author_id, protected_payload, received_at_ms) VALUES ('sp-3', 'r1', 'a1:3', 'a1', ?1, 2000)",
                params![sp3_blob],
            )
            .unwrap();

            // Legacy swapped Windows spool columns (message_id='a1', author_id='a1:5')
            let sp5_blob = vault
                .protect(br#"{"spoolId":"sp-swap","messageId":"a1:5","authorId":"a1"}"#)
                .unwrap();
            conn.execute(
                "INSERT INTO verified_message_spool (spool_id, room_id, message_id, author_id, protected_payload, received_at_ms) VALUES ('sp-swap', 'r1', 'a1', 'a1:5', ?1, 2500)",
                params![sp5_blob],
            )
            .unwrap();

            for (key, rid, ts) in [
                ("r1:a1:a1:1", "r1", 1000i64),
                ("r1:a1:a1:2", "r1", 1500i64),
                ("r1:a1:a1:3", "r1", 2000i64),
                ("r1:a1:a1:4", "r1", 2100i64), // Lost spool write, not delivered -> safely recoverable
                ("r1:a1:a1:5", "r1", 2500i64), // Backed by swapped spool row
                ("corrupt_key_no_prefix", "r1", 2600i64), // Malformed -> quarantine + preserve replay guard
                ("r-unknown:u1:u1:1", "r-unknown", 2700i64), // Unknown room orphan -> quarantine + preserve replay guard
            ] {
                conn.execute(
                    "INSERT INTO seen_message_ids (dedup_key, room_id, first_seen_ms) VALUES (?1, ?2, ?3)",
                    params![key, rid, ts],
                )
                .unwrap();
            }
        }

        // Opening runs idempotent migration automatically.
        {
            let store = LocalStore::open_with_vault(&db_path, Arc::clone(&vault)).unwrap();
            assert!(store.has_seen_message("r1", "a1", "a1:1").unwrap());
            assert!(store.has_seen_message("r1", "a1", "a1:2").unwrap());
            assert!(store.has_seen_message("r1", "a1", "a1:3").unwrap());
            assert!(store.has_seen_message("r1", "a1", "a1:5").unwrap());
            assert!(!store.has_seen_message("r1", "a1", "a1:4").unwrap());
            assert!(store.has_seen_message("r-unknown", "u1", "u1:1").unwrap());
            assert_eq!(store.quarantined_replay_marker_count(Some("repaired_lost_spool")).unwrap(), 1);
            assert_eq!(store.quarantined_replay_marker_count(Some("quarantined_inconsistent")).unwrap(), 2);

            let spooled = store.load_spooled_messages(10).unwrap();
            let swapped = spooled.iter().find(|r| r.spool_id == "sp-swap").unwrap();
            assert_eq!(swapped.message_id, "a1:5");
            assert_eq!(swapped.author_id, "a1");

            // Re-running migration manually is a no-op.
            let second = store.reconcile_legacy_replay_markers(9999).unwrap();
            assert!(second.already_migrated);
        }

        // Re-opening preserves exact reconciled state cleanly.
        {
            let reopened = LocalStore::open_with_vault(&db_path, Arc::clone(&vault)).unwrap();
            assert!(!reopened.has_seen_message("r1", "a1", "a1:4").unwrap());
            assert!(reopened.has_seen_message("r1", "a1", "a1:1").unwrap());
            assert_eq!(reopened.quarantined_replay_marker_count(Some("quarantined_inconsistent")).unwrap(), 2);
        }

        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_file(db_path.with_extension("db-wal"));
        let _ = std::fs::remove_file(db_path.with_extension("db-shm"));
    }

    #[test]
    fn legacy_replay_reconciliation_skips_when_workspace_locked() {
        let db_path = unique_temp_db_path("reconcile_locked_ws");
        let vault: Arc<dyn SecretVault> = Arc::new(XorTestVault);

        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                r#"
                CREATE TABLE workspace_state (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    protected_blob BLOB NOT NULL,
                    updated_at_ms INTEGER NOT NULL
                );
                CREATE TABLE seen_message_ids (
                    dedup_key TEXT PRIMARY KEY,
                    room_id TEXT NOT NULL,
                    first_seen_ms INTEGER NOT NULL
                );
                INSERT INTO workspace_state (id, protected_blob, updated_at_ms)
                VALUES (1, X'010203', 1000);
                INSERT INTO seen_message_ids (dedup_key, room_id, first_seen_ms)
                VALUES ('r1:a1:a1:9', 'r1', 1000);
                "#,
            )
            .unwrap();
        }

        struct FailingUnprotectVault;
        impl SecretVault for FailingUnprotectVault {
            fn backend_name(&self) -> &'static str {
                "failing-unprotect"
            }
            fn is_os_backed(&self) -> bool {
                false
            }
            fn protect(&self, plaintext: &[u8]) -> Result<Vec<u8>, devchat_crypto::CryptoError> {
                Ok(plaintext.to_vec())
            }
            fn unprotect(&self, _ciphertext: &[u8]) -> Result<Vec<u8>, devchat_crypto::CryptoError> {
                Err(devchat_crypto::CryptoError::EncryptionFailed)
            }
        }

        let store = LocalStore::open_with_vault(&db_path, Arc::new(FailingUnprotectVault)).unwrap();
        assert!(store.has_seen_message("r1", "a1", "a1:9").unwrap());
        let report = store.reconcile_legacy_replay_markers(5000).unwrap();
        assert!(report.skipped_locked_workspace);
        drop(store);
        drop(vault);

        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_file(db_path.with_extension("db-wal"));
        let _ = std::fs::remove_file(db_path.with_extension("db-shm"));
    }

    #[test]
    fn pending_sync_notices_deduplicate_survive_failure_and_ack_cleanly() {
        let store = LocalStore::open_in_memory_with_vault(test_vault()).unwrap();
        assert!(store.record_pending_sync_notice("room-1", "alice", 1000).unwrap());
        assert!(!store.record_pending_sync_notice("room-1", "alice", 1001).unwrap());
        assert!(store.record_pending_sync_notice("room-1", "bob", 1002).unwrap());

        let pending = store.load_pending_sync_notices(10).unwrap();
        assert_eq!(
            pending,
            vec![
                ("room-1".to_string(), "alice".to_string()),
                ("room-1".to_string(), "bob".to_string()),
            ]
        );

        assert!(store.ack_pending_sync_notice("room-1", "alice").unwrap());
        let remaining = store.load_pending_sync_notices(10).unwrap();
        assert_eq!(remaining, vec![("room-1".to_string(), "bob".to_string())]);
    }

    #[test]
    fn atomic_commit_retires_matching_spool_enqueues_ack_intents_and_enforces_revisions() {
        let vault = test_vault();
        let store = LocalStore::open_in_memory_with_vault(vault).unwrap();

        let c1 = compute_message_commitment_hex("room-1", "bob:1", 1, 1, "aaaa", "bbbb");
        let c2 = compute_message_commitment_hex("room-1", "bob:2", 1, 2, "cccc", "dddd");
        let verified1 = serde_json::json!({
            "spoolId": "sp-1",
            "messageId": "bob:1",
            "roomId": "room-1",
            "epoch": 1,
            "authorId": "bob",
            "authorName": "Bob",
            "sequence": 1,
            "hlc": { "physicalMs": 1000, "logical": 0 },
            "kindJson": "{\"type\":\"text\"}",
            "plaintextBody": "m1",
            "ciphertextHex": "aaaa",
            "signatureHex": "bbbb",
            "commitmentHex": c1
        })
        .to_string();
        let verified2 = serde_json::json!({
            "spoolId": "sp-2",
            "messageId": "bob:2",
            "roomId": "room-1",
            "epoch": 1,
            "authorId": "bob",
            "authorName": "Bob",
            "sequence": 2,
            "hlc": { "physicalMs": 1001, "logical": 0 },
            "kindJson": "{\"type\":\"text\"}",
            "plaintextBody": "m2",
            "ciphertextHex": "cccc",
            "signatureHex": "dddd",
            "commitmentHex": c2
        })
        .to_string();

        store
            .record_seen_and_spool_verified_message_with_commitment(
                "sp-1", "room-1", "bob:1", "bob", &c1, &verified1, 1000,
            )
            .unwrap();
        store
            .record_seen_and_spool_verified_message_with_commitment(
                "sp-2", "room-1", "bob:2", "bob", &c2, &verified2, 1001,
            )
            .unwrap();

        assert_eq!(
            store
                .check_seen_or_committed_state("room-1", "bob", "bob:1", &c1)
                .unwrap(),
            DuplicateCheckState::ExactSpooled
        );
        assert_eq!(
            store
                .check_seen_or_committed_state(
                    "room-1",
                    "bob",
                    "bob:1",
                    &"f".repeat(64)
                )
                .unwrap(),
            DuplicateCheckState::Conflicting
        );

        let rev0 = store.get_workspace_revision().unwrap();
        assert_eq!(rev0, 0);

        // Save snapshot S1 containing ONLY M1 with matching identity & message fields,
        // plus a mismatched wrong-commitment candidate for sp-2: entire batch MUST roll back!
        let ws_m1 = serde_json::json!({
            "version": 1,
            "identity": { "authorId": "alice" },
            "rooms": {
                "room-1": {
                    "messages": {
                        "bob:1": {
                            "id": "bob:1",
                            "roomId": "room-1",
                            "authorId": "bob",
                            "epoch": 1,
                            "sequence": 1,
                            "ciphertextHex": "aaaa",
                            "signatureHex": "bbbb"
                        }
                    }
                }
            }
        })
        .to_string();
        let wrong_c2 = "0".repeat(64);
        let rollback_err = store.commit_workspace_and_ack_intents(
            &ws_m1,
            Some(rev0),
            "alice",
            1,
            &[
                CommitMessageCandidate {
                    spool_id: "sp-1".to_string(),
                    room_id: "room-1".to_string(),
                    message_id: "bob:1".to_string(),
                    author_id: "bob".to_string(),
                    epoch: 1,
                    sequence: 1,
                    commitment_hex: c1.clone(),
                },
                CommitMessageCandidate {
                    spool_id: "sp-2".to_string(),
                    room_id: "room-1".to_string(),
                    message_id: "bob:2".to_string(),
                    author_id: "bob".to_string(),
                    epoch: 1,
                    sequence: 2,
                    commitment_hex: wrong_c2,
                },
            ],
            2000,
        );
        assert!(matches!(
            rollback_err,
            Err(StoreError::ValidationFailed(_))
        ));
        assert_eq!(store.get_workspace_revision().unwrap(), 0);
        assert_eq!(store.load_spooled_messages(10).unwrap().len(), 2);
        assert!(store.load_workspace_json().unwrap().is_none());
        assert_eq!(
            store
                .check_seen_or_committed_state("room-1", "bob", "bob:1", &c1)
                .unwrap(),
            DuplicateCheckState::ExactSpooled
        );

        let commit_res = store
            .commit_workspace_and_ack_intents(
                &ws_m1,
                Some(rev0),
                "alice",
                1,
                &[CommitMessageCandidate {
                    spool_id: "sp-1".to_string(),
                    room_id: "room-1".to_string(),
                    message_id: "bob:1".to_string(),
                    author_id: "bob".to_string(),
                    epoch: 1,
                    sequence: 1,
                    commitment_hex: c1.clone(),
                }],
                2001,
            )
            .unwrap();
        assert_eq!(commit_res.new_revision, 1);
        assert_eq!(commit_res.acked_spool_ids, vec!["sp-1".to_string()]);
        assert!(commit_res.mismatched_spool_ids.is_empty());
        assert_eq!(commit_res.queued_ack_intent_keys.len(), 1);

        // sp-1 moved to ExactCommitted; sp-2 remains in verified_message_spool.
        assert_eq!(
            store
                .check_seen_or_committed_state("room-1", "bob", "bob:1", &c1)
                .unwrap(),
            DuplicateCheckState::ExactCommitted
        );
        assert!(store
            .is_message_committed_for_account("room-1", "bob", "bob:1", &c1, "alice")
            .unwrap());
        assert!(!store
            .is_message_committed_for_account("room-1", "bob", "bob:1", &"f".repeat(64), "alice")
            .unwrap());
        assert!(!store
            .is_message_committed_for_account("room-1", "bob", "bob:2", &c2, "alice")
            .unwrap());
        assert!(matches!(
            store.is_message_committed_for_account("room-1", "bob", "bob:1", &c1, "charlie"),
            Err(StoreError::AccountMismatch)
        ));
        let remaining_spool = store.load_spooled_messages(10).unwrap();
        assert_eq!(remaining_spool.len(), 1);
        assert_eq!(remaining_spool[0].spool_id, "sp-2");

        // Stale revision fails atomically without altering revision or spool.
        let conflict = store.commit_workspace_and_ack_intents(
            r#"{"identity":{"authorId":"alice"},"stale":true}"#,
            Some(0),
            "alice",
            1,
            &[],
            2500,
        );
        assert!(matches!(
            conflict,
            Err(StoreError::RevisionConflict { expected: 0, actual: 1 })
        ));
        assert_eq!(store.get_workspace_revision().unwrap(), 1);

        // Durable ACK intent lifecycle & strict active-account isolation
        assert!(matches!(
            store.load_due_ack_intents("charlie", 3000, 10),
            Err(StoreError::AccountMismatch)
        ));
        let due_alice = store.load_due_ack_intents("alice", 3000, 10).unwrap();
        assert_eq!(due_alice.len(), 1);
        let ikey = due_alice[0].intent_key.clone();

        // Account charlie cannot mark/delete alice's intent.
        assert!(matches!(
            store.mark_ack_intent_attempt(&ikey, "charlie", true, false, 3000, None),
            Err(StoreError::AccountMismatch)
        ));
        assert_eq!(store.load_due_ack_intents("alice", 3000, 10).unwrap().len(), 1);

        // Multi-byte UTF-8 error string clips safely on char boundaries without panicking.
        let utf8_err = "é".repeat(600);
        assert!(store
            .mark_ack_intent_attempt(&ikey, "alice", false, false, 8000, Some(&utf8_err))
            .unwrap());
        assert!(store.load_due_ack_intents("alice", 5000, 10).unwrap().is_empty());
        let rescheduled = store.load_due_ack_intents("alice", 9000, 10).unwrap();
        assert_eq!(rescheduled[0].attempts, 1);
        assert_eq!(rescheduled[0].last_error.as_deref().unwrap().chars().count(), 512);

        assert!(store
            .mark_ack_intent_attempt(&ikey, "alice", true, false, 9000, None)
            .unwrap());
        assert!(store.load_due_ack_intents("alice", 9000, 10).unwrap().is_empty());

        // Strict re-ACK ONLY allowed for committed_messages with exact matching commitment and account
        assert!(!store
            .enqueue_reack_intent_if_committed(
                "room-1", "bob", "bob:2", &c2, "alice", 1, 10_000
            )
            .unwrap());
        assert!(matches!(
            store.enqueue_reack_intent_if_committed(
                "room-1", "bob", "bob:1", &c1, "charlie", 1, 10_000
            ),
            Err(StoreError::AccountMismatch)
        ));
        assert!(store
            .enqueue_reack_intent_if_committed(
                "room-1", "bob", "bob:1", &c1, "alice", 1, 10_000
            )
            .unwrap());
        assert_eq!(store.load_due_ack_intents("alice", 10_000, 10).unwrap().len(), 1);
    }

    #[test]
    fn commit_rejects_missing_fabricated_mismatched_and_cross_account_candidates() {
        let vault = test_vault();
        let store = LocalStore::open_in_memory_with_vault(vault).unwrap();
        let c1 = compute_message_commitment_hex("room-1", "bob:1", 1, 1, "aabb", "ccdd");
        let verified1 = serde_json::json!({
            "spoolId": "sp-1",
            "messageId": "bob:1",
            "roomId": "room-1",
            "epoch": 1,
            "authorId": "bob",
            "authorName": "Bob",
            "sequence": 1,
            "hlc": { "physicalMs": 1000, "logical": 0 },
            "kindJson": "{\"type\":\"text\"}",
            "plaintextBody": "hi",
            "ciphertextHex": "aabb",
            "signatureHex": "ccdd",
            "commitmentHex": c1
        })
        .to_string();
        let ws_valid = serde_json::json!({
            "version": 1,
            "identity": { "authorId": "alice" },
            "rooms": {
                "room-1": {
                    "messages": {
                        "bob:1": {
                            "id": "bob:1",
                            "roomId": "room-1",
                            "authorId": "bob",
                            "epoch": 1,
                            "sequence": 1,
                            "ciphertextHex": "aabb",
                            "signatureHex": "ccdd"
                        }
                    }
                }
            }
        })
        .to_string();

        // Missing spool record (fabricated candidate) must fail with MissingSpoolRecord.
        let valid_cand = CommitMessageCandidate {
            spool_id: "sp-1".to_string(),
            room_id: "room-1".to_string(),
            message_id: "bob:1".to_string(),
            author_id: "bob".to_string(),
            epoch: 1,
            sequence: 1,
            commitment_hex: c1.clone(),
        };
        assert!(matches!(
            store.commit_workspace_and_ack_intents(
                &ws_valid,
                Some(0),
                "alice",
                1,
                &[valid_cand.clone()],
                1000
            ),
            Err(StoreError::MissingSpoolRecord)
        ));

        // Negative account_generation rejected.
        assert!(matches!(
            store.commit_workspace_and_ack_intents(&ws_valid, Some(0), "alice", -1, &[], 1000),
            Err(StoreError::ValidationFailed(_))
        ));

        // Mismatched workspace identity.authorId rejected with AccountMismatch.
        assert!(matches!(
            store.commit_workspace_and_ack_intents(&ws_valid, Some(0), "charlie", 1, &[], 1000),
            Err(StoreError::AccountMismatch)
        ));

        // Insert spool row and test field/commitment/workspace mismatches.
        store
            .record_seen_and_spool_verified_message_with_commitment(
                "sp-1", "room-1", "bob:1", "bob", &c1, &verified1, 1000,
            )
            .unwrap();

        let bad_cases = [
            CommitMessageCandidate { room_id: "room-2".into(), ..valid_cand.clone() },
            CommitMessageCandidate { message_id: "bob:2".into(), sequence: 2, ..valid_cand.clone() },
            CommitMessageCandidate { author_id: "eve".into(), message_id: "eve:1".into(), ..valid_cand.clone() },
            CommitMessageCandidate { epoch: 2, ..valid_cand.clone() },
            CommitMessageCandidate { sequence: 2, ..valid_cand.clone() },
            CommitMessageCandidate { commitment_hex: "1".repeat(64), ..valid_cand.clone() },
        ];
        for bad in bad_cases {
            assert!(store
                .commit_workspace_and_ack_intents(&ws_valid, Some(0), "alice", 1, &[bad], 1001)
                .is_err());
        }

        // Duplicate spool_id in same batch rejected.
        assert!(store
            .commit_workspace_and_ack_intents(
                &ws_valid,
                Some(0),
                "alice",
                1,
                &[valid_cand.clone(), valid_cand.clone()],
                1001
            )
            .is_err());

        // Modified ciphertext inside workspace JSON rejected even if spool + candidate match.
        let ws_tampered_ct = ws_valid.replace("aabb", "aabc");
        assert!(matches!(
            store.commit_workspace_and_ack_intents(
                &ws_tampered_ct,
                Some(0),
                "alice",
                1,
                &[valid_cand.clone()],
                1001
            ),
            Err(StoreError::ValidationFailed(_))
        ));

        // Cross-account existing committed row rejected without deleting spool.
        store
            .conn
            .execute(
                "INSERT INTO committed_messages (room_id, message_id, author_id, sequence, commitment_hex, account_id, committed_at_ms) VALUES ('room-1', 'bob:1', 'bob', 1, ?1, 'charlie', 999)",
                params![c1],
            )
            .unwrap();
        assert!(matches!(
            store.commit_workspace_and_ack_intents(
                &ws_valid,
                Some(0),
                "alice",
                1,
                &[valid_cand.clone()],
                1002
            ),
            Err(StoreError::ValidationFailed(_))
        ));
        assert_eq!(store.load_spooled_messages(10).unwrap().len(), 1);
        store
            .conn
            .execute("DELETE FROM committed_messages WHERE account_id = 'charlie'", [])
            .unwrap();

        // Legacy empty commitment column still validates via payload recomputation.
        store
            .conn
            .execute(
                "UPDATE verified_message_spool SET commitment_hex = '' WHERE spool_id = 'sp-1'",
                [],
            )
            .unwrap();
        let ok = store
            .commit_workspace_and_ack_intents(&ws_valid, Some(0), "alice", 1, &[valid_cand], 1003)
            .unwrap();
        assert_eq!(ok.new_revision, 1);
        assert_eq!(ok.acked_spool_ids, vec!["sp-1".to_string()]);

        // Scoped delete_room_state_for_account rejects mismatched account and preserves shared rows
        // when another account also owns records in the same room.
        assert!(matches!(
            store.delete_room_state_for_account("room-1", Some("charlie")),
            Err(StoreError::AccountMismatch)
        ));
        store
            .conn
            .execute(
                "INSERT INTO committed_messages (room_id, message_id, author_id, sequence, commitment_hex, account_id, committed_at_ms) VALUES ('room-1', 'dave:1', 'dave', 1, ?1, 'other-acct', 1004)",
                params!["2".repeat(64)],
            )
            .unwrap();
        store.record_pending_sync_notice("room-1", "bob", 1005).unwrap();
        store
            .delete_room_state_for_account("room-1", Some("alice"))
            .unwrap();
        assert_eq!(store.load_pending_sync_notices(10).unwrap().len(), 1);
        assert!(store.load_due_ack_intents("alice", 5000, 10).unwrap().is_empty());
        let other_cnt: i64 = store
            .conn
            .query_row(
                "SELECT COUNT(*) FROM committed_messages WHERE room_id = 'room-1' AND account_id = 'other-acct'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(other_cnt, 1);

        // Once no other account owns room rows, shared tables are cleared too.
        store
            .conn
            .execute("DELETE FROM committed_messages WHERE account_id = 'other-acct'", [])
            .unwrap();
        store
            .delete_room_state_for_account("room-1", Some("alice"))
            .unwrap();
        assert!(store.load_pending_sync_notices(10).unwrap().is_empty());
    }
}
