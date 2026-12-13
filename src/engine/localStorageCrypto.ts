import { validateLocalIdentityIntegrity } from './crypto';
import type { NativeLoadResult, NativeSaveResult } from './tauriBridge';

const IDB_DB_NAME = 'devchat-keystore-v1';
const IDB_STORE_NAME = 'device-keys';
const IDB_KEY_ID = 'workspace-wrap-v1';
const SEAL_FORMAT = 'devchat-workspace-sealed-v1';
const SEAL_AAD = 'devchat:workspace-at-rest:v1';

export interface SealedWorkspaceEnvelope {
  format: typeof SEAL_FORMAT;
  ivBase64: string;
  ciphertextBase64: string;
}

export interface KeyValueStorage {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem(key: string): void;
}

export interface DeviceWrapKeyProvider {
  getOrCreateKey(): Promise<CryptoKey>;
  getExistingKey(): Promise<CryptoKey | null>;
}

export type WorkspaceLoadReason =
  | 'missing_browser_key'
  | 'indexeddb_unavailable'
  | 'corrupted_workspace'
  | 'identity_mismatch'
  | 'migration_failed'
  | 'native_storage_error';

export type WorkspaceLoadResult =
  | { status: 'empty' }
  | { status: 'ok'; workspaceJson: string }
  | {
      status: 'recovery_required';
      reason: WorkspaceLoadReason;
      message: string;
      dataPreserved: boolean;
    };

function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function base64ToBytes(b64: string): Uint8Array<ArrayBuffer> {
  const binary = atob(b64);
  const buffer = new ArrayBuffer(binary.length);
  const out = new Uint8Array(buffer);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function isSealedWorkspaceEnvelope(value: unknown): value is SealedWorkspaceEnvelope {
  if (!value || typeof value !== 'object') return false;
  const record = value as Record<string, unknown>;
  return (
    record.format === SEAL_FORMAT &&
    typeof record.ivBase64 === 'string' &&
    record.ivBase64.length > 0 &&
    typeof record.ciphertextBase64 === 'string' &&
    record.ciphertextBase64.length > 0
  );
}

function isLegacyWorkspaceObject(value: unknown): boolean {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const record = value as Record<string, unknown>;
  return (
    record.identity !== null &&
    typeof record.identity === 'object' &&
    typeof (record.identity as Record<string, unknown>).authorId === 'string' &&
    record.rooms !== null &&
    typeof record.rooms === 'object'
  );
}

function isValidWorkspaceJson(raw: string): boolean {
  try {
    return isLegacyWorkspaceObject(JSON.parse(raw));
  } catch {
    return false;
  }
}

function openKeyDatabase(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    if (typeof indexedDB === 'undefined') {
      reject(new Error('IndexedDB is unavailable in this environment'));
      return;
    }
    const request = indexedDB.open(IDB_DB_NAME, 1);
    request.onupgradeneeded = () => {
      const db = request.result;
      if (!db.objectStoreNames.contains(IDB_STORE_NAME)) {
        db.createObjectStore(IDB_STORE_NAME);
      }
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error ?? new Error('Failed to open IndexedDB'));
  });
}

function readIdbKey(db: IDBDatabase): Promise<CryptoKey | null> {
  return new Promise((resolve, reject) => {
    const tx = db.transaction(IDB_STORE_NAME, 'readonly');
    const store = tx.objectStore(IDB_STORE_NAME);
    const req = store.get(IDB_KEY_ID);
    req.onsuccess = () => resolve((req.result as CryptoKey | undefined) ?? null);
    req.onerror = () => reject(req.error ?? new Error('Failed to read device wrapping key'));
  });
}

function writeIdbKey(db: IDBDatabase, key: CryptoKey): Promise<void> {
  return new Promise((resolve, reject) => {
    const tx = db.transaction(IDB_STORE_NAME, 'readwrite');
    const store = tx.objectStore(IDB_STORE_NAME);
    const req = store.put(key, IDB_KEY_ID);
    req.onsuccess = () => resolve();
    req.onerror = () => reject(req.error ?? new Error('Failed to store device wrapping key'));
  });
}

/**
 * Stores a non-extractable AES-256-GCM device wrapping key inside IndexedDB
 * so raw key bytes are never placed in `localStorage` or accessible to JS export.
 */
export const indexedDbWrapKeyProvider: DeviceWrapKeyProvider = {
  async getExistingKey(): Promise<CryptoKey | null> {
    const db = await openKeyDatabase();
    try {
      return await readIdbKey(db);
    } finally {
      db.close();
    }
  },
  async getOrCreateKey(): Promise<CryptoKey> {
    const db = await openKeyDatabase();
    try {
      const existing = await readIdbKey(db);
      if (existing) return existing;
      const generated = await crypto.subtle.generateKey(
        { name: 'AES-GCM', length: 256 },
        false, // non-extractable
        ['encrypt', 'decrypt'],
      );
      await writeIdbKey(db, generated);
      return generated;
    } finally {
      db.close();
    }
  },
};

export async function sealWorkspacePayload(
  plaintextJson: string,
  keyProvider: DeviceWrapKeyProvider = indexedDbWrapKeyProvider,
): Promise<SealedWorkspaceEnvelope> {
  if (typeof crypto === 'undefined' || !crypto.subtle) {
    throw new Error('Web Crypto API is unavailable');
  }
  const key = await keyProvider.getOrCreateKey();
  const iv = new Uint8Array(12);
  crypto.getRandomValues(iv);
  const ct = await crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv,
      additionalData: new TextEncoder().encode(SEAL_AAD),
    },
    key,
    new TextEncoder().encode(plaintextJson),
  );
  return {
    format: SEAL_FORMAT,
    ivBase64: bytesToBase64(iv),
    ciphertextBase64: bytesToBase64(new Uint8Array(ct)),
  };
}

async function unsealWithKey(
  envelope: SealedWorkspaceEnvelope,
  key: CryptoKey,
): Promise<string> {
  if (!isSealedWorkspaceEnvelope(envelope)) {
    throw new Error('Invalid sealed workspace envelope');
  }
  if (typeof crypto === 'undefined' || !crypto.subtle) {
    throw new Error('Web Crypto API is unavailable');
  }
  const iv = base64ToBytes(envelope.ivBase64);
  if (iv.length !== 12) {
    throw new Error('Invalid sealed workspace IV length');
  }
  const ct = base64ToBytes(envelope.ciphertextBase64);
  const plain = await crypto.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv,
      additionalData: new TextEncoder().encode(SEAL_AAD),
    },
    key,
    ct,
  );
  return new TextDecoder().decode(plain);
}

export async function unsealWorkspacePayload(
  envelope: SealedWorkspaceEnvelope,
  keyProvider: DeviceWrapKeyProvider = indexedDbWrapKeyProvider,
): Promise<string> {
  if (!isSealedWorkspaceEnvelope(envelope)) {
    throw new Error('Invalid sealed workspace envelope');
  }
  const key = await keyProvider.getExistingKey();
  if (!key) {
    throw new Error('Device wrapping key not found in IndexedDB');
  }
  return unsealWithKey(envelope, key);
}

export interface WorkspacePersistenceAdapters {
  isTauri: boolean;
  storageKey: string;
  storage: KeyValueStorage;
  loadNative: () => Promise<NativeLoadResult>;
  saveNative: (json: string) => Promise<NativeSaveResult>;
  keyProvider?: DeviceWrapKeyProvider;
  verifyIdentity?: boolean;
}

const IDENTITY_RECOVERY_MESSAGE =
  'Your saved DevChat identity could not be verified. Your existing data has not been replaced. Restore your original identity or create a new account.';

async function validateWorkspaceIdentityIfRequested(
  rawJson: string,
  verifyIdentity?: boolean,
): Promise<WorkspaceLoadResult | null> {
  if (!verifyIdentity) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    return {
      status: 'recovery_required',
      reason: 'corrupted_workspace',
      message: 'Stored workspace data is not valid JSON. Your stored data has been preserved.',
      dataPreserved: true,
    };
  }
  if (!isLegacyWorkspaceObject(parsed)) {
    return {
      status: 'recovery_required',
      reason: 'corrupted_workspace',
      message: 'Stored workspace data is missing required identity or room fields. Your existing data has been preserved.',
      dataPreserved: true,
    };
  }
  const identity = (parsed as { identity: unknown }).identity;
  const check = await validateLocalIdentityIntegrity(identity);
  if (!check.ok) {
    return {
      status: 'recovery_required',
      reason: 'identity_mismatch',
      message: IDENTITY_RECOVERY_MESSAGE,
      dataPreserved: true,
    };
  }
  return null;
}

async function unsealBrowserEnvelopeResult(
  envelope: SealedWorkspaceEnvelope,
  keyProvider: DeviceWrapKeyProvider,
): Promise<WorkspaceLoadResult> {
  let key: CryptoKey | null;
  try {
    key = await keyProvider.getExistingKey();
  } catch (err) {
    const detail = err instanceof Error ? err.message : 'IndexedDB error';
    return {
      status: 'recovery_required',
      reason: 'indexeddb_unavailable',
      message: `Encrypted workspace data exists, but browser secure key storage could not be accessed (${detail}). Your encrypted workspace has been preserved.`,
      dataPreserved: true,
    };
  }

  if (!key) {
    return {
      status: 'recovery_required',
      reason: 'missing_browser_key',
      message:
        'Encrypted workspace data was found in local storage, but its IndexedDB wrapping key is missing. Your encrypted workspace has been preserved and will not be overwritten.',
      dataPreserved: true,
    };
  }

  try {
    const plain = await unsealWithKey(envelope, key);
    if (!isValidWorkspaceJson(plain)) {
      return {
        status: 'recovery_required',
        reason: 'corrupted_workspace',
        message:
          'Decrypted workspace data has an invalid structure. Your stored data has been preserved.',
        dataPreserved: true,
      };
    }
    return { status: 'ok', workspaceJson: plain };
  } catch {
    return {
      status: 'recovery_required',
      reason: 'corrupted_workspace',
      message:
        'Encrypted workspace data could not be decrypted (the wrapping key may be unusable or the ciphertext is corrupted). Your existing data has been preserved.',
      dataPreserved: true,
    };
  }
}

/**
 * Loads the persisted workspace fail-closed without ever discarding or
 * overwriting existing user data on decryption, keystore, or migration failures.
 */
export async function loadProtectedWorkspace(
  adapters: WorkspacePersistenceAdapters,
): Promise<WorkspaceLoadResult> {
  const keyProvider = adapters.keyProvider ?? indexedDbWrapKeyProvider;

  if (adapters.isTauri) {
    const nativeRes = await adapters.loadNative();
    if (!nativeRes.ok) {
      return {
        status: 'recovery_required',
        reason: 'native_storage_error',
        message: `Secure native storage failed to load: ${nativeRes.error}. Existing data has been preserved.`,
        dataPreserved: true,
      };
    }

    const browserRaw = adapters.storage.getItem(adapters.storageKey);

    if (nativeRes.data !== null) {
      if (!isValidWorkspaceJson(nativeRes.data)) {
        return {
          status: 'recovery_required',
          reason: 'corrupted_workspace',
          message:
            'Stored native workspace data could not be parsed. Your database has been preserved.',
          dataPreserved: true,
        };
      }
      const identityErr = await validateWorkspaceIdentityIfRequested(
        nativeRes.data,
        adapters.verifyIdentity,
      );
      if (identityErr) return identityErr;
      if (browserRaw !== null) {
        // Safe to scrub redundant localStorage duplicate because DPAPI SQLite already holds valid data.
        adapters.storage.removeItem(adapters.storageKey);
      }
      return { status: 'ok', workspaceJson: nativeRes.data };
    }

    if (browserRaw !== null && browserRaw.length > 0) {
      let unsealed = browserRaw;
      let parsed: unknown;
      try {
        parsed = JSON.parse(browserRaw);
      } catch {
        return {
          status: 'recovery_required',
          reason: 'corrupted_workspace',
          message:
            'Legacy local workspace data is malformed and could not be migrated. Your stored data has been preserved.',
          dataPreserved: true,
        };
      }

      if (isSealedWorkspaceEnvelope(parsed)) {
        const unsealRes = await unsealBrowserEnvelopeResult(parsed, keyProvider);
        if (unsealRes.status !== 'ok') return unsealRes;
        unsealed = unsealRes.workspaceJson;
      } else if (!isLegacyWorkspaceObject(parsed)) {
        return {
          status: 'recovery_required',
          reason: 'corrupted_workspace',
          message:
            'Unrecognized local workspace data found during migration. Your stored data has been preserved.',
          dataPreserved: true,
        };
      }

      const identityErr = await validateWorkspaceIdentityIfRequested(
        unsealed,
        adapters.verifyIdentity,
      );
      if (identityErr) return identityErr;

      const saveRes = await adapters.saveNative(unsealed);
      if (!saveRes.ok) {
        return {
          status: 'recovery_required',
          reason: 'migration_failed',
          message: `Failed to migrate existing workspace to secure DPAPI storage: ${saveRes.error}. Your original workspace data has been preserved.`,
          dataPreserved: true,
        };
      }

      const verifyRes = await adapters.loadNative();
      if (!verifyRes.ok || verifyRes.data !== unsealed) {
        return {
          status: 'recovery_required',
          reason: 'migration_failed',
          message:
            'Secure DPAPI migration verification failed. Your original workspace data has been preserved.',
          dataPreserved: true,
        };
      }

      adapters.storage.removeItem(adapters.storageKey);
      return { status: 'ok', workspaceJson: unsealed };
    }

    return { status: 'empty' };
  }

  // Browser mode
  const raw = adapters.storage.getItem(adapters.storageKey);
  if (raw === null || raw.length === 0) {
    return { status: 'empty' };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return {
      status: 'recovery_required',
      reason: 'corrupted_workspace',
      message:
        'Existing local workspace data is corrupted and cannot be parsed. Your stored data has been preserved.',
      dataPreserved: true,
    };
  }

  if (isSealedWorkspaceEnvelope(parsed)) {
    const res = await unsealBrowserEnvelopeResult(parsed, keyProvider);
    if (res.status !== 'ok') return res;
    const identityErr = await validateWorkspaceIdentityIfRequested(
      res.workspaceJson,
      adapters.verifyIdentity,
    );
    return identityErr ?? res;
  }

  if (isLegacyWorkspaceObject(parsed)) {
    const identityErr = await validateWorkspaceIdentityIfRequested(raw, adapters.verifyIdentity);
    if (identityErr) return identityErr;
    // Task 2: Must migrate and verify encrypted persistence before running.
    // Never fall back to operating with unencrypted legacy plaintext data.
    try {
      const sealed = await sealWorkspacePayload(raw, keyProvider);
      const sealedSerialized = JSON.stringify(sealed);
      adapters.storage.setItem(adapters.storageKey, sealedSerialized);

      const readBack = adapters.storage.getItem(adapters.storageKey);
      if (!readBack) {
        throw new Error('Verification read-back returned empty storage');
      }
      const readBackParsed = JSON.parse(readBack) as unknown;
      if (!isSealedWorkspaceEnvelope(readBackParsed)) {
        throw new Error('Verification read-back is not a valid sealed envelope');
      }
      const roundtrip = await unsealWorkspacePayload(readBackParsed, keyProvider);
      if (roundtrip !== raw) {
        throw new Error('Verification roundtrip mismatch');
      }
      return { status: 'ok', workspaceJson: raw };
    } catch (err) {
      // Ensure original plaintext data is preserved if write verification failed.
      try {
        if (adapters.storage.getItem(adapters.storageKey) !== raw) {
          adapters.storage.setItem(adapters.storageKey, raw);
        }
      } catch {
        // Ignore secondary write error if storage quota was the root cause.
      }
      const detail = err instanceof Error ? err.message : 'Unknown encryption error';
      return {
        status: 'recovery_required',
        reason: 'migration_failed',
        message: `Secure local storage could not be initialized for your existing workspace (${detail}). Your original workspace data has been preserved and insecure plaintext mode is blocked.`,
        dataPreserved: true,
      };
    }
  }

  return {
    status: 'recovery_required',
    reason: 'corrupted_workspace',
    message:
      'Unrecognized workspace data exists in local storage. Your stored data has been preserved.',
    dataPreserved: true,
  };
}

/**
 * Persists workspace JSON securely:
 * - In Tauri mode: writes strictly to DPAPI-protected SQLite (never to `localStorage`).
 * - In browser mode: seals with AES-256-GCM using the non-extractable IndexedDB key.
 */
export async function saveProtectedWorkspace(
  workspaceJson: string,
  adapters: WorkspacePersistenceAdapters,
): Promise<{ ok: boolean; error?: string }> {
  const keyProvider = adapters.keyProvider ?? indexedDbWrapKeyProvider;

  if (adapters.isTauri) {
    const res = await adapters.saveNative(workspaceJson);
    if (!res.ok) {
      return {
        ok: false,
        error: `Failed to save encrypted workspace to local DPAPI store: ${res.error}`,
      };
    }
    if (adapters.storage.getItem(adapters.storageKey) !== null) {
      adapters.storage.removeItem(adapters.storageKey);
    }
    return { ok: true };
  }

  try {
    const sealed = await sealWorkspacePayload(workspaceJson, keyProvider);
    adapters.storage.setItem(adapters.storageKey, JSON.stringify(sealed));
    return { ok: true };
  } catch (err) {
    return {
      ok: false,
      error:
        err instanceof Error
          ? err.message
          : 'Failed to seal workspace for browser storage.',
    };
  }
}
