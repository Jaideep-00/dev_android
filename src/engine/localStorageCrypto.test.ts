import { describe, it, expect } from 'vitest';
import {
  isSealedWorkspaceEnvelope,
  loadProtectedWorkspace,
  saveProtectedWorkspace,
  sealWorkspacePayload,
  unsealWorkspacePayload,
  type DeviceWrapKeyProvider,
  type KeyValueStorage,
} from './localStorageCrypto';

function makeMemoryStorage(initial: Record<string, string> = {}): KeyValueStorage {
  const map = new Map<string, string>(Object.entries(initial));
  return {
    getItem: (key) => map.get(key) ?? null,
    setItem: (key, value) => {
      map.set(key, value);
    },
    removeItem: (key) => {
      map.delete(key);
    },
  };
}

function makeMemoryKeyProvider(): DeviceWrapKeyProvider {
  let cached: CryptoKey | null = null;
  return {
    async getExistingKey() {
      return cached;
    },
    async getOrCreateKey() {
      if (cached) return cached;
      cached = await crypto.subtle.generateKey(
        { name: 'AES-GCM', length: 256 },
        false,
        ['encrypt', 'decrypt'],
      );
      return cached;
    },
  };
}

const SAMPLE_WORKSPACE = JSON.stringify({
  theme: 'dark',
  identity: {
    authorId: 'author-1',
    displayName: 'Jaideep',
    privateKeyJwk: { kty: 'EC', crv: 'P-256', d: 'SUPER_SECRET_PRIVATE_KEY_D' },
  },
  rooms: {
    room1: {
      roomId: 'room1',
      name: 'General',
      joinCode: 'ABCD-EFGH-JKLM',
      keys: {
        1: { epoch: 1, keyBase64: 'ROOM_KEY_SECRET_BASE64_0123456789ABCDEF' },
      },
      messages: {
        'author-1:1': {
          id: 'author-1:1',
          body: 'Sensitive plaintext message body',
        },
      },
    },
  },
  activeRoomId: 'room1',
});

const STORAGE_KEY = 'devchat-workspace-v1';

describe('Phase 5 - Task 1: Missing browser encryption key recovery', () => {
  it('loads cleanly when encrypted workspace and IndexedDB key both exist', async () => {
    const keyProvider = makeMemoryKeyProvider();
    const sealed = await sealWorkspacePayload(SAMPLE_WORKSPACE, keyProvider);
    const storage = makeMemoryStorage({ [STORAGE_KEY]: JSON.stringify(sealed) });

    const res = await loadProtectedWorkspace({
      isTauri: false,
      storageKey: STORAGE_KEY,
      storage,
      loadNative: async () => ({ ok: true, data: null }),
      saveNative: async () => ({ ok: false, error: 'unused' }),
      keyProvider,
    });
    expect(res).toEqual({ status: 'ok', workspaceJson: SAMPLE_WORKSPACE });
  });

  it('requires recovery and preserves ciphertext when IndexedDB key is missing, across restarts', async () => {
    const realProvider = makeMemoryKeyProvider();
    const sealedJson = JSON.stringify(await sealWorkspacePayload(SAMPLE_WORKSPACE, realProvider));
    const storage = makeMemoryStorage({ [STORAGE_KEY]: sealedJson });

    const missingKeyProvider: DeviceWrapKeyProvider = {
      getExistingKey: async () => null,
      getOrCreateKey: async () => {
        throw new Error('Should not create a replacement key during load');
      },
    };

    const adapters = {
      isTauri: false,
      storageKey: STORAGE_KEY,
      storage,
      loadNative: async () => ({ ok: true as const, data: null }),
      saveNative: async () => ({ ok: false as const, error: 'unused' }),
      keyProvider: missingKeyProvider,
    };

    // First boot: blocked in recovery_required, sealed data untouched.
    const firstBoot = await loadProtectedWorkspace(adapters);
    expect(firstBoot.status).toBe('recovery_required');
    if (firstBoot.status === 'recovery_required') {
      expect(firstBoot.reason).toBe('missing_browser_key');
      expect(firstBoot.dataPreserved).toBe(true);
    }
    expect(storage.getItem(STORAGE_KEY)).toBe(sealedJson);

    // Simulated application restart after encountering missing key: STILL preserved & blocked.
    const secondBoot = await loadProtectedWorkspace(adapters);
    expect(secondBoot.status).toBe('recovery_required');
    if (secondBoot.status === 'recovery_required') {
      expect(secondBoot.reason).toBe('missing_browser_key');
      expect(secondBoot.dataPreserved).toBe(true);
    }
    expect(storage.getItem(STORAGE_KEY)).toBe(sealedJson);

    // If the original key is restored, retry recovers the exact workspace.
    const recovered = await loadProtectedWorkspace({ ...adapters, keyProvider: realProvider });
    expect(recovered).toEqual({ status: 'ok', workspaceJson: SAMPLE_WORKSPACE });
  });

  it('requires recovery and preserves data when IndexedDB is unavailable', async () => {
    const sealedJson = JSON.stringify(
      await sealWorkspacePayload(SAMPLE_WORKSPACE, makeMemoryKeyProvider()),
    );
    const storage = makeMemoryStorage({ [STORAGE_KEY]: sealedJson });
    const unavailableProvider: DeviceWrapKeyProvider = {
      getExistingKey: async () => {
        throw new Error('IndexedDB is unavailable');
      },
      getOrCreateKey: async () => {
        throw new Error('IndexedDB is unavailable');
      },
    };

    const res = await loadProtectedWorkspace({
      isTauri: false,
      storageKey: STORAGE_KEY,
      storage,
      loadNative: async () => ({ ok: true, data: null }),
      saveNative: async () => ({ ok: false, error: 'unused' }),
      keyProvider: unavailableProvider,
    });
    expect(res.status).toBe('recovery_required');
    if (res.status === 'recovery_required') {
      expect(res.reason).toBe('indexeddb_unavailable');
      expect(res.dataPreserved).toBe(true);
    }
    expect(storage.getItem(STORAGE_KEY)).toBe(sealedJson);
  });

  it('requires recovery and preserves data when wrapping key is unusable or ciphertext is corrupted', async () => {
    const keyProvider = makeMemoryKeyProvider();
    const sealed = await sealWorkspacePayload(SAMPLE_WORKSPACE, keyProvider);
    const sealedJson = JSON.stringify(sealed);

    // Corrupted / wrong wrapping key (different CryptoKey or non-CryptoKey object).
    const wrongKeyProvider = makeMemoryKeyProvider();
    await wrongKeyProvider.getOrCreateKey();
    const storageWrongKey = makeMemoryStorage({ [STORAGE_KEY]: sealedJson });
    const resWrongKey = await loadProtectedWorkspace({
      isTauri: false,
      storageKey: STORAGE_KEY,
      storage: storageWrongKey,
      loadNative: async () => ({ ok: true, data: null }),
      saveNative: async () => ({ ok: false, error: 'unused' }),
      keyProvider: wrongKeyProvider,
    });
    expect(resWrongKey.status).toBe('recovery_required');
    if (resWrongKey.status === 'recovery_required') {
      expect(resWrongKey.reason).toBe('corrupted_workspace');
      expect(resWrongKey.dataPreserved).toBe(true);
    }
    expect(storageWrongKey.getItem(STORAGE_KEY)).toBe(sealedJson);

    const unusableKeyProvider: DeviceWrapKeyProvider = {
      getExistingKey: async () => ({ invalid: true } as unknown as CryptoKey),
      getOrCreateKey: async () => ({ invalid: true } as unknown as CryptoKey),
    };
    const resUnusable = await loadProtectedWorkspace({
      isTauri: false,
      storageKey: STORAGE_KEY,
      storage: storageWrongKey,
      loadNative: async () => ({ ok: true, data: null }),
      saveNative: async () => ({ ok: false, error: 'unused' }),
      keyProvider: unusableKeyProvider,
    });
    expect(resUnusable.status).toBe('recovery_required');
    expect(storageWrongKey.getItem(STORAGE_KEY)).toBe(sealedJson);

    // Corrupted ciphertext with valid key.
    const corruptedEnvelope = JSON.stringify({
      ...sealed,
      ciphertextBase64: btoa('corrupted-ciphertext'),
    });
    const storageCorruptCt = makeMemoryStorage({ [STORAGE_KEY]: corruptedEnvelope });
    const resCorruptCt = await loadProtectedWorkspace({
      isTauri: false,
      storageKey: STORAGE_KEY,
      storage: storageCorruptCt,
      loadNative: async () => ({ ok: true, data: null }),
      saveNative: async () => ({ ok: false, error: 'unused' }),
      keyProvider,
    });
    expect(resCorruptCt.status).toBe('recovery_required');
    if (resCorruptCt.status === 'recovery_required') {
      expect(resCorruptCt.reason).toBe('corrupted_workspace');
      expect(resCorruptCt.dataPreserved).toBe(true);
    }
    expect(storageCorruptCt.getItem(STORAGE_KEY)).toBe(corruptedEnvelope);
  });
});

describe('Phase 5 - Task 2: Prevent insecure plaintext fallback during migration', () => {
  it('migrates legacy plaintext workspace to verified sealed storage without leaking secrets', async () => {
    const storage = makeMemoryStorage({ [STORAGE_KEY]: SAMPLE_WORKSPACE });
    const keyProvider = makeMemoryKeyProvider();
    const adapters = {
      isTauri: false,
      storageKey: STORAGE_KEY,
      storage,
      loadNative: async () => ({ ok: true as const, data: null }),
      saveNative: async () => ({ ok: false as const, error: 'unused' }),
      keyProvider,
    };

    const res = await loadProtectedWorkspace(adapters);
    expect(res).toEqual({ status: 'ok', workspaceJson: SAMPLE_WORKSPACE });

    const storedAfter = storage.getItem(STORAGE_KEY);
    expect(storedAfter).not.toBeNull();
    expect(storedAfter).not.toContain('SUPER_SECRET_PRIVATE_KEY_D');
    expect(storedAfter).not.toContain('ROOM_KEY_SECRET_BASE64_0123456789ABCDEF');
    expect(isSealedWorkspaceEnvelope(JSON.parse(storedAfter!))).toBe(true);

    // Subsequent load unseals cleanly.
    expect(await loadProtectedWorkspace(adapters)).toEqual({
      status: 'ok',
      workspaceJson: SAMPLE_WORKSPACE,
    });
  });

  it('blocks execution and preserves plaintext data when IndexedDB or crypto fails during migration, and allows retry later', async () => {
    const storage = makeMemoryStorage({ [STORAGE_KEY]: SAMPLE_WORKSPACE });
    let failProvider = true;
    const realProvider = makeMemoryKeyProvider();
    const flakyProvider: DeviceWrapKeyProvider = {
      getExistingKey: async () => {
        if (failProvider) throw new Error('IndexedDB unavailable');
        return realProvider.getExistingKey();
      },
      getOrCreateKey: async () => {
        if (failProvider) throw new Error('IndexedDB unavailable');
        return realProvider.getOrCreateKey();
      },
    };

    const adapters = {
      isTauri: false,
      storageKey: STORAGE_KEY,
      storage,
      loadNative: async () => ({ ok: true as const, data: null }),
      saveNative: async () => ({ ok: false as const, error: 'unused' }),
      keyProvider: flakyProvider,
    };

    // First attempt: IndexedDB unavailable -> migration fails closed, plaintext preserved.
    const failedRes = await loadProtectedWorkspace(adapters);
    expect(failedRes.status).toBe('recovery_required');
    if (failedRes.status === 'recovery_required') {
      expect(failedRes.reason).toBe('migration_failed');
      expect(failedRes.dataPreserved).toBe(true);
    }
    expect(storage.getItem(STORAGE_KEY)).toBe(SAMPLE_WORKSPACE);

    // Encryption API failure (e.g., unusable CryptoKey causes crypto.subtle.encrypt to reject).
    const badCryptoProvider: DeviceWrapKeyProvider = {
      getExistingKey: async () => null,
      getOrCreateKey: async () => ({ broken: true } as unknown as CryptoKey),
    };
    const cryptoFailRes = await loadProtectedWorkspace({
      ...adapters,
      keyProvider: badCryptoProvider,
    });
    expect(cryptoFailRes.status).toBe('recovery_required');
    if (cryptoFailRes.status === 'recovery_required') {
      expect(cryptoFailRes.reason).toBe('migration_failed');
    }
    expect(storage.getItem(STORAGE_KEY)).toBe(SAMPLE_WORKSPACE);

    // Restart after failed migration while provider is still unavailable -> still blocked.
    const restartFailed = await loadProtectedWorkspace(adapters);
    expect(restartFailed.status).toBe('recovery_required');
    expect(storage.getItem(STORAGE_KEY)).toBe(SAMPLE_WORKSPACE);

    // Provider becomes available -> retrying migration succeeds cleanly!
    failProvider = false;
    const retried = await loadProtectedWorkspace(adapters);
    expect(retried).toEqual({ status: 'ok', workspaceJson: SAMPLE_WORKSPACE });
    expect(isSealedWorkspaceEnvelope(JSON.parse(storage.getItem(STORAGE_KEY)!))).toBe(true);
  });

  it('preserves original workspace on storage quota or write-verification failure during migration', async () => {
    // 1. Storage quota exceeded on setItem.
    const quotaStorage: KeyValueStorage = {
      getItem: (key) => (key === STORAGE_KEY ? SAMPLE_WORKSPACE : null),
      setItem: () => {
        throw new Error('QuotaExceededError');
      },
      removeItem: () => {},
    };
    const quotaRes = await loadProtectedWorkspace({
      isTauri: false,
      storageKey: STORAGE_KEY,
      storage: quotaStorage,
      loadNative: async () => ({ ok: true, data: null }),
      saveNative: async () => ({ ok: false, error: 'unused' }),
      keyProvider: makeMemoryKeyProvider(),
    });
    expect(quotaRes.status).toBe('recovery_required');
    if (quotaRes.status === 'recovery_required') {
      expect(quotaRes.reason).toBe('migration_failed');
      expect(quotaRes.message).toContain('QuotaExceededError');
    }
    expect(quotaStorage.getItem(STORAGE_KEY)).toBe(SAMPLE_WORKSPACE);

    // 2. Partial/corrupted write verification failure restores original legacy plaintext.
    let storedValue: string | null = SAMPLE_WORKSPACE;
    let corruptWrites = true;
    const flakyWriteStorage: KeyValueStorage = {
      getItem: (key) => (key === STORAGE_KEY ? storedValue : null),
      setItem: (key, value) => {
        if (key === STORAGE_KEY) {
          storedValue = corruptWrites && value !== SAMPLE_WORKSPACE ? '{"corrupt":true}' : value;
        }
      },
      removeItem: (key) => {
        if (key === STORAGE_KEY) storedValue = null;
      },
    };
    const keyProvider = makeMemoryKeyProvider();
    const verifyFailRes = await loadProtectedWorkspace({
      isTauri: false,
      storageKey: STORAGE_KEY,
      storage: flakyWriteStorage,
      loadNative: async () => ({ ok: true, data: null }),
      saveNative: async () => ({ ok: false, error: 'unused' }),
      keyProvider,
    });
    expect(verifyFailRes.status).toBe('recovery_required');
    expect(storedValue).toBe(SAMPLE_WORKSPACE);

    // Once storage writes cleanly, retry succeeds.
    corruptWrites = false;
    const retryOk = await loadProtectedWorkspace({
      isTauri: false,
      storageKey: STORAGE_KEY,
      storage: flakyWriteStorage,
      loadNative: async () => ({ ok: true, data: null }),
      saveNative: async () => ({ ok: false, error: 'unused' }),
      keyProvider,
    });
    expect(retryOk).toEqual({ status: 'ok', workspaceJson: SAMPLE_WORKSPACE });
  });
});

describe('Phase 5 - Task 4: Tauri native persistence, migration, and sealed save checks', () => {
  it('Tauri mode saves only to DPAPI store, never duplicates to localStorage, and fails closed on native errors', async () => {
    const storage = makeMemoryStorage();
    let nativeBlob: string | null = null;
    const adapters = {
      isTauri: true,
      storageKey: STORAGE_KEY,
      storage,
      loadNative: async () => ({ ok: true as const, data: nativeBlob }),
      saveNative: async (json: string) => {
        nativeBlob = json;
        return { ok: true as const };
      },
    };

    const res = await saveProtectedWorkspace(SAMPLE_WORKSPACE, adapters);
    expect(res.ok).toBe(true);
    expect(nativeBlob).toBe(SAMPLE_WORKSPACE);
    expect(storage.getItem(STORAGE_KEY)).toBeNull();

    // Unsupported/failed native load returns recovery_required instead of empty/first-run.
    const failedNative = await loadProtectedWorkspace({
      ...adapters,
      loadNative: async () => ({
        ok: false,
        error: 'secure native storage is unsupported on this platform',
      }),
    });
    expect(failedNative.status).toBe('recovery_required');
    if (failedNative.status === 'recovery_required') {
      expect(failedNative.reason).toBe('native_storage_error');
    }
  });

  it('Tauri mode migrates legacy localStorage only after verified write and preserves data on error', async () => {
    const storageFail = makeMemoryStorage({ [STORAGE_KEY]: SAMPLE_WORKSPACE });
    const resFail = await loadProtectedWorkspace({
      isTauri: true,
      storageKey: STORAGE_KEY,
      storage: storageFail,
      loadNative: async () => ({ ok: true, data: null }),
      saveNative: async () => ({ ok: false, error: 'Windows DPAPI protection failed' }),
    });
    expect(resFail.status).toBe('recovery_required');
    if (resFail.status === 'recovery_required') {
      expect(resFail.reason).toBe('migration_failed');
      expect(resFail.dataPreserved).toBe(true);
    }
    expect(storageFail.getItem(STORAGE_KEY)).toBe(SAMPLE_WORKSPACE);

    const storageOk = makeMemoryStorage({ [STORAGE_KEY]: SAMPLE_WORKSPACE });
    let nativeBlob: string | null = null;
    const resOk = await loadProtectedWorkspace({
      isTauri: true,
      storageKey: STORAGE_KEY,
      storage: storageOk,
      loadNative: async () => ({ ok: true, data: nativeBlob }),
      saveNative: async (json) => {
        nativeBlob = json;
        return { ok: true };
      },
    });
    expect(resOk).toEqual({ status: 'ok', workspaceJson: SAMPLE_WORKSPACE });
    expect(nativeBlob).toBe(SAMPLE_WORKSPACE);
    expect(storageOk.getItem(STORAGE_KEY)).toBeNull();
  });

  it('refuses plaintext fallback when browser saveProtectedWorkspace cannot access keystore', async () => {
    const storage = makeMemoryStorage();
    const brokenProvider: DeviceWrapKeyProvider = {
      getExistingKey: async () => {
        throw new Error('IndexedDB disabled');
      },
      getOrCreateKey: async () => {
        throw new Error('IndexedDB disabled');
      },
    };
    const res = await saveProtectedWorkspace(SAMPLE_WORKSPACE, {
      isTauri: false,
      storageKey: STORAGE_KEY,
      storage,
      loadNative: async () => ({ ok: true, data: null }),
      saveNative: async () => ({ ok: false, error: 'unused' }),
      keyProvider: brokenProvider,
    });
    expect(res.ok).toBe(false);
    expect(storage.getItem(STORAGE_KEY)).toBeNull();
    expect(await unsealWorkspacePayload({
      format: 'devchat-workspace-sealed-v1',
      ivBase64: btoa('0123456789ab'),
      ciphertextBase64: btoa('0123456789abcdef0123'),
    }, makeMemoryKeyProvider()).catch((e) => e.message)).toContain('not found');
  });

  it('preserves previously saved native workspace and surfaces error when save exceeds native size limit', async () => {
    const storage = makeMemoryStorage();
    let nativeBlob: string | null = SAMPLE_WORKSPACE;
    const maxBytes = 16 * 1024 * 1024;
    const oversizedJson = JSON.stringify({ data: 'x'.repeat(maxBytes + 10) });

    const res = await saveProtectedWorkspace(oversizedJson, {
      isTauri: true,
      storageKey: STORAGE_KEY,
      storage,
      loadNative: async () => ({ ok: true, data: nativeBlob }),
      saveNative: async (json) => {
        if (json.length > maxBytes) {
          return { ok: false, error: 'Workspace payload size is out of bounds.' };
        }
        nativeBlob = json;
        return { ok: true };
      },
    });

    expect(res.ok).toBe(false);
    expect(res.error).toContain('Workspace payload size is out of bounds.');
    expect(nativeBlob).toBe(SAMPLE_WORKSPACE);

    const reloaded = await loadProtectedWorkspace({
      isTauri: true,
      storageKey: STORAGE_KEY,
      storage,
      loadNative: async () => ({ ok: true, data: nativeBlob }),
      saveNative: async () => ({ ok: true }),
    });
    expect(reloaded).toEqual({ status: 'ok', workspaceJson: SAMPLE_WORKSPACE });
  });
});
