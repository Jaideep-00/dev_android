import { describe, it, expect, beforeEach } from 'vitest';
import { MAX_TEXT_MESSAGE_BYTES } from './types';
import {
  IDENTITY_BACKUP_ITERATIONS,
  IDENTITY_BACKUP_V1_FORMAT,
  IDENTITY_BACKUP_V2_FORMAT,
  computePublicKeyFingerprint,
  decryptRoomPayload,
  encryptRoomPayload,
  exportEncryptedIdentityBackup,
  formatPublicKeyFingerprint,
  generateIdentityKeypair,
  generateRoomKeyBase64,
  importEncryptedIdentityBackup,
  normalizePublicKeyFingerprint,
  parsePublicKeyFingerprint,
  signPayload,
  signPeerRelayEnvelope,
  verifyPayload,
  verifyPeerRelayEnvelope,
} from './crypto';

describe('crypto - AES-GCM encryption/decryption', () => {
  let roomKey: string;
  const aad = 'room1:1:alice:42';
  const plaintext = 'Hello, encrypted LAN world!';

  beforeEach(() => {
    roomKey = generateRoomKeyBase64();
  });

  it('encrypts and decrypts correctly (roundtrip)', async () => {
    const ciphertextHex = await encryptRoomPayload(roomKey, aad, plaintext);
    const decrypted = await decryptRoomPayload(roomKey, aad, ciphertextHex);
    expect(decrypted).toBe(plaintext);
  });

  it('rejects wrong AAD (AAD binding)', async () => {
    const ciphertextHex = await encryptRoomPayload(roomKey, aad, plaintext);
    await expect(decryptRoomPayload(roomKey, 'room1:2:alice:42', ciphertextHex)).rejects.toThrow();
  });

  it('rejects wrong key', async () => {
    const ciphertextHex = await encryptRoomPayload(roomKey, aad, plaintext);
    const wrongKey = generateRoomKeyBase64();
    await expect(decryptRoomPayload(wrongKey, aad, ciphertextHex)).rejects.toThrow();
  });

  it('rejects tampered ciphertext', async () => {
    const ciphertextHex = await encryptRoomPayload(roomKey, aad, plaintext);
    const flipped = (parseInt(ciphertextHex.slice(-2), 16) ^ 0xff).toString(16).padStart(2, '0');
    const tampered = ciphertextHex.slice(0, -2) + flipped;
    await expect(decryptRoomPayload(roomKey, aad, tampered)).rejects.toThrow();
  });

  it('rejects empty ciphertext', async () => {
    await expect(decryptRoomPayload(roomKey, aad, '')).rejects.toThrow('Invalid ciphertext: empty or not a string');
  });

  it('rejects non-hex ciphertext', async () => {
    await expect(decryptRoomPayload(roomKey, aad, 'not-hex!')).rejects.toThrow('Invalid ciphertext: contains non-hex characters');
  });

  it('rejects odd-length hex ciphertext', async () => {
    await expect(decryptRoomPayload(roomKey, aad, 'abc')).rejects.toThrow('Invalid ciphertext: hex string must have even length');
  });

  it('rejects too-short ciphertext (less than IV+tag)', async () => {
    const shortHex = '00'.repeat(10); // Only 10 bytes, need at least 28
    await expect(decryptRoomPayload(roomKey, aad, shortHex)).rejects.toThrow('Ciphertext too short');
  });

  it('rejects too-long ciphertext (over 64KB + overhead)', async () => {
    const largePlaintext = 'x'.repeat(70 * 1024); // Over 64KB
    const ciphertextHex = await encryptRoomPayload(roomKey, aad, largePlaintext);
    // Manually craft an oversized ciphertext by padding
    const oversized = ciphertextHex + '00'.repeat(10000);
    await expect(decryptRoomPayload(roomKey, aad, oversized)).rejects.toThrow('Ciphertext too long');
  });

  it('rejects invalid room key (not base64)', async () => {
    const ciphertextHex = await encryptRoomPayload(roomKey, aad, plaintext);
    await expect(decryptRoomPayload('not-base64!', aad, ciphertextHex)).rejects.toThrow('Invalid room key: not valid base64');
  });

  it('rejects invalid room key (wrong byte length)', async () => {
    const ciphertextHex = await encryptRoomPayload(roomKey, aad, plaintext);
    // 16-byte key instead of 32
    const shortKey = btoa(String.fromCharCode(...new Uint8Array(16).fill(0)));
    await expect(decryptRoomPayload(shortKey, aad, ciphertextHex)).rejects.toThrow('Invalid room key: must be 32 bytes');
  });

  it('rejects empty AAD', async () => {
    const ciphertextHex = await encryptRoomPayload(roomKey, aad, plaintext);
    await expect(decryptRoomPayload(roomKey, '', ciphertextHex)).rejects.toThrow('Invalid AAD: must be non-empty string');
  });

  it('produces different ciphertext each time (random IV)', async () => {
    const ct1 = await encryptRoomPayload(roomKey, aad, plaintext);
    const ct2 = await encryptRoomPayload(roomKey, aad, plaintext);
    expect(ct1).not.toBe(ct2);
    // Both should decrypt to same plaintext
    expect(await decryptRoomPayload(roomKey, aad, ct1)).toBe(plaintext);
    expect(await decryptRoomPayload(roomKey, aad, ct2)).toBe(plaintext);
  });

  it('handles empty plaintext', async () => {
    const ciphertextHex = await encryptRoomPayload(roomKey, aad, '');
    const decrypted = await decryptRoomPayload(roomKey, aad, ciphertextHex);
    expect(decrypted).toBe('');
  });

  it('handles unicode plaintext', async () => {
    const unicodeText = 'Hello 世界 🌍 émojis';
    const ciphertextHex = await encryptRoomPayload(roomKey, aad, unicodeText);
    const decrypted = await decryptRoomPayload(roomKey, aad, ciphertextHex);
    expect(decrypted).toBe(unicodeText);
  });

  it('handles large plaintext up to MAX_TEXT_MESSAGE_BYTES', async () => {
    const largeText = 'x'.repeat(MAX_TEXT_MESSAGE_BYTES);
    const ciphertextHex = await encryptRoomPayload(roomKey, aad, largeText);
    const decrypted = await decryptRoomPayload(roomKey, aad, ciphertextHex);
    expect(decrypted).toBe(largeText);
  });
});

describe('crypto - ECDSA signing/verification', () => {
  let identity: Awaited<ReturnType<typeof generateIdentityKeypair>>;

  beforeEach(async () => {
    identity = await generateIdentityKeypair('Test User');
  });

  it('signs and verifies correctly', async () => {
    const payload = 'test payload';
    const sig = await signPayload(identity.privateKeyJwk, payload);
    const valid = await verifyPayload(identity.publicKeyJwk, payload, sig);
    expect(valid).toBe(true);
  });

  it('rejects tampered payload', async () => {
    const payload = 'test payload';
    const sig = await signPayload(identity.privateKeyJwk, payload);
    const valid = await verifyPayload(identity.publicKeyJwk, 'tampered payload', sig);
    expect(valid).toBe(false);
  });

  it('rejects tampered signature', async () => {
    const payload = 'test payload';
    const sig = await signPayload(identity.privateKeyJwk, payload);
    const flipped = (parseInt(sig.slice(-2), 16) ^ 0xff).toString(16).padStart(2, '0');
    const tamperedSig = sig.slice(0, -2) + flipped;
    const valid = await verifyPayload(identity.publicKeyJwk, payload, tamperedSig);
    expect(valid).toBe(false);
  });

  it('rejects signature from different key', async () => {
    const identity2 = await generateIdentityKeypair('Test User 2');
    const payload = 'test payload';
    const sig = await signPayload(identity.privateKeyJwk, payload);
    const valid = await verifyPayload(identity2.publicKeyJwk, payload, sig);
    expect(valid).toBe(false);
  });
});

describe('crypto - Phase 8.1 versioned identity backup and public-key fingerprints', () => {
  it('computes, normalizes, and formats full SHA-256 public-key fingerprints', async () => {
    const identity = await generateIdentityKeypair('Alice');
    const fp = await computePublicKeyFingerprint(identity.publicKeyJwk);
    expect(fp).toMatch(/^[0-9a-f]{64}$/);
    expect(fp.startsWith(identity.authorId)).toBe(true);
    const formatted = formatPublicKeyFingerprint(fp);
    expect(normalizePublicKeyFingerprint(formatted)).toBe(fp);
    expect(parsePublicKeyFingerprint(formatted)).toBe(fp);
    expect(parsePublicKeyFingerprint('too-short')).toBeNull();
    expect(parsePublicKeyFingerprint('z'.repeat(64))).toBeNull();
  });

  it('exports v2 backup with 600k PBKDF2-SHA256 iterations, random salt/IV, and restores identically', async () => {
    const identity = await generateIdentityKeypair('Backup Alice', '192.168.1.42:4000');
    const passphrase = 'correct horse battery staple';

    const backupA = await exportEncryptedIdentityBackup(identity, passphrase);
    const backupB = await exportEncryptedIdentityBackup(identity, passphrase);

    expect(backupA.format).toBe(IDENTITY_BACKUP_V2_FORMAT);
    expect(backupA.version).toBe(2);
    expect(backupA.kdf).toBe('PBKDF2-SHA256');
    expect(backupA.hash).toBe('SHA-256');
    expect(backupA.iterations).toBe(IDENTITY_BACKUP_ITERATIONS);
    expect(backupA.iterations).toBe(600_000);
    expect(backupA.cipher).toBe('AES-256-GCM');
    expect(backupA.saltBase64).not.toBe(backupB.saltBase64);
    expect(backupA.ivBase64).not.toBe(backupB.ivBase64);
    expect(JSON.stringify(backupA)).not.toContain(identity.authorId);
    expect(JSON.stringify(backupA)).not.toContain(String(identity.privateKeyJwk.d));

    const restored = await importEncryptedIdentityBackup(backupA, passphrase);
    expect(restored.authorId).toBe(identity.authorId);
    expect(restored.displayName).toBe(identity.displayName);
    expect(restored.privateKeyJwk.d).toBe(identity.privateKeyJwk.d);
  });

  it('preserves compatibility with legacy v1 backups (120k PBKDF2-SHA256)', async () => {
    const identity = await generateIdentityKeypair('Legacy User');
    const passphrase = 'legacy-passphrase-123';
    const salt = new Uint8Array(16).fill(7);
    const iv = new Uint8Array(12).fill(9);
    const baseKey = await crypto.subtle.importKey(
      'raw',
      new TextEncoder().encode(passphrase),
      'PBKDF2',
      false,
      ['deriveKey'],
    );
    const key = await crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt, iterations: 120_000, hash: 'SHA-256' },
      baseKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt'],
    );
    const ct = new Uint8Array(
      await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv },
        key,
        new TextEncoder().encode(JSON.stringify(identity)),
      ),
    );
    const toB64 = (bytes: Uint8Array) => Buffer.from(bytes).toString('base64');
    const legacyBackup = {
      format: IDENTITY_BACKUP_V1_FORMAT,
      saltBase64: toB64(salt),
      ivBase64: toB64(iv),
      ciphertextBase64: toB64(ct),
      exportedAt: new Date().toISOString(),
    };

    const restored = await importEncryptedIdentityBackup(legacyBackup, passphrase);
    expect(restored.authorId).toBe(identity.authorId);
    expect(restored.displayName).toBe('Legacy User');
  });

  it('rejects wrong password, corrupted salt/IV/ciphertext, weak KDF parameters, unsupported versions, and mismatched identity binding', async () => {
    const identity = await generateIdentityKeypair('Strict User');
    const passphrase = 'strong-passphrase-99';
    const backup = await exportEncryptedIdentityBackup(identity, passphrase);

    await expect(importEncryptedIdentityBackup(backup, 'wrong-password')).rejects.toThrow(
      /passphrase|corrupted/i,
    );

    await expect(
      importEncryptedIdentityBackup({ ...backup, format: 'devchat-identity-backup-v99' }, passphrase),
    ).rejects.toThrow(/unsupported/i);

    await expect(
      importEncryptedIdentityBackup({ ...backup, iterations: 50_000 }, passphrase),
    ).rejects.toThrow(/KDF parameters/i);

    await expect(
      importEncryptedIdentityBackup({ ...backup, kdf: 'PBKDF2-SHA1' }, passphrase),
    ).rejects.toThrow(/KDF/i);

    await expect(
      importEncryptedIdentityBackup(
        { ...backup, saltBase64: Buffer.from(new Uint8Array(8)).toString('base64') },
        passphrase,
      ),
    ).rejects.toThrow(/salt length/);

    await expect(
      importEncryptedIdentityBackup(
        { ...backup, ivBase64: Buffer.from(new Uint8Array(8)).toString('base64') },
        passphrase,
      ),
    ).rejects.toThrow(/IV length/);

    await expect(
      importEncryptedIdentityBackup(
        { ...backup, ciphertextBase64: Buffer.from(new Uint8Array(8)).toString('base64') },
        passphrase,
      ),
    ).rejects.toThrow(/ciphertext/);

    // Encrypt a payload whose authorId does not match its publicKeyJwk.
    const badIdentity = { ...identity, authorId: '0'.repeat(32) };
    const forgedBackup = await exportEncryptedIdentityBackup(badIdentity, passphrase);
    await expect(importEncryptedIdentityBackup(forgedBackup, passphrase)).rejects.toThrow(
      /authorId does not match/i,
    );
  });
});

describe('crypto - peer relay envelope signatures', () => {
  const envelopeBase = {
    version: 1,
    roomId: 'room-1',
    senderId: 'sender-1',
    targetId: 'target-1',
    relayPeerId: 'relay-1',
    hopCount: 1,
    frameId: 'frame-1',
    opaquePayloadJson: '{"type":"data","ciphertextHex":"deadbeef"}',
    epoch: 3,
  };

  it('roundtrips a valid signature', async () => {
    const identity = await generateIdentityKeypair('alice');
    const signatureHex = await signPeerRelayEnvelope(identity.privateKeyJwk, envelopeBase);
    expect(signatureHex).toMatch(/^[0-9a-f]{128}$/);
    await expect(
      verifyPeerRelayEnvelope(identity.publicKeyJwk, { ...envelopeBase, signatureHex }),
    ).resolves.toBe(true);
  });

  it('rejects a tampered payload', async () => {
    const identity = await generateIdentityKeypair('alice');
    const signatureHex = await signPeerRelayEnvelope(identity.privateKeyJwk, envelopeBase);
    await expect(
      verifyPeerRelayEnvelope(identity.publicKeyJwk, {
        ...envelopeBase,
        opaquePayloadJson: '{"type":"data","ciphertextHex":"cafebabe"}',
        signatureHex,
      }),
    ).resolves.toBe(false);
  });

  it('rejects a signature from a different identity', async () => {
    const alice = await generateIdentityKeypair('alice');
    const mallory = await generateIdentityKeypair('mallory');
    const signatureHex = await signPeerRelayEnvelope(mallory.privateKeyJwk, envelopeBase);
    await expect(
      verifyPeerRelayEnvelope(alice.publicKeyJwk, { ...envelopeBase, signatureHex }),
    ).resolves.toBe(false);
  });
});