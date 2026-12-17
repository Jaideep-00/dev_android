import { sha256 } from '@noble/hashes/sha2.js';
import { MAX_TEXT_MESSAGE_BYTES, type AuthorId, type LocalIdentity, type RoomId } from './types';

const SHORT_FINGERPRINT_ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

const SHARED_TEXT_ENCODER = new TextEncoder();
const MAX_CRYPTO_CACHE_ENTRIES = 128;
const ecdsaKeyCache = new Map<string, Promise<CryptoKey>>();
const aesKeyCache = new Map<string, Promise<CryptoKey>>();
const authorIdCache = new Map<string, Promise<AuthorId>>();

function setBoundedCache<K, V>(map: Map<K, V>, key: K, val: V): void {
  if (map.has(key)) {
    map.delete(key);
  } else if (map.size >= MAX_CRYPTO_CACHE_ENTRIES) {
    const oldest = map.keys().next().value;
    if (oldest !== undefined) map.delete(oldest);
  }
  map.set(key, val);
}

/** Fast chunked Base64 encoder avoiding single-byte string concatenation bottlenecks. */
export function fastBytesToBase64(bytes: Uint8Array): string {
  const withToBase64 = bytes as Uint8Array & { toBase64?: () => string };
  if (typeof withToBase64.toBase64 === 'function') {
    return withToBase64.toBase64();
  }
  let binary = '';
  const step = 0x8000;
  for (let i = 0; i < bytes.length; i += step) {
    const sub = bytes.subarray(i, Math.min(i + step, bytes.length));
    binary += String.fromCharCode.apply(null, sub as unknown as number[]);
  }
  return btoa(binary);
}

/** Fast Base64 decoder avoiding naive per-character re-encoding allocations. */
export function fastBase64ToBytes(b64: string): Uint8Array<ArrayBuffer> {
  const ctor = Uint8Array as typeof Uint8Array & {
    fromBase64?: (src: string) => Uint8Array<ArrayBuffer>;
  };
  if (typeof ctor.fromBase64 === 'function') {
    return ctor.fromBase64(b64);
  }
  const binary = atob(b64);
  const buffer = new ArrayBuffer(binary.length);
  const out = new Uint8Array(buffer);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

function bytesToBase64(bytes: Uint8Array): string {
  return fastBytesToBase64(bytes);
}

function base64ToBytes(b64: string): Uint8Array<ArrayBuffer> {
  return fastBase64ToBytes(b64);
}

function hexToBytes(hex: string): Uint8Array<ArrayBuffer> {
  const buffer = new ArrayBuffer(hex.length / 2);
  const out = new Uint8Array(buffer);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/** Returns true when `value` is a lowercase/uppercase hex string of `byteLength` bytes. */
export function isHexString(value: unknown, byteLength?: number): value is string {
  if (typeof value !== 'string' || value.length === 0 || value.length % 2 !== 0) return false;
  if (byteLength !== undefined && value.length !== byteLength * 2) return false;
  return /^[0-9a-fA-F]+$/.test(value);
}

/** ECDSA P-256 signatures produced by Web Crypto are raw r||s (64 bytes / 128 hex chars). */
export function isValidEcdsaSignatureHex(value: unknown): value is string {
  return isHexString(value, 64);
}

/** HMAC-SHA256 proofs are 32 bytes / 64 hex chars. */
export function isValidHmacProofHex(value: unknown): value is string {
  return isHexString(value, 32);
}

/**
 * Derives a fixed HMAC key from a room join code.
 *
 * The join code itself is never placed on the wire. Peers prove knowledge of it
 * by producing an HMAC over a fresh request nonce, which the host can verify for
 * each open room it owns.
 */
async function deriveJoinCodeKey(
  canonicalCode: string,
  usage: KeyUsage[],
): Promise<CryptoKey> {
  const normalized = canonicalCode.replace(/[-\s]/g, '').toUpperCase();
  const digest = await crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(`devchat:join-code:v1:${normalized}`),
  );
  return crypto.subtle.importKey('raw', digest, { name: 'HMAC', hash: 'SHA-256' }, false, usage);
}

function joinProofMessage(
  senderId: AuthorId,
  displayName: string,
  requestId: string,
  timestampMs: number,
): string {
  // JSON array encoding is unambiguous for these primitive values.
  return `devchat:join-request:v1:${JSON.stringify([senderId, displayName, requestId, timestampMs])}`;
}

/** HMAC-SHA256 over an arbitrary, already-canonical message using the join code. */
export async function createJoinCodeMac(
  canonicalCode: string,
  message: string,
): Promise<string> {
  const key = await deriveJoinCodeKey(canonicalCode, ['sign']);
  const signature = await crypto.subtle.sign(
    'HMAC',
    key,
    new TextEncoder().encode(message),
  );
  return bytesToHex(new Uint8Array(signature));
}

/** Verifies an HMAC-SHA256 join-code proof in constant time via Web Crypto. */
export async function verifyJoinCodeMac(
  canonicalCode: string,
  message: string,
  macHex: string,
): Promise<boolean> {
  if (!isValidHmacProofHex(macHex)) return false;
  try {
    const key = await deriveJoinCodeKey(canonicalCode, ['verify']);
    return await crypto.subtle.verify(
      'HMAC',
      key,
      hexToBytes(macHex),
      new TextEncoder().encode(message),
    );
  } catch {
    return false;
  }
}

/** Creates a proof of knowledge of the join code without transmitting the code. */
export async function createJoinRequestProof(
  canonicalCode: string,
  senderId: AuthorId,
  displayName: string,
  requestId: string,
  timestampMs: number,
): Promise<string> {
  return createJoinCodeMac(
    canonicalCode,
    joinProofMessage(senderId, displayName, requestId, timestampMs),
  );
}

/** Verifies a join-code proof in constant time via Web Crypto. */
export async function verifyJoinRequestProof(
  canonicalCode: string,
  senderId: AuthorId,
  displayName: string,
  requestId: string,
  timestampMs: number,
  proofHex: string,
): Promise<boolean> {
  return verifyJoinCodeMac(
    canonicalCode,
    joinProofMessage(senderId, displayName, requestId, timestampMs),
    proofHex,
  );
}

export function randomRoomId(): RoomId {
  const buf = new Uint8Array(16);
  crypto.getRandomValues(buf);
  return bytesToHex(buf);
}

export function generateRoomKeyBase64(): string {
  const raw = new Uint8Array(32);
  crypto.getRandomValues(raw);
  return bytesToBase64(raw);
}

/**
 * Derives the full 32-byte (64 hex char) SHA-256 fingerprint for an EC P-256 public key.
 */
export async function computePublicKeyFingerprint(publicKeyJwk: JsonWebKey): Promise<string> {
  if (
    !publicKeyJwk ||
    publicKeyJwk.kty !== 'EC' ||
    publicKeyJwk.crv !== 'P-256' ||
    typeof publicKeyJwk.x !== 'string' ||
    typeof publicKeyJwk.y !== 'string'
  ) {
    throw new Error('Invalid identity public key: expected EC P-256 JWK');
  }
  const pubRaw = new TextEncoder().encode(
    JSON.stringify({ x: publicKeyJwk.x, y: publicKeyJwk.y }),
  );
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', pubRaw));
  return bytesToHex(digest);
}

export function normalizePublicKeyFingerprint(raw: string): string {
  return raw.replace(/[-\s:]/g, '').toLowerCase();
}

export function parsePublicKeyFingerprint(raw: string): string | null {
  if (typeof raw !== 'string') return null;
  const clean = normalizePublicKeyFingerprint(raw);
  return /^[0-9a-f]{64}$/.test(clean) ? clean : null;
}

/**
 * Validates and normalizes a permanent Host DevChat ID (32-hex public-key-derived authorId).
 * Explicitly rejects temporary room slot labels (`:host`, `:1`, `:2`) and IP:port strings.
 */
export function parseHostDevChatId(
  raw: string,
): { ok: true; authorId: AuthorId } | { ok: false; error: string } {
  if (typeof raw !== 'string') {
    return { ok: false, error: 'Host DevChat ID is required.' };
  }
  const trimmed = raw.trim();
  if (!trimmed) {
    return { ok: false, error: 'Host DevChat ID is required.' };
  }
  if (/^:?(host|\d{1,6})$/i.test(trimmed)) {
    return {
      ok: false,
      error:
        'Room slots like ":host" or ":1" are room-local labels, not permanent DevChat IDs. Enter the host’s 32-character DevChat ID.',
    };
  }
  if (trimmed.includes(':') || trimmed.includes('.') || trimmed.includes('[')) {
    return {
      ok: false,
      error:
        'Enter the host’s permanent 32-character DevChat ID, not an IP address or port.',
    };
  }
  const normalized = trimmed.replace(/\s+/g, '').toLowerCase();
  if (!/^[0-9a-f]{32}$/.test(normalized)) {
    return {
      ok: false,
      error:
        'Host DevChat ID must be 32 hexadecimal characters (copy it from the host’s Profile or Invite card).',
    };
  }
  return { ok: true, authorId: normalized };
}

export function formatPublicKeyFingerprint(fingerprintHex: string): string {
  const clean = normalizePublicKeyFingerprint(fingerprintHex).toUpperCase();
  return clean.match(/.{1,4}/g)?.join('-') ?? clean;
}

/**
 * Encodes the leading 30 bits of a SHA-256 public-key digest (or verified AuthorId,
 * which is its first 128 bits) into a deterministic 6-character Crockford Base32
 * fingerprint, e.g. `7KQ2M9`.
 */
export function shortFingerprintFromDigestHex(hexStr: string): string {
  const clean = normalizePublicKeyFingerprint(hexStr);
  if (!/^[0-9a-f]{8,}$/.test(clean)) return '000000';
  const top32 = Number.parseInt(clean.slice(0, 8), 16) >>> 0;
  let bits = top32 >>> 2; // 30 bits = 6 Base32 symbols
  const chars = new Array<string>(6);
  for (let i = 5; i >= 0; i -= 1) {
    chars[i] = SHORT_FINGERPRINT_ALPHABET[bits & 0x1f];
    bits >>>= 5;
  }
  return chars.join('');
}

/**
 * Synchronously derives a member's 6-character public-key fingerprint (`7KQ2M9`)
 * directly from their EC P-256 public key when available (falling back to the
 * verified 128-bit `authorId` prefix only for legacy records without a JWK).
 */
export function computeShortMemberFingerprintSync(input: {
  publicKeyJwk?: JsonWebKey;
  authorId?: AuthorId;
}): string {
  const jwk = input.publicKeyJwk;
  if (
    jwk &&
    jwk.kty === 'EC' &&
    jwk.crv === 'P-256' &&
    typeof jwk.x === 'string' &&
    typeof jwk.y === 'string'
  ) {
    const pubRaw = SHARED_TEXT_ENCODER.encode(JSON.stringify({ x: jwk.x, y: jwk.y }));
    const digest = sha256(pubRaw);
    return shortFingerprintFromDigestHex(bytesToHex(digest));
  }
  return shortFingerprintFromDigestHex(input.authorId ?? '');
}

/** Derives a member's 6-character public-key fingerprint asynchronously via Web Crypto. */
export async function computeShortMemberFingerprint(publicKeyJwk: JsonWebKey): Promise<string> {
  const full = await computePublicKeyFingerprint(publicKeyJwk);
  return shortFingerprintFromDigestHex(full);
}

/** Formats a member label alongside their immutable public-key fingerprint (e.g. `Ravi · 7KQ2M9`). */
export function formatMemberWithFingerprint(
  displayName: string,
  input: { publicKeyJwk?: JsonWebKey; authorId?: AuthorId },
): string {
  return `${displayName} · ${computeShortMemberFingerprintSync(input)}`;
}

/**
 * Derives the stable author id (first 16 bytes of SHA-256 over the P-256
 * public coordinates) for an identity public key.
 *
 * Used both when creating an identity and when verifying that a peer's claimed
 * `authorId` actually matches the public key they presented.
 */
export async function deriveAuthorId(publicKeyJwk: JsonWebKey): Promise<AuthorId> {
  if (
    publicKeyJwk &&
    publicKeyJwk.kty === 'EC' &&
    publicKeyJwk.crv === 'P-256' &&
    typeof publicKeyJwk.x === 'string' &&
    typeof publicKeyJwk.y === 'string'
  ) {
    const cacheKey = `${publicKeyJwk.x}:${publicKeyJwk.y}`;
    const cached = authorIdCache.get(cacheKey);
    if (cached) return cached;
    const pending = computePublicKeyFingerprint(publicKeyJwk).then((fp) => fp.slice(0, 32));
    pending.catch(() => authorIdCache.delete(cacheKey));
    setBoundedCache(authorIdCache, cacheKey, pending);
    return pending;
  }
  const fullFingerprint = await computePublicKeyFingerprint(publicKeyJwk);
  return fullFingerprint.slice(0, 32);
}

export async function getCachedAesGcmKey(
  roomKeyBase64: string,
  usage: 'encrypt' | 'decrypt',
): Promise<CryptoKey> {
  const cacheKey = `${usage}:${roomKeyBase64}`;
  const cached = aesKeyCache.get(cacheKey);
  if (cached) return cached;
  const pending = crypto.subtle.importKey(
    'raw',
    fastBase64ToBytes(roomKeyBase64) as BufferSource,
    'AES-GCM',
    false,
    [usage],
  );
  pending.catch(() => aesKeyCache.delete(cacheKey));
  setBoundedCache(aesKeyCache, cacheKey, pending);
  return pending;
}

async function getCachedEcdsaKey(
  jwk: JsonWebKey,
  usage: 'sign' | 'verify',
): Promise<CryptoKey> {
  const cacheKey =
    typeof jwk.x === 'string' && typeof jwk.y === 'string'
      ? `${usage}:${jwk.x}:${jwk.y}:${typeof jwk.d === 'string' ? 'priv' : 'pub'}`
      : null;
  if (cacheKey) {
    const cached = ecdsaKeyCache.get(cacheKey);
    if (cached) return cached;
    const pending = crypto.subtle.importKey(
      'jwk',
      jwk,
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      [usage],
    );
    pending.catch(() => ecdsaKeyCache.delete(cacheKey));
    setBoundedCache(ecdsaKeyCache, cacheKey, pending);
    return pending;
  }
  return crypto.subtle.importKey(
    'jwk',
    jwk,
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    [usage],
  );
}

/** Generate an ECDSA P-256 identity keypair using real Web Crypto API. */
export async function generateIdentityKeypair(
  displayName: string,
  listenAddr: string = '',
): Promise<LocalIdentity> {
  const keyPair = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify'],
  );
  const publicKeyJwk = await crypto.subtle.exportKey('jwk', keyPair.publicKey);
  const privateKeyJwk = await crypto.subtle.exportKey('jwk', keyPair.privateKey);
  const authorId = await deriveAuthorId(publicKeyJwk);

  return {
    authorId,
    displayName: displayName.trim(),
    createdAtMs: Date.now(),
    publicKeyJwk,
    privateKeyJwk,
    listenAddr,
  };
}

export async function signPayload(privateKeyJwk: JsonWebKey, payload: string): Promise<string> {
  const key = await getCachedEcdsaKey(privateKeyJwk, 'sign');
  const data = SHARED_TEXT_ENCODER.encode(payload);
  const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, data);
  return bytesToHex(new Uint8Array(sig));
}

export async function verifyPayload(
  publicKeyJwk: JsonWebKey,
  payload: string,
  signatureHex: string,
): Promise<boolean> {
  try {
    const key = await getCachedEcdsaKey(publicKeyJwk, 'verify');
    const sigBytes = new Uint8Array(signatureHex.length / 2);
    for (let i = 0; i < sigBytes.length; i++) {
      sigBytes[i] = parseInt(signatureHex.slice(i * 2, i * 2 + 2), 16);
    }
    const data = SHARED_TEXT_ENCODER.encode(payload);
    return await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, sigBytes, data);
  } catch {
    return false;
  }
}

/** Real AES-256-GCM room message encryption bound to room/epoch/author/seq AAD. */
export async function encryptRoomPayload(
  roomKeyBase64: string,
  aad: string,
  plaintext: string,
): Promise<string> {
  const cryptoKey = await getCachedAesGcmKey(roomKeyBase64, 'encrypt');
  const iv = new Uint8Array(12);
  crypto.getRandomValues(iv);
  const ct = await crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv,
      additionalData: SHARED_TEXT_ENCODER.encode(aad),
    },
    cryptoKey,
    SHARED_TEXT_ENCODER.encode(plaintext),
  );
  const combined = new Uint8Array(iv.length + ct.byteLength);
  combined.set(iv, 0);
  combined.set(new Uint8Array(ct), iv.length);
  return bytesToHex(combined);
}

/** 5-minute rotating discovery token derived from room key via HMAC-SHA256. */
export async function deriveDiscoveryToken(
  roomKeyBase64: string,
  nowMs: number = Date.now(),
): Promise<string> {
  const windowId = Math.floor(nowMs / 1000 / 300);
  const keyBytes = base64ToBytes(roomKeyBase64) as BufferSource;
  const hmacKey = await crypto.subtle.importKey(
    'raw',
    keyBytes,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const msg = new TextEncoder().encode(`discover:${windowId}`);
  const mac = new Uint8Array(await crypto.subtle.sign('HMAC', hmacKey, msg));
  return bytesToHex(mac.slice(0, 8));
}

export const IDENTITY_BACKUP_V1_FORMAT = 'devchat-identity-backup-v1';
export const IDENTITY_BACKUP_V2_FORMAT = 'devchat-identity-backup-v2';
export const IDENTITY_BACKUP_ITERATIONS = 600_000;
const LEGACY_BACKUP_ITERATIONS = 120_000;
const MIN_BACKUP_ITERATIONS = 120_000;
const MAX_BACKUP_ITERATIONS = 5_000_000;
const BACKUP_V2_AAD = 'devchat-identity-backup-v2';

export interface EncryptedIdentityBackupV1 {
  format: typeof IDENTITY_BACKUP_V1_FORMAT;
  saltBase64: string;
  ivBase64: string;
  ciphertextBase64: string;
  exportedAt: string;
}

export interface EncryptedIdentityBackupV2 {
  format: typeof IDENTITY_BACKUP_V2_FORMAT;
  version: 2;
  kdf: 'PBKDF2-SHA256';
  hash: 'SHA-256';
  iterations: number;
  cipher: 'AES-256-GCM';
  saltBase64: string;
  ivBase64: string;
  ciphertextBase64: string;
  exportedAt: string;
}

export type EncryptedIdentityBackup = EncryptedIdentityBackupV1 | EncryptedIdentityBackupV2;

function decodeValidatedBase64(value: unknown, label: string): Uint8Array<ArrayBuffer> {
  if (typeof value !== 'string' || value.length === 0) {
    throw new Error(`Invalid backup ${label}: missing or empty.`);
  }
  try {
    return base64ToBytes(value);
  } catch {
    throw new Error(`Invalid backup ${label}: malformed Base64 encoding.`);
  }
}

/** Passphrase-encrypted identity backup using PBKDF2-SHA256 (600k iterations) + AES-256-GCM. */
export async function exportEncryptedIdentityBackup(
  identity: LocalIdentity,
  passphrase: string,
): Promise<EncryptedIdentityBackupV2> {
  if (typeof passphrase !== 'string' || passphrase.length === 0) {
    throw new Error('Backup passphrase cannot be empty.');
  }
  const salt = new Uint8Array(16);
  const iv = new Uint8Array(12);
  crypto.getRandomValues(salt);
  crypto.getRandomValues(iv);

  const baseKey = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(passphrase),
    'PBKDF2',
    false,
    ['deriveKey'],
  );
  const wrapKey = await crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: IDENTITY_BACKUP_ITERATIONS, hash: 'SHA-256' },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt'],
  );

  const encoded = new TextEncoder().encode(JSON.stringify(identity));
  const ct = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: new TextEncoder().encode(BACKUP_V2_AAD) },
    wrapKey,
    encoded,
  );

  return {
    format: IDENTITY_BACKUP_V2_FORMAT,
    version: 2,
    kdf: 'PBKDF2-SHA256',
    hash: 'SHA-256',
    iterations: IDENTITY_BACKUP_ITERATIONS,
    cipher: 'AES-256-GCM',
    saltBase64: bytesToBase64(salt),
    ivBase64: bytesToBase64(iv),
    ciphertextBase64: bytesToBase64(new Uint8Array(ct)),
    exportedAt: new Date().toISOString(),
  };
}

export async function importEncryptedIdentityBackup(
  backup: unknown,
  passphrase: string,
): Promise<LocalIdentity> {
  if (!backup || typeof backup !== 'object' || Array.isArray(backup)) {
    throw new Error('Malformed identity backup object.');
  }
  if (typeof passphrase !== 'string' || passphrase.length === 0) {
    throw new Error('Backup passphrase is required.');
  }

  const record = backup as Record<string, unknown>;
  let iterations: number;
  let aadBytes: Uint8Array<ArrayBuffer> | undefined;

  if (record.format === IDENTITY_BACKUP_V2_FORMAT) {
    if (
      record.version !== 2 ||
      record.kdf !== 'PBKDF2-SHA256' ||
      record.hash !== 'SHA-256' ||
      record.cipher !== 'AES-256-GCM' ||
      typeof record.iterations !== 'number' ||
      !Number.isSafeInteger(record.iterations) ||
      record.iterations < MIN_BACKUP_ITERATIONS ||
      record.iterations > MAX_BACKUP_ITERATIONS
    ) {
      throw new Error('Unsupported or unsafe backup v2 KDF parameters.');
    }
    iterations = record.iterations;
    aadBytes = new TextEncoder().encode(BACKUP_V2_AAD);
  } else if (record.format === IDENTITY_BACKUP_V1_FORMAT) {
    // Safe compatibility for legacy Phase 1-7 identity backups (120,000 PBKDF2 iterations, no AAD)
    iterations = LEGACY_BACKUP_ITERATIONS;
    aadBytes = undefined;
  } else {
    throw new Error('Unrecognized or unsupported backup file format.');
  }

  const salt = decodeValidatedBase64(record.saltBase64, 'salt');
  if (salt.length !== 16) {
    throw new Error('Invalid backup salt length (expected 16 bytes).');
  }
  const iv = decodeValidatedBase64(record.ivBase64, 'IV');
  if (iv.length !== 12) {
    throw new Error('Invalid backup IV length (expected 12 bytes).');
  }
  const ct = decodeValidatedBase64(record.ciphertextBase64, 'ciphertext');
  if (ct.length < 16 || ct.length > 64 * 1024) {
    throw new Error('Invalid backup ciphertext length.');
  }

  const baseKey = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(passphrase),
    'PBKDF2',
    false,
    ['deriveKey'],
  );
  const wrapKey = await crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt'],
  );

  let plain: ArrayBuffer;
  try {
    plain = await crypto.subtle.decrypt(
      aadBytes ? { name: 'AES-GCM', iv, additionalData: aadBytes } : { name: 'AES-GCM', iv },
      wrapKey,
      ct,
    );
  } catch {
    throw new Error('Failed to decrypt backup: incorrect passphrase or corrupted ciphertext.');
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder().decode(plain));
  } catch {
    throw new Error('Decrypted backup payload is not valid JSON.');
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('Decrypted backup does not contain a valid identity object.');
  }

  const id = parsed as Partial<LocalIdentity>;
  const integrity = await validateLocalIdentityIntegrity(id);
  if (!integrity.ok) {
    throw new Error(integrity.message);
  }
  return integrity.identity;
}

export type LocalIdentityIntegrityResult =
  | { ok: true; identity: LocalIdentity }
  | {
      ok: false;
      reason: 'invalid_structure' | 'key_mismatch' | 'author_id_mismatch' | 'sign_verify_failed';
      message: string;
    };

/**
 * Verifies full cryptographic consistency of a device-local identity:
 * 1. Valid displayName, EC P-256 public key (no `d`), and matching EC P-256 private key (`x`, `y`, `d`).
 * 2. Derived authorId matches `SHA-256(publicKeyJwk)[:32]`.
 * 3. Live ECDSA P-256 sign/verify roundtrip confirms keypair correspondence.
 */
export async function validateLocalIdentityIntegrity(
  candidate: unknown,
): Promise<LocalIdentityIntegrityResult> {
  if (!candidate || typeof candidate !== 'object' || Array.isArray(candidate)) {
    return {
      ok: false,
      reason: 'invalid_structure',
      message: 'Identity record is missing or malformed.',
    };
  }
  const id = candidate as Partial<LocalIdentity>;
  if (
    typeof id.authorId !== 'string' ||
    id.authorId.trim().length === 0 ||
    typeof id.displayName !== 'string' ||
    id.displayName.trim().length === 0 ||
    id.displayName.trim().length > 128 ||
    !id.publicKeyJwk ||
    !id.privateKeyJwk ||
    id.publicKeyJwk.kty !== 'EC' ||
    id.publicKeyJwk.crv !== 'P-256' ||
    typeof id.publicKeyJwk.x !== 'string' ||
    id.publicKeyJwk.x.length === 0 ||
    typeof id.publicKeyJwk.y !== 'string' ||
    id.publicKeyJwk.y.length === 0 ||
    typeof id.publicKeyJwk.d === 'string' ||
    id.privateKeyJwk.kty !== 'EC' ||
    id.privateKeyJwk.crv !== 'P-256' ||
    typeof id.privateKeyJwk.x !== 'string' ||
    typeof id.privateKeyJwk.y !== 'string' ||
    typeof id.privateKeyJwk.d !== 'string' ||
    id.privateKeyJwk.d.length === 0
  ) {
    return {
      ok: false,
      reason: 'invalid_structure',
      message: 'Identity record is missing required EC P-256 key material or display name.',
    };
  }

  if (
    id.privateKeyJwk.x !== id.publicKeyJwk.x ||
    id.privateKeyJwk.y !== id.publicKeyJwk.y
  ) {
    return {
      ok: false,
      reason: 'key_mismatch',
      message: 'Identity private key coordinates do not match its public key.',
    };
  }

  let derived: AuthorId;
  try {
    derived = await deriveAuthorId(id.publicKeyJwk);
  } catch {
    return {
      ok: false,
      reason: 'invalid_structure',
      message: 'Identity public key could not be hashed to an Author ID.',
    };
  }
  if (derived !== id.authorId) {
    return {
      ok: false,
      reason: 'author_id_mismatch',
      message: 'Identity authorId does not match its EC P-256 public key.',
    };
  }

  try {
    const probeBytes = new Uint8Array(16);
    crypto.getRandomValues(probeBytes);
    const probe = `devchat:identity-check:v1:${bytesToHex(probeBytes)}`;
    const sig = await signPayload(id.privateKeyJwk, probe);
    const verified = await verifyPayload(id.publicKeyJwk, probe, sig);
    if (!verified) {
      return {
        ok: false,
        reason: 'sign_verify_failed',
        message: 'Identity private key could not produce a valid signature for its public key.',
      };
    }
  } catch {
    return {
      ok: false,
      reason: 'sign_verify_failed',
      message: 'Identity keypair failed cryptographic verification.',
    };
  }

  return { ok: true, identity: id as LocalIdentity };
}

export async function sha256Hex(buffer: ArrayBuffer): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', buffer);
  return bytesToHex(new Uint8Array(digest));
}

/**
 * Creates a canonical string representation of a PeerRelayEnvelope for signing.
 * Excludes the signatureHex field itself.
 */
export function canonicalPeerRelayEnvelopePayload(envelope: {
  version: number;
  roomId: string;
  senderId: string;
  targetId: string;
  relayPeerId: string;
  hopCount: number;
  frameId: string;
  opaquePayloadJson: string;
  epoch: number;
}): string {
  return `devchat:peer-relay:v${envelope.version}:${envelope.roomId}:${envelope.senderId}:${envelope.targetId}:${envelope.relayPeerId}:${envelope.hopCount}:${envelope.frameId}:${envelope.opaquePayloadJson}:${envelope.epoch}`;
}

/**
 * Signs a PeerRelayEnvelope payload using the sender's identity key.
 * Returns the signature as a hex string.
 */
export async function signPeerRelayEnvelope(
  privateKeyJwk: JsonWebKey,
  envelope: {
    version: number;
    roomId: string;
    senderId: string;
    targetId: string;
    relayPeerId: string;
    hopCount: number;
    frameId: string;
    opaquePayloadJson: string;
    epoch: number;
  }
): Promise<string> {
  const payload = canonicalPeerRelayEnvelopePayload(envelope);
  return signPayload(privateKeyJwk, payload);
}

/**
 * Verifies a PeerRelayEnvelope signature.
 */
export async function verifyPeerRelayEnvelope(
  publicKeyJwk: JsonWebKey,
  envelope: {
    version: number;
    roomId: string;
    senderId: string;
    targetId: string;
    relayPeerId: string;
    hopCount: number;
    frameId: string;
    opaquePayloadJson: string;
    epoch: number;
    signatureHex: string;
  }
): Promise<boolean> {
  const payload = canonicalPeerRelayEnvelopePayload({
    version: envelope.version,
    roomId: envelope.roomId,
    senderId: envelope.senderId,
    targetId: envelope.targetId,
    relayPeerId: envelope.relayPeerId,
    hopCount: envelope.hopCount,
    frameId: envelope.frameId,
    opaquePayloadJson: envelope.opaquePayloadJson,
    epoch: envelope.epoch,
  });
  return verifyPayload(publicKeyJwk, payload, envelope.signatureHex);
}

/** Real AES-256-GCM room message decryption with AAD verification. */
export async function decryptRoomPayload(
  roomKeyBase64: string,
  aad: string,
  ciphertextHex: string,
): Promise<string> {
  // Validate room key: must be valid base64, 32 bytes when decoded
  let keyBytes: Uint8Array;
  try {
    keyBytes = base64ToBytes(roomKeyBase64) as Uint8Array;
  } catch {
    throw new Error('Invalid room key: not valid base64');
  }
  if (keyBytes.length !== 32) {
    throw new Error('Invalid room key: must be 32 bytes (256 bits)');
  }
  
  // Validate ciphertext hex format
  if (typeof ciphertextHex !== 'string' || ciphertextHex.length === 0) {
    throw new Error('Invalid ciphertext: empty or not a string');
  }
  if (ciphertextHex.length % 2 !== 0) {
    throw new Error('Invalid ciphertext: hex string must have even length');
  }
  if (!/^[0-9a-fA-F]+$/.test(ciphertextHex)) {
    throw new Error('Invalid ciphertext: contains non-hex characters');
  }
  
  // Validate length bounds: min 12 (IV) + 16 (tag) = 28 bytes = 56 hex chars
  // Max length tracks MAX_TEXT_MESSAGE_BYTES (28 KB) + 12 IV + 16 tag, hex-encoded
  const minHexLen = (12 + 16) * 2;
  const maxHexLen = (MAX_TEXT_MESSAGE_BYTES + 12 + 16) * 2;
  if (ciphertextHex.length < minHexLen) {
    throw new Error(`Ciphertext too short: minimum ${minHexLen} hex chars (IV + tag)`);
  }
  if (ciphertextHex.length > maxHexLen) {
    throw new Error(`Ciphertext too long: maximum ${maxHexLen} hex chars`);
  }
  
  const cryptoKey = await getCachedAesGcmKey(roomKeyBase64, 'decrypt');
  
  const combined = new Uint8Array(ciphertextHex.length / 2);
  for (let i = 0; i < combined.length; i++) {
    const byteVal = parseInt(ciphertextHex.slice(i * 2, i * 2 + 2), 16);
    if (isNaN(byteVal)) {
      throw new Error('Invalid ciphertext: failed to parse hex byte');
    }
    combined[i] = byteVal;
  }
  
  if (combined.length < 12 + 16) {
    throw new Error('Ciphertext too short for AES-GCM (need IV + tag)');
  }
  
  const iv = combined.slice(0, 12);
  const ct = combined.slice(12);
  
  // Validate AAD is a non-empty string
  if (typeof aad !== 'string' || aad.length === 0) {
    throw new Error('Invalid AAD: must be non-empty string');
  }
  
  try {
    const plain = await crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv,
        additionalData: SHARED_TEXT_ENCODER.encode(aad),
      },
      cryptoKey,
      ct,
    );
    return new TextDecoder().decode(plain);
  } catch {
    throw new Error('AES-GCM decryption failed: invalid key, corrupted ciphertext, or AAD mismatch');
  }
}
