/**
 * SPAKE2 password-authenticated key exchange over NIST P-256 (RFC 9382 shape).
 *
 * Purpose: replaces the v1 join-code HMAC proof, which gave any passive LAN
 * sniffer an offline brute-force oracle (~3 SHA-256 ops per guess). A captured
 * SPAKE2 transcript reveals only masked curve points; testing a password guess
 * requires solving the computational Diffie-Hellman problem, so verification is
 * strictly online (one guess per interactive join attempt) and further bounded
 * by the host's join rate limiter.
 *
 * Flow (4 messages, both roles derive the same transcript):
 *   1. joiner -> host : join_request   (no proof, no password material)
 *   2. host   -> joiner: join_challenge {hostNonce, shareB = yG + w·N}
 *   3. joiner -> host  : join_auth      {shareA = xG + w·M, confirmA}
 *   4. host   -> joiner: join_accept    {..., confirmB}
 *
 * Security properties:
 * - Offline-oracle elimination (V2): Z = x·(shareB − w·N) = y·(shareA − w·M)
 *   is only computable with knowledge of the password-derived scalar w plus
 *   one ephemeral scalar (x or y). Captured shares alone give CDH hardness.
 * - Room/host/joiner binding (V5): the transcript covers roomId, epoch,
 *   hostId, and joinerId, so a proof from one room/host can never be replayed
 *   against another.
 * - Fresh-session binding (V7): the host's random nonce and both ephemeral
 *   shares are covered by the transcript, so replayed authentications fail.
 *
 * The RFC 9382 P-256 blinding generators M and N are used verbatim. Both DevChat
 * endpoints run this same implementation, so wire interoperability with other
 * SPAKE2 stacks is not a goal; the RFC constants provide independent,
 * published domain separation.
 */

import { p256 } from '@noble/curves/nist.js';
import { hmac } from '@noble/hashes/hmac.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex } from './crypto';

const Point = p256.Point;
const Fn = Point.Fn;

/**
 * RFC 9382 §Appendix A P-256 SPAKE2 blinding generators (compressed SEC1).
 * Verified on-curve at module test time.
 */
const SPAKE2_M_HEX = '02886e2f97ace46e55ba9dd7242579f2993b64e16ef3dcab95afd497333d8fa12f';
const SPAKE2_N_HEX = '03d8bbd6c639c62937b04d997f38c3770719c629d7014d49a24b4f98baa1292b49';

const SPAAKE2_PROTOCOL_LABEL = 'devchat:spake2:v2:';
const CONFIRM_JOINER_LABEL = 'devchat:spake2:v2:confirm-joiner';
const CONFIRM_HOST_LABEL = 'devchat:spake2:v2:confirm-host';

/** Byte length of the host nonce and of each confirmation MAC. */
export const SPAKE2_NONCE_BYTES = 32;
export const SPAKE2_CONFIRM_HEX_LENGTH = 64;
/** Compressed SEC1 P-256 point, hex encoded. */
export const SPAKE2_SHARE_HEX_LENGTH = 66;

export interface Spake2Context {
  roomId: string;
  epoch: number;
  hostId: string;
  joinerId: string;
}

const M_POINT = Point.fromHex(SPAKE2_M_HEX);
const N_POINT = Point.fromHex(SPAKE2_N_HEX);

function assertContext(ctx: Spake2Context): void {
  if (typeof ctx.roomId !== 'string' || ctx.roomId.length === 0) {
    throw new Error('SPAKE2 context requires roomId');
  }
  if (!Number.isSafeInteger(ctx.epoch) || ctx.epoch <= 0) {
    throw new Error('SPAKE2 context requires a positive epoch');
  }
  if (typeof ctx.hostId !== 'string' || ctx.hostId.length === 0) {
    throw new Error('SPAKE2 context requires hostId');
  }
  if (typeof ctx.joinerId !== 'string' || ctx.joinerId.length === 0) {
    throw new Error('SPAKE2 context requires joinerId');
  }
  if (ctx.hostId === ctx.joinerId) {
    throw new Error('SPAKE2 roles must use distinct identities');
  }
}

/**
 * Normalizes the join code exactly like the v1 join-code KDF so room storage
 * may hold the grouped display form (`XXXX-XXXX-XXXX`) or the canonical 12
 * characters. Both SPAKE2 roles must derive scalars from identical bytes.
 */
function normalizeCode(canonicalCode: string): string {
  if (typeof canonicalCode !== 'string') {
    throw new Error('SPAKE2 requires the canonical 12-character join code');
  }
  const normalized = canonicalCode.replace(/[-\s]/g, '').toUpperCase();
  if (normalized.length !== 12) {
    throw new Error('SPAKE2 requires the canonical 12-character join code');
  }
  return normalized;
}

/** Rejects degenerate (identity / small-order / non-canonical) curve points. */
function assertUsableShare(point: ReturnType<typeof Point.fromHex>, label: string): void {
  point.assertValidity();
  if (point.is0() || point.isSmallOrder()) {
    throw new Error(`SPAKE2 ${label} share is degenerate`);
  }
}

function parseShareHex(shareHex: string, label: string): ReturnType<typeof Point.fromHex> {
  if (
    typeof shareHex !== 'string' ||
    shareHex.length !== SPAKE2_SHARE_HEX_LENGTH ||
    !/^[0-9a-fA-F]+$/.test(shareHex)
  ) {
    throw new Error(`SPAKE2 ${label} share must be ${SPAKE2_SHARE_HEX_LENGTH} hex chars`);
  }
  const bytes = new Uint8Array(shareHex.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(shareHex.slice(i * 2, i * 2 + 2), 16);
  }
  const point = Point.fromBytes(bytes);
  assertUsableShare(point, label);
  return point;
}

function shareToHex(point: ReturnType<typeof Point.fromHex>): string {
  return bytesToHex(point.toBytes(true));
}

/**
 * Derives the password scalar `w` from the canonical join code, bound to the
 * SPAKE2 context. 48 HKDF bytes are reduced mod the group order so the modulo
 * bias is negligible (2^384 -> 2^256).
 */
function derivePasswordScalar(ctx: Spake2Context, canonicalCode: string): bigint {
  const encoder = new TextEncoder();
  const codeBytes = encoder.encode(canonicalCode);
  const contextBytes = encoder.encode(
    `${SPAAKE2_PROTOCOL_LABEL}${ctx.roomId}:${ctx.hostId}:${ctx.joinerId}:${ctx.epoch}`,
  );
  const expanded = hkdf(sha256, codeBytes, contextBytes, encoder.encode('w-scalar'), 48);
  let hex = '';
  for (const byte of expanded) hex += byte.toString(16).padStart(2, '0');
  return Fn.create(BigInt(`0x${hex}`));
}

/** Fresh random ephemeral scalar in [1, n-1] (48 random bytes reduced mod n). */
function randomScalar(): bigint {
  const bytes = new Uint8Array(48);
  crypto.getRandomValues(bytes);
  let hex = '';
  for (const byte of bytes) hex += byte.toString(16).padStart(2, '0');
  const scalar = Fn.create(BigInt(`0x${hex}`));
  if (scalar === 0n) {
    // Probability ~2^-256; retry keeps the invariant explicit.
    return randomScalar();
  }
  return scalar;
}

/**
 * Builds the transcript hash covering the protocol label, room/epoch binding,
 * both identities, the host nonce, both shares, and the shared point Z.
 */
function transcriptHash(
  ctx: Spake2Context,
  hostNonceHex: string,
  shareAHex: string,
  shareBHex: string,
  zHex: string,
): Uint8Array {
  const encoder = new TextEncoder();
  const parts = [
    SPAAKE2_PROTOCOL_LABEL,
    String(ctx.epoch),
    ctx.roomId,
    ctx.hostId,
    ctx.joinerId,
    hostNonceHex.toLowerCase(),
    shareAHex.toLowerCase(),
    shareBHex.toLowerCase(),
    zHex,
  ];
  return sha256(encoder.encode(parts.join('|')));
}

function confirmationMac(
  key: Uint8Array,
  label: string,
  transcript: Uint8Array,
): Uint8Array {
  const encoder = new TextEncoder();
  const message = new Uint8Array(encoder.encode(label).length + transcript.length);
  message.set(encoder.encode(label), 0);
  message.set(transcript, encoder.encode(label).length);
  return hmac(sha256, key, message);
}

function confirmKey(transcript: Uint8Array): Uint8Array {
  return hkdf(sha256, transcript, new Uint8Array(0), new TextEncoder().encode('confirm'), 32);
}

function isValidConfirmHex(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    value.length === SPAKE2_CONFIRM_HEX_LENGTH &&
    /^[0-9a-fA-F]+$/.test(value)
  );
}

function isValidNonceHex(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    value.length === SPAKE2_NONCE_BYTES * 2 &&
    /^[0-9a-fA-F]+$/.test(value)
  );
}

/** Generates a fresh random host nonce for a `join_challenge`. */
export function createSpake2HostNonce(): string {
  const bytes = new Uint8Array(SPAKE2_NONCE_BYTES);
  crypto.getRandomValues(bytes);
  return bytesToHex(bytes);
}

export function isValidSpake2HostNonce(value: unknown): value is string {
  return isValidNonceHex(value);
}

export function isValidSpake2ShareHex(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    value.length === SPAKE2_SHARE_HEX_LENGTH &&
    /^[0-9a-fA-F]+$/.test(value)
  );
}

export function isValidSpake2ConfirmHex(value: unknown): value is string {
  return isValidConfirmHex(value);
}

/**
 * Host side, step 2: creates the responder share for a `join_challenge`.
 *
 * The caller must retain the returned secret scalar until the matching
 * `join_auth` arrives (or the challenge expires): it is required to recompute
 * the shared point when verifying the joiner's confirmation. It must never be
 * persisted or logged.
 */
export function createSpake2HostChallenge(
  ctx: Spake2Context,
  canonicalCode: string,
  hostNonceHex: string,
): { shareHex: string; secretScalarHex: string } {
  assertContext(ctx);
  normalizeCode(canonicalCode);
  if (!isValidNonceHex(hostNonceHex)) {
    throw new Error('SPAKE2 host nonce must be 64 hex chars');
  }
  const w = derivePasswordScalar(ctx, normalizeCode(canonicalCode));
  const y = randomScalar();
  const shareB = Point.BASE.multiply(y).add(N_POINT.multiply(w));
  assertUsableShare(shareB, 'host');
  return { shareHex: shareToHex(shareB), secretScalarHex: y.toString(16) };
}

export interface JoinerAuthResult {
  /** Compressed share for the `join_auth` packet (`pakeShareAHex`). */
  shareHex: string;
  /** Confirmation MAC proving code knowledge (`keyConfirmAHex`). */
  keyConfirmHex: string;
  /**
   * Compressed shared point, retained in the joiner's in-memory pending join
   * record only. Required to verify the host confirmation in the
   * `join_accept`; never transmitted, persisted, or logged.
   */
  sharedPointHex: string;
}

/**
 * Joiner side, step 3: derives the shared point from the host's challenge and
 * produces the joiner confirmation MAC.
 *
 * The ephemeral scalar is consumed within this call; the shared point is
 * returned for the joiner's local pending record so the host confirmation can
 * be verified later without keeping any secret scalar.
 */
export function createSpake2JoinerAuth(
  ctx: Spake2Context,
  canonicalCode: string,
  hostNonceHex: string,
  hostShareHex: string,
): JoinerAuthResult {
  assertContext(ctx);
  normalizeCode(canonicalCode);
  if (!isValidNonceHex(hostNonceHex)) {
    throw new Error('SPAKE2 host nonce must be 64 hex chars');
  }
  const shareB = parseShareHex(hostShareHex, 'host');
  const w = derivePasswordScalar(ctx, normalizeCode(canonicalCode));
  const x = randomScalar();
  const shareA = Point.BASE.multiply(x).add(M_POINT.multiply(w));
  assertUsableShare(shareA, 'joiner');
  const z = shareB.subtract(N_POINT.multiply(w)).multiply(x);
  if (z.is0()) {
    throw new Error('SPAKE2 shared point degenerated');
  }
  const shareAHex = shareToHex(shareA);
  const shareBHex = shareToHex(shareB);
  const zHex = shareToHex(z);
  const transcript = transcriptHash(ctx, hostNonceHex, shareAHex, shareBHex, zHex);
  const keyConfirmHex = bytesToHex(
    confirmationMac(confirmKey(transcript), CONFIRM_JOINER_LABEL, transcript),
  );
  return { shareHex: shareAHex, keyConfirmHex, sharedPointHex: zHex };
}

export interface HostVerifyResult {
  ok: boolean;
  /** Confirmation MAC for the `join_accept` packet when `ok` is true. */
  keyConfirmHex?: string;
}

/**
 * Host side, step 3: verifies the joiner's confirmation MAC against the
 * pending challenge state and, on success, produces the host confirmation MAC
 * returned inside the `join_accept`.
 */
export function verifySpake2JoinerAuth(
  ctx: Spake2Context,
  canonicalCode: string,
  hostNonceHex: string,
  hostSecretScalarHex: string,
  hostShareHex: string,
  joinerShareHex: string,
  joinerConfirmHex: string,
): HostVerifyResult {
  assertContext(ctx);
  normalizeCode(canonicalCode);
  if (!isValidNonceHex(hostNonceHex)) {
    return { ok: false };
  }
  const secretHex = hostSecretScalarHex.trim();
  if (!/^[0-9a-fA-F]+$/.test(secretHex)) {
    return { ok: false };
  }
  const y = BigInt(`0x${secretHex}`);
  if (y === 0n || y >= Fn.ORDER) {
    return { ok: false };
  }
  let shareA: ReturnType<typeof Point.fromHex>;
  try {
    shareA = parseShareHex(joinerShareHex, 'joiner');
    assertUsableShare(shareA, 'joiner-inbound');
  } catch {
    return { ok: false };
  }
  if (!isValidConfirmHex(joinerConfirmHex)) {
    return { ok: false };
  }
  const shareB = parseShareHex(hostShareHex, 'host');
  const w = derivePasswordScalar(ctx, normalizeCode(canonicalCode));
  const z = shareA.subtract(M_POINT.multiply(w)).multiply(y);
  if (z.is0()) {
    return { ok: false };
  }
  const shareAHex = joinerShareHex.toLowerCase();
  const shareBHex = shareToHex(shareB);
  const zHex = shareToHex(z);
  const transcript = transcriptHash(ctx, hostNonceHex, shareAHex, shareBHex, zHex);
  const expected = confirmationMac(confirmKey(transcript), CONFIRM_JOINER_LABEL, transcript);
  const provided = new Uint8Array(joinerConfirmHex.length / 2);
  for (let i = 0; i < provided.length; i++) {
    provided[i] = parseInt(joinerConfirmHex.slice(i * 2, i * 2 + 2), 16);
  }
  // Constant-time-ish comparison of equal-length MACs.
  let diff = 0;
  for (let i = 0; i < expected.length; i++) {
    diff |= expected[i] ^ provided[i];
  }
  if (diff !== 0) {
    return { ok: false };
  }
  const hostConfirmHex = bytesToHex(
    confirmationMac(confirmKey(transcript), CONFIRM_HOST_LABEL, transcript),
  );
  return { ok: true, keyConfirmHex: hostConfirmHex };
}

/**
 * Joiner side, step 4: verifies the host confirmation MAC carried in the
 * `join_accept`, proving the host derived the same shared point (i.e. knows
 * the join code) before any room key is unwrapped.
 *
 * `joinerSharedPointHex` is the value returned by `createSpake2JoinerAuth`;
 * `joinerShareHex` and `hostShareHex` come from the joiner's own `join_auth`
 * and the earlier `join_challenge` respectively.
 */
export function verifySpake2HostConfirm(
  ctx: Spake2Context,
  canonicalCode: string,
  hostNonceHex: string,
  joinerShareHex: string,
  hostShareHex: string,
  joinerSharedPointHex: string,
  hostConfirmHex: string,
): boolean {
  assertContext(ctx);
  normalizeCode(canonicalCode);
  if (!isValidNonceHex(hostNonceHex) || !isValidConfirmHex(hostConfirmHex)) {
    return false;
  }
  try {
    parseShareHex(joinerShareHex, 'joiner');
    parseShareHex(hostShareHex, 'host');
  } catch {
    return false;
  }
  if (!isValidSpake2ShareHex(joinerSharedPointHex)) {
    return false;
  }
  const transcript = transcriptHash(
    ctx,
    hostNonceHex,
    joinerShareHex.toLowerCase(),
    hostShareHex.toLowerCase(),
    joinerSharedPointHex.toLowerCase(),
  );
  const expected = confirmationMac(confirmKey(transcript), CONFIRM_HOST_LABEL, transcript);
  const provided = new Uint8Array(hostConfirmHex.length / 2);
  for (let i = 0; i < provided.length; i++) {
    provided[i] = parseInt(hostConfirmHex.slice(i * 2, i * 2 + 2), 16);
  }
  let diff = 0;
  for (let i = 0; i < expected.length; i++) {
    diff |= expected[i] ^ provided[i];
  }
  return diff === 0;
}
