import {
  computePublicKeyFingerprint,
  parsePublicKeyFingerprint,
  signPayload,
  verifyPayload,
} from './crypto';
import { formatGroupedCode, parseJoinCode } from './joinCode';

export const QR_INVITE_DEFAULT_TTL_MS = 15 * 60_000;
export const QR_INVITE_MAX_TTL_MS = 7 * 24 * 60 * 60_000;
const MAX_QR_INVITE_URI_LEN = 900;

export interface RoomInvitePayload {
  uri: string;
  protocolVersion?: 1 | 2;
  canonicalCode: string;
  groupedCode: string;
  hostFingerprint: string;
  inviterName?: string;
  expiresAtMs?: number;
  roomName?: string;
  hostAddr?: string;
  hostEndpointId?: string;
  hostRelayUrl?: string;
}

export interface ParsedRoomInvite {
  protocolVersion: 1 | 2;
  canonicalCode: string;
  groupedCode: string;
  hostFingerprint: string | null;
  inviterName?: string;
  expiresAtMs?: number;
  signatureValid?: boolean;
  inviterPublicKeyJwk?: JsonWebKey;
  roomName?: string;
  hostAddr?: string;
  hostEndpointId?: string;
  hostRelayUrl?: string;
  fromQrUri: boolean;
}

const FORBIDDEN_SECRET_FIELDS = ['keyBase64', 'roomKey', 'privateKeyJwk', '"keys"', '&keys='];

function bytesToBase64Url(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.length; i += 1) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function base64UrlToBytes(b64u: string): Uint8Array | null {
  if (!/^[A-Za-z0-9_-]{4,512}$/.test(b64u)) return null;
  try {
    const pad = b64u.length % 4 === 0 ? '' : '='.repeat(4 - (b64u.length % 4));
    const bin = atob(b64u.replace(/-/g, '+').replace(/_/g, '/') + pad);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  } catch {
    return null;
  }
}

function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function canonicalSignedQrPayload(params: {
  protocolVersion: 2;
  canonicalCode: string;
  hostFingerprint: string;
  inviterName: string;
  expiresAtMs: number;
  roomName?: string;
  hostAddr?: string;
  hostEndpointId?: string;
  hostRelayUrl?: string;
}): string {
  return `devchat:qr-invite:v2:${JSON.stringify([
    params.protocolVersion,
    params.canonicalCode,
    params.hostFingerprint,
    params.inviterName,
    params.expiresAtMs,
    params.roomName ?? '',
    params.hostAddr ?? '',
    params.hostEndpointId ?? '',
    params.hostRelayUrl ?? '',
  ])}`;
}

function cleanSafeText(raw: string | null, maxLen: number): string | undefined {
  if (!raw) return undefined;
  const cleaned = raw.replace(/[\x00-\x1f\x7f]/g, '').trim();
  if (!cleaned) return undefined;
  return cleaned.slice(0, maxLen);
}

function validateSafeHostAddr(raw: string | null): string | undefined {
  if (!raw) return undefined;
  const trimmed = raw.trim();
  if (!/^[a-zA-Z0-9._:[\]-]{3,128}$/.test(trimmed) || !trimmed.includes(':')) {
    return undefined;
  }
  return trimmed;
}

export function validateSafeEndpointId(raw: string | null | undefined): string | undefined {
  if (!raw) return undefined;
  const clean = raw.trim().toLowerCase();
  return /^[0-9a-f]{64}$/.test(clean) ? clean : undefined;
}

export function validateSafeRelayUrl(raw: string | null | undefined): string | undefined {
  if (!raw) return undefined;
  const trimmed = raw.trim();
  if (trimmed.length > 256 || /[\s\x00-\x1f\x7f]/.test(trimmed)) return undefined;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'https:' || parsed.username !== '' || parsed.password !== '') {
      return undefined;
    }
    if (parsed.search !== '' || parsed.hash !== '') return undefined;
    return trimmed;
  } catch {
    return undefined;
  }
}

/**
 * Builds a `devchat://join?...` invitation URI containing ONLY the short-lived
 * join code, host SHA-256 public-key fingerprint, and optional room label/LAN/P2P hints.
 * Never includes plaintext room encryption keys or private identity material.
 */
export function createRoomInviteUri(params: {
  joinCode: string;
  hostFingerprint: string;
  roomName?: string;
  hostAddr?: string;
  hostEndpointId?: string;
  hostRelayUrl?: string;
}): RoomInvitePayload {
  const parsedCode = parseJoinCode(params.joinCode);
  if (!parsedCode.ok) {
    throw new Error(parsedCode.error);
  }
  const fp = parsePublicKeyFingerprint(params.hostFingerprint);
  if (!fp) {
    throw new Error('Valid 64-character host public-key fingerprint is required for QR invites.');
  }

  const query = new URLSearchParams();
  query.set('code', parsedCode.grouped);
  query.set('fp', fp);

  const safeName = cleanSafeText(params.roomName ?? null, 24);
  if (safeName) {
    query.set('name', safeName);
  }
  const safeAddr = validateSafeHostAddr(params.hostAddr ?? null);
  if (safeAddr) {
    query.set('addr', safeAddr);
  }
  const safeEid = validateSafeEndpointId(params.hostEndpointId);
  if (safeEid) {
    query.set('eid', safeEid);
  }
  const safeRelay = validateSafeRelayUrl(params.hostRelayUrl);
  if (safeRelay) {
    query.set('relay', safeRelay);
  }

  return {
    uri: `devchat://join?${query.toString()}`,
    protocolVersion: 1,
    canonicalCode: parsedCode.canonical,
    groupedCode: parsedCode.grouped,
    hostFingerprint: fp,
    ...(safeName ? { roomName: safeName } : {}),
    ...(safeAddr ? { hostAddr: safeAddr } : {}),
    ...(safeEid ? { hostEndpointId: safeEid } : {}),
    ...(safeRelay ? { hostRelayUrl: safeRelay } : {}),
  };
}

/**
 * Builds a signed v2 `devchat://join?...` invitation URI containing the join code,
 * protocol version, expiry timestamp, inviter identity, host SHA-256 fingerprint,
 * and ECDSA P-256 signature. Never embeds plaintext room keys or private keys.
 */
export async function createSignedRoomInviteUri(params: {
  joinCode: string;
  hostFingerprint: string;
  hostPublicKeyJwk: JsonWebKey;
  hostPrivateKeyJwk: JsonWebKey;
  inviterName: string;
  expiresAtMs?: number;
  roomName?: string;
  hostAddr?: string;
  hostEndpointId?: string;
  hostRelayUrl?: string;
}): Promise<RoomInvitePayload & { protocolVersion: 2; inviterName: string; expiresAtMs: number }> {
  const parsedCode = parseJoinCode(params.joinCode);
  if (!parsedCode.ok) {
    throw new Error(parsedCode.error);
  }
  const fp = parsePublicKeyFingerprint(params.hostFingerprint);
  if (!fp) {
    throw new Error('Valid 64-character host public-key fingerprint is required.');
  }
  const computedFp = await computePublicKeyFingerprint(params.hostPublicKeyJwk);
  if (computedFp !== fp) {
    throw new Error('Host public key does not match host fingerprint.');
  }
  const inviterName = cleanSafeText(params.inviterName, 24) ?? 'Host';
  const now = Date.now();
  const rawExp = params.expiresAtMs ?? now + QR_INVITE_DEFAULT_TTL_MS;
  if (!Number.isSafeInteger(rawExp) || rawExp <= now || rawExp - now > QR_INVITE_MAX_TTL_MS) {
    throw new Error('QR invite expiry timestamp is out of bounds.');
  }

  const safeName = cleanSafeText(params.roomName ?? null, 24);
  const safeAddr = validateSafeHostAddr(params.hostAddr ?? null);
  const safeEid = validateSafeEndpointId(params.hostEndpointId);
  const safeRelay = validateSafeRelayUrl(params.hostRelayUrl);

  const canonical = canonicalSignedQrPayload({
    protocolVersion: 2,
    canonicalCode: parsedCode.canonical,
    hostFingerprint: fp,
    inviterName,
    expiresAtMs: rawExp,
    roomName: safeName,
    hostAddr: safeAddr,
    hostEndpointId: safeEid,
    hostRelayUrl: safeRelay,
  });
  const sigHex = await signPayload(params.hostPrivateKeyJwk, canonical);
  const sigB64u = bytesToBase64Url(hexToBytes(sigHex));

  const query = new URLSearchParams();
  query.set('v', '2');
  query.set('code', parsedCode.grouped);
  query.set('fp', fp);
  query.set('inv', inviterName);
  query.set('exp', String(rawExp));
  query.set('px', params.hostPublicKeyJwk.x!);
  query.set('py', params.hostPublicKeyJwk.y!);
  query.set('sig', sigB64u);
  if (safeName) query.set('name', safeName);
  if (safeAddr) query.set('addr', safeAddr);
  if (safeEid) query.set('eid', safeEid);
  if (safeRelay) query.set('relay', safeRelay);

  return {
    uri: `devchat://join?${query.toString()}`,
    protocolVersion: 2,
    canonicalCode: parsedCode.canonical,
    groupedCode: parsedCode.grouped,
    hostFingerprint: fp,
    inviterName,
    expiresAtMs: rawExp,
    ...(safeName ? { roomName: safeName } : {}),
    ...(safeAddr ? { hostAddr: safeAddr } : {}),
    ...(safeEid ? { hostEndpointId: safeEid } : {}),
    ...(safeRelay ? { hostRelayUrl: safeRelay } : {}),
  };
}

/**
 * Parses and strictly validates an invite QR URI (`devchat://join?...`) or plain join code.
 * Rejects URLs containing plaintext key fields, unsupported versions/schemes, expired invites,
 * or invalid codes/fingerprints. For cryptographic v2 signature verification, call
 * `verifyAndParseRoomInviteInput`.
 */
export function parseRoomInviteInput(
  rawInput: string,
  nowMs: number = Date.now(),
): { ok: true; invite: ParsedRoomInvite } | { ok: false; error: string } {
  if (typeof rawInput !== 'string') {
    return { ok: false, error: 'Invite payload must be text.' };
  }
  const trimmed = rawInput.trim();
  if (!trimmed || trimmed.length > MAX_QR_INVITE_URI_LEN) {
    return { ok: false, error: 'Invite payload is empty or exceeds maximum length.' };
  }

  for (const forbidden of FORBIDDEN_SECRET_FIELDS) {
    if (trimmed.includes(forbidden)) {
      return {
        ok: false,
        error: 'Rejected unsafe invite containing disallowed key material.',
      };
    }
  }

  if (trimmed.toLowerCase().startsWith('devchat://')) {
    let url: URL;
    try {
      url = new URL(trimmed);
    } catch {
      return { ok: false, error: 'Malformed devchat:// invite URI.' };
    }
    const target = `${url.host}${url.pathname}`.toLowerCase();
    if (target !== 'join' && target !== 'join/') {
      return { ok: false, error: 'Unsupported devchat:// invite path; expected devchat://join.' };
    }
    const rawVersion = url.searchParams.get('v');
    if (rawVersion !== null && rawVersion !== '1' && rawVersion !== '2') {
      return { ok: false, error: `Unsupported DevChat QR invitation version (${rawVersion}).` };
    }
    const protocolVersion: 1 | 2 = rawVersion === '2' ? 2 : 1;

    const rawCode = url.searchParams.get('code') ?? '';
    const parsedCode = parseJoinCode(rawCode);
    if (!parsedCode.ok) {
      return { ok: false, error: `Invalid join code in QR invite: ${parsedCode.error}` };
    }

    const rawFp = url.searchParams.get('fp');
    let fp: string | null = null;
    if (rawFp !== null && rawFp.trim() !== '') {
      fp = parsePublicKeyFingerprint(rawFp);
      if (!fp) {
        return {
          ok: false,
          error: 'Invalid host public-key fingerprint in QR invite (expected 64 SHA-256 hex chars).',
        };
      }
    }

    const inviterName = cleanSafeText(url.searchParams.get('inv'), 48);
    const rawExp = url.searchParams.get('exp');
    let expiresAtMs: number | undefined;
    if (rawExp !== null && rawExp.trim() !== '') {
      const parsedExp = Number(rawExp);
      if (!Number.isSafeInteger(parsedExp) || parsedExp <= 0) {
        return { ok: false, error: 'Malformed expiry timestamp in QR invite.' };
      }
      if (parsedExp <= nowMs) {
        return { ok: false, error: 'QR invitation has expired. Ask the host for a fresh invite.' };
      }
      if (parsedExp - nowMs > QR_INVITE_MAX_TTL_MS) {
        return { ok: false, error: 'QR invitation expiry exceeds allowed maximum lifetime.' };
      }
      expiresAtMs = parsedExp;
    }

    let inviterPublicKeyJwk: JsonWebKey | undefined;
    if (protocolVersion === 2) {
      if (!fp) {
        return { ok: false, error: 'Signed v2 QR invite is missing host fingerprint.' };
      }
      if (!inviterName) {
        return { ok: false, error: 'Signed v2 QR invite is missing inviter identity.' };
      }
      if (expiresAtMs === undefined) {
        return { ok: false, error: 'Signed v2 QR invite is missing expiry timestamp.' };
      }
      const px = url.searchParams.get('px') ?? '';
      const py = url.searchParams.get('py') ?? '';
      const sig = url.searchParams.get('sig') ?? '';
      if (!/^[A-Za-z0-9_-]{40,48}$/.test(px) || !/^[A-Za-z0-9_-]{40,48}$/.test(py)) {
        return { ok: false, error: 'Signed v2 QR invite has malformed host public key coordinates.' };
      }
      const sigBytes = base64UrlToBytes(sig);
      if (!sigBytes || sigBytes.length !== 64) {
        return { ok: false, error: 'Signed v2 QR invite is missing a valid 64-byte ECDSA signature.' };
      }
      inviterPublicKeyJwk = { kty: 'EC', crv: 'P-256', x: px, y: py };
    }

    return {
      ok: true,
      invite: {
        protocolVersion,
        canonicalCode: parsedCode.canonical,
        groupedCode: parsedCode.grouped,
        hostFingerprint: fp,
        inviterName,
        expiresAtMs,
        ...(inviterPublicKeyJwk ? { inviterPublicKeyJwk } : {}),
        roomName: cleanSafeText(url.searchParams.get('name'), 48),
        hostAddr: validateSafeHostAddr(url.searchParams.get('addr')),
        hostEndpointId: validateSafeEndpointId(url.searchParams.get('eid')),
        hostRelayUrl: validateSafeRelayUrl(url.searchParams.get('relay')),
        fromQrUri: true,
      },
    };
  }

  if (trimmed.includes('://') || trimmed.toLowerCase().startsWith('javascript:')) {
    return { ok: false, error: 'Unsupported URL scheme in invite input; expected devchat://join or a 12-char join code.' };
  }

  const codeOnly = parseJoinCode(trimmed);
  if (!codeOnly.ok) {
    return { ok: false, error: codeOnly.error };
  }
  return {
    ok: true,
    invite: {
      protocolVersion: 1,
      canonicalCode: codeOnly.canonical,
      groupedCode: formatGroupedCode(codeOnly.canonical),
      hostFingerprint: null,
      fromQrUri: false,
    },
  };
}

/**
 * Full async validation of a QR invite URI or join code: validates syntax, version,
 * expiry, host key fingerprint consistency, and ECDSA P-256 signature for v2 invites.
 */
export async function verifyAndParseRoomInviteInput(
  rawInput: string,
  nowMs: number = Date.now(),
): Promise<{ ok: true; invite: ParsedRoomInvite } | { ok: false; error: string }> {
  const parsed = parseRoomInviteInput(rawInput, nowMs);
  if (!parsed.ok) return parsed;
  if (parsed.invite.protocolVersion !== 2) {
    return parsed;
  }

  const inv = parsed.invite;
  if (!inv.inviterPublicKeyJwk || !inv.hostFingerprint || !inv.inviterName || !inv.expiresAtMs) {
    return { ok: false, error: 'Incomplete signed v2 QR invitation fields.' };
  }

  let computedFp: string;
  try {
    computedFp = await computePublicKeyFingerprint(inv.inviterPublicKeyJwk);
  } catch {
    return { ok: false, error: 'Invalid inviter public key in QR invitation.' };
  }
  if (computedFp !== inv.hostFingerprint) {
    return { ok: false, error: 'Forged QR invite: inviter key does not match host fingerprint.' };
  }

  const url = new URL(rawInput.trim());
  const sigBytes = base64UrlToBytes(url.searchParams.get('sig') ?? '');
  if (!sigBytes || sigBytes.length !== 64) {
    return { ok: false, error: 'Malformed QR invitation signature.' };
  }
  const canonical = canonicalSignedQrPayload({
    protocolVersion: 2,
    canonicalCode: inv.canonicalCode,
    hostFingerprint: inv.hostFingerprint,
    inviterName: inv.inviterName,
    expiresAtMs: inv.expiresAtMs,
    roomName: inv.roomName,
    hostAddr: inv.hostAddr,
    hostEndpointId: inv.hostEndpointId,
    hostRelayUrl: inv.hostRelayUrl,
  });
  const sigOk = await verifyPayload(inv.inviterPublicKeyJwk, canonical, bytesToHex(sigBytes));
  if (!sigOk) {
    return { ok: false, error: 'Forged QR invite: signature verification failed.' };
  }

  return {
    ok: true,
    invite: {
      ...inv,
      signatureValid: true,
    },
  };
}

// ---------------------------------------------------------------------------
// Compact standards-compliant ISO/IEC 18004 QR Code encoder (Byte mode, EC-M)
// Versions 1..10 supporting up to 213 UTF-8 bytes with zero external dependencies.
// ---------------------------------------------------------------------------

interface QrVersionSpec {
  version: number;
  maxBytes: number;
  ecPerBlock: number;
  blocks: Array<[number, number]>; // [count, dataCodewordsPerBlock]
  alignment: number[];
}

const QR_M_SPECS: QrVersionSpec[] = [
  { version: 1, maxBytes: 14, ecPerBlock: 10, blocks: [[1, 16]], alignment: [] },
  { version: 2, maxBytes: 26, ecPerBlock: 16, blocks: [[1, 28]], alignment: [6, 18] },
  { version: 3, maxBytes: 42, ecPerBlock: 26, blocks: [[1, 44]], alignment: [6, 22] },
  { version: 4, maxBytes: 62, ecPerBlock: 18, blocks: [[2, 32]], alignment: [6, 26] },
  { version: 5, maxBytes: 84, ecPerBlock: 24, blocks: [[2, 43]], alignment: [6, 30] },
  { version: 6, maxBytes: 106, ecPerBlock: 16, blocks: [[4, 27]], alignment: [6, 34] },
  { version: 7, maxBytes: 122, ecPerBlock: 18, blocks: [[4, 31]], alignment: [6, 22, 38] },
  { version: 8, maxBytes: 152, ecPerBlock: 22, blocks: [[2, 38], [2, 39]], alignment: [6, 24, 42] },
  { version: 9, maxBytes: 180, ecPerBlock: 22, blocks: [[3, 36], [2, 37]], alignment: [6, 26, 46] },
  { version: 10, maxBytes: 213, ecPerBlock: 26, blocks: [[4, 43], [1, 44]], alignment: [6, 28, 50] },
  { version: 11, maxBytes: 251, ecPerBlock: 30, blocks: [[1, 50], [4, 51]], alignment: [6, 30, 54] },
  { version: 12, maxBytes: 287, ecPerBlock: 22, blocks: [[6, 36], [2, 37]], alignment: [6, 32, 58] },
  { version: 13, maxBytes: 331, ecPerBlock: 22, blocks: [[8, 37], [1, 38]], alignment: [6, 34, 62] },
  { version: 14, maxBytes: 362, ecPerBlock: 24, blocks: [[4, 40], [5, 41]], alignment: [6, 26, 46, 66] },
  { version: 15, maxBytes: 412, ecPerBlock: 24, blocks: [[5, 41], [5, 42]], alignment: [6, 26, 48, 70] },
  { version: 16, maxBytes: 450, ecPerBlock: 28, blocks: [[7, 45], [3, 46]], alignment: [6, 26, 50, 74] },
  { version: 17, maxBytes: 504, ecPerBlock: 28, blocks: [[10, 46], [1, 47]], alignment: [6, 30, 54, 78] },
  { version: 18, maxBytes: 560, ecPerBlock: 26, blocks: [[9, 43], [4, 44]], alignment: [6, 30, 56, 82] },
  { version: 19, maxBytes: 624, ecPerBlock: 26, blocks: [[3, 44], [11, 45]], alignment: [6, 30, 58, 86] },
  { version: 20, maxBytes: 666, ecPerBlock: 26, blocks: [[3, 41], [13, 42]], alignment: [6, 34, 62, 90] },
];

const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) {
    GF_EXP[i] = GF_EXP[i - 255];
  }
})();

function gfMul(a: number, b: number): number {
  if (a === 0 || b === 0) return 0;
  return GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

function rsGeneratorPoly(degree: number): Uint8Array {
  let poly = new Uint8Array([1]);
  for (let i = 0; i < degree; i++) {
    const next = new Uint8Array(poly.length + 1);
    const factor = GF_EXP[i];
    for (let j = 0; j < poly.length; j++) {
      next[j] ^= poly[j];
      next[j + 1] ^= gfMul(poly[j], factor);
    }
    poly = next;
  }
  return poly;
}

function rsRemainder(data: Uint8Array, ecCount: number): Uint8Array {
  const gen = rsGeneratorPoly(ecCount);
  const res = new Uint8Array(data.length + ecCount);
  res.set(data, 0);
  for (let i = 0; i < data.length; i++) {
    const coef = res[i];
    if (coef !== 0) {
      for (let j = 0; j < gen.length; j++) {
        res[i + j] ^= gfMul(gen[j], coef);
      }
    }
  }
  return res.slice(data.length);
}

function computeFormatBits(maskPattern: number): number {
  // Error correction level M indicator = 00
  const data = maskPattern & 7;
  let bits = data << 10;
  const poly = 0x537;
  for (let i = 14; i >= 10; i--) {
    if ((bits >> i) & 1) {
      bits ^= poly << (i - 10);
    }
  }
  return (((data << 10) | bits) ^ 0x5412) & 0x7fff;
}

function computeVersionBits(version: number): number {
  let bits = version << 12;
  const poly = 0x1f25;
  for (let i = 17; i >= 12; i--) {
    if ((bits >> i) & 1) {
      bits ^= poly << (i - 12);
    }
  }
  return (version << 12) | bits;
}

export interface QrMatrixResult {
  version: number;
  size: number;
  modules: boolean[][];
}

/** Encodes `text` into a deterministic ISO/IEC 18004 QR matrix (Byte mode, EC Level M). */
export function encodeQrMatrix(text: string): QrMatrixResult {
  const bytes = new TextEncoder().encode(text);
  const spec = QR_M_SPECS.find((s) => bytes.length <= s.maxBytes);
  if (!spec) {
    throw new Error(`QR payload (${bytes.length} bytes) exceeds supported Version 20 EC-M limit.`);
  }

  const totalDataCodewords = spec.blocks.reduce((sum, [cnt, dcw]) => sum + cnt * dcw, 0);
  const bits: number[] = [];
  const pushBits = (val: number, len: number) => {
    for (let i = len - 1; i >= 0; i--) {
      bits.push((val >> i) & 1);
    }
  };

  // Mode: Byte (0100) + length (8 bits for V1..9, 16 bits for V10)
  pushBits(0b0100, 4);
  pushBits(bytes.length, spec.version <= 9 ? 8 : 16);
  for (const b of bytes) {
    pushBits(b, 8);
  }
  const capacityBits = totalDataCodewords * 8;
  pushBits(0, Math.min(4, capacityBits - bits.length));
  while (bits.length % 8 !== 0) bits.push(0);

  const dataCodewords: number[] = [];
  for (let i = 0; i < bits.length; i += 8) {
    let byte = 0;
    for (let j = 0; j < 8; j++) byte = (byte << 1) | bits[i + j];
    dataCodewords.push(byte);
  }
  let padIdx = 0;
  const padBytes = [0xec, 0x11];
  while (dataCodewords.length < totalDataCodewords) {
    dataCodewords.push(padBytes[padIdx % 2]);
    padIdx += 1;
  }

  const dataBlocks: Uint8Array[] = [];
  const ecBlocks: Uint8Array[] = [];
  let cursor = 0;
  for (const [count, dcw] of spec.blocks) {
    for (let b = 0; b < count; b++) {
      const slice = new Uint8Array(dataCodewords.slice(cursor, cursor + dcw));
      cursor += dcw;
      dataBlocks.push(slice);
      ecBlocks.push(rsRemainder(slice, spec.ecPerBlock));
    }
  }

  const interleaved: number[] = [];
  const maxDataLen = Math.max(...dataBlocks.map((b) => b.length));
  for (let i = 0; i < maxDataLen; i++) {
    for (const blk of dataBlocks) {
      if (i < blk.length) interleaved.push(blk[i]);
    }
  }
  for (let i = 0; i < spec.ecPerBlock; i++) {
    for (const ec of ecBlocks) {
      interleaved.push(ec[i]);
    }
  }

  const size = 17 + spec.version * 4;
  const baseModules = Array.from({ length: size }, () => Array<boolean>(size).fill(false));
  const isFixed = Array.from({ length: size }, () => Array<boolean>(size).fill(false));

  const setFixed = (r: number, c: number, val: boolean) => {
    baseModules[r][c] = val;
    isFixed[r][c] = true;
  };

  const placeFinder = (row: number, col: number) => {
    for (let dr = -1; dr <= 7; dr++) {
      for (let dc = -1; dc <= 7; dc++) {
        const r = row + dr;
        const c = col + dc;
        if (r < 0 || r >= size || c < 0 || c >= size) continue;
        const dark =
          dr >= 0 &&
          dr <= 6 &&
          dc >= 0 &&
          dc <= 6 &&
          (dr === 0 ||
            dr === 6 ||
            dc === 0 ||
            dc === 6 ||
            (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4));
        setFixed(r, c, dark);
      }
    }
  };

  placeFinder(0, 0);
  placeFinder(0, size - 7);
  placeFinder(size - 7, 0);

  // Timing patterns
  for (let i = 8; i < size - 8; i++) {
    const dark = i % 2 === 0;
    if (!isFixed[6][i]) setFixed(6, i, dark);
    if (!isFixed[i][6]) setFixed(i, 6, dark);
  }

  // Alignment patterns
  for (const ar of spec.alignment) {
    for (const ac of spec.alignment) {
      if (isFixed[ar][ac]) continue;
      for (let dr = -2; dr <= 2; dr++) {
        for (let dc = -2; dc <= 2; dc++) {
          const dark = Math.abs(dr) === 2 || Math.abs(dc) === 2 || (dr === 0 && dc === 0);
          setFixed(ar + dr, ac + dc, dark);
        }
      }
    }
  }

  // Reserve format info & dark module
  setFixed(4 * spec.version + 9, 8, true);
  for (let i = 0; i <= 8; i++) {
    if (!isFixed[8][i]) setFixed(8, i, false);
    if (!isFixed[i][8]) setFixed(i, 8, false);
  }
  for (let i = 0; i < 8; i++) {
    setFixed(8, size - 1 - i, false);
    if (i < 7) setFixed(size - 1 - i, 8, false);
  }

  // Version info (Version >= 7)
  if (spec.version >= 7) {
    const vBits = computeVersionBits(spec.version);
    for (let i = 0; i < 18; i++) {
      const dark = ((vBits >> i) & 1) === 1;
      const r = Math.floor(i / 3);
      const c = size - 11 + (i % 3);
      setFixed(r, c, dark);
      setFixed(c, r, dark);
    }
  }

  // Fill data bits in zig-zag order
  let bitIdx = 0;
  const totalBits = interleaved.length * 8;
  for (let col = size - 1; col > 0; col -= 2) {
    if (col === 6) col -= 1;
    const upward = ((size - 1 - col) >> 1) % 2 === 0;
    for (let step = 0; step < size; step++) {
      const r = upward ? size - 1 - step : step;
      for (const c of [col, col - 1]) {
        if (isFixed[r][c]) continue;
        let dark = false;
        if (bitIdx < totalBits) {
          const b = interleaved[bitIdx >> 3];
          dark = ((b >> (7 - (bitIdx & 7))) & 1) === 1;
          bitIdx += 1;
        }
        baseModules[r][c] = dark;
      }
    }
  }

  // Evaluate all 8 standard masks and pick lowest penalty score
  const maskFns: Array<(r: number, c: number) => boolean> = [
    (r, c) => (r + c) % 2 === 0,
    (r) => r % 2 === 0,
    (_r, c) => c % 3 === 0,
    (r, c) => (r + c) % 3 === 0,
    (r, c) => (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0,
    (r, c) => ((r * c) % 2) + ((r * c) % 3) === 0,
    (r, c) => (((r * c) % 2) + ((r * c) % 3)) % 2 === 0,
    (r, c) => (((r + c) % 2) + ((r * c) % 3)) % 2 === 0,
  ];

  let bestPenalty = Infinity;
  let bestModules = baseModules;

  for (let mask = 0; mask < 8; mask++) {
    const grid = baseModules.map((row, r) =>
      row.map((val, c) => (isFixed[r][c] ? val : maskFns[mask](r, c) ? !val : val)),
    );
    const fmt = computeFormatBits(mask);
    for (let i = 0; i < 15; i++) {
      const dark = ((fmt >> i) & 1) === 1;
      if (i < 6) grid[i][8] = dark;
      else if (i < 8) grid[i + 1][8] = dark;
      else grid[size - 15 + i][8] = dark;

      if (i < 8) grid[8][size - 1 - i] = dark;
      else if (i < 9) grid[8][15 - i] = dark;
      else grid[8][14 - i] = dark;
    }

    const penalty = evaluateQrPenalty(grid);
    if (penalty < bestPenalty) {
      bestPenalty = penalty;
      bestModules = grid;
    }
  }

  return { version: spec.version, size, modules: bestModules };
}

function evaluateQrPenalty(grid: boolean[][]): number {
  const n = grid.length;
  let penalty = 0;
  let darkCount = 0;

  for (let r = 0; r < n; r++) {
    let runLen = 1;
    let runVal = grid[r][0];
    if (runVal) darkCount += 1;
    for (let c = 1; c < n; c++) {
      if (grid[r][c]) darkCount += 1;
      if (grid[r][c] === runVal) {
        runLen += 1;
        if (runLen === 5) penalty += 3;
        else if (runLen > 5) penalty += 1;
      } else {
        runVal = grid[r][c];
        runLen = 1;
      }
    }
  }

  for (let c = 0; c < n; c++) {
    let runLen = 1;
    let runVal = grid[0][c];
    for (let r = 1; r < n; r++) {
      if (grid[r][c] === runVal) {
        runLen += 1;
        if (runLen === 5) penalty += 3;
        else if (runLen > 5) penalty += 1;
      } else {
        runVal = grid[r][c];
        runLen = 1;
      }
    }
  }

  for (let r = 0; r < n - 1; r++) {
    for (let c = 0; c < n - 1; c++) {
      const v = grid[r][c];
      if (grid[r + 1][c] === v && grid[r][c + 1] === v && grid[r + 1][c + 1] === v) {
        penalty += 3;
      }
    }
  }

  const percent = (darkCount * 100) / (n * n);
  const k = Math.min(
    Math.abs(Math.floor(percent / 5) * 5 - 50) / 5,
    Math.abs(Math.ceil(percent / 5) * 5 - 50) / 5,
  );
  penalty += k * 10;
  return penalty;
}
