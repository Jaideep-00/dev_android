import {
  computePublicKeyFingerprint,
  deriveAuthorId,
  parsePublicKeyFingerprint,
  signPayload,
  verifyPayload,
} from './crypto';
import { formatGroupedCode, parseJoinCode } from './joinCode';
import { canonicalAdminDelegationPayload } from './messageAuth';
import type { LocalIdentity, RoomData } from './types';

export const QR_INVITE_DEFAULT_TTL_MS = 15 * 60_000;
export const QR_INVITE_MAX_TTL_MS = 7 * 24 * 60 * 60_000;
const MAX_QR_INVITE_URI_LEN = 1200;

export interface QrAdminDelegationProof {
  version: number;
  permissions: string[];
  issuedAtMs: number;
  expiresAtMs: number;
  ownerSignatureHex: string;
  ownerPublicKeyJwk: JsonWebKey;
}

export interface RoomInvitePayload {
  uri: string;
  protocolVersion?: 1 | 2;
  canonicalCode: string;
  groupedCode: string;
  roomId?: string;
  hostId?: string;
  hostFingerprint: string;
  inviterRole?: 'owner' | 'admin';
  inviterName?: string;
  inviteId?: string;
  expiresAtMs?: number;
  roomName?: string;
  hostAddr?: string;
  hostEndpointId?: string;
  hostRelayUrl?: string;
  rendezvousServer?: string;
}

export interface ParsedRoomInvite {
  protocolVersion: 1 | 2;
  canonicalCode: string;
  groupedCode: string;
  roomId?: string;
  hostId?: string;
  explicitHostId?: boolean;
  hostFingerprint: string | null;
  inviterRole?: 'owner' | 'admin';
  inviterName?: string;
  inviteId?: string;
  inviteToken?: string;
  expiresAtMs?: number;
  signatureValid?: boolean;
  delegationValid?: boolean;
  inviterPublicKeyJwk?: JsonWebKey;
  ownerPublicKeyJwk?: JsonWebKey;
  delegatedPermissions?: string[];
  delegationVersion?: number;
  delegationIssuedAtMs?: number;
  delegationExpiresAtMs?: number;
  delegationSignatureHex?: string;
  roomName?: string;
  hostAddr?: string;
  hostEndpointId?: string;
  hostRelayUrl?: string;
  rendezvousServer?: string;
  fromQrUri: boolean;
}

const FORBIDDEN_SECRET_FIELDS = [
  'keyBase64',
  'roomKey',
  'privateKeyJwk',
  '"keys"',
  '&keys=',
  'wrappedKey',
  'passphrase',
  'turnPassword',
  'password=',
];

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

function randomInviteNonce(): string {
  const buf = new Uint8Array(6);
  crypto.getRandomValues(buf);
  return bytesToHex(buf);
}

function validateSafeRoomId(raw: string | null | undefined): string | undefined {
  if (!raw) return undefined;
  const trimmed = raw.trim();
  return /^[a-zA-Z0-9_-]{8,64}$/.test(trimmed) ? trimmed : undefined;
}

function validateSafeInviteId(raw: string | null | undefined): string | undefined {
  if (!raw) return undefined;
  const trimmed = raw.trim();
  return /^[A-Za-z0-9_-]{6,32}$/.test(trimmed) ? trimmed : undefined;
}

export function validateSafeRendezvousHint(raw: string | null | undefined): string | undefined {
  if (!raw) return undefined;
  let candidate = raw.trim();
  if (!candidate || candidate.length > 256 || /[\s\x00-\x1f\x7f]/.test(candidate)) return undefined;
  if (candidate.startsWith('https://')) {
    candidate = candidate.slice('https://'.length).replace(/\/+$/, '');
  } else if (candidate.includes('://')) {
    return undefined;
  }
  if (!candidate || candidate.includes('/') || candidate.includes('@') || candidate.includes('?')) {
    return undefined;
  }
  const v6 = /^\[([0-9a-fA-F:]+)\]:(\d{1,5})$/.exec(candidate);
  if (v6) {
    const port = Number(v6[2]);
    return port >= 1 && port <= 65535 ? `[${v6[1]}]:${port}` : undefined;
  }
  const idx = candidate.lastIndexOf(':');
  if (idx <= 0) return undefined;
  const host = candidate.slice(0, idx);
  const port = Number(candidate.slice(idx + 1));
  if (!/^[a-zA-Z0-9.-]+$/.test(host) || !Number.isInteger(port) || port < 1 || port > 65535) {
    return undefined;
  }
  if (host === '0.0.0.0') return undefined;
  return `${host}:${port}`;
}

function canonicalSignedQrPayload(params: {
  protocolVersion: 2;
  canonicalCode: string;
  roomId?: string;
  hostId?: string;
  hostFingerprint: string;
  inviterRole?: 'owner' | 'admin';
  inviterName: string;
  expiresAtMs: number;
  inviteId?: string;
  roomName?: string;
  hostAddr?: string;
  hostEndpointId?: string;
  hostRelayUrl?: string;
  rendezvousServer?: string;
}): string {
  const fields: unknown[] = [
    params.protocolVersion,
    params.canonicalCode,
    params.roomId ?? '',
    params.hostFingerprint,
    params.inviterRole ?? 'owner',
    params.inviterName,
    params.expiresAtMs,
    params.inviteId ?? '',
    params.roomName ?? '',
    params.hostAddr ?? '',
    params.hostEndpointId ?? '',
    params.hostRelayUrl ?? '',
    params.rendezvousServer ?? '',
  ];
  if (params.hostId) {
    fields.push(params.hostId);
  }
  return `devchat:qr-invite:v2:${JSON.stringify(fields)}`;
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
  if (trimmed.length > 256 || /[\s\x00-\x1f\x7f]/.test(trimmed) || trimmed.includes('@')) {
    return undefined;
  }
  try {
    const parsed = new URL(trimmed);
    const allowedProto =
      parsed.protocol === 'https:' ||
      parsed.protocol === 'turn:' ||
      parsed.protocol === 'turns:';
    if (!allowedProto || parsed.username !== '' || parsed.password !== '') {
      return undefined;
    }
    if (parsed.search !== '' || parsed.hash !== '') return undefined;
    if (parsed.protocol === 'turn:' || parsed.protocol === 'turns:') {
      // Non-special schemes place host:port in opaque pathname.
      if (!/^[a-zA-Z0-9._:[\]-]+$/.test(parsed.pathname) || !parsed.pathname.includes(':')) {
        return undefined;
      }
    }
    return trimmed;
  } catch {
    return undefined;
  }
}

/**
 * Builds a `devchat://join?...` invitation URI containing ONLY the short-lived
 * join code, host SHA-256 public-key fingerprint, and optional room/LAN/P2P hints.
 * Never includes plaintext room encryption keys or private identity material.
 */
export function createRoomInviteUri(params: {
  joinCode: string;
  hostFingerprint: string;
  hostId?: string;
  roomId?: string;
  roomName?: string;
  hostAddr?: string;
  hostEndpointId?: string;
  hostRelayUrl?: string;
  rendezvousServer?: string;
}): RoomInvitePayload {
  const parsedCode = parseJoinCode(params.joinCode);
  if (!parsedCode.ok) {
    throw new Error(parsedCode.error);
  }
  const fp = parsePublicKeyFingerprint(params.hostFingerprint);
  if (!fp) {
    throw new Error('Valid 64-character host public-key fingerprint is required for QR invites.');
  }
  const hostId = fp.slice(0, 32);
  if (params.hostId && params.hostId.trim().toLowerCase() !== hostId) {
    throw new Error('Host DevChat ID does not match host fingerprint.');
  }

  const query = new URLSearchParams();
  query.set('code', parsedCode.grouped);
  query.set('fp', fp);
  query.set('hid', hostId);

  const safeRoomId = validateSafeRoomId(params.roomId);
  if (safeRoomId) {
    query.set('rid', safeRoomId);
  }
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
  const safeRv = validateSafeRendezvousHint(params.rendezvousServer);
  if (safeRv) {
    query.set('rv', safeRv);
  }

  return {
    uri: `devchat://join?${query.toString()}`,
    protocolVersion: 1,
    canonicalCode: parsedCode.canonical,
    groupedCode: parsedCode.grouped,
    ...(safeRoomId ? { roomId: safeRoomId } : {}),
    hostId,
    hostFingerprint: fp,
    ...(safeName ? { roomName: safeName } : {}),
    ...(safeAddr ? { hostAddr: safeAddr } : {}),
    ...(safeEid ? { hostEndpointId: safeEid } : {}),
    ...(safeRelay ? { hostRelayUrl: safeRelay } : {}),
    ...(safeRv ? { rendezvousServer: safeRv } : {}),
  };
}

/**
 * Builds a signed v2 `devchat://join?...` invitation URI generated by the Host
 * (`owner`) or a delegated Admin (`admin` with `generate_invites` permission).
 * Contains room ID, owner fingerprint, inviter signature, expiry, nonce, and
 * optional rendezvous/relay/LAN hints. Never embeds plaintext room keys or private keys.
 */
export async function createSignedRoomInviteUri(params: {
  joinCode: string;
  roomId?: string;
  hostId?: string;
  hostFingerprint: string;
  hostPublicKeyJwk: JsonWebKey;
  hostPrivateKeyJwk: JsonWebKey;
  inviterRole?: 'owner' | 'admin';
  adminDelegation?: QrAdminDelegationProof;
  inviterName: string;
  inviteId?: string;
  expiresAtMs?: number;
  roomName?: string;
  hostAddr?: string;
  hostEndpointId?: string;
  hostRelayUrl?: string;
  rendezvousServer?: string;
}): Promise<RoomInvitePayload & { protocolVersion: 2; inviterName: string; expiresAtMs: number }> {
  const parsedCode = parseJoinCode(params.joinCode);
  if (!parsedCode.ok) {
    throw new Error(parsedCode.error);
  }
  const fp = parsePublicKeyFingerprint(params.hostFingerprint);
  if (!fp) {
    throw new Error('Valid 64-character host public-key fingerprint is required.');
  }
  const hostId = fp.slice(0, 32);
  if (params.hostId && params.hostId.trim().toLowerCase() !== hostId) {
    throw new Error('Host DevChat ID does not match host fingerprint.');
  }
  const role: 'owner' | 'admin' = params.inviterRole ?? 'owner';
  const safeRoomId = validateSafeRoomId(params.roomId);
  const now = Date.now();
  const rawExp = params.expiresAtMs ?? now + QR_INVITE_DEFAULT_TTL_MS;
  if (!Number.isSafeInteger(rawExp) || rawExp <= now || rawExp - now > QR_INVITE_MAX_TTL_MS) {
    throw new Error('QR invite expiry timestamp is out of bounds.');
  }

  if (role === 'owner') {
    const computedFp = await computePublicKeyFingerprint(params.hostPublicKeyJwk);
    if (computedFp !== fp) {
      throw new Error('Host public key does not match host fingerprint.');
    }
  } else {
    if (!safeRoomId) {
      throw new Error('Valid room ID is required for delegated Admin QR invitations.');
    }
    const proof = params.adminDelegation;
    if (!proof) {
      throw new Error('Admin delegation proof is required to generate an Admin QR invitation.');
    }
    if (!proof.permissions.includes('generate_invites')) {
      throw new Error('Admin lacks generate_invites permission.');
    }
    if (proof.expiresAtMs !== 0 && proof.expiresAtMs <= now) {
      throw new Error('Admin delegation has expired.');
    }
    const ownerFp = await computePublicKeyFingerprint(proof.ownerPublicKeyJwk);
    if (ownerFp !== fp) {
      throw new Error('Delegation owner public key does not match host fingerprint.');
    }
  }

  const inviterName = cleanSafeText(params.inviterName, 24) ?? (role === 'owner' ? 'Host' : 'Admin');
  const inviteId = validateSafeInviteId(params.inviteId) ?? randomInviteNonce();
  const safeName = cleanSafeText(params.roomName ?? null, 24);
  const safeAddr = validateSafeHostAddr(params.hostAddr ?? null);
  const safeEid = validateSafeEndpointId(params.hostEndpointId);
  const safeRelay = validateSafeRelayUrl(params.hostRelayUrl);
  const safeRv = validateSafeRendezvousHint(params.rendezvousServer);

  const canonical = canonicalSignedQrPayload({
    protocolVersion: 2,
    canonicalCode: parsedCode.canonical,
    roomId: safeRoomId,
    hostId,
    hostFingerprint: fp,
    inviterRole: role,
    inviterName,
    expiresAtMs: rawExp,
    inviteId,
    roomName: safeName,
    hostAddr: safeAddr,
    hostEndpointId: safeEid,
    hostRelayUrl: safeRelay,
    rendezvousServer: safeRv,
  });
  const sigHex = await signPayload(params.hostPrivateKeyJwk, canonical);
  const sigB64u = bytesToBase64Url(hexToBytes(sigHex));

  const query = new URLSearchParams();
  query.set('v', '2');
  query.set('code', parsedCode.grouped);
  if (safeRoomId) query.set('rid', safeRoomId);
  query.set('hid', hostId);
  query.set('fp', fp);
  if (role === 'admin') query.set('role', 'admin');
  query.set('inv', inviterName);
  query.set('exp', String(rawExp));
  query.set('jti', inviteId);
  query.set('px', params.hostPublicKeyJwk.x!);
  query.set('py', params.hostPublicKeyJwk.y!);
  query.set('sig', sigB64u);
  if (role === 'admin' && params.adminDelegation) {
    const d = params.adminDelegation;
    query.set('opx', d.ownerPublicKeyJwk.x!);
    query.set('opy', d.ownerPublicKeyJwk.y!);
    query.set('dv', String(d.version || 1));
    query.set('di', String(d.issuedAtMs));
    query.set('de', String(d.expiresAtMs));
    query.set('dp', Array.from(new Set(d.permissions)).sort().join(','));
    query.set('ds', bytesToBase64Url(hexToBytes(d.ownerSignatureHex)));
  }
  if (safeName) query.set('name', safeName);
  if (safeAddr) query.set('addr', safeAddr);
  if (safeEid) query.set('eid', safeEid);
  if (safeRelay) query.set('relay', safeRelay);
  if (safeRv) query.set('rv', safeRv);

  return {
    uri: `devchat://join?${query.toString()}`,
    protocolVersion: 2,
    canonicalCode: parsedCode.canonical,
    groupedCode: parsedCode.grouped,
    ...(safeRoomId ? { roomId: safeRoomId } : {}),
    hostId,
    hostFingerprint: fp,
    inviterRole: role,
    inviterName,
    inviteId,
    expiresAtMs: rawExp,
    ...(safeName ? { roomName: safeName } : {}),
    ...(safeAddr ? { hostAddr: safeAddr } : {}),
    ...(safeEid ? { hostEndpointId: safeEid } : {}),
    ...(safeRelay ? { hostRelayUrl: safeRelay } : {}),
    ...(safeRv ? { rendezvousServer: safeRv } : {}),
  };
}

/**
 * Parses and strictly validates an invite QR URI (`devchat://join?...`) or plain join code.
 * Rejects URLs containing plaintext key fields, unsupported versions/schemes, expired invites,
 * or invalid codes/fingerprints.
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

    const rawRid = url.searchParams.get('rid');
    let roomId: string | undefined;
    if (rawRid !== null && rawRid.trim() !== '') {
      roomId = validateSafeRoomId(rawRid);
      if (!roomId) {
        return { ok: false, error: 'Malformed room ID in QR invite.' };
      }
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

    const rawHid = url.searchParams.get('hid');
    let hostId: string | undefined = fp ? fp.slice(0, 32) : undefined;
    let explicitHostId = false;
    if (rawHid !== null && rawHid.trim() !== '') {
      const cleanHid = rawHid.trim().toLowerCase();
      if (!/^[0-9a-f]{32}$/.test(cleanHid)) {
        return { ok: false, error: 'Malformed host DevChat ID in QR invite.' };
      }
      if (fp && cleanHid !== fp.slice(0, 32)) {
        return { ok: false, error: 'Forged QR invite: host DevChat ID does not match host fingerprint.' };
      }
      hostId = cleanHid;
      explicitHostId = true;
    }

    const rawRole = url.searchParams.get('role');
    if (rawRole !== null && rawRole !== 'owner' && rawRole !== 'admin') {
      return { ok: false, error: `Unsupported inviter role in QR invite (${rawRole}).` };
    }
    const inviterRole: 'owner' | 'admin' = rawRole === 'admin' ? 'admin' : 'owner';

    const inviterName = cleanSafeText(url.searchParams.get('inv'), 48);
    const inviteId = validateSafeInviteId(url.searchParams.get('jti'));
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
    let ownerPublicKeyJwk: JsonWebKey | undefined;
    let delegatedPermissions: string[] | undefined;
    let delegationVersion: number | undefined;
    let delegationIssuedAtMs: number | undefined;
    let delegationExpiresAtMs: number | undefined;
    let delegationSignatureHex: string | undefined;
    let inviteToken: string | undefined;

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
        return { ok: false, error: 'Signed v2 QR invite has malformed inviter public key coordinates.' };
      }
      const sigBytes = base64UrlToBytes(sig);
      if (!sigBytes || sigBytes.length !== 64) {
        return { ok: false, error: 'Signed v2 QR invite is missing a valid 64-byte ECDSA signature.' };
      }
      inviterPublicKeyJwk = { kty: 'EC', crv: 'P-256', x: px, y: py };
      inviteToken = `v2:${roomId ?? '_'}:${parsedCode.canonical}:${inviteId ?? sig}`;

      if (inviterRole === 'admin') {
        if (!roomId) {
          return { ok: false, error: 'Delegated Admin QR invite must include a room ID.' };
        }
        const opx = url.searchParams.get('opx') ?? '';
        const opy = url.searchParams.get('opy') ?? '';
        const ds = url.searchParams.get('ds') ?? '';
        const rawDi = Number(url.searchParams.get('di') ?? '');
        const rawDe = Number(url.searchParams.get('de') ?? '0');
        const rawDv = Number(url.searchParams.get('dv') ?? '1');
        const rawDp = (url.searchParams.get('dp') ?? '')
          .split(',')
          .map((p) => p.trim())
          .filter(Boolean);
        if (!/^[A-Za-z0-9_-]{40,48}$/.test(opx) || !/^[A-Za-z0-9_-]{40,48}$/.test(opy)) {
          return { ok: false, error: 'Delegated Admin QR invite is missing valid owner public key.' };
        }
        const dsBytes = base64UrlToBytes(ds);
        if (!dsBytes || dsBytes.length !== 64) {
          return { ok: false, error: 'Delegated Admin QR invite is missing valid owner delegation signature.' };
        }
        if (
          !Number.isSafeInteger(rawDi) ||
          rawDi <= 0 ||
          !Number.isSafeInteger(rawDe) ||
          rawDe < 0 ||
          !Number.isSafeInteger(rawDv) ||
          rawDv < 1
        ) {
          return { ok: false, error: 'Delegated Admin QR invite has invalid delegation timestamps or version.' };
        }
        if (rawDe !== 0 && rawDe <= nowMs) {
          return { ok: false, error: 'Admin delegation attached to QR invite has expired.' };
        }
        if (!rawDp.includes('generate_invites')) {
          return { ok: false, error: 'Unauthorized Admin QR invite: inviter lacks generate_invites permission.' };
        }
        ownerPublicKeyJwk = { kty: 'EC', crv: 'P-256', x: opx, y: opy };
        delegatedPermissions = Array.from(new Set(rawDp)).sort();
        delegationVersion = rawDv;
        delegationIssuedAtMs = rawDi;
        delegationExpiresAtMs = rawDe;
        delegationSignatureHex = bytesToHex(dsBytes);
      }
    }

    return {
      ok: true,
      invite: {
        protocolVersion,
        canonicalCode: parsedCode.canonical,
        groupedCode: parsedCode.grouped,
        ...(roomId ? { roomId } : {}),
        ...(hostId ? { hostId } : {}),
        ...(explicitHostId ? { explicitHostId: true } : {}),
        hostFingerprint: fp,
        inviterRole,
        inviterName,
        ...(inviteId ? { inviteId } : {}),
        ...(inviteToken ? { inviteToken } : {}),
        expiresAtMs,
        ...(inviterPublicKeyJwk ? { inviterPublicKeyJwk } : {}),
        ...(ownerPublicKeyJwk ? { ownerPublicKeyJwk } : {}),
        ...(delegatedPermissions ? { delegatedPermissions } : {}),
        ...(delegationVersion !== undefined ? { delegationVersion } : {}),
        ...(delegationIssuedAtMs !== undefined ? { delegationIssuedAtMs } : {}),
        ...(delegationExpiresAtMs !== undefined ? { delegationExpiresAtMs } : {}),
        ...(delegationSignatureHex ? { delegationSignatureHex } : {}),
        roomName: cleanSafeText(url.searchParams.get('name'), 48),
        hostAddr: validateSafeHostAddr(url.searchParams.get('addr')),
        hostEndpointId: validateSafeEndpointId(url.searchParams.get('eid')),
        hostRelayUrl: validateSafeRelayUrl(url.searchParams.get('relay')),
        rendezvousServer: validateSafeRendezvousHint(url.searchParams.get('rv')),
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
 * expiry, replay token status, host/admin key fingerprint consistency, Admin delegation
 * chain (when signed by an Admin), and ECDSA P-256 signature for v2 invites.
 */
export async function verifyAndParseRoomInviteInput(
  rawInput: string,
  nowMs: number = Date.now(),
  options?: { consumedTokens?: ReadonlySet<string> },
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
  if (inv.inviteToken && options?.consumedTokens?.has(inv.inviteToken)) {
    return { ok: false, error: 'QR invitation has already been redeemed (replay rejected).' };
  }

  let inviterFp: string;
  try {
    inviterFp = await computePublicKeyFingerprint(inv.inviterPublicKeyJwk);
  } catch {
    return { ok: false, error: 'Invalid inviter public key in QR invitation.' };
  }

  let delegationValid = false;
  if (inv.inviterRole === 'admin') {
    if (
      !inv.roomId ||
      !inv.ownerPublicKeyJwk ||
      !inv.delegatedPermissions ||
      inv.delegationIssuedAtMs === undefined ||
      inv.delegationExpiresAtMs === undefined ||
      !inv.delegationSignatureHex
    ) {
      return { ok: false, error: 'Incomplete Admin delegation proof in QR invitation.' };
    }
    let ownerFp: string;
    try {
      ownerFp = await computePublicKeyFingerprint(inv.ownerPublicKeyJwk);
    } catch {
      return { ok: false, error: 'Invalid room owner public key in QR invitation.' };
    }
    if (ownerFp !== inv.hostFingerprint) {
      return { ok: false, error: 'Forged QR invite: owner key does not match host fingerprint.' };
    }
    const ownerId = await deriveAuthorId(inv.ownerPublicKeyJwk);
    const adminId = await deriveAuthorId(inv.inviterPublicKeyJwk);
    const delegationCanonical = canonicalAdminDelegationPayload({
      roomId: inv.roomId,
      senderId: ownerId,
      adminId,
      permissions: inv.delegatedPermissions,
      issuedAtMs: inv.delegationIssuedAtMs,
      expiresAtMs: inv.delegationExpiresAtMs,
      version: inv.delegationVersion ?? 1,
    });
    const delOk = await verifyPayload(
      inv.ownerPublicKeyJwk,
      delegationCanonical,
      inv.delegationSignatureHex,
    );
    if (!delOk) {
      return { ok: false, error: 'Forged Admin QR invite: host delegation signature is invalid.' };
    }
    delegationValid = true;
  } else if (inviterFp !== inv.hostFingerprint) {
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
    roomId: inv.roomId,
    ...(inv.explicitHostId && inv.hostId ? { hostId: inv.hostId } : {}),
    hostFingerprint: inv.hostFingerprint,
    inviterRole: inv.inviterRole ?? 'owner',
    inviterName: inv.inviterName,
    expiresAtMs: inv.expiresAtMs,
    inviteId: inv.inviteId,
    roomName: inv.roomName,
    hostAddr: inv.hostAddr,
    hostEndpointId: inv.hostEndpointId,
    hostRelayUrl: inv.hostRelayUrl,
    rendezvousServer: inv.rendezvousServer,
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
      ...(inv.inviterRole === 'admin' ? { delegationValid } : {}),
    },
  };
}

/** True only when `memberId` is the active room owner or holds an active `generate_invites` Admin delegation. */
export function canMemberManageInvites(
  room: RoomData,
  memberId: string,
  nowMs: number = Date.now(),
): boolean {
  const member = room.members[memberId];
  if (!member || member.status !== 'active') return false;
  if (room.ownerId === memberId) return true;
  if (member.role !== 'admin') return false;
  const delegation = room.adminDelegations?.[memberId];
  if (!delegation || delegation.status === 'revoked') return false;
  const minRevoked = room.revokedDelegationVersions?.[memberId] ?? 0;
  if ((delegation.version ?? 1) <= minRevoked) return false;
  if (delegation.expiresAtMs !== 0 && delegation.expiresAtMs <= nowMs) return false;
  return delegation.permissions.includes('generate_invites');
}

/** Builds a signed QR invite URI for either the Host (`owner`) or a delegated Admin (`admin`). */
export async function createSignedInviteForMember(params: {
  room: RoomData;
  selfIdentity: LocalIdentity;
  hostFingerprint: string;
  hostAddr?: string;
  hostEndpointId?: string | null;
  hostRelayUrl?: string | null;
  rendezvousServer?: string | null;
}): Promise<RoomInvitePayload | null> {
  const { room, selfIdentity, hostFingerprint } = params;
  if (!hostFingerprint || !room.inviteActive) return null;
  const now = Date.now();
  if (!canMemberManageInvites(room, selfIdentity.authorId, now)) return null;

  const isOwner = room.ownerId === selfIdentity.authorId;
  const expiresAtMs =
    room.inviteExpiresAtMs && room.inviteExpiresAtMs > now
      ? room.inviteExpiresAtMs
      : now + QR_INVITE_DEFAULT_TTL_MS;

  if (isOwner) {
    return createSignedRoomInviteUri({
      joinCode: room.joinCode,
      roomId: room.roomId,
      hostFingerprint,
      hostPublicKeyJwk: selfIdentity.publicKeyJwk,
      hostPrivateKeyJwk: selfIdentity.privateKeyJwk,
      inviterRole: 'owner',
      inviterName: selfIdentity.displayName,
      expiresAtMs,
      roomName: room.name,
      hostAddr: params.hostAddr,
      hostEndpointId: params.hostEndpointId ?? undefined,
      hostRelayUrl: params.hostRelayUrl ?? undefined,
      rendezvousServer: params.rendezvousServer ?? undefined,
    });
  }

  const delegation = room.adminDelegations?.[selfIdentity.authorId];
  const ownerMember = room.members[room.ownerId];
  if (!delegation || !ownerMember?.publicKeyJwk) return null;

  return createSignedRoomInviteUri({
    joinCode: room.joinCode,
    roomId: room.roomId,
    hostFingerprint,
    hostPublicKeyJwk: selfIdentity.publicKeyJwk,
    hostPrivateKeyJwk: selfIdentity.privateKeyJwk,
    inviterRole: 'admin',
    adminDelegation: {
      version: delegation.version ?? 1,
      permissions: delegation.permissions,
      issuedAtMs: delegation.issuedAtMs,
      expiresAtMs: delegation.expiresAtMs,
      ownerSignatureHex: delegation.ownerSignatureHex,
      ownerPublicKeyJwk: ownerMember.publicKeyJwk,
    },
    inviterName: selfIdentity.displayName,
    expiresAtMs,
    roomName: room.name,
    hostAddr: params.hostAddr,
    hostEndpointId: params.hostEndpointId ?? undefined,
    hostRelayUrl: params.hostRelayUrl ?? undefined,
    rendezvousServer: params.rendezvousServer ?? undefined,
  });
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
  { version: 21, maxBytes: 711, ecPerBlock: 26, blocks: [[17, 42]], alignment: [6, 28, 50, 72, 94] },
  { version: 22, maxBytes: 779, ecPerBlock: 28, blocks: [[17, 46]], alignment: [6, 26, 50, 74, 98] },
  { version: 23, maxBytes: 857, ecPerBlock: 28, blocks: [[4, 47], [14, 48]], alignment: [6, 30, 54, 78, 102] },
  { version: 24, maxBytes: 911, ecPerBlock: 28, blocks: [[6, 45], [14, 46]], alignment: [6, 28, 54, 80, 106] },
  { version: 25, maxBytes: 997, ecPerBlock: 28, blocks: [[8, 47], [13, 48]], alignment: [6, 32, 58, 84, 110] },
  { version: 26, maxBytes: 1059, ecPerBlock: 28, blocks: [[19, 46], [4, 47]], alignment: [6, 30, 58, 86, 114] },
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
    throw new Error(`QR payload (${bytes.length} bytes) exceeds supported Version 26 EC-M limit.`);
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
