import {
  deriveAuthorId,
  signPayload,
  verifyPayload,
} from './crypto';
import {
  isValidEcP256PublicJwk,
  sameEcPublicKey,
  verifyEcP256PublicJwkImport,
} from './keyExchange';
import type { AuthenticatedReplayCache } from './packetSecurity';
import { validateSafeEndpointId, validateSafeRelayUrl } from './qrInvite';
import { sanitizeDirectSocketAddrs } from './rendezvous';
import type { AuthorId, LocalIdentity, RoomId } from './types';

export const PUNCH_SESSION_ID_REGEX = /^[A-Za-z0-9_-]{1,64}$/;
export const PUNCH_COORD_MAX_SKEW_MS = 120_000;
export const PUNCH_COORD_MAX_START_DELAY_MS = 2_000;
export const PUNCH_COORD_MIN_DURATION_MS = 100;
export const PUNCH_COORD_MAX_DURATION_MS = 5_000;
export const PUNCH_COORD_DEFAULT_DELAY_MS = 250;
export const PUNCH_COORD_DEFAULT_DURATION_MS = 2_500;
export const PUNCH_COORD_MAX_ADDRS = 8;

export type PunchCoordPhase = 'offer' | 'ready';

export interface PunchCoordPacket {
  type: 'punch_coord';
  senderId: AuthorId;
  senderPublicKeyJwk: JsonWebKey;
  targetId: AuthorId;
  roomId?: RoomId;
  sessionId: string;
  phase: PunchCoordPhase;
  endpointId: string;
  relayUrl?: string;
  directAddrs: string[];
  startDelayMs: number;
  durationMs: number;
  timestampMs: number;
  signatureHex: string;
}

export function isValidPunchSessionId(value: unknown): value is string {
  return typeof value === 'string' && PUNCH_SESSION_ID_REGEX.test(value);
}

export function createPunchSessionId(prefix: string = 'punch'): string {
  const cleanPrefix = prefix.replace(/[^A-Za-z0-9_-]/g, '').slice(0, 12) || 'punch';
  const bytes = new Uint8Array(12);
  crypto.getRandomValues(bytes);
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  return `${cleanPrefix}_${hex}`;
}

export function canonicalPunchCoordPayload(
  pkt: Pick<
    PunchCoordPacket,
    | 'senderId'
    | 'targetId'
    | 'roomId'
    | 'sessionId'
    | 'phase'
    | 'endpointId'
    | 'relayUrl'
    | 'directAddrs'
    | 'startDelayMs'
    | 'durationMs'
    | 'timestampMs'
  >,
): string {
  return [
    'devchat-punch-coord-v1',
    pkt.senderId,
    pkt.targetId,
    pkt.roomId ?? '',
    pkt.sessionId,
    pkt.phase,
    pkt.endpointId,
    pkt.relayUrl ?? '',
    pkt.directAddrs.join(','),
    String(pkt.startDelayMs),
    String(pkt.durationMs),
    String(pkt.timestampMs),
  ].join('|');
}

export async function buildSignedPunchCoordPacket(params: {
  identity: LocalIdentity;
  targetId: AuthorId;
  roomId?: RoomId;
  sessionId: string;
  phase: PunchCoordPhase;
  endpointId: string;
  relayUrl?: string | null;
  directAddrs: string[];
  startDelayMs?: number;
  durationMs?: number;
  nowMs?: number;
}): Promise<PunchCoordPacket> {
  if (!isValidPunchSessionId(params.sessionId)) {
    throw new Error('Invalid punch session ID.');
  }
  const safeEndpointId = validateSafeEndpointId(params.endpointId);
  if (!safeEndpointId) {
    throw new Error('Invalid local endpoint ID for punch coordination.');
  }
  const safeRelayUrl =
    params.relayUrl !== undefined && params.relayUrl !== null
      ? validateSafeRelayUrl(params.relayUrl)
      : undefined;
  const cleanAddrs = sanitizeDirectSocketAddrs(params.directAddrs).slice(
    0,
    PUNCH_COORD_MAX_ADDRS,
  );
  if (cleanAddrs.length === 0) {
    throw new Error('At least one direct socket address is required for punch coordination.');
  }

  const startDelayMs = Math.max(
    0,
    Math.min(
      PUNCH_COORD_MAX_START_DELAY_MS,
      Math.trunc(params.startDelayMs ?? PUNCH_COORD_DEFAULT_DELAY_MS),
    ),
  );
  const durationMs = Math.max(
    PUNCH_COORD_MIN_DURATION_MS,
    Math.min(
      PUNCH_COORD_MAX_DURATION_MS,
      Math.trunc(params.durationMs ?? PUNCH_COORD_DEFAULT_DURATION_MS),
    ),
  );
  const timestampMs = Math.trunc(params.nowMs ?? Date.now());

  const unsigned: Omit<PunchCoordPacket, 'signatureHex'> = {
    type: 'punch_coord',
    senderId: params.identity.authorId,
    senderPublicKeyJwk: params.identity.publicKeyJwk,
    targetId: params.targetId,
    ...(params.roomId ? { roomId: params.roomId } : {}),
    sessionId: params.sessionId,
    phase: params.phase,
    endpointId: safeEndpointId,
    ...(safeRelayUrl ? { relayUrl: safeRelayUrl } : {}),
    directAddrs: cleanAddrs,
    startDelayMs,
    durationMs,
    timestampMs,
  };
  const signatureHex = await signPayload(
    params.identity.privateKeyJwk,
    canonicalPunchCoordPayload(unsigned),
  );
  return {
    ...unsigned,
    signatureHex,
  };
}

export type VerifyPunchCoordResult =
  | { ok: true; directAddrs: string[]; endpointId: string; relayUrl?: string }
  | {
      ok: false;
      reason:
        | 'malformed'
        | 'wrong_target'
        | 'stale_timestamp'
        | 'identity_mismatch'
        | 'invalid_signature'
        | 'replay';
    };

export async function verifyPunchCoordPacket(params: {
  packet: PunchCoordPacket;
  expectedTargetId: AuthorId;
  knownMemberKeyJwk?: JsonWebKey;
  replayCache?: AuthenticatedReplayCache;
  nowMs?: number;
}): Promise<VerifyPunchCoordResult> {
  const { packet, expectedTargetId, knownMemberKeyJwk, replayCache } = params;
  const nowMs = params.nowMs ?? Date.now();

  if (
    !packet ||
    packet.type !== 'punch_coord' ||
    !isValidPunchSessionId(packet.sessionId) ||
    (packet.phase !== 'offer' && packet.phase !== 'ready') ||
    !Number.isSafeInteger(packet.startDelayMs) ||
    packet.startDelayMs < 0 ||
    packet.startDelayMs > PUNCH_COORD_MAX_START_DELAY_MS ||
    !Number.isSafeInteger(packet.durationMs) ||
    packet.durationMs < PUNCH_COORD_MIN_DURATION_MS ||
    packet.durationMs > PUNCH_COORD_MAX_DURATION_MS ||
    !Number.isSafeInteger(packet.timestampMs) ||
    packet.timestampMs <= 0
  ) {
    return { ok: false, reason: 'malformed' };
  }

  if (packet.targetId !== expectedTargetId || packet.senderId === expectedTargetId) {
    return { ok: false, reason: 'wrong_target' };
  }

  if (Math.abs(nowMs - packet.timestampMs) > PUNCH_COORD_MAX_SKEW_MS) {
    return { ok: false, reason: 'stale_timestamp' };
  }

  const safeEndpointId = validateSafeEndpointId(packet.endpointId);
  if (!safeEndpointId || safeEndpointId !== packet.endpointId) {
    return { ok: false, reason: 'malformed' };
  }
  let safeRelayUrl: string | undefined;
  if (packet.relayUrl !== undefined) {
    safeRelayUrl = validateSafeRelayUrl(packet.relayUrl);
    if (!safeRelayUrl || safeRelayUrl !== packet.relayUrl) {
      return { ok: false, reason: 'malformed' };
    }
  }

  if (
    !Array.isArray(packet.directAddrs) ||
    packet.directAddrs.length === 0 ||
    packet.directAddrs.length > PUNCH_COORD_MAX_ADDRS
  ) {
    return { ok: false, reason: 'malformed' };
  }
  const cleanAddrs = sanitizeDirectSocketAddrs(packet.directAddrs);
  if (cleanAddrs.length !== packet.directAddrs.length) {
    return { ok: false, reason: 'malformed' };
  }

  if (
    !isValidEcP256PublicJwk(packet.senderPublicKeyJwk) ||
    !(await verifyEcP256PublicJwkImport(packet.senderPublicKeyJwk))
  ) {
    return { ok: false, reason: 'identity_mismatch' };
  }
  const derivedSenderId = await deriveAuthorId(packet.senderPublicKeyJwk);
  if (derivedSenderId !== packet.senderId) {
    return { ok: false, reason: 'identity_mismatch' };
  }
  if (knownMemberKeyJwk && !sameEcPublicKey(packet.senderPublicKeyJwk, knownMemberKeyJwk)) {
    return { ok: false, reason: 'identity_mismatch' };
  }

  const sigOk = await verifyPayload(
    packet.senderPublicKeyJwk,
    canonicalPunchCoordPayload(packet),
    packet.signatureHex,
  );
  if (!sigOk) {
    return { ok: false, reason: 'invalid_signature' };
  }

  if (replayCache) {
    const replayKey = `punch_coord:${packet.senderId}:${packet.sessionId}:${packet.phase}`;
    if (!replayCache.commit(replayKey, PUNCH_COORD_MAX_SKEW_MS, nowMs)) {
      return { ok: false, reason: 'replay' };
    }
  }

  return {
    ok: true,
    directAddrs: cleanAddrs,
    endpointId: safeEndpointId,
    ...(safeRelayUrl ? { relayUrl: safeRelayUrl } : {}),
  };
}

export async function handleInboundPunchCoord(params: {
  packet: PunchCoordPacket;
  identity: LocalIdentity;
  knownMemberKeyJwk?: JsonWebKey;
  replayCache?: AuthenticatedReplayCache;
  nowMs?: number;
  localEndpointId: string | null;
  localRelayUrl?: string | null;
  localDirectAddrs: string[];
  onUpsertEndpoint: (info: {
    authorId: AuthorId;
    endpointId: string;
    relayUrl?: string;
    directAddrs: string[];
    roomId?: RoomId;
  }) => void;
  onStartPunch: (opts: {
    sessionId: string;
    directAddrs: string[];
    startDelayMs: number;
    durationMs: number;
  }) => Promise<number> | number;
  onSendReady?: (readyPacket: PunchCoordPacket) => Promise<void> | void;
}): Promise<VerifyPunchCoordResult> {
  const verdict = await verifyPunchCoordPacket({
    packet: params.packet,
    expectedTargetId: params.identity.authorId,
    knownMemberKeyJwk: params.knownMemberKeyJwk,
    replayCache: params.replayCache,
    nowMs: params.nowMs,
  });
  if (!verdict.ok) {
    return verdict;
  }

  params.onUpsertEndpoint({
    authorId: params.packet.senderId,
    endpointId: verdict.endpointId,
    relayUrl: verdict.relayUrl,
    directAddrs: verdict.directAddrs,
    roomId: params.packet.roomId,
  });

  const adjustedDelay =
    params.packet.phase === 'offer' ? Math.max(0, params.packet.startDelayMs - 50) : 0;
  await params.onStartPunch({
    sessionId: params.packet.sessionId,
    directAddrs: verdict.directAddrs,
    startDelayMs: adjustedDelay,
    durationMs: params.packet.durationMs,
  });

  if (
    params.packet.phase === 'offer' &&
    params.onSendReady &&
    params.localEndpointId
  ) {
    const cleanLocal = sanitizeDirectSocketAddrs(params.localDirectAddrs).slice(
      0,
      PUNCH_COORD_MAX_ADDRS,
    );
    if (cleanLocal.length > 0) {
      const ready = await buildSignedPunchCoordPacket({
        identity: params.identity,
        targetId: params.packet.senderId,
        roomId: params.packet.roomId,
        sessionId: params.packet.sessionId,
        phase: 'ready',
        endpointId: params.localEndpointId,
        relayUrl: params.localRelayUrl,
        directAddrs: cleanLocal,
        startDelayMs: 0,
        durationMs: params.packet.durationMs,
        nowMs: params.nowMs,
      });
      await params.onSendReady(ready);
    }
  }

  return verdict;
}
