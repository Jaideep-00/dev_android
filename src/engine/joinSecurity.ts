import {
  computePublicKeyFingerprint,
  deriveAuthorId,
  parsePublicKeyFingerprint,
  verifyJoinCodeMac,
  verifyPayload,
} from './crypto';
import {
  isValidEcP256PublicJwk,
  keyExchangeContext,
  sameEcPublicKey,
  unwrapRoomKeyFromRecipient,
  verifyEcP256PublicJwkImport,
} from './keyExchange';
import {
  JOIN_CHALLENGE_TTL_MS,
  JOIN_REQUEST_MAX_SKEW_MS,
  MAX_JOIN_CHALLENGES_PER_REQUEST,
  canonicalJoinAcceptPayload,
  matchJoinRequest,
  verifyJoinAuthPacketSignature,
  verifyRoomDelegationAuthority,
  type JoinAcceptPacket,
  type JoinAuthPacket,
  type JoinChallengePacket,
  type JoinRequestMatch,
  type JoinRequestPacket,
} from './keyExchangePackets';
import { verifySpake2HostConfirm, verifySpake2JoinerAuth, type Spake2Context } from './spake2';
import { AuthenticatedReplayCache, extractSourceIp } from './packetSecurity';
import { getActiveMemberCount } from './sync';
import {
  MAX_MEMBERS_PER_ROOM,
  type AuthorId,
  type Epoch,
  type LocalIdentity,
  type RoomData,
  type RoomId,
} from './types';

/**
 * Host-side and client-side rate-limit tuning constants.
 * Rationale:
 * - 5 failed attempts per 60s window blocks rapid code-guessing without permanently locking
 *   out legitimate teammates who mistype a 12-char join code; cooldown auto-clears after 60s.
 * - 10 total attempts per network origin per 60s + 30 global attempts per 30s limits flood CPU
 *   even when an attacker randomizes client-supplied senderId/publicKeyJwk fields.
 * - Tracked buckets are capped at 256 entries (expired-first + oldest eviction) to bound memory.
 */
export const JOIN_RATE_LIMIT_MAX_ATTEMPTS_PER_SOURCE = 10;
export const JOIN_RATE_LIMIT_MAX_FAILURES_PER_IDENTITY = 5;
export const JOIN_RATE_LIMIT_WINDOW_MS = 60_000;
export const JOIN_RATE_LIMIT_COOLDOWN_MS = 60_000;
export const JOIN_RATE_LIMIT_GLOBAL_MAX = 30;
export const JOIN_RATE_LIMIT_GLOBAL_WINDOW_MS = 30_000;
export const JOIN_RATE_LIMIT_MAX_BUCKETS = 256;

export const JOIN_REPLAY_TTL_MS = 5 * 60_000;

interface RateBucket {
  windowStartMs: number;
  attempts: number;
  failures: number;
  cooldownUntilMs: number;
  lastSeenMs: number;
}

export interface JoinRateLimitConfig {
  maxAttemptsPerSource?: number;
  maxFailuresPerIdentity?: number;
  windowMs?: number;
  cooldownMs?: number;
  globalMaxRequests?: number;
  globalWindowMs?: number;
  maxBuckets?: number;
}

export interface RateCheckResult {
  allowed: boolean;
  retryAfterMs: number;
}

/**
 * Synchronous, bounded-memory host rate limiter for incoming `join_request` processing.
 * Enforces limits BEFORE asynchronous cryptographic verification so concurrent bursts
 * cannot bypass counters, and isolates peer cooldowns to cryptographically verified
 * author IDs plus OS-reported network source IPs.
 */
export class JoinAttemptRateLimiter {
  private readonly cfg: Required<JoinRateLimitConfig>;
  private readonly buckets = new Map<string, RateBucket>();
  private globalWindowStartMs = 0;
  private globalCount = 0;

  constructor(config: JoinRateLimitConfig = {}) {
    this.cfg = {
      maxAttemptsPerSource: config.maxAttemptsPerSource ?? JOIN_RATE_LIMIT_MAX_ATTEMPTS_PER_SOURCE,
      maxFailuresPerIdentity:
        config.maxFailuresPerIdentity ?? JOIN_RATE_LIMIT_MAX_FAILURES_PER_IDENTITY,
      windowMs: config.windowMs ?? JOIN_RATE_LIMIT_WINDOW_MS,
      cooldownMs: config.cooldownMs ?? JOIN_RATE_LIMIT_COOLDOWN_MS,
      globalMaxRequests: config.globalMaxRequests ?? JOIN_RATE_LIMIT_GLOBAL_MAX,
      globalWindowMs: config.globalWindowMs ?? JOIN_RATE_LIMIT_GLOBAL_WINDOW_MS,
      maxBuckets: config.maxBuckets ?? JOIN_RATE_LIMIT_MAX_BUCKETS,
    };
  }

  get bucketCount(): number {
    return this.buckets.size;
  }

  private bucketKeyForSource(sourceAddr?: string): string {
    const ip = extractSourceIp(sourceAddr);
    return ip ? `net:${ip}` : 'net:local-mesh';
  }

  private getOrCreateBucket(key: string, nowMs: number): RateBucket {
    const existing = this.buckets.get(key);
    if (existing) {
      existing.lastSeenMs = nowMs;
      if (nowMs - existing.windowStartMs >= this.cfg.windowMs && nowMs >= existing.cooldownUntilMs) {
        existing.windowStartMs = nowMs;
        existing.attempts = 0;
        existing.failures = 0;
      }
      return existing;
    }

    this.evictIfFull(nowMs);
    const created: RateBucket = {
      windowStartMs: nowMs,
      attempts: 0,
      failures: 0,
      cooldownUntilMs: 0,
      lastSeenMs: nowMs,
    };
    this.buckets.set(key, created);
    return created;
  }

  private evictIfFull(nowMs: number): void {
    if (this.buckets.size < this.cfg.maxBuckets) return;
    for (const [k, b] of this.buckets) {
      const windowExpired = nowMs - b.windowStartMs >= this.cfg.windowMs;
      const cooldownExpired = nowMs >= b.cooldownUntilMs;
      if (windowExpired && cooldownExpired) {
        this.buckets.delete(k);
      }
    }
    while (this.buckets.size >= this.cfg.maxBuckets) {
      let oldestKey: string | null = null;
      let oldestTs = Infinity;
      for (const [k, b] of this.buckets) {
        if (b.lastSeenMs < oldestTs) {
          oldestTs = b.lastSeenMs;
          oldestKey = k;
        }
      }
      if (oldestKey === null) break;
      this.buckets.delete(oldestKey);
    }
  }

  /**
   * Synchronously checks global ceiling and reserves a per-network-origin slot BEFORE async work.
   */
  reserveSourceSlot(sourceAddr: string | undefined, nowMs: number = Date.now()): RateCheckResult {
    if (
      this.globalWindowStartMs === 0 ||
      nowMs - this.globalWindowStartMs >= this.cfg.globalWindowMs
    ) {
      this.globalWindowStartMs = nowMs;
      this.globalCount = 0;
    }
    if (this.globalCount >= this.cfg.globalMaxRequests) {
      const retryAfterMs = Math.max(
        1_000,
        this.cfg.globalWindowMs - (nowMs - this.globalWindowStartMs),
      );
      return { allowed: false, retryAfterMs };
    }

    const srcKey = this.bucketKeyForSource(sourceAddr);
    const bucket = this.getOrCreateBucket(srcKey, nowMs);
    if (bucket.cooldownUntilMs > nowMs) {
      return { allowed: false, retryAfterMs: bucket.cooldownUntilMs - nowMs };
    }
    if (bucket.attempts >= this.cfg.maxAttemptsPerSource) {
      bucket.cooldownUntilMs = nowMs + this.cfg.cooldownMs;
      return { allowed: false, retryAfterMs: this.cfg.cooldownMs };
    }

    bucket.attempts += 1;
    this.globalCount += 1;
    return { allowed: true, retryAfterMs: 0 };
  }

  /**
   * Checks whether a cryptographically verified peer identity is currently cooled down.
   * Should be called only after verifying `deriveAuthorId(publicKeyJwk) === senderId`.
   */
  checkVerifiedPeerLimit(verifiedAuthorId: AuthorId, nowMs: number = Date.now()): RateCheckResult {
    const peerKey = `peer:${verifiedAuthorId}`;
    const bucket = this.buckets.get(peerKey);
    if (!bucket) return { allowed: true, retryAfterMs: 0 };
    bucket.lastSeenMs = nowMs;
    if (bucket.cooldownUntilMs > nowMs) {
      return { allowed: false, retryAfterMs: bucket.cooldownUntilMs - nowMs };
    }
    if (nowMs - bucket.windowStartMs >= this.cfg.windowMs) {
      bucket.windowStartMs = nowMs;
      bucket.attempts = 0;
      bucket.failures = 0;
    }
    if (bucket.failures >= this.cfg.maxFailuresPerIdentity) {
      bucket.cooldownUntilMs = nowMs + this.cfg.cooldownMs;
      return { allowed: false, retryAfterMs: this.cfg.cooldownMs };
    }
    return { allowed: true, retryAfterMs: 0 };
  }

  /**
   * Records a failed join-code proof against both network origin and verified peer identity.
   * Returns remaining failures before temporary cooldown triggers.
   */
  recordFailure(
    sourceAddr: string | undefined,
    verifiedAuthorId: AuthorId | null,
    nowMs: number = Date.now(),
  ): { attemptsRemaining: number; cooledDown: boolean } {
    const srcBucket = this.getOrCreateBucket(this.bucketKeyForSource(sourceAddr), nowMs);
    srcBucket.failures += 1;
    if (srcBucket.failures >= this.cfg.maxFailuresPerIdentity * 2) {
      srcBucket.cooldownUntilMs = nowMs + this.cfg.cooldownMs;
    }

    if (!verifiedAuthorId) {
      return { attemptsRemaining: 0, cooledDown: srcBucket.cooldownUntilMs > nowMs };
    }

    const peerBucket = this.getOrCreateBucket(`peer:${verifiedAuthorId}`, nowMs);
    peerBucket.attempts += 1;
    peerBucket.failures += 1;
    if (peerBucket.failures >= this.cfg.maxFailuresPerIdentity) {
      peerBucket.cooldownUntilMs = nowMs + this.cfg.cooldownMs;
      return { attemptsRemaining: 0, cooledDown: true };
    }
    return {
      attemptsRemaining: Math.max(0, this.cfg.maxFailuresPerIdentity - peerBucket.failures),
      cooledDown: false,
    };
  }

  recordSuccess(verifiedAuthorId: AuthorId): void {
    this.buckets.delete(`peer:${verifiedAuthorId}`);
  }
}

export interface PendingJoinExpectation {
  canonicalCode: string;
  expectedHostId?: AuthorId | null;
  expectedHostFingerprint: string | null;
  /**
   * v2 SPAKE2 join state. When present, the accept MUST carry a valid host
   * confirmation MAC and the legacy code proof is no longer trusted alone.
   * The SPAKE2 context is rebuilt from the packet (host/joiner ids) at verify
   * time, so only the challenge-derived values are stored here.
   */
  pake?: {
    roomId: RoomId;
    epoch: Epoch;
    hostNonceHex: string;
    joinerShareHex: string;
    hostShareHex: string;
    joinerSharedPointHex: string;
  };
}

export type JoinAcceptAuthResult =
  | {
      ok: true;
      roomId: RoomId;
      epoch: Epoch;
      hostFingerprint: string;
    }
  | {
      ok: false;
      reason:
        | 'unsolicited'
        | 'wrong_target'
        | 'invalid_structure'
        | 'wrong_host_id'
        | 'wrong_host_fingerprint'
        | 'invalid_code_proof'
        | 'invalid_host_confirm'
        | 'invalid_signature'
        | 'unwrap_failed'
        | 'replay';
    };

/**
 * Cryptographically authenticates an incoming `join_accept` packet BEFORE any
 * caller modifies pending-join state, cancels timeouts, records replay entries,
 * or opens UI confirmation dialogs.
 */
export async function authenticateIncomingJoinAccept(params: {
  identity: LocalIdentity;
  packet: JoinAcceptPacket;
  pending: PendingJoinExpectation | undefined;
  /** Live lookup verifying pending join was not already settled while async checks ran. */
  isPendingStillActive?: () => boolean;
  replayCache: AuthenticatedReplayCache;
  nowMs?: number;
  /** Explicit opt-in only for legacy v1 migration tests; disabled in production to prevent PAKE downgrade. */
  allowLegacyV1?: boolean;
}): Promise<JoinAcceptAuthResult> {
  const { identity, packet, pending, replayCache } = params;
  const now = params.nowMs ?? Date.now();

  if (!pending) {
    return { ok: false, reason: 'unsolicited' };
  }
  if (packet.targetId !== identity.authorId) {
    return { ok: false, reason: 'wrong_target' };
  }
  if (packet.keyEpoch !== packet.roomMeta.currentEpoch) {
    return { ok: false, reason: 'invalid_structure' };
  }
  if (
    !isValidEcP256PublicJwk(packet.senderPublicKeyJwk) ||
    !(await verifyEcP256PublicJwkImport(packet.senderPublicKeyJwk))
  ) {
    return { ok: false, reason: 'invalid_structure' };
  }

  const derivedSigner = await deriveAuthorId(packet.senderPublicKeyJwk);
  if (derivedSigner !== packet.senderId) {
    return { ok: false, reason: 'invalid_structure' };
  }

  const owner = packet.roomMeta.members[packet.roomMeta.ownerId];
  if (
    !owner ||
    owner.role !== 'owner' ||
    owner.status !== 'active' ||
    !isValidEcP256PublicJwk(owner.publicKeyJwk)
  ) {
    return { ok: false, reason: 'invalid_structure' };
  }

  const signerMember = packet.roomMeta.members[packet.senderId];
  if (
    !signerMember ||
    signerMember.status !== 'active' ||
    !sameEcPublicKey(signerMember.publicKeyJwk, packet.senderPublicKeyJwk)
  ) {
    return { ok: false, reason: 'invalid_structure' };
  }

  const authority = await verifyRoomDelegationAuthority({
    room: packet.roomMeta,
    actorId: packet.senderId,
    requiredPermission: 'manage_join_requests',
    nowMs: now,
  });
  if (!authority.ok) {
    return { ok: false, reason: 'invalid_signature' };
  }

  const self = packet.roomMeta.members[identity.authorId];
  if (
    !self ||
    self.status !== 'active' ||
    !sameEcPublicKey(self.publicKeyJwk, identity.publicKeyJwk)
  ) {
    return { ok: false, reason: 'invalid_structure' };
  }

  const derivedOwnerId = await deriveAuthorId(owner.publicKeyJwk);
  if (derivedOwnerId !== packet.roomMeta.ownerId) {
    return { ok: false, reason: 'invalid_structure' };
  }
  if (pending.expectedHostId && packet.roomMeta.ownerId !== pending.expectedHostId.trim().toLowerCase()) {
    return { ok: false, reason: 'wrong_host_id' };
  }

  const hostFingerprint = await computePublicKeyFingerprint(owner.publicKeyJwk);
  if (pending.expectedHostFingerprint) {
    const normalizedExpected = parsePublicKeyFingerprint(pending.expectedHostFingerprint);
    if (!normalizedExpected || normalizedExpected !== hostFingerprint) {
      return { ok: false, reason: 'wrong_host_fingerprint' };
    }
  }

  const acceptPayload = canonicalJoinAcceptPayload({
    requestId: packet.requestId,
    targetId: packet.targetId,
    senderId: packet.senderId,
    roomMeta: packet.roomMeta,
    keyEpoch: packet.keyEpoch,
    wrappedKey: packet.wrappedKey,
  });

  const codeProofValid = await verifyJoinCodeMac(
    pending.canonicalCode,
    acceptPayload,
    packet.codeProofHex,
  );
  if (!codeProofValid) {
    return { ok: false, reason: 'invalid_code_proof' };
  }

  const sigValid = await verifyPayload(
    packet.senderPublicKeyJwk,
    acceptPayload,
    packet.signatureHex,
  );
  if (!sigValid) {
    return { ok: false, reason: 'invalid_signature' };
  }

  // v2 joins: the host must prove possession of the SPAKE2 transcript (fresh
  // nonce + both shares) before any room key material is unwrapped. Without
  // this check a host that merely knows the join code could skip the
  // interactive round entirely.
  // Mandatory SPAKE2 (v2) enforcement unless explicitly running a legacy migration test.
  if (!pending.pake && params.allowLegacyV1 !== true) {
    return { ok: false, reason: 'invalid_host_confirm' };
  }
  if (pending.pake) {
    if (pending.pake.roomId !== packet.roomMeta.roomId || pending.pake.epoch !== packet.keyEpoch) {
      return { ok: false, reason: 'invalid_structure' };
    }
    const spakeCtx: Spake2Context = {
      roomId: packet.roomMeta.roomId,
      epoch: packet.keyEpoch,
      hostId: packet.senderId,
      joinerId: identity.authorId,
    };
    const hostConfirmOk = verifySpake2HostConfirm(
      spakeCtx,
      pending.canonicalCode,
      pending.pake.hostNonceHex,
      pending.pake.joinerShareHex,
      pending.pake.hostShareHex,
      pending.pake.joinerSharedPointHex,
      packet.keyConfirmBHex ?? '',
    );
    if (!hostConfirmOk) {
      return { ok: false, reason: 'invalid_host_confirm' };
    }
  }

  // Verify the wrapped room key decrypts for our private key + exact room/epoch/sender context
  // before trusting or displaying the accept response.
  const context = keyExchangeContext(
    'join_accept',
    packet.roomMeta.roomId,
    packet.keyEpoch,
    identity.authorId,
    packet.senderId,
  );
  try {
    await unwrapRoomKeyFromRecipient(identity.privateKeyJwk, packet.wrappedKey, context);
  } catch {
    return { ok: false, reason: 'unwrap_failed' };
  }

  // Re-check pending status after async Web Crypto awaits to prevent concurrent race commits.
  if (params.isPendingStillActive && !params.isPendingStillActive()) {
    return { ok: false, reason: 'unsolicited' };
  }

  const replayKey = `ja:${packet.roomMeta.roomId}:${packet.keyEpoch}:${packet.senderId}:${identity.authorId}:${packet.requestId}`;
  if (!replayCache.commit(replayKey, JOIN_REPLAY_TTL_MS, now)) {
    return { ok: false, reason: 'replay' };
  }

  return {
    ok: true,
    roomId: packet.roomMeta.roomId,
    epoch: packet.keyEpoch,
    hostFingerprint,
  };
}

export type HostJoinRequestVerdict =
  | { status: 'ok'; room: RoomData; requesterId: AuthorId; fingerprint: string }
  | { status: 'closed' | 'full' | 'removed'; room: RoomData; requesterId: AuthorId }
  | { status: 'no-match' | 'rate_limited' | 'invalid_identity' | 'replay' }
  /** v2 request without a legacy proof: continue with the SPAKE2 challenge round. */
  | { status: 'pake'; requesterId: AuthorId };

/**
 * Host-side authenticated `join_request` processing:
 * 1. Synchronous rate-limit reservation before async work (stops floods & races).
 * 2. Cryptographic `authorId === deriveAuthorId(publicKeyJwk)` binding check.
 * 3. Per-verified-peer cooldown check & timestamp skew enforcement.
 * 4. Proof verification across owned rooms BEFORE touching the replay cache.
 * 5. Atomic post-authentication replay commit bound to (type, room, epoch, peer, requestId).
 */
export async function processIncomingJoinRequest(params: {
  rooms: Record<RoomId, RoomData>;
  hostId: AuthorId;
  packet: JoinRequestPacket;
  sourceAddr?: string;
  rateLimiter: JoinAttemptRateLimiter;
  replayCache: AuthenticatedReplayCache;
  nowMs?: number;
  /** True when the caller already reserved the source rate-limit slot synchronously prior to async handoff. */
  sourceSlotReserved?: boolean;
  /** Explicit opt-in only for legacy v1 unit tests; disabled by default so v1 downgrade is blocked. */
  allowLegacyV1?: boolean;
}): Promise<HostJoinRequestVerdict> {
  const { rooms, hostId, packet, sourceAddr, rateLimiter, replayCache } = params;
  const now = params.nowMs ?? Date.now();

  if (!params.sourceSlotReserved) {
    const slot = rateLimiter.reserveSourceSlot(sourceAddr, now);
    if (!slot.allowed) {
      return { status: 'rate_limited' };
    }
  }

  if (
    !Number.isSafeInteger(packet.timestampMs) ||
    Math.abs(now - packet.timestampMs) > JOIN_REQUEST_MAX_SKEW_MS
  ) {
    return { status: 'no-match' };
  }

  if (
    !isValidEcP256PublicJwk(packet.publicKeyJwk) ||
    !(await verifyEcP256PublicJwkImport(packet.publicKeyJwk))
  ) {
    return { status: 'invalid_identity' };
  }

  const requesterId = await deriveAuthorId(packet.publicKeyJwk);
  if (requesterId !== packet.senderId) {
    rateLimiter.recordFailure(sourceAddr, null, now);
    return { status: 'invalid_identity' };
  }

  const peerLimit = rateLimiter.checkVerifiedPeerLimit(requesterId, now);
  if (!peerLimit.allowed) {
    return { status: 'rate_limited' };
  }

  // v2 requests carry no HMAC proof: they are handled by the SPAKE2 challenge
  // round (processIncomingJoinRequestV2). Reject legacy v1 proofHex requests by
  // default so peers cannot downgrade a v2 host to the offline HMAC oracle.
  if (packet.proofHex === undefined) {
    return { status: 'pake', requesterId };
  }
  if (params.allowLegacyV1 !== true) {
    rateLimiter.recordFailure(sourceAddr, requesterId, now);
    return { status: 'no-match' };
  }

  const match: JoinRequestMatch = await matchJoinRequest({
    rooms,
    hostId,
    senderId: requesterId,
    displayName: packet.displayName,
    requestId: packet.requestId,
    timestampMs: packet.timestampMs,
    proofHex: packet.proofHex,
    nowMs: now,
  });

  if (match.status === 'no-match') {
    // Failed proof: penalize rate limiter, NEVER insert into trusted replay cache.
    rateLimiter.recordFailure(sourceAddr, requesterId, now);
    return { status: 'no-match' };
  }

  // Only after proof authentication succeeds do we check & atomically commit replay protection,
  // bound cleanly to packet type, room ID, epoch, verified peer ID, and request nonce.
  const replayKey = `jr:${match.room.roomId}:${match.room.currentEpoch}:${requesterId}:${packet.requestId}`;
  if (!replayCache.commit(replayKey, JOIN_REPLAY_TTL_MS, now)) {
    return { status: 'replay' };
  }

  if (match.status !== 'ok') {
    return { status: match.status, room: match.room, requesterId };
  }

  const fingerprint = await computePublicKeyFingerprint(packet.publicKeyJwk);
  rateLimiter.recordSuccess(requesterId);
  return { status: 'ok', room: match.room, requesterId, fingerprint };
}

export type HostJoinRequestV2Verdict =
  | {
      status: 'ok';
      /** Owned rooms with an open invite the joiner may be challenged for. */
      rooms: RoomData[];
      requesterId: AuthorId;
      fingerprint: string;
    }
  | { status: 'rate_limited' | 'invalid_identity' };

/**
 * Host-side validation for a v2 `join_request` (no HMAC proof on the wire).
 *
 * Runs the same identity and rate-limit discipline as the v1 path, then returns
 * the owned rooms with an open invite so the caller can fan out one
 * `join_challenge` per room (the SPAKE2 round itself proves which code/room the
 * joiner knows — room matching must not leak an offline oracle either).
 */
export async function processIncomingJoinRequestV2(params: {
  rooms: Record<RoomId, RoomData>;
  hostId: AuthorId;
  packet: JoinRequestPacket;
  sourceAddr?: string;
  rateLimiter: JoinAttemptRateLimiter;
  nowMs?: number;
  sourceSlotReserved?: boolean;
}): Promise<HostJoinRequestV2Verdict> {
  const { rooms, hostId, packet, sourceAddr, rateLimiter } = params;
  const now = params.nowMs ?? Date.now();

  if (!params.sourceSlotReserved) {
    const slot = rateLimiter.reserveSourceSlot(sourceAddr, now);
    if (!slot.allowed) {
      return { status: 'rate_limited' };
    }
  }

  if (
    !Number.isSafeInteger(packet.timestampMs) ||
    Math.abs(now - packet.timestampMs) > JOIN_REQUEST_MAX_SKEW_MS
  ) {
    return { status: 'invalid_identity' };
  }

  if (
    !isValidEcP256PublicJwk(packet.publicKeyJwk) ||
    !(await verifyEcP256PublicJwkImport(packet.publicKeyJwk))
  ) {
    return { status: 'invalid_identity' };
  }

  const requesterId = await deriveAuthorId(packet.publicKeyJwk);
  if (requesterId !== packet.senderId) {
    rateLimiter.recordFailure(sourceAddr, null, now);
    return { status: 'invalid_identity' };
  }

  const peerLimit = rateLimiter.checkVerifiedPeerLimit(requesterId, now);
  if (!peerLimit.allowed) {
    return { status: 'rate_limited' };
  }

  const targetHostId = packet.targetHostId?.trim().toLowerCase();
  const candidates: RoomData[] = [];
  for (const room of Object.values(rooms)) {
    if (candidates.length >= MAX_JOIN_CHALLENGES_PER_REQUEST) break;
    if (targetHostId && room.ownerId.toLowerCase() !== targetHostId) continue;
    const auth = await verifyRoomDelegationAuthority({
      room,
      actorId: hostId,
      requiredPermission: 'manage_join_requests',
      nowMs: now,
    });
    if (!auth.ok) continue;
    const inviteOpen =
      room.inviteActive &&
      (room.inviteExpiresAtMs === null || room.inviteExpiresAtMs > now);
    if (!inviteOpen) continue;
    const existing = room.members[requesterId];
    if (existing?.status === 'removed') continue;
    if (existing?.status !== 'active' && getActiveMemberCount(room) >= MAX_MEMBERS_PER_ROOM) {
      continue;
    }
    candidates.push(room);
  }

  const fingerprint = await computePublicKeyFingerprint(packet.publicKeyJwk);
  return { status: 'ok', rooms: candidates, requesterId, fingerprint };
}

/** Host-side in-memory record of an issued `join_challenge`. Never persisted. */
export interface PendingHostChallenge {
  requestId: string;
  roomId: RoomId;
  epoch: Epoch;
  joinerId: AuthorId;
  /** The original `join_request`, replayed into the existing approval flow. */
  request: JoinRequestPacket;
  hostNonceHex: string;
  /** SPAKE2 responder secret scalar. In-memory only; required for `join_auth`. */
  hostSecretScalarHex: string;
  hostShareHex: string;
  joinerFingerprint: string;
  receivedAtMs: number;
  expiresAtMs: number;
}

/** Fields `processIncomingJoinAuth` reads from a pending challenge record. */
export type PendingHostChallengeLookup = Pick<
  PendingHostChallenge,
  | 'roomId'
  | 'epoch'
  | 'joinerId'
  | 'hostNonceHex'
  | 'hostSecretScalarHex'
  | 'hostShareHex'
  | 'expiresAtMs'
>;

export type HostJoinAuthVerdict =
  | { status: 'ok'; room: RoomData; requesterId: AuthorId; keyConfirmBHex: string }
  | {
      status: 'no-match' | 'rate_limited' | 'invalid_identity' | 'replay' | 'stale';
    };

/**
 * Host-side, step 3: authenticates a `join_auth` against the pending
 * `join_challenge`, verifies the SPAKE2 confirmation with the room's join
 * code, re-checks room admission state, and commits bounded replay protection.
 */
export async function processIncomingJoinAuth(params: {
  packet: JoinAuthPacket;
  rooms: Record<RoomId, RoomData>;
  hostId: AuthorId;
  sourceAddr?: string;
  rateLimiter: JoinAttemptRateLimiter;
  replayCache: AuthenticatedReplayCache;
  pendingChallenges: ReadonlyMap<string, PendingHostChallengeLookup>;
  nowMs?: number;
}): Promise<HostJoinAuthVerdict> {
  const { packet, rooms, hostId, sourceAddr, rateLimiter, replayCache, pendingChallenges } = params;
  const now = params.nowMs ?? Date.now();

  const slot = rateLimiter.reserveSourceSlot(sourceAddr, now);
  if (!slot.allowed) {
    return { status: 'rate_limited' };
  }

  if (
    !isValidEcP256PublicJwk(packet.senderPublicKeyJwk) ||
    !(await verifyEcP256PublicJwkImport(packet.senderPublicKeyJwk))
  ) {
    return { status: 'invalid_identity' };
  }
  const requesterId = await deriveAuthorId(packet.senderPublicKeyJwk);
  if (requesterId !== packet.senderId) {
    rateLimiter.recordFailure(sourceAddr, null, now);
    return { status: 'invalid_identity' };
  }

  const peerLimit = rateLimiter.checkVerifiedPeerLimit(requesterId, now);
  if (!peerLimit.allowed) {
    return { status: 'rate_limited' };
  }

  const challengeKey = `${packet.senderId}:${packet.requestId}`;
  const challenge = pendingChallenges.get(challengeKey);
  if (
    !challenge ||
    challenge.joinerId !== packet.senderId ||
    challenge.roomId !== packet.roomId ||
    challenge.epoch !== packet.epoch ||
    challenge.expiresAtMs <= now
  ) {
    return { status: 'no-match' };
  }

  const room = rooms[challenge.roomId];
  if (!room || room.currentEpoch !== packet.epoch) {
    return { status: 'no-match' };
  }
  const auth = await verifyRoomDelegationAuthority({
    room,
    actorId: hostId,
    requiredPermission: 'manage_join_requests',
    nowMs: now,
  });
  if (!auth.ok) {
    return { status: 'no-match' };
  }

  const signatureOk = await verifyJoinAuthPacketSignature({
    packet,
    expectedHostId: hostId,
    nowMs: now,
  });
  if (!signatureOk) {
    rateLimiter.recordFailure(sourceAddr, requesterId, now);
    return { status: 'invalid_identity' };
  }

  // Invite and capacity can change between challenge and auth; re-check here so
  // the confirmation MAC is never treated as an approval bypass.
  const inviteOpen =
    room.inviteActive && (room.inviteExpiresAtMs === null || room.inviteExpiresAtMs > now);
  const existing = room.members[requesterId];
  if (existing?.status === 'removed') {
    return { status: 'no-match' };
  }
  if (!inviteOpen) {
    return { status: 'no-match' };
  }
  if (existing?.status !== 'active' && getActiveMemberCount(room) >= MAX_MEMBERS_PER_ROOM) {
    return { status: 'no-match' };
  }

  const spakeCtx: Spake2Context = {
    roomId: challenge.roomId,
    epoch: challenge.epoch,
    hostId,
    joinerId: requesterId,
  };
  const verified = verifySpake2JoinerAuth(
    spakeCtx,
    room.joinCode,
    challenge.hostNonceHex,
    challenge.hostSecretScalarHex,
    challenge.hostShareHex,
    packet.pakeShareAHex,
    packet.keyConfirmAHex,
  );
  if (!verified.ok || !verified.keyConfirmHex) {
    rateLimiter.recordFailure(sourceAddr, requesterId, now);
    return { status: 'no-match' };
  }

  // Only after SPAKE2 confirmation succeeds do we commit replay protection.
  const replayKey = `jauth:${challenge.roomId}:${challenge.epoch}:${requesterId}:${packet.requestId}`;
  if (!replayCache.commit(replayKey, JOIN_REPLAY_TTL_MS, now)) {
    return { status: 'replay' };
  }

  rateLimiter.recordSuccess(requesterId);
  return {
    status: 'ok',
    room,
    requesterId,
    keyConfirmBHex: verified.keyConfirmHex,
  };
}
