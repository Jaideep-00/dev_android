import { createClock } from './clock';
import {
  computePublicKeyFingerprint,
  createJoinCodeMac,
  createJoinRequestProof,
  deriveAuthorId,
  isValidEcdsaSignatureHex,
  parsePublicKeyFingerprint,
  signPayload,
  verifyJoinCodeMac,
  verifyJoinRequestProof,
  verifyPayload,
} from './crypto';
import {
  createSpake2HostChallenge,
  createSpake2HostNonce,
  createSpake2JoinerAuth,
  verifySpake2JoinerAuth,
  type Spake2Context,
} from './spake2';
import { formatGroupedCode, parseJoinCode } from './joinCode';
import { canonicalAdminDelegationPayload, stableStringify } from './messageAuth';
import {
  isValidEcP256PublicJwk,
  keyExchangeContext,
  sameEcPublicKey,
  unwrapRoomKeyFromRecipient,
  unwrapSecretFromRecipient,
  validateWrappedSecret,
  verifyEcP256PublicJwkImport,
  wrapRoomKeyForRecipient,
  wrapSecretForRecipient,
  type WrappedSecret,
} from './keyExchange';
import { allocateNextMemberSlot, normalizeRoomMemberSlots } from './memberSlot';
import { computeMemberLogEntryHash, GENESIS_MEMBER_LOG_HASH } from './memberLog';
import {
  EMERGENCY_REKEY_SENTINEL_ID,
  isValidGitHubRepoUrl,
  type LanWirePacket,
  type RoomJoinMetadata,
} from './lanChannel';
import { getActiveMemberCount } from './sync';
import {
  MAX_MEMBERS_PER_ROOM,
  type AdminDelegation,
  type AdminPermission,
  type AuthorId,
  type Epoch,
  type LocalIdentity,
  type Member,
  type RoomData,
  type RoomId,
} from './types';

export type JoinRequestPacket = Extract<LanWirePacket, { type: 'join_request' }>;
export type JoinChallengePacket = Extract<LanWirePacket, { type: 'join_challenge' }>;
export type JoinAuthPacket = Extract<LanWirePacket, { type: 'join_auth' }>;
export type JoinAcceptPacket = Extract<LanWirePacket, { type: 'join_accept' }>;
export type JoinRejectPacket = Extract<LanWirePacket, { type: 'join_reject' }>;
export type KeyRotatePacket = Extract<LanWirePacket, { type: 'key_rotate' }>;
export type KeyRotateAckPacket = Extract<LanWirePacket, { type: 'key_rotate_ack' }>;
export type MemberJoinedPacket = Extract<LanWirePacket, { type: 'member_joined' }>;
export type SyncRequestPacket = Extract<LanWirePacket, { type: 'sync_request' }>;
export type AdminDelegationPacket = Extract<LanWirePacket, { type: 'admin_delegation' }>;
export type AdminActionPacket = Extract<LanWirePacket, { type: 'admin_action' }>;

/** Join requests older than this are ignored to bound proof replay. */
export const JOIN_REQUEST_MAX_SKEW_MS = 2 * 60_000;
/** Explicit host approval grants expire after 2 minutes unless used earlier. */
export const HOST_APPROVAL_TTL_MS = 2 * 60_000;

const JOIN_ACCEPT_DOMAIN = 'devchat:key-exchange:join-accept:v1:';
const JOIN_CHALLENGE_DOMAIN = 'devchat:key-exchange:join-challenge:v2:';
const JOIN_AUTH_DOMAIN = 'devchat:key-exchange:join-auth:v2:';
const HOST_APPROVAL_DOMAIN = 'devchat:host-join-approval:v1:';
const JOIN_REJECT_DOMAIN = 'devchat:join-reject:v1:';
const KEY_ROTATE_DOMAIN = 'devchat:key-exchange:key-rotate:v1:';
const KEY_ROTATE_ACK_DOMAIN = 'devchat:key-exchange:key-rotate-ack:v1:';
const MEMBER_JOINED_DOMAIN = 'devchat:member-joined:v1:';
const ADMIN_ACTION_DOMAIN = 'devchat:admin-action:v1:';

export type RoomAuthorityResult =
  | { ok: true; isOwner: boolean; actorMember: Member; delegation?: AdminDelegation }
  | { ok: false; error: string };

/**
 * Cryptographically verifies whether `actorId` holds active Host (`owner`)
 * ownership OR a non-revoked, unexpired Host-signed Admin delegation granting
 * `requiredPermission`.
 */
export async function verifyRoomDelegationAuthority(params: {
  room: Pick<
    RoomData,
    'roomId' | 'ownerId' | 'members' | 'adminDelegations' | 'revokedDelegationVersions'
  >;
  actorId: AuthorId;
  requiredPermission: AdminPermission;
  nowMs?: number;
}): Promise<RoomAuthorityResult> {
  const { room, actorId, requiredPermission } = params;
  const now = params.nowMs ?? Date.now();
  const actor = room.members[actorId];
  if (!actor || actor.status !== 'active' || !isValidEcP256PublicJwk(actor.publicKeyJwk)) {
    return { ok: false, error: 'Actor is not an active member with a valid public key' };
  }
  const derivedActor = await deriveAuthorId(actor.publicKeyJwk);
  if (derivedActor !== actorId) {
    return { ok: false, error: 'Actor public key does not match identity' };
  }
  if (actorId === room.ownerId) {
    if (actor.role !== 'owner') {
      return { ok: false, error: 'Room owner record does not have owner role' };
    }
    return { ok: true, isOwner: true, actorMember: actor };
  }
  if (actor.role !== 'admin') {
    return { ok: false, error: `Member lacks ${requiredPermission} authority` };
  }
  const delegation = room.adminDelegations?.[actorId];
  if (!delegation || delegation.status === 'revoked') {
    return { ok: false, error: 'Admin has no active delegation' };
  }
  const minRevoked = room.revokedDelegationVersions?.[actorId] ?? 0;
  const version = delegation.version ?? 1;
  if (version <= minRevoked) {
    return { ok: false, error: 'Admin delegation has been revoked' };
  }
  if (delegation.expiresAtMs !== 0 && delegation.expiresAtMs <= now) {
    return { ok: false, error: 'Admin delegation has expired' };
  }
  if (!delegation.permissions.includes(requiredPermission)) {
    return { ok: false, error: `Admin lacks required permission: ${requiredPermission}` };
  }
  const owner = room.members[room.ownerId];
  if (
    !owner ||
    owner.role !== 'owner' ||
    owner.status !== 'active' ||
    !isValidEcP256PublicJwk(owner.publicKeyJwk)
  ) {
    return { ok: false, error: 'Owner public key unavailable for delegation verification' };
  }
  const derivedOwner = await deriveAuthorId(owner.publicKeyJwk);
  if (derivedOwner !== room.ownerId) {
    return { ok: false, error: 'Owner identity binding mismatch' };
  }
  const delSigValid = await verifyPayload(
    owner.publicKeyJwk,
    canonicalAdminDelegationPayload({
      roomId: room.roomId,
      senderId: room.ownerId,
      adminId: actorId,
      permissions: delegation.permissions,
      issuedAtMs: delegation.issuedAtMs,
      expiresAtMs: delegation.expiresAtMs,
      version,
    }),
    delegation.ownerSignatureHex,
  );
  if (!delSigValid) {
    return { ok: false, error: 'Admin delegation signature is invalid' };
  }
  return { ok: true, isOwner: false, actorMember: actor, delegation };
}

function normalizeWrappedSecret(wrapped: WrappedSecret) {
  return {
    version: 1 as const,
    ephemeralPublicKey: {
      kty: 'EC',
      crv: 'P-256',
      x: wrapped.ephemeralPublicKey.x,
      y: wrapped.ephemeralPublicKey.y,
    },
    ivBase64: wrapped.ivBase64,
    ciphertextBase64: wrapped.ciphertextBase64,
  };
}

/**
 * Canonical bytes signed by the host in a `join_accept`.
 *
 * Binds the request nonce, recipient, sender, room id, epoch, the entire safe
 * room metadata (including the member list), and the wrapped key material.
 */
export function canonicalJoinAcceptPayload(fields: {
  requestId: string;
  targetId: AuthorId;
  senderId: AuthorId;
  roomMeta: RoomJoinMetadata;
  keyEpoch: Epoch;
  wrappedKey: WrappedSecret;
}): string {
  return (
    JOIN_ACCEPT_DOMAIN +
    stableStringify({
      requestId: fields.requestId,
      targetId: fields.targetId,
      senderId: fields.senderId,
      roomMeta: fields.roomMeta,
      keyEpoch: fields.keyEpoch,
      wrappedKey: normalizeWrappedSecret(fields.wrappedKey),
    })
  );
}

/** Canonical bytes authenticated by the join code in a `join_reject`. */
export function canonicalJoinRejectPayload(fields: {
  requestId: string;
  targetId: AuthorId;
  senderId: AuthorId;
  reason: string;
  attemptsRemaining: number;
}): string {
  return (
    JOIN_REJECT_DOMAIN +
    stableStringify({
      requestId: fields.requestId,
      targetId: fields.targetId,
      senderId: fields.senderId,
      reason: fields.reason,
      attemptsRemaining: fields.attemptsRemaining,
    })
  );
}

/**
 * Canonical bytes signed by the host in a `join_challenge`. Binds the host
 * identity, the fresh nonce, the SPAKE2 share, and the room/epoch so a captured
 * challenge cannot be replayed for a different room, epoch, or joiner.
 */
export function canonicalJoinChallengePayload(fields: {
  requestId: string;
  targetId: AuthorId;
  senderId: AuthorId;
  roomId: RoomId;
  epoch: Epoch;
  hostNonceHex: string;
  pakeShareBHex: string;
  timestampMs: number;
}): string {
  return (
    JOIN_CHALLENGE_DOMAIN +
    stableStringify({
      requestId: fields.requestId,
      targetId: fields.targetId,
      senderId: fields.senderId,
      roomId: fields.roomId,
      epoch: fields.epoch,
      hostNonceHex: fields.hostNonceHex,
      pakeShareBHex: fields.pakeShareBHex,
      timestampMs: fields.timestampMs,
    })
  );
}

/** Canonical bytes signed by the joiner in a `join_auth`. */
export function canonicalJoinAuthPayload(fields: {
  requestId: string;
  targetId: AuthorId;
  senderId: AuthorId;
  roomId: RoomId;
  epoch: Epoch;
  pakeShareAHex: string;
  keyConfirmAHex: string;
  timestampMs: number;
}): string {
  return (
    JOIN_AUTH_DOMAIN +
    stableStringify({
      requestId: fields.requestId,
      targetId: fields.targetId,
      senderId: fields.senderId,
      roomId: fields.roomId,
      epoch: fields.epoch,
      pakeShareAHex: fields.pakeShareAHex,
      keyConfirmAHex: fields.keyConfirmAHex,
      timestampMs: fields.timestampMs,
    })
  );
}

/** Canonical bytes signed by the owner in a `key_rotate`. */
export function canonicalKeyRotatePayload(fields: {
  roomId: RoomId;
  senderId: AuthorId;
  removedMemberId: AuthorId;
  rotationKind?: 'member_removal' | 'emergency_rekey';
  newEpoch: Epoch;
  wrappedKeys: Record<AuthorId, WrappedSecret>;
}): string {
  const wrappedKeys: Record<AuthorId, ReturnType<typeof normalizeWrappedSecret>> = {};
  for (const [recipientId, wrapped] of Object.entries(fields.wrappedKeys)) {
    wrappedKeys[recipientId] = normalizeWrappedSecret(wrapped);
  }
  return (
    KEY_ROTATE_DOMAIN +
    stableStringify({
      roomId: fields.roomId,
      senderId: fields.senderId,
      removedMemberId: fields.removedMemberId,
      ...(fields.rotationKind === 'emergency_rekey'
        ? { rotationKind: 'emergency_rekey' }
        : {}),
      newEpoch: fields.newEpoch,
      wrappedKeys,
    })
  );
}

/** Canonical bytes signed by a member acknowledging receipt of a key rotation. */
export function canonicalKeyRotateAckPayload(fields: {
  roomId: RoomId;
  senderId: AuthorId;
  targetId: AuthorId;
  epoch: Epoch;
}): string {
  return (
    KEY_ROTATE_ACK_DOMAIN +
    stableStringify({
      roomId: fields.roomId,
      senderId: fields.senderId,
      targetId: fields.targetId,
      epoch: fields.epoch,
    })
  );
}

/** Canonical bytes signed by the owner in a `member_joined`. */
export function canonicalMemberJoinedPayload(fields: {
  roomId: RoomId;
  senderId: AuthorId;
  member: Member;
}): string {
  return (
    MEMBER_JOINED_DOMAIN +
    stableStringify({
      roomId: fields.roomId,
      senderId: fields.senderId,
      member: fields.member,
    })
  );
}

function decodeBase64(value: string): Uint8Array {
  const binary = atob(value);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

function assertRoomKeyBase64(value: string): void {
  let bytes: Uint8Array;
  try {
    bytes = decodeBase64(value);
  } catch {
    throw new Error('Room key is not valid base64');
  }
  if (bytes.length !== 32) {
    throw new Error('Room key must be 32 bytes (256 bits)');
  }
}

/**
 * Builds a join request.
 *
 * v2 (default): the request carries no password-derived material. The host
 * replies with a `join_challenge` and both sides run the SPAKE2 exchange, so
 * no offline brute-force oracle ever appears on the wire.
 *
 * v1 legacy (`includeProof: true`): proves knowledge of the join code with an
 * HMAC bound to the sender, a fresh request id, and a timestamp. Only used for
 * interoperability with pre-v2 hosts.
 */
export async function createJoinRequest(params: {
  identity: LocalIdentity;
  canonicalCode: string;
  requestId: string;
  timestampMs?: number;
  /**
   * Legacy v1 mode: include the HMAC join-code proof. Omitted (v2) by default
   * so captured requests cannot be brute-forced offline.
   */
  includeProof?: boolean;
  /** Optional permanent DevChat ID of the intended room host. */
  targetHostId?: AuthorId | null;
  /** Optional local P2P hints so a host can reply to a cross-network joiner. */
  endpointId?: string | null;
  relayUrl?: string | null;
  directAddrs?: string[];
}): Promise<JoinRequestPacket> {
  if (!params.requestId) throw new Error('Join request id is required');
  if (!isValidEcP256PublicJwk(params.identity.publicKeyJwk)) {
    throw new Error('Local identity has no valid EC P-256 public key');
  }
  const derived = await deriveAuthorId(params.identity.publicKeyJwk);
  if (derived !== params.identity.authorId) {
    throw new Error('Local identity author id does not match its public key');
  }
  const parsed = parseJoinCode(params.canonicalCode);
  if (!parsed.ok) throw new Error(parsed.error);
  const timestampMs = params.timestampMs ?? Date.now();
  const includeProof = params.includeProof === true;
  const proofHex = includeProof
    ? await createJoinRequestProof(
        parsed.canonical,
        params.identity.authorId,
        params.identity.displayName,
        params.requestId,
        timestampMs,
      )
    : undefined;
  const endpointId = params.endpointId?.trim();
  const targetHostId = params.targetHostId?.trim().toLowerCase();
  const relayUrl = params.relayUrl?.trim();
  const directAddrs = Array.isArray(params.directAddrs)
    ? params.directAddrs.filter((a) => typeof a === 'string' && a.trim()).slice(0, 8)
    : [];
  return {
    type: 'join_request',
    senderId: params.identity.authorId,
    displayName: params.identity.displayName,
    publicKeyJwk: params.identity.publicKeyJwk,
    requestId: params.requestId,
    timestampMs,
    protocolVersions: includeProof ? [1] : [2],
    ...(proofHex ? { proofHex } : {}),
    ...(targetHostId ? { targetHostId } : {}),
    ...(endpointId ? { endpointId } : {}),
    ...(relayUrl ? { relayUrl } : {}),
    ...(directAddrs.length > 0 ? { directAddrs } : {}),
  };
}

export type JoinRequestMatch =
  | { status: 'ok'; room: RoomData }
  | { status: 'closed'; room: RoomData }
  | { status: 'full'; room: RoomData }
  | { status: 'removed'; room: RoomData }
  | { status: 'no-match' };

/**
 * Finds the local room a join request is authorized for.
 *
 * Proofs are checked against every room owned by `hostId`, so the join code is
 * never needed on the wire. A request that matches no room is silently ignored
 * (broadcast requests must not trigger rejects from unrelated hosts).
 */
export async function matchJoinRequest(params: {
  rooms: Record<RoomId, RoomData>;
  hostId: AuthorId;
  senderId: AuthorId;
  displayName: string;
  requestId: string;
  timestampMs: number;
  proofHex: string;
  nowMs?: number;
}): Promise<JoinRequestMatch> {
  const now = params.nowMs ?? Date.now();
  if (
    !Number.isSafeInteger(params.timestampMs) ||
    Math.abs(now - params.timestampMs) > JOIN_REQUEST_MAX_SKEW_MS
  ) {
    return { status: 'no-match' };
  }

  let closed: RoomData | null = null;
  let full: RoomData | null = null;
  let removed: RoomData | null = null;

  for (const room of Object.values(params.rooms)) {
    const auth = await verifyRoomDelegationAuthority({
      room,
      actorId: params.hostId,
      requiredPermission: 'manage_join_requests',
      nowMs: now,
    });
    if (!auth.ok) continue;
    const proofOk = await verifyJoinRequestProof(
      room.joinCode,
      params.senderId,
      params.displayName,
      params.requestId,
      params.timestampMs,
      params.proofHex,
    );
    if (!proofOk) continue;

    const existing = room.members[params.senderId];
    if (existing?.status === 'removed') {
      removed ??= room;
      continue;
    }
    const alreadyActive = existing?.status === 'active';
    if (!alreadyActive && getActiveMemberCount(room) >= MAX_MEMBERS_PER_ROOM) {
      full ??= room;
      continue;
    }
    const inviteOpen =
      room.inviteActive &&
      (room.inviteExpiresAtMs === null || room.inviteExpiresAtMs > now);
    if (!inviteOpen) {
      closed ??= room;
      continue;
    }
    return { status: 'ok', room };
  }

  if (removed) return { status: 'removed', room: removed };
  if (full) return { status: 'full', room: full };
  if (closed) return { status: 'closed', room: closed };
  return { status: 'no-match' };
}

export interface HostJoinApproval {
  roomId: RoomId;
  requesterId: AuthorId;
  requesterDisplayName: string;
  requesterPublicKeyJwk: JsonWebKey;
  requestId: string;
  epoch: Epoch;
  approvedByHostId: AuthorId;
  approvedAtMs: number;
  expiresAtMs: number;
  approvalSignatureHex: string;
}

export function canonicalHostApprovalPayload(fields: {
  roomId: RoomId;
  requesterId: AuthorId;
  requesterPublicKeyJwk: JsonWebKey;
  requestId: string;
  epoch: Epoch;
  approvedByHostId: AuthorId;
  approvedAtMs: number;
  expiresAtMs: number;
}): string {
  return (
    HOST_APPROVAL_DOMAIN +
    stableStringify({
      roomId: fields.roomId,
      requesterId: fields.requesterId,
      requesterPublicKeyJwk: {
        kty: fields.requesterPublicKeyJwk.kty,
        crv: fields.requesterPublicKeyJwk.crv,
        x: fields.requesterPublicKeyJwk.x,
        y: fields.requesterPublicKeyJwk.y,
      },
      requestId: fields.requestId,
      epoch: fields.epoch,
      approvedByHostId: fields.approvedByHostId,
      approvedAtMs: fields.approvedAtMs,
      expiresAtMs: fields.expiresAtMs,
    })
  );
}

/**
 * Creates a cryptographically signed host approval bound to a specific room,
 * requester identity + public key, request id, current epoch, and expiration window.
 */
export async function createHostJoinApproval(params: {
  room: RoomData;
  hostIdentity: LocalIdentity;
  request: Pick<JoinRequestPacket, 'senderId' | 'displayName' | 'publicKeyJwk' | 'requestId'>;
  nowMs?: number;
  ttlMs?: number;
}): Promise<HostJoinApproval> {
  const { room, hostIdentity, request } = params;
  const auth = await verifyRoomDelegationAuthority({
    room,
    actorId: hostIdentity.authorId,
    requiredPermission: 'manage_join_requests',
    nowMs: params.nowMs,
  });
  if (!auth.ok) {
    throw new Error(auth.error);
  }
  if (!isValidEcP256PublicJwk(hostIdentity.publicKeyJwk)) {
    throw new Error('Approver has no valid EC P-256 public key');
  }
  const derivedApprover = await deriveAuthorId(hostIdentity.publicKeyJwk);
  if (derivedApprover !== hostIdentity.authorId) {
    throw new Error('Approver author id does not match its public key');
  }
  if (
    !isValidEcP256PublicJwk(request.publicKeyJwk) ||
    !(await verifyEcP256PublicJwkImport(request.publicKeyJwk))
  ) {
    throw new Error('Requester has no valid EC P-256 public key');
  }
  const derivedRequester = await deriveAuthorId(request.publicKeyJwk);
  if (derivedRequester !== request.senderId) {
    throw new Error('Requester author id does not match its public key');
  }
  if (!request.requestId) {
    throw new Error('Join request id is required');
  }

  const approvedAtMs = params.nowMs ?? Date.now();
  const ttlMs = params.ttlMs ?? HOST_APPROVAL_TTL_MS;
  if (!Number.isSafeInteger(ttlMs) || ttlMs <= 0 || ttlMs > 10 * 60_000) {
    throw new Error('Invalid host approval lifetime');
  }
  const expiresAtMs = approvedAtMs + ttlMs;

  const approvalSignatureHex = await signPayload(
    hostIdentity.privateKeyJwk,
    canonicalHostApprovalPayload({
      roomId: room.roomId,
      requesterId: request.senderId,
      requesterPublicKeyJwk: request.publicKeyJwk,
      requestId: request.requestId,
      epoch: room.currentEpoch,
      approvedByHostId: hostIdentity.authorId,
      approvedAtMs,
      expiresAtMs,
    }),
  );

  return {
    roomId: room.roomId,
    requesterId: request.senderId,
    requesterDisplayName: request.displayName,
    requesterPublicKeyJwk: request.publicKeyJwk,
    requestId: request.requestId,
    epoch: room.currentEpoch,
    approvedByHostId: hostIdentity.authorId,
    approvedAtMs,
    expiresAtMs,
    approvalSignatureHex,
  };
}

/**
 * Verifies an explicit host approval grant against the current room, epoch,
 * requester identity/public key, expiration window, and replay cache.
 */
export async function verifyHostJoinApproval(params: {
  room: RoomData;
  request: Pick<JoinRequestPacket, 'senderId' | 'publicKeyJwk' | 'requestId'>;
  approval: HostJoinApproval;
  nowMs?: number;
  consumedRequestIds?: Set<string>;
}): Promise<void> {
  const { room, request, approval } = params;
  const now = params.nowMs ?? Date.now();

  if (approval.roomId !== room.roomId) {
    throw new Error('Host approval is for a different room');
  }
  if (approval.epoch !== room.currentEpoch) {
    throw new Error('Host approval epoch does not match current room epoch');
  }
  const approverAuth = await verifyRoomDelegationAuthority({
    room,
    actorId: approval.approvedByHostId,
    requiredPermission: 'manage_join_requests',
    nowMs: now,
  });
  if (!approverAuth.ok) {
    throw new Error(`Join approval unauthorized: ${approverAuth.error}`);
  }
  if (approval.requestId !== request.requestId || !approval.requestId) {
    throw new Error('Host approval does not match this request id');
  }
  if (approval.requesterId !== request.senderId) {
    throw new Error('Host approval requester identity does not match');
  }
  if (!sameEcPublicKey(approval.requesterPublicKeyJwk, request.publicKeyJwk)) {
    throw new Error('Host approval public key does not match requester public key');
  }
  if (
    !Number.isSafeInteger(approval.approvedAtMs) ||
    !Number.isSafeInteger(approval.expiresAtMs) ||
    approval.expiresAtMs < approval.approvedAtMs ||
    now > approval.expiresAtMs ||
    now + 5_000 < approval.approvedAtMs
  ) {
    throw new Error('Host approval has expired or has an invalid timestamp');
  }
  if (params.consumedRequestIds?.has(`${approval.roomId}:${approval.requestId}`)) {
    throw new Error('Host approval has already been consumed (replay rejected)');
  }

  const approver = approverAuth.actorMember;
  if (!approver.publicKeyJwk) {
    throw new Error('Approver public key is unavailable for approval verification');
  }

  const sigValid = await verifyPayload(
    approver.publicKeyJwk,
    canonicalHostApprovalPayload({
      roomId: approval.roomId,
      requesterId: approval.requesterId,
      requesterPublicKeyJwk: approval.requesterPublicKeyJwk,
      requestId: approval.requestId,
      epoch: approval.epoch,
      approvedByHostId: approval.approvedByHostId,
      approvedAtMs: approval.approvedAtMs,
      expiresAtMs: approval.expiresAtMs,
    }),
    approval.approvalSignatureHex,
  );
  if (!sigValid) {
    throw new Error('Host approval signature is invalid');
  }
}

/**
 * Wraps the current epoch room key for exactly one approved joiner and signs the
 * whole accept payload with the owner identity.
 */
export async function buildJoinAcceptPacket(params: {
  room: RoomData;
  senderIdentity: LocalIdentity;
  request: Pick<JoinRequestPacket, 'senderId' | 'displayName' | 'publicKeyJwk' | 'requestId'>;
  approval: HostJoinApproval;
  nowMs?: number;
  consumedRequestIds?: Set<string>;
  /**
   * v2 SPAKE2 host confirmation MAC. Required when the join was negotiated via
   * the challenge round; the joiner refuses accepts without it.
   */
  keyConfirmBHex?: string;
}): Promise<JoinAcceptPacket> {
  const { room, senderIdentity, request, approval } = params;
  const senderAuth = await verifyRoomDelegationAuthority({
    room,
    actorId: senderIdentity.authorId,
    requiredPermission: 'manage_join_requests',
    nowMs: params.nowMs,
  });
  if (!senderAuth.ok || approval.approvedByHostId !== senderIdentity.authorId) {
    throw new Error('Only the room owner or a delegated Admin can accept joins');
  }
  if (!isValidEcP256PublicJwk(senderIdentity.publicKeyJwk)) {
    throw new Error('Signer has no valid EC P-256 public key');
  }
  if (!isValidEcP256PublicJwk(request.publicKeyJwk) || !(await verifyEcP256PublicJwkImport(request.publicKeyJwk))) {
    throw new Error('Joiner has no valid EC P-256 public key');
  }
  const derivedJoiner = await deriveAuthorId(request.publicKeyJwk);
  if (derivedJoiner !== request.senderId) {
    throw new Error('Joiner author id does not match its public key');
  }
  if (request.senderId === senderIdentity.authorId) {
    throw new Error('The owner is already a member of this room');
  }
  await verifyHostJoinApproval({
    room,
    request,
    approval,
    nowMs: params.nowMs,
    consumedRequestIds: params.consumedRequestIds,
  });
  const epochKey = room.keys[room.currentEpoch];
  if (!epochKey) {
    throw new Error('Room has no key for the current epoch');
  }
  params.consumedRequestIds?.add(`${approval.roomId}:${approval.requestId}`);
  const signerMember = room.members[senderIdentity.authorId];
  if (
    !signerMember ||
    signerMember.status !== 'active' ||
    !sameEcPublicKey(signerMember.publicKeyJwk, senderIdentity.publicKeyJwk)
  ) {
    throw new Error('Signer member record does not match the signing key');
  }

  const normalizedRoom = normalizeRoomMemberSlots(room);
  const existing = normalizedRoom.members[request.senderId];
  if (existing?.status === 'removed') {
    throw new Error('Removed members cannot rejoin this room');
  }
  if ((!existing || existing.status !== 'active') && getActiveMemberCount(normalizedRoom) >= MAX_MEMBERS_PER_ROOM) {
    throw new Error('Room is full');
  }

  const slotAllocation =
    existing && existing.slot && existing.slot !== 'host'
      ? {
          slot: existing.slot,
          nextMemberSlot: normalizedRoom.nextMemberSlot ?? 1,
        }
      : allocateNextMemberSlot(normalizedRoom);

  const joiner: Member = {
    id: request.senderId,
    displayName: request.displayName,
    role: 'member',
    slot: slotAllocation.slot,
    status: 'active',
    joinedEpoch: room.currentEpoch,
    presence: 'connected',
    ...(existing?.lanIp ? { lanIp: existing.lanIp } : {}),
    publicKeyJwk: request.publicKeyJwk,
  };

  const roomMeta: RoomJoinMetadata = {
    roomId: room.roomId,
    name: room.name,
    ...(room.githubRepoUrl && isValidGitHubRepoUrl(room.githubRepoUrl)
      ? { githubRepoUrl: room.githubRepoUrl }
      : {}),
    ownerId: room.ownerId,
    currentEpoch: room.currentEpoch,
    nextMemberSlot: slotAllocation.nextMemberSlot,
    createdAtMs: room.createdAtMs,
    members: { ...normalizedRoom.members, [joiner.id]: joiner },
    ...(room.adminDelegations ? { adminDelegations: room.adminDelegations } : {}),
    ...(room.revokedDelegationVersions
      ? { revokedDelegationVersions: room.revokedDelegationVersions }
      : {}),
    ...(room.memberLog && room.memberLog.length > 0 ? { memberLog: room.memberLog } : {}),
    ...(room.allowHistoryOnJoin ? { allowHistoryOnJoin: true } : {}),
  };

  const context = keyExchangeContext(
    'join_accept',
    room.roomId,
    room.currentEpoch,
    request.senderId,
    senderIdentity.authorId,
  );
  const wrappedKey = await wrapRoomKeyForRecipient(
    request.publicKeyJwk,
    epochKey.keyBase64,
    context,
  );
  const acceptPayload = canonicalJoinAcceptPayload({
    requestId: request.requestId,
    targetId: request.senderId,
    senderId: senderIdentity.authorId,
    roomMeta,
    keyEpoch: room.currentEpoch,
    wrappedKey,
  });
  const signatureHex = await signPayload(senderIdentity.privateKeyJwk, acceptPayload);
  const codeProofHex = await createJoinCodeMac(room.joinCode, acceptPayload);

  return {
    type: 'join_accept',
    senderId: senderIdentity.authorId,
    senderPublicKeyJwk: senderIdentity.publicKeyJwk,
    targetId: request.senderId,
    requestId: request.requestId,
    roomMeta,
    keyEpoch: room.currentEpoch,
    wrappedKey,
    signatureHex,
    codeProofHex,
    ...(params.keyConfirmBHex ? { keyConfirmBHex: params.keyConfirmBHex } : {}),
  };
}

/** TTL for a pending `join_challenge` on both host and joiner sides. */
export const JOIN_CHALLENGE_TTL_MS = 90_000;
/** Maximum owned rooms a single v2 join request fans challenges out to. */
export const MAX_JOIN_CHALLENGES_PER_REQUEST = 4;

/**
 * Host side, step 2: builds a signed `join_challenge` carrying the SPAKE2
 * responder share and a fresh nonce. The caller must retain the returned secret
 * scalar (in memory only) to verify the joiner's `join_auth`.
 */
export async function buildJoinChallengePacket(params: {
  room: RoomData;
  hostIdentity: LocalIdentity;
  request: Pick<
    JoinRequestPacket,
    'senderId' | 'displayName' | 'publicKeyJwk' | 'requestId' | 'timestampMs' | 'protocolVersions'
  >;
  nowMs?: number;
}): Promise<{ packet: JoinChallengePacket; hostSecretScalarHex: string }> {
  const { room, hostIdentity, request } = params;
  const auth = await verifyRoomDelegationAuthority({
    room,
    actorId: hostIdentity.authorId,
    requiredPermission: 'manage_join_requests',
    nowMs: params.nowMs,
  });
  if (!auth.ok) {
    throw new Error('Only the room owner or a delegated Admin can issue join challenges');
  }
  if (!isValidEcP256PublicJwk(hostIdentity.publicKeyJwk)) {
    throw new Error('Host identity has no valid EC P-256 public key');
  }
  if (request.senderId === hostIdentity.authorId || request.senderId === room.ownerId) {
    throw new Error('Cannot challenge an existing room authority');
  }
  const spakeCtx: Spake2Context = {
    roomId: room.roomId,
    epoch: room.currentEpoch,
    hostId: hostIdentity.authorId,
    joinerId: request.senderId,
  };
  const hostNonceHex = createSpake2HostNonce();
  const { shareHex, secretScalarHex } = createSpake2HostChallenge(
    spakeCtx,
    room.joinCode,
    hostNonceHex,
  );
  const timestampMs = params.nowMs ?? Date.now();
  const payload = canonicalJoinChallengePayload({
    requestId: request.requestId,
    targetId: request.senderId,
    senderId: hostIdentity.authorId,
    roomId: room.roomId,
    epoch: room.currentEpoch,
    hostNonceHex,
    pakeShareBHex: shareHex,
    timestampMs,
  });
  const signatureHex = await signPayload(hostIdentity.privateKeyJwk, payload);
  const ownerPublicKeyJwk =
    !auth.isOwner ? room.members[room.ownerId]?.publicKeyJwk : undefined;
  return {
    hostSecretScalarHex: secretScalarHex,
    packet: {
      type: 'join_challenge',
      senderId: hostIdentity.authorId,
      senderPublicKeyJwk: hostIdentity.publicKeyJwk,
      targetId: request.senderId,
      requestId: request.requestId,
      roomId: room.roomId,
      epoch: room.currentEpoch,
      hostNonceHex,
      pakeShareBHex: shareHex,
      timestampMs,
      signatureHex,
      ...(!auth.isOwner && auth.delegation && isValidEcP256PublicJwk(ownerPublicKeyJwk)
        ? {
            ownerId: room.ownerId,
            ownerPublicKeyJwk,
            adminDelegation: auth.delegation,
          }
        : {}),
    },
  };
}

export type JoinChallengeVerifyResult =
  | { ok: true; ownerId: AuthorId; hostFingerprint: string; ownerFingerprint: string; roomId: RoomId; epoch: Epoch }
  | { ok: false; reason: 'invalid_structure' | 'invalid_signature' | 'stale' };

/**
 * Joiner side, step 2: authenticates a `join_challenge` before any SPAKE2
 * computation or state mutation. Verifies the host (or delegated Admin)
 * signature, identity binding, delegation proof if present, and timestamp window.
 */
export async function verifyJoinChallengePacket(params: {
  packet: JoinChallengePacket;
  expectedJoinerId: AuthorId;
  nowMs?: number;
  maxSkewMs?: number;
}): Promise<JoinChallengeVerifyResult> {
  const { packet } = params;
  const now = params.nowMs ?? Date.now();
  const maxSkewMs = params.maxSkewMs ?? JOIN_REQUEST_MAX_SKEW_MS;
  if (
    packet.targetId !== params.expectedJoinerId ||
    packet.senderId === packet.targetId ||
    !isValidEcP256PublicJwk(packet.senderPublicKeyJwk)
  ) {
    return { ok: false, reason: 'invalid_structure' };
  }
  const derivedHost = await deriveAuthorId(packet.senderPublicKeyJwk);
  if (derivedHost !== packet.senderId) {
    return { ok: false, reason: 'invalid_structure' };
  }
  if (!Number.isSafeInteger(packet.timestampMs) || Math.abs(now - packet.timestampMs) > maxSkewMs) {
    return { ok: false, reason: 'stale' };
  }
  const payload = canonicalJoinChallengePayload({
    requestId: packet.requestId,
    targetId: packet.targetId,
    senderId: packet.senderId,
    roomId: packet.roomId,
    epoch: packet.epoch,
    hostNonceHex: packet.hostNonceHex,
    pakeShareBHex: packet.pakeShareBHex,
    timestampMs: packet.timestampMs,
  });
  const sigValid = await verifyPayload(packet.senderPublicKeyJwk, payload, packet.signatureHex);
  if (!sigValid) {
    return { ok: false, reason: 'invalid_signature' };
  }
  const hostFingerprint = await computePublicKeyFingerprint(packet.senderPublicKeyJwk);
  let ownerFingerprint = hostFingerprint;
  let ownerId: AuthorId = derivedHost;
  if (packet.adminDelegation || packet.ownerId || packet.ownerPublicKeyJwk) {
    if (
      !packet.ownerId ||
      !packet.ownerPublicKeyJwk ||
      !packet.adminDelegation ||
      !isValidEcP256PublicJwk(packet.ownerPublicKeyJwk)
    ) {
      return { ok: false, reason: 'invalid_structure' };
    }
    const derivedOwner = await deriveAuthorId(packet.ownerPublicKeyJwk);
    if (derivedOwner !== packet.ownerId || packet.ownerId === packet.senderId) {
      return { ok: false, reason: 'invalid_signature' };
    }
    const computedOwnerFp = await computePublicKeyFingerprint(packet.ownerPublicKeyJwk);
    const del = packet.adminDelegation;
    if (
      del.adminId !== packet.senderId ||
      del.status === 'revoked' ||
      del.ownerFingerprint !== computedOwnerFp ||
      (del.expiresAtMs !== 0 && del.expiresAtMs <= now) ||
      !del.permissions.includes('manage_join_requests')
    ) {
      return { ok: false, reason: 'invalid_signature' };
    }
    const cleanPerms = Array.from(new Set(del.permissions)).sort();
    const delSigValid = await verifyPayload(
      packet.ownerPublicKeyJwk,
      canonicalAdminDelegationPayload({
        roomId: packet.roomId,
        senderId: packet.ownerId,
        adminId: packet.senderId,
        permissions: cleanPerms,
        issuedAtMs: del.issuedAtMs,
        expiresAtMs: del.expiresAtMs,
        version: del.version ?? 1,
      }),
      del.ownerSignatureHex,
    );
    if (!delSigValid) {
      return { ok: false, reason: 'invalid_signature' };
    }
    ownerFingerprint = computedOwnerFp;
    ownerId = packet.ownerId;
  }
  return { ok: true, ownerId, hostFingerprint, ownerFingerprint, roomId: packet.roomId, epoch: packet.epoch };
}

export interface JoinerAuthBuildResult {
  packet: JoinAuthPacket;
  /** Retained locally (never sent) to verify the host confirmation later. */
  sharedPointHex: string;
}

/**
 * Joiner side, step 3: computes the SPAKE2 share and confirmation MAC against a
 * verified `join_challenge`, then signs the `join_auth`.
 */
export async function buildJoinAuthPacket(params: {
  identity: LocalIdentity;
  canonicalCode: string;
  challenge: JoinChallengePacket;
  nowMs?: number;
}): Promise<JoinerAuthBuildResult> {
  const { identity, challenge } = params;
  if (!isValidEcP256PublicJwk(identity.publicKeyJwk)) {
    throw new Error('Joiner identity has no valid EC P-256 public key');
  }
  if (challenge.targetId !== identity.authorId) {
    throw new Error('Challenge is addressed to a different identity');
  }
  const spakeCtx: Spake2Context = {
    roomId: challenge.roomId,
    epoch: challenge.epoch,
    hostId: challenge.senderId,
    joinerId: identity.authorId,
  };
  const auth = createSpake2JoinerAuth(
    spakeCtx,
    params.canonicalCode,
    challenge.hostNonceHex,
    challenge.pakeShareBHex,
  );
  const timestampMs = params.nowMs ?? Date.now();
  const payload = canonicalJoinAuthPayload({
    requestId: challenge.requestId,
    targetId: challenge.senderId,
    senderId: identity.authorId,
    roomId: challenge.roomId,
    epoch: challenge.epoch,
    pakeShareAHex: auth.shareHex,
    keyConfirmAHex: auth.keyConfirmHex,
    timestampMs,
  });
  const signatureHex = await signPayload(identity.privateKeyJwk, payload);
  return {
    sharedPointHex: auth.sharedPointHex,
    packet: {
      type: 'join_auth',
      senderId: identity.authorId,
      senderPublicKeyJwk: identity.publicKeyJwk,
      targetId: challenge.senderId,
      requestId: challenge.requestId,
      roomId: challenge.roomId,
      epoch: challenge.epoch,
      pakeShareAHex: auth.shareHex,
      keyConfirmAHex: auth.keyConfirmHex,
      timestampMs,
      signatureHex,
    },
  };
}

/**
 * Host side, step 3: verifies the `join_auth` signature and identity binding
 * only. SPAKE2 confirmation verification happens against the pending challenge
 * state via `verifySpake2JoinerAuth` (needs the retained host secret scalar).
 */
export async function verifyJoinAuthPacketSignature(params: {
  packet: JoinAuthPacket;
  expectedHostId: AuthorId;
  nowMs?: number;
  maxSkewMs?: number;
}): Promise<boolean> {
  const { packet } = params;
  const now = params.nowMs ?? Date.now();
  const maxSkewMs = params.maxSkewMs ?? JOIN_REQUEST_MAX_SKEW_MS;
  if (
    packet.targetId !== params.expectedHostId ||
    packet.senderId === packet.targetId ||
    !isValidEcP256PublicJwk(packet.senderPublicKeyJwk)
  ) {
    return false;
  }
  const derivedJoiner = await deriveAuthorId(packet.senderPublicKeyJwk);
  if (derivedJoiner !== packet.senderId) {
    return false;
  }
  if (!Number.isSafeInteger(packet.timestampMs) || Math.abs(now - packet.timestampMs) > maxSkewMs) {
    return false;
  }
  const payload = canonicalJoinAuthPayload({
    requestId: packet.requestId,
    targetId: packet.targetId,
    senderId: packet.senderId,
    roomId: packet.roomId,
    epoch: packet.epoch,
    pakeShareAHex: packet.pakeShareAHex,
    keyConfirmAHex: packet.keyConfirmAHex,
    timestampMs: packet.timestampMs,
  });
  return verifyPayload(packet.senderPublicKeyJwk, payload, packet.signatureHex);
}

/**
 * Authenticates a `join_accept` and installs the wrapped epoch key into a new
 * local room. Throws on wrong recipient, tampered metadata/key, wrong context,
 * or a request id that does not match the pending join.
 */
export async function verifyAndUnwrapJoinAccept(params: {
  identity: LocalIdentity;
  packet: JoinAcceptPacket;
  localJoinCode: string;
  expectedHostFingerprint: string;
  expectedRequestId?: string;
  nowMs?: number;
}): Promise<RoomData> {
  const { identity, packet } = params;
  if (packet.targetId !== identity.authorId) {
    throw new Error('Join accept is addressed to a different identity');
  }
  if (
    params.expectedRequestId !== undefined &&
    packet.requestId !== params.expectedRequestId
  ) {
    throw new Error('Join accept does not match the pending request');
  }
  if (packet.keyEpoch !== packet.roomMeta.currentEpoch) {
    throw new Error('Join accept epoch does not match room metadata');
  }
  if (
    !isValidEcP256PublicJwk(packet.senderPublicKeyJwk) ||
    !(await verifyEcP256PublicJwkImport(packet.senderPublicKeyJwk))
  ) {
    throw new Error('Join accept has no valid signer public key');
  }
  const derivedSigner = await deriveAuthorId(packet.senderPublicKeyJwk);
  if (derivedSigner !== packet.senderId) {
    throw new Error('Signer author id does not match its public key');
  }
  const owner = packet.roomMeta.members[packet.roomMeta.ownerId];
  if (
    !owner ||
    owner.role !== 'owner' ||
    owner.status !== 'active' ||
    !isValidEcP256PublicJwk(owner.publicKeyJwk)
  ) {
    throw new Error('Join accept has invalid room owner metadata');
  }
  const normalizedExpectedFp = parsePublicKeyFingerprint(params.expectedHostFingerprint);
  if (!normalizedExpectedFp) {
    throw new Error('Expected host public-key fingerprint is required (64 hex chars)');
  }
  const actualOwnerFp = await computePublicKeyFingerprint(owner.publicKeyJwk);
  if (normalizedExpectedFp !== actualOwnerFp) {
    throw new Error('Host public-key fingerprint does not match the trusted fingerprint');
  }
  const signerMember = packet.roomMeta.members[packet.senderId];
  if (
    !signerMember ||
    signerMember.status !== 'active' ||
    !sameEcPublicKey(signerMember.publicKeyJwk, packet.senderPublicKeyJwk)
  ) {
    throw new Error('Join accept signer is not an active member matching its key');
  }
  const authCheck = await verifyRoomDelegationAuthority({
    room: packet.roomMeta,
    actorId: packet.senderId,
    requiredPermission: 'manage_join_requests',
    nowMs: params.nowMs,
  });
  if (!authCheck.ok) {
    throw new Error(`Join accept sender is unauthorized: ${authCheck.error}`);
  }
  const self = packet.roomMeta.members[identity.authorId];
  if (
    !self ||
    self.status !== 'active' ||
    !sameEcPublicKey(self.publicKeyJwk, identity.publicKeyJwk)
  ) {
    throw new Error('Join accept does not include this identity as an active member');
  }

  const acceptPayload = canonicalJoinAcceptPayload({
    requestId: packet.requestId,
    targetId: packet.targetId,
    senderId: packet.senderId,
    roomMeta: packet.roomMeta,
    keyEpoch: packet.keyEpoch,
    wrappedKey: packet.wrappedKey,
  });

  // Key confirmation: only a host that knows the join code could produce this.
  const codeProofValid = await verifyJoinCodeMac(
    params.localJoinCode,
    acceptPayload,
    packet.codeProofHex,
  );
  if (!codeProofValid) {
    throw new Error('Join accept does not prove knowledge of the join code');
  }

  const signatureValid = await verifyPayload(
    packet.senderPublicKeyJwk,
    acceptPayload,
    packet.signatureHex,
  );
  if (!signatureValid) {
    throw new Error('Join accept signature is invalid');
  }

  const context = keyExchangeContext(
    'join_accept',
    packet.roomMeta.roomId,
    packet.keyEpoch,
    identity.authorId,
    packet.senderId,
  );
  const roomKeyBase64 = await unwrapRoomKeyFromRecipient(
    identity.privateKeyJwk,
    packet.wrappedKey,
    context,
  );

  const parsedCode = parseJoinCode(params.localJoinCode);
  const now = params.nowMs ?? Date.now();
  const clock = createClock(now);

  return normalizeRoomMemberSlots({
    roomId: packet.roomMeta.roomId,
    name: packet.roomMeta.name,
    ...(packet.roomMeta.githubRepoUrl && isValidGitHubRepoUrl(packet.roomMeta.githubRepoUrl)
      ? { githubRepoUrl: packet.roomMeta.githubRepoUrl }
      : {}),
    ownerId: packet.roomMeta.ownerId,
    currentEpoch: packet.keyEpoch,
    ...(packet.roomMeta.nextMemberSlot ? { nextMemberSlot: packet.roomMeta.nextMemberSlot } : {}),
    joinCode: parsedCode.ok ? parsedCode.grouped : formatGroupedCode(params.localJoinCode),
    inviteActive: false,
    inviteExpiresAtMs: null,
    muted: false,
    createdAtMs: packet.roomMeta.createdAtMs,
    joinedAtMs: now,
    lastReadHlc: clock,
    unreadCount: 0,
    keys: {
      [packet.keyEpoch]: {
        epoch: packet.keyEpoch,
        keyBase64: roomKeyBase64,
        createdAtMs: now,
      },
    },
    members: {
      ...packet.roomMeta.members,
      [identity.authorId]: {
        ...self,
        displayName: identity.displayName,
        role:
          packet.roomMeta.ownerId === identity.authorId
            ? 'owner'
            : self.role === 'owner'
              ? 'member'
              : self.role,
        publicKeyJwk: identity.publicKeyJwk,
      },
    },
    ...(packet.roomMeta.adminDelegations
      ? { adminDelegations: { ...packet.roomMeta.adminDelegations } }
      : {}),
    ...(packet.roomMeta.revokedDelegationVersions
      ? { revokedDelegationVersions: { ...packet.roomMeta.revokedDelegationVersions } }
      : {}),
    ...(packet.roomMeta.memberLog && packet.roomMeta.memberLog.length > 0
      ? {
          memberLog: [...packet.roomMeta.memberLog],
          memberLogHeadHash: computeMemberLogEntryHash(
            packet.roomMeta.memberLog[packet.roomMeta.memberLog.length - 1],
          ),
        }
      : { memberLog: [], memberLogHeadHash: GENESIS_MEMBER_LOG_HASH }),
    ...(packet.roomMeta.allowHistoryOnJoin ? { allowHistoryOnJoin: true } : {}),
    logs: {},
    messages: {},
    clock,
    localNextSeq: 1,
  });
}

/**
 * Builds a join-code-authenticated rejection. Only the host that matched the
 * request's proof can produce a valid rejection.
 */
export async function buildJoinRejectPacket(params: {
  room: RoomData;
  senderId: AuthorId;
  targetId: AuthorId;
  requestId: string;
  reason: string;
  attemptsRemaining: number;
}): Promise<JoinRejectPacket> {
  const fields = {
    requestId: params.requestId,
    targetId: params.targetId,
    senderId: params.senderId,
    reason: params.reason,
    attemptsRemaining: params.attemptsRemaining,
  };
  const codeProofHex = await createJoinCodeMac(
    params.room.joinCode,
    canonicalJoinRejectPayload(fields),
  );
  return { type: 'join_reject', ...fields, codeProofHex };
}

/** Verifies that a rejection came from a host that knows the join code. */
export async function verifyJoinRejectPacket(params: {
  packet: JoinRejectPacket;
  localJoinCode: string;
}): Promise<boolean> {
  return verifyJoinCodeMac(
    params.localJoinCode,
    canonicalJoinRejectPayload({
      requestId: params.packet.requestId,
      targetId: params.packet.targetId,
      senderId: params.packet.senderId,
      reason: params.packet.reason,
      attemptsRemaining: params.packet.attemptsRemaining,
    }),
    params.packet.codeProofHex,
  );
}

/**
 * Builds a key rotation that wraps `{ roomKeyBase64, joinCode }` separately for
 * every active member except the removed one, then signs the packet as owner.
 */
export async function buildKeyRotationPacket(params: {
  room: RoomData;
  senderIdentity: LocalIdentity;
  removedMemberId: AuthorId;
  rotationKind?: 'member_removal' | 'emergency_rekey';
  newEpoch: Epoch;
  newKeyBase64: string;
  newJoinCode: string;
}): Promise<KeyRotatePacket> {
  const { room, senderIdentity, removedMemberId, newEpoch } = params;
  const rotationKind = params.rotationKind ?? 'member_removal';
  const requiredPerm: AdminPermission =
    rotationKind === 'member_removal' ? 'remove_member' : 'rotate_keys';
  const senderAuth = await verifyRoomDelegationAuthority({
    room,
    actorId: senderIdentity.authorId,
    requiredPermission: requiredPerm,
  });
  if (!senderAuth.ok) {
    throw new Error(senderAuth.error);
  }
  if (!isValidEcP256PublicJwk(senderIdentity.publicKeyJwk)) {
    throw new Error('Signer has no valid EC P-256 public key');
  }
  const derivedSigner = await deriveAuthorId(senderIdentity.publicKeyJwk);
  if (derivedSigner !== senderIdentity.authorId) {
    throw new Error('Signer author id does not match its public key');
  }
  const signerMember = room.members[senderIdentity.authorId];
  if (
    !signerMember ||
    signerMember.status !== 'active' ||
    !sameEcPublicKey(signerMember.publicKeyJwk, senderIdentity.publicKeyJwk)
  ) {
    throw new Error('Signer member record does not match the signing key');
  }
  if (!Number.isSafeInteger(newEpoch) || newEpoch <= room.currentEpoch) {
    throw new Error('New epoch must be greater than the current epoch');
  }
  if (newEpoch !== room.currentEpoch + 1) {
    throw new Error('New epoch must advance sequentially (currentEpoch + 1)');
  }
  if (removedMemberId === room.ownerId) {
    throw new Error('The room owner cannot be removed');
  }
  if (rotationKind === 'member_removal') {
    const target = room.members[removedMemberId];
    if (!target) throw new Error('Removed member is not in the room');
    if (target.status !== 'active') throw new Error('Member is already removed');
    if (target.role === 'admin' && !senderAuth.isOwner) {
      throw new Error('Only the room owner can remove an Admin');
    }
  } else if (removedMemberId !== EMERGENCY_REKEY_SENTINEL_ID) {
    const target = room.members[removedMemberId];
    if (!target || target.status !== 'active') {
      throw new Error('Excluded member for emergency re-key is not active in the room');
    }
    if (target.role === 'admin' && !senderAuth.isOwner) {
      throw new Error('Only the room owner can exclude an Admin');
    }
  }
  assertRoomKeyBase64(params.newKeyBase64);
  const parsedCode = parseJoinCode(params.newJoinCode);
  if (!parsedCode.ok) throw new Error(parsedCode.error);

  const payload = stableStringify({
    roomKeyBase64: params.newKeyBase64,
    joinCode: parsedCode.grouped,
  });

  const wrappedKeys: Record<AuthorId, WrappedSecret> = {};
  for (const member of Object.values(room.members)) {
    if (member.status !== 'active') continue;
    if (member.id === removedMemberId) continue;
    if (!isValidEcP256PublicJwk(member.publicKeyJwk)) {
      throw new Error(`Member ${member.id} has no valid public key`);
    }
    const derived = await deriveAuthorId(member.publicKeyJwk);
    if (derived !== member.id) {
      throw new Error(`Member ${member.id} public key does not match its id`);
    }
    const context = keyExchangeContext(
      'key_rotate',
      room.roomId,
      newEpoch,
      member.id,
      senderIdentity.authorId,
    );
    wrappedKeys[member.id] = await wrapSecretForRecipient(
      member.publicKeyJwk,
      payload,
      context,
    );
  }
  if (Object.keys(wrappedKeys).length === 0) {
    throw new Error('Key rotation has no recipients');
  }

  const signatureHex = await signPayload(
    senderIdentity.privateKeyJwk,
    canonicalKeyRotatePayload({
      roomId: room.roomId,
      senderId: senderIdentity.authorId,
      removedMemberId,
      rotationKind,
      newEpoch,
      wrappedKeys,
    }),
  );

  return {
    type: 'key_rotate',
    senderId: senderIdentity.authorId,
    roomId: room.roomId,
    removedMemberId,
    ...(rotationKind === 'emergency_rekey' ? { rotationKind: 'emergency_rekey' } : {}),
    newEpoch,
    wrappedKeys,
    signatureHex,
  };
}

export interface VerifiedKeyRotation {
  roomId: RoomId;
  fromEpoch: Epoch;
  newEpoch: Epoch;
  keyBase64: string;
  joinCode: string;
  removedMemberId: AuthorId;
  rotationKind?: 'member_removal' | 'emergency_rekey';
}

/**
 * Authenticates a `key_rotate` and unwraps this identity's copy of the new key.
 *
 * Removed members are rejected even if a malicious packet includes a wrapped
 * entry for them; active members without an entry are rejected too.
 */
export async function verifyKeyRotation(params: {
  room: RoomData;
  packet: KeyRotatePacket;
  identity: LocalIdentity;
}): Promise<VerifiedKeyRotation> {
  const { room, packet, identity } = params;
  if (packet.roomId !== room.roomId) {
    throw new Error('Key rotation is for a different room');
  }
  const rotationKind = packet.rotationKind ?? 'member_removal';
  const requiredPerm: AdminPermission =
    rotationKind === 'member_removal' ? 'remove_member' : 'rotate_keys';
  const senderAuth = await verifyRoomDelegationAuthority({
    room,
    actorId: packet.senderId,
    requiredPermission: requiredPerm,
  });
  if (!senderAuth.ok) {
    throw new Error(`Key rotation unauthorized: ${senderAuth.error}`);
  }
  if (!Number.isSafeInteger(packet.newEpoch) || packet.newEpoch <= room.currentEpoch) {
    throw new Error('Key rotation epoch is not newer than the current epoch');
  }
  if (packet.newEpoch !== room.currentEpoch + 1) {
    throw new Error('Key rotation epoch must advance sequentially without skipping epochs');
  }
  if (!validateWrappedKeysMap(packet.wrappedKeys)) {
    throw new Error('Key rotation has malformed wrapped keys');
  }
  if (!isValidEcdsaSignatureHex(packet.signatureHex)) {
    throw new Error('Key rotation signature is invalid');
  }
  const signer = senderAuth.actorMember;
  if (!signer.publicKeyJwk) {
    throw new Error('Signer public key is unavailable');
  }
  const signatureValid = await verifyPayload(
    signer.publicKeyJwk,
    canonicalKeyRotatePayload({
      roomId: packet.roomId,
      senderId: packet.senderId,
      removedMemberId: packet.removedMemberId,
      ...(rotationKind === 'emergency_rekey' ? { rotationKind: 'emergency_rekey' } : {}),
      newEpoch: packet.newEpoch,
      wrappedKeys: packet.wrappedKeys,
    }),
    packet.signatureHex,
  );
  if (!signatureValid) {
    throw new Error('Key rotation signature is invalid');
  }
  if (packet.removedMemberId === room.ownerId) {
    throw new Error('The room owner cannot be removed');
  }
  if (rotationKind === 'member_removal') {
    const target = room.members[packet.removedMemberId];
    if (!target || target.status !== 'active') {
      throw new Error('Removed member is not active in this room');
    }
    if (target.role === 'admin' && !senderAuth.isOwner) {
      throw new Error('Only the room owner can remove an Admin');
    }
  } else if (packet.removedMemberId !== EMERGENCY_REKEY_SENTINEL_ID) {
    const target = room.members[packet.removedMemberId];
    if (!target || target.status !== 'active') {
      throw new Error('Excluded member for emergency re-key is not active in this room');
    }
    if (target.role === 'admin' && !senderAuth.isOwner) {
      throw new Error('Only the room owner can exclude an Admin');
    }
  }
  if (Object.prototype.hasOwnProperty.call(packet.wrappedKeys, packet.removedMemberId)) {
    throw new Error('Key rotation must not include a wrapped key for the removed member');
  }
  for (const recipientId of Object.keys(packet.wrappedKeys)) {
    const recipient = room.members[recipientId];
    if (recipient?.status === 'removed') {
      throw new Error('Key rotation must not include a wrapped key for a removed member');
    }
  }
  if (identity.authorId === packet.removedMemberId) {
    throw new Error('Removed members cannot receive the new room key');
  }
  const selfMember = room.members[identity.authorId];
  if (!selfMember || selfMember.status !== 'active') {
    throw new Error('Removed or unknown members cannot apply key rotations');
  }
  const wrapped = packet.wrappedKeys[identity.authorId];
  if (!wrapped) {
    throw new Error('Key rotation does not contain a key for this identity');
  }

  const context = keyExchangeContext(
    'key_rotate',
    packet.roomId,
    packet.newEpoch,
    identity.authorId,
    packet.senderId,
  );
  const plaintext = await unwrapSecretFromRecipient(
    identity.privateKeyJwk,
    wrapped,
    context,
  );
  let parsedPayload: unknown;
  try {
    parsedPayload = JSON.parse(plaintext);
  } catch {
    throw new Error('Key rotation payload is not valid JSON');
  }
  if (!parsedPayload || typeof parsedPayload !== 'object') {
    throw new Error('Key rotation payload is malformed');
  }
  const record = parsedPayload as Record<string, unknown>;
  if (typeof record.roomKeyBase64 !== 'string') {
    throw new Error('Key rotation payload is missing the room key');
  }
  assertRoomKeyBase64(record.roomKeyBase64);
  if (typeof record.joinCode !== 'string') {
    throw new Error('Key rotation payload is missing the join code');
  }
  const parsedCode = parseJoinCode(record.joinCode);
  if (!parsedCode.ok) {
    throw new Error('Key rotation payload has an invalid join code');
  }

  return {
    roomId: packet.roomId,
    fromEpoch: room.currentEpoch,
    newEpoch: packet.newEpoch,
    keyBase64: record.roomKeyBase64,
    joinCode: parsedCode.grouped,
    removedMemberId: packet.removedMemberId,
    rotationKind,
  };
}

export interface VerifiedSelfRemovalNotice {
  roomId: RoomId;
  fromEpoch: Epoch;
  newEpoch: Epoch;
  removedMemberId: AuthorId;
}

function validateWrappedKeysMap(value: unknown): value is Record<AuthorId, WrappedSecret> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const entries = Object.entries(value as Record<string, unknown>);
  if (entries.length === 0) return false;
  return entries.every(
    ([recipientId, wrapped]) => recipientId.length > 0 && validateWrappedSecret(wrapped),
  );
}

/**
 * Authenticates an owner-signed `key_rotate` packet addressed to the rest of the
 * room when the local identity is the removed member. Never extracts any key
 * (the removed member is excluded from `wrappedKeys`).
 */
export async function verifySelfRemovalNotice(params: {
  room: RoomData;
  packet: KeyRotatePacket;
  identity: LocalIdentity;
}): Promise<VerifiedSelfRemovalNotice> {
  const { room, packet, identity } = params;
  if (
    !packet ||
    typeof packet !== 'object' ||
    packet.type !== 'key_rotate' ||
    typeof packet.roomId !== 'string' ||
    typeof packet.senderId !== 'string' ||
    typeof packet.removedMemberId !== 'string'
  ) {
    throw new Error('Malformed removal notice packet');
  }
  if (packet.roomId !== room.roomId) {
    throw new Error('Removal notice is for a different room');
  }
  const senderAuth = await verifyRoomDelegationAuthority({
    room,
    actorId: packet.senderId,
    requiredPermission: 'remove_member',
  });
  if (!senderAuth.ok) {
    throw new Error('Removal notice sender is unauthorized');
  }
  if (packet.removedMemberId !== identity.authorId) {
    throw new Error('Removal notice is not for this identity');
  }
  if (packet.removedMemberId === room.ownerId) {
    throw new Error('The room owner cannot be removed');
  }
  if (!Number.isSafeInteger(packet.newEpoch) || packet.newEpoch <= room.currentEpoch) {
    throw new Error('Removal notice epoch is not newer than the current epoch');
  }
  if (packet.newEpoch !== room.currentEpoch + 1) {
    throw new Error('Removal notice epoch must advance sequentially without skipping epochs');
  }
  if (!validateWrappedKeysMap(packet.wrappedKeys)) {
    throw new Error('Removal notice has malformed wrapped keys');
  }
  if (Object.prototype.hasOwnProperty.call(packet.wrappedKeys, packet.removedMemberId)) {
    throw new Error('Removal notice must not include a wrapped key for the removed member');
  }
  if (!isValidEcdsaSignatureHex(packet.signatureHex)) {
    throw new Error('Removal notice signature is malformed');
  }
  const selfMember = room.members[identity.authorId];
  if (!selfMember || selfMember.status !== 'active') {
    throw new Error('Local member is not active in this room');
  }
  if (selfMember.role === 'admin' && !senderAuth.isOwner) {
    throw new Error('Only the room owner can remove an Admin');
  }
  const signer = senderAuth.actorMember;
  if (!signer.publicKeyJwk) {
    throw new Error('Signer public key is unavailable');
  }
  const signatureValid = await verifyPayload(
    signer.publicKeyJwk,
    canonicalKeyRotatePayload({
      roomId: packet.roomId,
      senderId: packet.senderId,
      removedMemberId: packet.removedMemberId,
      newEpoch: packet.newEpoch,
      wrappedKeys: packet.wrappedKeys,
    }),
    packet.signatureHex,
  );
  if (!signatureValid) {
    throw new Error('Removal notice signature is invalid');
  }
  return {
    roomId: packet.roomId,
    fromEpoch: room.currentEpoch,
    newEpoch: packet.newEpoch,
    removedMemberId: packet.removedMemberId,
  };
}

/** Marks the local member as removed locally without installing any new epoch key. */
export function applySelfRemovalNotice(
  room: RoomData,
  notice: VerifiedSelfRemovalNotice,
): RoomData {
  if (notice.roomId !== room.roomId) return room;
  if (room.currentEpoch !== notice.fromEpoch) return room;
  if (!Number.isSafeInteger(notice.newEpoch) || notice.newEpoch !== room.currentEpoch + 1) {
    return room;
  }
  if (notice.removedMemberId === room.ownerId) return room;
  const selfMember = room.members[notice.removedMemberId];
  if (!selfMember || selfMember.status !== 'active') return room;
  return {
    ...room,
    currentEpoch: notice.newEpoch,
    inviteActive: false,
    inviteExpiresAtMs: null,
    members: {
      ...room.members,
      [notice.removedMemberId]: {
        ...selfMember,
        status: 'removed',
        removedEpoch: notice.newEpoch,
        presence: 'offline',
      },
    },
  };
}

/**
 * Applies a verified rotation as a pure patch so concurrent message ingestion
 * is never overwritten by a stale snapshot.
 */
export function applyKeyRotation(
  room: RoomData,
  rotation: VerifiedKeyRotation,
  nowMs: number = Date.now(),
  options?: {
    packet?: KeyRotatePacket;
    pendingAckIds?: AuthorId[];
  },
): RoomData {
  if (rotation.roomId !== room.roomId) return room;
  if (room.currentEpoch !== rotation.fromEpoch) return room;
  if (!Number.isSafeInteger(rotation.newEpoch) || rotation.newEpoch !== room.currentEpoch + 1) {
    return room;
  }
  const target =
    rotation.removedMemberId === EMERGENCY_REKEY_SENTINEL_ID
      ? undefined
      : room.members[rotation.removedMemberId];
  const nextPending = options?.pendingAckIds?.filter(
    (id) => id !== rotation.removedMemberId && room.members[id]?.status === 'active',
  );
  const nextMembers = target
    ? {
        ...room.members,
        [rotation.removedMemberId]: {
          ...target,
          role: 'member' as const,
          status: 'removed' as const,
          removedEpoch: rotation.newEpoch,
          presence: 'offline' as const,
        },
      }
    : room.members;
  const nextDelegations = target && room.adminDelegations?.[target.id]
    ? {
        ...room.adminDelegations,
        [target.id]: {
          ...room.adminDelegations[target.id],
          permissions: [] as AdminPermission[],
          status: 'revoked' as const,
        },
      }
    : room.adminDelegations;
  const nextRevokedVersions = target
    ? {
        ...(room.revokedDelegationVersions ?? {}),
        [target.id]: Math.max(
          room.revokedDelegationVersions?.[target.id] ?? 0,
          room.adminDelegations?.[target.id]?.version ?? 0,
        ),
      }
    : room.revokedDelegationVersions;
  return {
    ...room,
    currentEpoch: rotation.newEpoch,
    joinCode: rotation.joinCode,
    inviteActive: false,
    inviteExpiresAtMs: null,
    keys: {
      ...room.keys,
      [rotation.newEpoch]: {
        epoch: rotation.newEpoch,
        keyBase64: rotation.keyBase64,
        createdAtMs: nowMs,
      },
    },
    members: nextMembers,
    ...(nextDelegations ? { adminDelegations: nextDelegations } : {}),
    ...(nextRevokedVersions ? { revokedDelegationVersions: nextRevokedVersions } : {}),
    ...(options?.packet
      ? {
          rotationHistory: {
            ...(room.rotationHistory ?? {}),
            [rotation.newEpoch]: options.packet,
          },
        }
      : {}),
    ...(nextPending && nextPending.length > 0
      ? {
          pendingRotationAcks: {
            ...(room.pendingRotationAcks ?? {}),
            [rotation.newEpoch]: nextPending,
          },
        }
      : {}),
  };
}

/** Builds a signed acknowledgment for a received and applied `key_rotate`. */
export async function buildKeyRotateAckPacket(params: {
  roomId: RoomId;
  targetId: AuthorId;
  epoch: Epoch;
  senderIdentity: LocalIdentity;
}): Promise<KeyRotateAckPacket> {
  const { roomId, targetId, epoch, senderIdentity } = params;
  const signatureHex = await signPayload(
    senderIdentity.privateKeyJwk,
    canonicalKeyRotateAckPayload({
      roomId,
      senderId: senderIdentity.authorId,
      targetId,
      epoch,
    }),
  );
  return {
    type: 'key_rotate_ack',
    senderId: senderIdentity.authorId,
    targetId,
    roomId,
    epoch,
    signatureHex,
  };
}

/** Verifies an active member's signed acknowledgment of a pending key rotation. */
export async function verifyKeyRotateAckPacket(params: {
  room: RoomData;
  packet: KeyRotateAckPacket;
}): Promise<boolean> {
  const { room, packet } = params;
  if (
    !packet ||
    typeof packet !== 'object' ||
    packet.type !== 'key_rotate_ack' ||
    typeof packet.roomId !== 'string' ||
    typeof packet.senderId !== 'string' ||
    typeof packet.targetId !== 'string' ||
    !Number.isSafeInteger(packet.epoch) ||
    packet.epoch <= 0 ||
    !isValidEcdsaSignatureHex(packet.signatureHex)
  ) {
    return false;
  }
  if (packet.roomId !== room.roomId) return false;
  if (packet.senderId === packet.targetId) return false;
  if (packet.epoch > room.currentEpoch) return false;

  const rotation = room.rotationHistory?.[packet.epoch];
  if (
    !rotation ||
    rotation.roomId !== room.roomId ||
    rotation.senderId !== packet.targetId ||
    rotation.newEpoch !== packet.epoch
  ) {
    return false;
  }
  if (
    rotation.removedMemberId === packet.senderId ||
    !Object.prototype.hasOwnProperty.call(rotation.wrappedKeys, packet.senderId)
  ) {
    return false;
  }

  const pendingForEpoch = room.pendingRotationAcks?.[packet.epoch];
  if (!pendingForEpoch || !pendingForEpoch.includes(packet.senderId)) {
    return false;
  }

  const member = room.members[packet.senderId];
  if (!member || member.status !== 'active' || !isValidEcP256PublicJwk(member.publicKeyJwk)) {
    return false;
  }
  try {
    const derived = await deriveAuthorId(member.publicKeyJwk);
    if (derived !== packet.senderId) return false;
  } catch {
    return false;
  }

  return verifyPayload(
    member.publicKeyJwk,
    canonicalKeyRotateAckPayload({
      roomId: packet.roomId,
      senderId: packet.senderId,
      targetId: packet.targetId,
      epoch: packet.epoch,
    }),
    packet.signatureHex,
  );
}

/** Clears a member from `pendingRotationAcks` only for the exact acknowledged epoch. */
export function markRotationAcked(
  room: RoomData,
  memberId: AuthorId,
  epoch: Epoch,
): RoomData {
  if (!Number.isSafeInteger(epoch) || epoch <= 0 || epoch > room.currentEpoch) {
    return room;
  }
  const rotation = room.rotationHistory?.[epoch];
  if (
    !rotation ||
    rotation.roomId !== room.roomId ||
    rotation.newEpoch !== epoch ||
    rotation.removedMemberId === memberId ||
    !Object.prototype.hasOwnProperty.call(rotation.wrappedKeys, memberId)
  ) {
    return room;
  }
  const member = room.members[memberId];
  if (!member || member.status !== 'active') {
    return room;
  }

  const currentPending = room.pendingRotationAcks;
  if (!currentPending) return room;
  const epochPending = currentPending[epoch];
  if (!epochPending || !epochPending.includes(memberId)) {
    return room;
  }

  const nextPending: Record<Epoch, AuthorId[]> = {};
  for (const [epStr, ids] of Object.entries(currentPending)) {
    const ep = Number(epStr);
    if (ep === epoch) {
      const filtered = ids.filter((id) => id !== memberId);
      if (filtered.length > 0) nextPending[ep] = filtered;
    } else if (ids.length > 0) {
      nextPending[ep] = ids;
    }
  }
  return {
    ...room,
    pendingRotationAcks: Object.keys(nextPending).length > 0 ? nextPending : undefined,
  };
}

/**
 * Returns the ordered catch-up packets (member announcements followed by
 * missed `key_rotate` packets) for an active member who was offline during
 * earlier rotations. Never returns keys for removed or unknown peers.
 */
export function getCatchUpPacketsForPeer(
  room: RoomData,
  peerId: AuthorId,
  peerEpoch: Epoch,
): Array<MemberJoinedPacket | KeyRotatePacket> {
  const peer = room.members[peerId];
  if (!peer || peer.status !== 'active') return [];
  if (!Number.isSafeInteger(peerEpoch) || peerEpoch < 0 || peerEpoch > room.currentEpoch) {
    return [];
  }

  const out: Array<MemberJoinedPacket | KeyRotatePacket> = [];
  if (room.memberAnnouncements) {
    const sortedAnnouncements = Object.values(room.memberAnnouncements)
      .filter((a) => a.member.id !== peerId && a.member.id !== room.ownerId)
      .sort((a, b) => a.member.joinedEpoch - b.member.joinedEpoch || a.member.id.localeCompare(b.member.id));
    for (const announcement of sortedAnnouncements) {
      out.push(announcement);
    }
  }

  if (peerEpoch < room.currentEpoch && room.rotationHistory) {
    const startEpoch = Math.max(peerEpoch + 1, peer.joinedEpoch + 1);
    for (let ep = startEpoch; ep <= room.currentEpoch; ep += 1) {
      const rot = room.rotationHistory[ep];
      if (!rot) break;
      if (rot.removedMemberId === peerId) return [];
      if (!Object.prototype.hasOwnProperty.call(rot.wrappedKeys, peerId)) break;
      out.push(rot);
    }
  }

  return out;
}

/**
 * Returns pending unacknowledged `key_rotate` packets in ascending epoch order
 * for retry delivery to active members.
 */
export function getPendingRotationPacketsForRetry(room: RoomData): KeyRotatePacket[] {
  if (!room.pendingRotationAcks || !room.rotationHistory) return [];
  const epochs = Object.keys(room.pendingRotationAcks)
    .map(Number)
    .filter((ep) => Number.isSafeInteger(ep) && ep > 0 && ep <= room.currentEpoch)
    .sort((a, b) => a - b);

  const packets: KeyRotatePacket[] = [];
  for (const ep of epochs) {
    const rot = room.rotationHistory[ep];
    if (
      !rot ||
      rot.roomId !== room.roomId ||
      rot.newEpoch !== ep
    ) {
      continue;
    }
    const pending = room.pendingRotationAcks[ep] ?? [];
    const activePending = pending.filter(
      (id) =>
        id !== rot.removedMemberId &&
        room.members[id]?.status === 'active' &&
        Object.prototype.hasOwnProperty.call(rot.wrappedKeys, id),
    );
    if (activePending.length === 0) continue;
    packets.push(rot);
  }
  return packets;
}

/** Builds an owner- or admin-signed member announcement for existing members. */
export async function buildMemberJoinedPacket(params: {
  room: RoomData;
  senderIdentity: LocalIdentity;
  member: Member;
}): Promise<MemberJoinedPacket> {
  const auth = await verifyRoomDelegationAuthority({
    room: params.room,
    actorId: params.senderIdentity.authorId,
    requiredPermission: 'manage_join_requests',
  });
  if (!auth.ok) {
    throw new Error('Only the room owner or a delegated Admin can announce members');
  }
  if (!isValidEcP256PublicJwk(params.member.publicKeyJwk)) {
    throw new Error('Member has no valid public key');
  }
  const derived = await deriveAuthorId(params.member.publicKeyJwk);
  if (derived !== params.member.id) {
    throw new Error('Member id does not match its public key');
  }
  const signatureHex = await signPayload(
    params.senderIdentity.privateKeyJwk,
    canonicalMemberJoinedPayload({
      roomId: params.room.roomId,
      senderId: params.senderIdentity.authorId,
      member: params.member,
    }),
  );
  return {
    type: 'member_joined',
    senderId: params.senderIdentity.authorId,
    roomId: params.room.roomId,
    member: params.member,
    signatureHex,
  };
}

/** Verifies an owner- or delegated-admin-signed member announcement and binds the member id to its key. */
export async function verifyMemberJoined(params: {
  room: RoomData;
  packet: MemberJoinedPacket;
}): Promise<Member> {
  const { room, packet } = params;
  if (packet.roomId !== room.roomId) {
    throw new Error('Member announcement is for a different room');
  }
  const auth = await verifyRoomDelegationAuthority({
    room,
    actorId: packet.senderId,
    requiredPermission: 'manage_join_requests',
  });
  if (!auth.ok || !auth.actorMember.publicKeyJwk) {
    throw new Error('Member announcement sender lacks join management authority');
  }
  const signatureValid = await verifyPayload(
    auth.actorMember.publicKeyJwk,
    canonicalMemberJoinedPayload({
      roomId: packet.roomId,
      senderId: packet.senderId,
      member: packet.member,
    }),
    packet.signatureHex,
  );
  if (!signatureValid) {
    throw new Error('Member announcement signature is invalid');
  }
  if (
    !isValidEcP256PublicJwk(packet.member.publicKeyJwk) ||
    !(await verifyEcP256PublicJwkImport(packet.member.publicKeyJwk))
  ) {
    throw new Error('Member has no valid public key');
  }
  const derived = await deriveAuthorId(packet.member.publicKeyJwk);
  if (derived !== packet.member.id) {
    throw new Error('Member id does not match its public key');
  }
  if (packet.member.id === room.ownerId) {
    throw new Error('Owner cannot be announced as a new member');
  }
  if (packet.member.slot === 'host') {
    throw new Error('Non-owner member cannot claim the host slot');
  }
  return packet.member;
}

/** Creates a request asking the target host for its current `have` summary and any missed rotations. */
export function createSyncRequest(params: {
  senderId: AuthorId;
  targetId: AuthorId;
  roomId: RoomId;
  currentEpoch?: Epoch;
  memberLogVersion?: number;
}): SyncRequestPacket {
  return {
    type: 'sync_request',
    senderId: params.senderId,
    targetId: params.targetId,
    roomId: params.roomId,
    ...(params.currentEpoch !== undefined ? { currentEpoch: params.currentEpoch } : {}),
    ...(params.memberLogVersion !== undefined
      ? { memberLogVersion: params.memberLogVersion }
      : {}),
  };
}

function canonicalAdminActionPayload(params: {
  roomId: RoomId;
  senderId: AuthorId;
  action: string;
  targetMemberId: AuthorId;
  joinRequestId?: string;
  targetRole?: string;
  epoch: Epoch;
}): string {
  return (
    ADMIN_ACTION_DOMAIN +
    stableStringify({
      roomId: params.roomId,
      senderId: params.senderId,
      action: params.action,
      targetMemberId: params.targetMemberId,
      joinRequestId: params.joinRequestId ?? null,
      targetRole: params.targetRole ?? null,
      epoch: params.epoch,
    })
  );
}

/** Creates an owner-signed admin delegation packet (monotonic version prevents rollback). */
export async function createAdminDelegationPacket(params: {
  senderIdentity: LocalIdentity;
  room: RoomData;
  adminId: AuthorId;
  permissions: AdminPermission[];
  expiresAtMs?: number;
}): Promise<AdminDelegationPacket> {
  if (params.senderIdentity.authorId !== params.room.ownerId) {
    throw new Error('Only the room owner can create admin delegations');
  }
  if (params.adminId === params.room.ownerId) {
    throw new Error('Cannot assign admin delegation to the room owner');
  }
  const admin = params.room.members[params.adminId];
  if (!admin || admin.status !== 'active') {
    throw new Error('Admin candidate is not an active member');
  }
  const cleanPerms = Array.from(new Set(params.permissions)).sort() as AdminPermission[];
  const now = Date.now();
  const issuedAtMs = now;
  const expiresAtMs = params.expiresAtMs ?? 0;
  if (expiresAtMs !== 0 && expiresAtMs <= now) {
    throw new Error('Delegation expiry must be in the future');
  }
  const prevMaxVersion = Math.max(
    params.room.adminDelegations?.[params.adminId]?.version ?? 0,
    params.room.revokedDelegationVersions?.[params.adminId] ?? 0,
  );
  const version = prevMaxVersion + 1;
  const action: 'grant' | 'revoke' = cleanPerms.length === 0 ? 'revoke' : 'grant';
  const canonical = canonicalAdminDelegationPayload({
    roomId: params.room.roomId,
    senderId: params.senderIdentity.authorId,
    adminId: params.adminId,
    permissions: cleanPerms,
    issuedAtMs,
    expiresAtMs,
    version,
  });
  const signatureHex = await signPayload(params.senderIdentity.privateKeyJwk, canonical);
  let wrappedAdminSecret: WrappedSecret | undefined;
  if (
    action === 'grant' &&
    params.room.adminSecretBase64 &&
    isValidEcP256PublicJwk(admin.publicKeyJwk)
  ) {
    const context = keyExchangeContext(
      'admin_secret',
      params.room.roomId,
      params.room.currentEpoch,
      params.adminId,
      params.senderIdentity.authorId,
    );
    wrappedAdminSecret = await wrapSecretForRecipient(
      admin.publicKeyJwk,
      params.room.adminSecretBase64,
      context,
    );
  }
  return {
    type: 'admin_delegation',
    senderId: params.senderIdentity.authorId,
    roomId: params.room.roomId,
    adminId: params.adminId,
    permissions: cleanPerms,
    action,
    version,
    issuedAtMs,
    expiresAtMs,
    signatureHex,
    ...(wrappedAdminSecret ? { wrappedAdminSecret } : {}),
    epoch: params.room.currentEpoch,
  };
}

/** Unwraps the Host/Admin daily-code secret enclosed specifically for an appointed Admin. */
export async function unwrapDelegatedAdminSecret(params: {
  identity: LocalIdentity;
  packet: AdminDelegationPacket;
}): Promise<string | null> {
  if (params.packet.adminId !== params.identity.authorId || !params.packet.wrappedAdminSecret) {
    return null;
  }
  const context = keyExchangeContext(
    'admin_secret',
    params.packet.roomId,
    params.packet.epoch,
    params.identity.authorId,
    params.packet.senderId,
  );
  return unwrapSecretFromRecipient(
    params.identity.privateKeyJwk,
    params.packet.wrappedAdminSecret,
    context,
  );
}

/** Creates an owner-signed revocation packet bumping delegation version to invalidate prior delegations offline. */
export async function createRevokeAdminDelegationPacket(params: {
  senderIdentity: LocalIdentity;
  room: RoomData;
  adminId: AuthorId;
}): Promise<AdminDelegationPacket> {
  return createAdminDelegationPacket({
    senderIdentity: params.senderIdentity,
    room: params.room,
    adminId: params.adminId,
    permissions: [],
    expiresAtMs: 0,
  });
}

/** Verifies an owner-signed admin delegation or revocation packet with anti-rollback checks. */
export async function verifyAdminDelegationPacket(params: {
  room: RoomData;
  packet: AdminDelegationPacket;
}): Promise<AdminDelegation> {
  const { room, packet } = params;
  if (packet.roomId !== room.roomId) {
    throw new Error('Admin delegation is for a different room');
  }
  if (packet.senderId !== room.ownerId) {
    throw new Error('Admin delegation is not from the room owner');
  }
  if (packet.adminId === room.ownerId) {
    throw new Error('Cannot alter owner role via admin delegation');
  }
  const owner = room.members[packet.senderId];
  if (!owner || owner.status !== 'active' || !isValidEcP256PublicJwk(owner.publicKeyJwk)) {
    throw new Error('Owner public key is unavailable');
  }
  const derivedOwner = await deriveAuthorId(owner.publicKeyJwk);
  if (derivedOwner !== packet.senderId) {
    throw new Error('Owner identity binding mismatch');
  }
  const now = Date.now();
  if (packet.issuedAtMs > now + 60_000) {
    throw new Error('Delegation timestamp is in the future');
  }
  if (packet.expiresAtMs !== 0 && packet.expiresAtMs <= now) {
    throw new Error('Delegation has expired');
  }
  const version = packet.version ?? 1;
  const minRevoked = room.revokedDelegationVersions?.[packet.adminId] ?? 0;
  const currentVersion = room.adminDelegations?.[packet.adminId]?.version ?? 0;
  if (version <= minRevoked || version < currentVersion) {
    throw new Error('Stale or revoked admin delegation version rejected');
  }
  const cleanPerms = Array.from(new Set(packet.permissions)).sort() as AdminPermission[];
  const signatureValid = await verifyPayload(
    owner.publicKeyJwk,
    canonicalAdminDelegationPayload({
      roomId: packet.roomId,
      senderId: packet.senderId,
      adminId: packet.adminId,
      permissions: cleanPerms,
      issuedAtMs: packet.issuedAtMs,
      expiresAtMs: packet.expiresAtMs,
      version,
    }),
    packet.signatureHex,
  );
  if (!signatureValid) {
    throw new Error('Admin delegation signature is invalid');
  }
  const isRevoke = packet.action === 'revoke' || cleanPerms.length === 0;
  return {
    adminId: packet.adminId,
    permissions: isRevoke ? [] : cleanPerms,
    version,
    issuedAtMs: packet.issuedAtMs,
    expiresAtMs: packet.expiresAtMs,
    ownerSignatureHex: packet.signatureHex,
    ownerFingerprint: await computePublicKeyFingerprint(owner.publicKeyJwk),
    status: isRevoke ? 'revoked' : 'active',
  };
}

function requiredPermissionForAdminAction(
  action: AdminActionPacket['action'],
): AdminPermission {
  switch (action) {
    case 'approve_join':
    case 'reject_join':
      return 'manage_join_requests';
    case 'promote_member':
      return 'promote_member';
    case 'demote_admin':
      return 'demote_admin';
    case 'remove_member':
      return 'remove_member';
    case 'rotate_keys':
      return 'rotate_keys';
  }
}

/** Creates an admin-signed action packet (only when sender holds active Host-signed authority). */
export async function createAdminActionPacket(params: {
  senderIdentity: LocalIdentity;
  room: RoomData;
  action: AdminActionPacket['action'];
  targetMemberId: AuthorId;
  joinRequestId?: string;
  targetRole?: 'admin';
}): Promise<AdminActionPacket> {
  const requiredPermission = requiredPermissionForAdminAction(params.action);
  const auth = await verifyRoomDelegationAuthority({
    room: params.room,
    actorId: params.senderIdentity.authorId,
    requiredPermission,
  });
  if (!auth.ok || (!auth.isOwner && !auth.delegation)) {
    throw new Error(auth.ok ? 'Missing delegation' : auth.error);
  }
  if (params.action === 'promote_member' && params.targetRole !== 'admin') {
    throw new Error('promote_member action requires targetRole: admin');
  }
  const target = params.room.members[params.targetMemberId];
  if (!target || target.status !== 'active') {
    throw new Error('Target member is not active');
  }
  if (params.targetMemberId === params.room.ownerId) {
    throw new Error('Cannot perform admin action on the room owner');
  }
  const canonical = canonicalAdminActionPayload({
    roomId: params.room.roomId,
    senderId: params.senderIdentity.authorId,
    action: params.action,
    targetMemberId: params.targetMemberId,
    joinRequestId: params.joinRequestId,
    targetRole: params.targetRole,
    epoch: params.room.currentEpoch,
  });
  const signatureHex = await signPayload(params.senderIdentity.privateKeyJwk, canonical);
  return {
    type: 'admin_action',
    senderId: params.senderIdentity.authorId,
    roomId: params.room.roomId,
    action: params.action,
    targetMemberId: params.targetMemberId,
    joinRequestId: params.joinRequestId,
    targetRole: params.targetRole,
    epoch: params.room.currentEpoch,
    signatureHex,
  };
}

/** Verifies an admin-signed action packet and enforces Owner/Admin role invariants. */
export async function verifyAdminActionPacket(params: {
  room: RoomData;
  packet: AdminActionPacket;
}): Promise<{ delegation: AdminDelegation; target: Member }> {
  const { room, packet } = params;
  if (packet.roomId !== room.roomId) {
    throw new Error('Admin action is for a different room');
  }
  if (packet.targetMemberId === room.ownerId) {
    throw new Error('Cannot perform admin action on the room owner');
  }
  const requiredPermission = requiredPermissionForAdminAction(packet.action);
  const auth = await verifyRoomDelegationAuthority({
    room,
    actorId: packet.senderId,
    requiredPermission,
  });
  if (!auth.ok || !auth.delegation || !auth.actorMember.publicKeyJwk) {
    throw new Error(auth.ok ? 'Missing admin delegation' : auth.error);
  }
  const signatureValid = await verifyPayload(
    auth.actorMember.publicKeyJwk,
    canonicalAdminActionPayload({
      roomId: packet.roomId,
      senderId: packet.senderId,
      action: packet.action,
      targetMemberId: packet.targetMemberId,
      joinRequestId: packet.joinRequestId,
      targetRole: packet.targetRole,
      epoch: packet.epoch,
    }),
    packet.signatureHex,
  );
  if (!signatureValid) {
    throw new Error('Admin action signature is invalid');
  }
  const target = room.members[packet.targetMemberId];
  if (!target || target.status !== 'active') {
    throw new Error('Target member is not active');
  }
  return { delegation: auth.delegation, target };
}
