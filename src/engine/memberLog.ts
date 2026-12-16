import { sha256 } from '@noble/hashes/sha2.js';
import {
  bytesToHex,
  deriveAuthorId,
  isValidEcdsaSignatureHex,
  signPayload,
  verifyPayload,
} from './crypto';
import { isValidEcP256PublicJwk } from './keyExchange';
import { allocateNextMemberSlot, isValidMemberSlot, normalizeRoomMemberSlots, parseNumericMemberSlot } from './memberSlot';
import { canonicalAdminDelegationPayload, stableStringify } from './messageAuth';
import { createEmptyLogState } from './sync';
import type {
  AdminDelegation,
  AdminPermission,
  AuthorId,
  LocalIdentity,
  Member,
  MemberLogEntry,
  MemberLogOperation,
  RoomData,
  RoomId,
} from './types';

export const GENESIS_MEMBER_LOG_HASH = '0'.repeat(64);
export const MAX_MEMBER_LOG_SYNC_ENTRIES = 128;

const LOG_TEXT_ENCODER = new TextEncoder();

export function canonicalMemberLogBody(
  entry: Omit<MemberLogEntry, 'signatureHex'>,
): string {
  return stableStringify({
    domain: 'devchat:member_log:v1',
    roomId: entry.roomId,
    entryVersion: entry.entryVersion,
    prevHash: entry.prevHash,
    operation: entry.operation,
    targetMemberId: entry.targetMemberId,
    actorId: entry.actorId,
    epoch: entry.epoch,
    timestampMs: entry.timestampMs,
    ...(entry.targetDisplayName !== undefined
      ? { targetDisplayName: entry.targetDisplayName }
      : {}),
    ...(entry.targetSlot !== undefined ? { targetSlot: entry.targetSlot } : {}),
    ...(entry.targetPublicKeyJwk !== undefined
      ? { targetPublicKeyJwk: entry.targetPublicKeyJwk }
      : {}),
    ...(entry.permissions !== undefined
      ? { permissions: Array.from(new Set(entry.permissions)).sort() }
      : {}),
    ...(entry.delegationVersion !== undefined
      ? { delegationVersion: entry.delegationVersion }
      : {}),
    ...(entry.delegationExpiresAtMs !== undefined
      ? { delegationExpiresAtMs: entry.delegationExpiresAtMs }
      : {}),
  });
}

/** Deterministic SHA-256 digest of a signed member log entry used to link `prevHash`. */
export function computeMemberLogEntryHash(entry: MemberLogEntry): string {
  const canonical = stableStringify({
    body: canonicalMemberLogBody(entry),
    signatureHex: entry.signatureHex.toLowerCase(),
  });
  return bytesToHex(sha256(LOG_TEXT_ENCODER.encode(canonical)));
}

export function getMemberLogTip(room: Pick<RoomData, 'memberLog'>): {
  version: number;
  headHash: string;
} {
  const log = room.memberLog ?? [];
  if (log.length === 0) {
    return { version: 0, headHash: GENESIS_MEMBER_LOG_HASH };
  }
  const last = log[log.length - 1];
  return {
    version: last.entryVersion,
    headHash: computeMemberLogEntryHash(last),
  };
}

function requiredPermissionForLogOp(op: MemberLogOperation): AdminPermission | null {
  switch (op) {
    case 'add_member':
      return 'manage_join_requests';
    case 'remove_member':
      return 'remove_member';
    case 'add_admin':
      return 'promote_member';
    case 'remove_admin':
      return 'demote_admin';
  }
}

export function isValidMemberLogEntryShape(value: unknown): value is MemberLogEntry {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const e = value as Record<string, unknown>;
  if (
    typeof e.roomId !== 'string' ||
    e.roomId.length === 0 ||
    e.roomId.length > 128 ||
    !Number.isSafeInteger(e.entryVersion) ||
    (e.entryVersion as number) <= 0 ||
    typeof e.prevHash !== 'string' ||
    !/^[0-9a-f]{64}$/i.test(e.prevHash) ||
    (e.operation !== 'add_member' &&
      e.operation !== 'remove_member' &&
      e.operation !== 'add_admin' &&
      e.operation !== 'remove_admin') ||
    typeof e.targetMemberId !== 'string' ||
    e.targetMemberId.length === 0 ||
    e.targetMemberId.length > 128 ||
    typeof e.actorId !== 'string' ||
    e.actorId.length === 0 ||
    e.actorId.length > 128 ||
    !Number.isSafeInteger(e.epoch) ||
    (e.epoch as number) <= 0 ||
    typeof e.timestampMs !== 'number' ||
    !Number.isFinite(e.timestampMs) ||
    e.timestampMs < 0 ||
    !isValidEcdsaSignatureHex(e.signatureHex)
  ) {
    return false;
  }
  if (
    e.targetDisplayName !== undefined &&
    (typeof e.targetDisplayName !== 'string' ||
      e.targetDisplayName.trim().length === 0 ||
      e.targetDisplayName.length > 64)
  ) {
    return false;
  }
  if (e.targetSlot !== undefined && !isValidMemberSlot(e.targetSlot)) {
    return false;
  }
  if (e.targetPublicKeyJwk !== undefined && !isValidEcP256PublicJwk(e.targetPublicKeyJwk)) {
    return false;
  }
  if (e.permissions !== undefined) {
    if (!Array.isArray(e.permissions) || e.permissions.length > 12) return false;
    for (const p of e.permissions) {
      if (
        p !== 'generate_invites' &&
        p !== 'manage_join_requests' &&
        p !== 'promote_member' &&
        p !== 'demote_admin' &&
        p !== 'remove_member' &&
        p !== 'rotate_keys'
      ) {
        return false;
      }
    }
  }
  if (
    e.delegationVersion !== undefined &&
    (!Number.isSafeInteger(e.delegationVersion) || (e.delegationVersion as number) <= 0)
  ) {
    return false;
  }
  if (
    e.delegationExpiresAtMs !== undefined &&
    (typeof e.delegationExpiresAtMs !== 'number' ||
      !Number.isFinite(e.delegationExpiresAtMs) ||
      e.delegationExpiresAtMs < 0)
  ) {
    return false;
  }
  return true;
}

/** Creates and ECDSA-signs a new hash-linked member log entry chained onto `room.memberLog`. */
export async function createSignedMemberLogEntry(params: {
  room: RoomData;
  actorIdentity: LocalIdentity;
  operation: MemberLogOperation;
  targetMemberId: AuthorId;
  epoch?: number;
  timestampMs?: number;
  targetDisplayName?: string;
  targetSlot?: Member['slot'];
  targetPublicKeyJwk?: JsonWebKey;
  permissions?: AdminPermission[];
  delegationVersion?: number;
  delegationExpiresAtMs?: number;
}): Promise<MemberLogEntry> {
  const { room, actorIdentity, operation, targetMemberId } = params;
  if (targetMemberId === room.ownerId) {
    throw new Error('Room host membership cannot be modified or removed via member log');
  }
  if (actorIdentity.authorId !== room.ownerId && (operation === 'add_admin' || operation === 'remove_admin')) {
    const actorDel = room.adminDelegations?.[actorIdentity.authorId];
    const reqPerm = requiredPermissionForLogOp(operation);
    if (
      !actorDel ||
      actorDel.status === 'revoked' ||
      !reqPerm ||
      !actorDel.permissions.includes(reqPerm)
    ) {
      throw new Error('Only the room host or an explicitly authorized admin can change admin roles');
    }
  }

  const tip = getMemberLogTip(room);
  const unsigned: Omit<MemberLogEntry, 'signatureHex'> = {
    roomId: room.roomId,
    entryVersion: tip.version + 1,
    prevHash: tip.headHash,
    operation,
    targetMemberId,
    actorId: actorIdentity.authorId,
    epoch: params.epoch ?? room.currentEpoch,
    timestampMs: params.timestampMs ?? Date.now(),
    ...(params.targetDisplayName !== undefined
      ? { targetDisplayName: params.targetDisplayName }
      : {}),
    ...(params.targetSlot !== undefined ? { targetSlot: params.targetSlot } : {}),
    ...(params.targetPublicKeyJwk !== undefined
      ? { targetPublicKeyJwk: params.targetPublicKeyJwk }
      : {}),
    ...(params.permissions !== undefined
      ? { permissions: Array.from(new Set(params.permissions)).sort() }
      : {}),
    ...(params.delegationVersion !== undefined
      ? { delegationVersion: params.delegationVersion }
      : {}),
    ...(params.delegationExpiresAtMs !== undefined
      ? { delegationExpiresAtMs: params.delegationExpiresAtMs }
      : {}),
  };

  const signatureHex = await signPayload(
    actorIdentity.privateKeyJwk,
    canonicalMemberLogBody(unsigned),
  );
  return { ...unsigned, signatureHex };
}

function actorAuthorizedForLogEntry(params: {
  ownerId: AuthorId;
  entry: MemberLogEntry;
  members: Record<AuthorId, Member>;
  delegations: Record<AuthorId, AdminDelegation>;
  revokedVersions: Record<AuthorId, number>;
}): { ok: boolean; actorMember?: Member } {
  const { ownerId, entry, members, delegations, revokedVersions } = params;
  const actor = members[entry.actorId];
  if (!actor || actor.status !== 'active' || !isValidEcP256PublicJwk(actor.publicKeyJwk)) {
    return { ok: false };
  }
  if (entry.actorId === ownerId) {
    return { ok: true, actorMember: actor };
  }
  const requiredPerm = requiredPermissionForLogOp(entry.operation);
  if (!requiredPerm || actor.role !== 'admin') {
    return { ok: false };
  }
  const del = delegations[entry.actorId];
  const minRevoked = revokedVersions[entry.actorId] ?? 0;
  if (
    !del ||
    del.status === 'revoked' ||
    (del.version ?? 1) <= minRevoked ||
    (del.expiresAtMs > 0 && entry.timestampMs > del.expiresAtMs) ||
    !del.permissions.includes(requiredPerm)
  ) {
    return { ok: false };
  }
  // Admins cannot remove or demote other Admins; only the Host can.
  if (
    (entry.operation === 'remove_member' || entry.operation === 'remove_admin') &&
    members[entry.targetMemberId]?.role === 'admin'
  ) {
    return { ok: false };
  }
  return { ok: true, actorMember: actor };
}

export async function verifySingleMemberLogEntry(params: {
  roomId: RoomId;
  ownerId: AuthorId;
  entry: MemberLogEntry;
  expectedVersion: number;
  expectedPrevHash: string;
  members: Record<AuthorId, Member>;
  delegations: Record<AuthorId, AdminDelegation>;
  revokedVersions: Record<AuthorId, number>;
}): Promise<boolean> {
  const {
    roomId,
    ownerId,
    entry,
    expectedVersion,
    expectedPrevHash,
    members,
    delegations,
    revokedVersions,
  } = params;

  if (!isValidMemberLogEntryShape(entry)) return false;
  if (entry.roomId !== roomId) return false;
  if (entry.entryVersion !== expectedVersion) return false;
  if (entry.prevHash.toLowerCase() !== expectedPrevHash.toLowerCase()) return false;
  if (entry.targetMemberId === ownerId) return false;

  const auth = actorAuthorizedForLogEntry({
    ownerId,
    entry,
    members,
    delegations,
    revokedVersions,
  });
  if (!auth.ok || !auth.actorMember?.publicKeyJwk) return false;

  const derivedActor = await deriveAuthorId(auth.actorMember.publicKeyJwk);
  if (derivedActor !== entry.actorId) return false;

  const sigOk = await verifyPayload(
    auth.actorMember.publicKeyJwk,
    canonicalMemberLogBody(entry),
    entry.signatureHex,
  );
  if (!sigOk) return false;

  if (entry.operation === 'add_member') {
    if (!entry.targetPublicKeyJwk || !isValidEcP256PublicJwk(entry.targetPublicKeyJwk)) {
      return false;
    }
    if (entry.targetSlot === 'host') return false;
    const derivedTarget = await deriveAuthorId(entry.targetPublicKeyJwk);
    if (derivedTarget !== entry.targetMemberId) return false;
  }

  return true;
}

function applyEntryToState(params: {
  room: RoomData;
  entry: MemberLogEntry;
  members: Record<AuthorId, Member>;
  delegations: Record<AuthorId, AdminDelegation>;
  revokedVersions: Record<AuthorId, number>;
  logs: RoomData['logs'];
}): void {
  const { room, entry, members, delegations, revokedVersions, logs } = params;
  const target = members[entry.targetMemberId];

  if (entry.operation === 'add_member') {
    // Removed members cannot be restored by stale or replayed add_member logs.
    if (target?.status === 'removed') return;
    if (!target) {
      const requestedSlotNum = parseNumericMemberSlot(entry.targetSlot);
      const slotUsed =
        requestedSlotNum !== null &&
        Object.values(members).some((m) => parseNumericMemberSlot(m.slot) === requestedSlotNum);
      const assignedSlot =
        requestedSlotNum !== null && !slotUsed && entry.targetSlot
          ? entry.targetSlot
          : allocateNextMemberSlot({ ...room, members }).slot;
      members[entry.targetMemberId] = {
        id: entry.targetMemberId,
        displayName: entry.targetDisplayName ?? entry.targetMemberId.slice(0, 8),
        role: 'member',
        slot: assignedSlot,
        status: 'active',
        joinedEpoch: entry.epoch,
        presence: 'offline',
        publicKeyJwk: entry.targetPublicKeyJwk,
      };
      logs[entry.targetMemberId] = logs[entry.targetMemberId] ?? createEmptyLogState();
    }
    return;
  }

  if (entry.operation === 'remove_member') {
    if (target) {
      members[entry.targetMemberId] = {
        ...target,
        role: 'member',
        status: 'removed',
        removedEpoch: entry.epoch,
        presence: 'offline',
      };
    }
    const existingDelVer = delegations[entry.targetMemberId]?.version ?? 0;
    delete delegations[entry.targetMemberId];
    if (existingDelVer > (revokedVersions[entry.targetMemberId] ?? 0)) {
      revokedVersions[entry.targetMemberId] = existingDelVer;
    }
    return;
  }

  if (entry.operation === 'add_admin') {
    if (!target || target.status !== 'active') return;
    const version = entry.delegationVersion ?? 1;
    const minRevoked = revokedVersions[entry.targetMemberId] ?? 0;
    if (version <= minRevoked) return;
    const perms: AdminPermission[] = Array.from(
      new Set<AdminPermission>(entry.permissions ?? ['generate_invites', 'manage_join_requests']),
    ).sort();
    members[entry.targetMemberId] = {
      ...target,
      role: 'admin',
    };
    delegations[entry.targetMemberId] = {
      adminId: entry.targetMemberId,
      permissions: perms,
      version,
      issuedAtMs: entry.timestampMs,
      expiresAtMs: entry.delegationExpiresAtMs ?? 0,
      ownerSignatureHex: entry.signatureHex,
      ownerFingerprint: canonicalAdminDelegationPayload({
        roomId: room.roomId,
        senderId: entry.actorId,
        adminId: entry.targetMemberId,
        permissions: perms,
        issuedAtMs: entry.timestampMs,
        expiresAtMs: entry.delegationExpiresAtMs ?? 0,
        version,
      }),
      status: 'active',
    };
    return;
  }

  if (entry.operation === 'remove_admin') {
    if (target && target.status === 'active') {
      members[entry.targetMemberId] = {
        ...target,
        role: 'member',
      };
    }
    const prevVer = delegations[entry.targetMemberId]?.version ?? 0;
    const nextRevokedVer = Math.max(prevVer, entry.delegationVersion ?? 1, revokedVersions[entry.targetMemberId] ?? 0);
    delete delegations[entry.targetMemberId];
    if (nextRevokedVer > 0) {
      revokedVersions[entry.targetMemberId] = nextRevokedVer;
    }
  }
}

/**
 * Verifies, resolves conflicts deterministically ("Host wins" then lowest hash),
 * and merges local + incoming signed member log entries onto `room`.
 * Never accepts unverified signatures, broken `prevHash` links, rollbacks, or host removal.
 */
export async function mergeAndApplyMemberLog(params: {
  room: RoomData;
  incomingEntries: MemberLogEntry[];
}): Promise<{ room: RoomData; appliedCount: number; rejectedCount: number }> {
  const { room, incomingEntries } = params;
  const localLog = room.memberLog ?? [];
  const owner = room.members[room.ownerId];
  if (!owner || !isValidEcP256PublicJwk(owner.publicKeyJwk)) {
    return { room, appliedCount: 0, rejectedCount: incomingEntries.length };
  }

  // Group candidate entries by version and deduplicate by entry hash.
  const byVersion = new Map<number, Map<string, MemberLogEntry>>();
  let maxVersion = 0;
  let rejectedCount = 0;

  for (const entry of [...localLog, ...incomingEntries]) {
    if (!isValidMemberLogEntryShape(entry) || entry.roomId !== room.roomId) {
      rejectedCount += 1;
      continue;
    }
    const hash = computeMemberLogEntryHash(entry);
    let versionMap = byVersion.get(entry.entryVersion);
    if (!versionMap) {
      versionMap = new Map();
      byVersion.set(entry.entryVersion, versionMap);
    }
    if (!versionMap.has(hash)) {
      versionMap.set(hash, entry);
    }
    if (entry.entryVersion > maxVersion) maxVersion = entry.entryVersion;
  }

  // Reconstruct verified state from owner + any known initial members that pre-date log entry v1.
  const loggedAdditions = new Set(
    [...byVersion.values()]
      .flatMap((m) => Array.from(m.values()))
      .filter((e) => e.operation === 'add_member')
      .map((e) => e.targetMemberId),
  );

  const members: Record<AuthorId, Member> = {
    [room.ownerId]: { ...owner, role: 'owner', slot: 'host', status: 'active' },
  };
  for (const [id, m] of Object.entries(room.members)) {
    if (id === room.ownerId) continue;
    // Keep pre-existing members that were joined prior to log v1 (backwards compatibility),
    // but let log entries drive every logged operation cleanly.
    if (!loggedAdditions.has(id)) {
      members[id] = { ...m };
    }
  }
  const delegations: Record<AuthorId, AdminDelegation> = {};
  for (const [id, d] of Object.entries(room.adminDelegations ?? {})) {
    if (members[id]) delegations[id] = d;
  }
  const revokedVersions: Record<AuthorId, number> = {
    ...(room.revokedDelegationVersions ?? {}),
  };
  const logs: RoomData['logs'] = { ...room.logs };

  const acceptedChain: MemberLogEntry[] = [];
  let expectedPrevHash = GENESIS_MEMBER_LOG_HASH;
  let appliedFromIncoming = 0;
  const incomingHashes = new Set(
    incomingEntries.filter(isValidMemberLogEntryShape).map(computeMemberLogEntryHash),
  );

  for (let version = 1; version <= maxVersion; version += 1) {
    const candidates = Array.from(byVersion.get(version)?.values() ?? []);
    const verifiedCandidates: Array<{ entry: MemberLogEntry; hash: string }> = [];

    for (const candidate of candidates) {
      const ok = await verifySingleMemberLogEntry({
        roomId: room.roomId,
        ownerId: room.ownerId,
        entry: candidate,
        expectedVersion: version,
        expectedPrevHash,
        members,
        delegations,
        revokedVersions,
      });
      if (ok) {
        verifiedCandidates.push({
          entry: candidate,
          hash: computeMemberLogEntryHash(candidate),
        });
      } else {
        rejectedCount += 1;
      }
    }

    if (verifiedCandidates.length === 0) {
      // Stop extending at first missing/invalid link; preserve chain contiguousness.
      break;
    }

    // Conflict resolution: Host ALWAYS wins over non-host Admin, then lowest canonical entry hash.
    verifiedCandidates.sort((a, b) => {
      const aHost = a.entry.actorId === room.ownerId ? 0 : 1;
      const bHost = b.entry.actorId === room.ownerId ? 0 : 1;
      if (aHost !== bHost) return aHost - bHost;
      return a.hash.localeCompare(b.hash);
    });

    const winner = verifiedCandidates[0];
    rejectedCount += verifiedCandidates.length - 1;

    acceptedChain.push(winner.entry);
    if (incomingHashes.has(winner.hash)) {
      appliedFromIncoming += 1;
    }
    expectedPrevHash = winner.hash;
    applyEntryToState({
      room,
      entry: winner.entry,
      members,
      delegations,
      revokedVersions,
      logs,
    });
  }

  // Enforce removals already committed even if a concurrent local member record was untouched.
  const nextRoom = normalizeRoomMemberSlots({
    ...room,
    members,
    logs,
    adminDelegations: delegations,
    revokedDelegationVersions: revokedVersions,
    memberLog: acceptedChain,
    memberLogHeadHash: expectedPrevHash,
  });

  return {
    room: nextRoom,
    appliedCount: appliedFromIncoming,
    rejectedCount,
  };
}
