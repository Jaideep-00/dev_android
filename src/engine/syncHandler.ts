import {
  computePublicKeyFingerprint,
  deriveAuthorId,
  signPayload,
  verifyPayload,
} from './crypto';
import { isValidEcP256PublicJwk } from './keyExchange';
import {
  verifyMemberJoined,
  verifyRoomDelegationAuthority,
  type MemberJoinedPacket,
  type SyncRequestPacket,
} from './keyExchangePackets';
import { buildDataPacket, type LanSendResult, type LanWirePacket } from './lanChannel';
import { allocateNextMemberSlot, normalizeRoomMemberSlots, parseNumericMemberSlot } from './memberSlot';
import { canonicalAdminDelegationPayload, stableStringify } from './messageAuth';
import { createEmptyLogState } from './sync';
import type {
  AdminDelegation,
  AuthorId,
  Epoch,
  LocalIdentity,
  Member,
  RoomData,
  RoomId,
} from './types';

/**
 * Peer-to-peer message forwarding.
 * When peer A holds verified messages authored by C for peer B (who was offline
 * when C sent them), A forwards C's original signed, encrypted message packet
 * to B with `senderId = A` while preserving `msg.authorId = C`.
 */
export interface ForwardingRequest {
  sourcePeerId: AuthorId;
  targetPeerId: AuthorId;
  roomId: RoomId;
  messageIds: string[];
}

export async function forwardMessages(
  room: RoomData,
  request: ForwardingRequest,
  sendToPeer: (targetId: string, packet: LanWirePacket) => Promise<LanSendResult>,
): Promise<{ forwarded: number; failed: number }> {
  let forwarded = 0;
  let failed = 0;

  const targetMember = room.members[request.targetPeerId];
  if (!targetMember || targetMember.status !== 'active') {
    return { forwarded: 0, failed: request.messageIds.length };
  }

  for (const msgId of request.messageIds) {
    const msg = room.messages[msgId];
    if (!msg) {
      failed += 1;
      continue;
    }

    const author = room.members[msg.authorId];
    if (!author) {
      failed += 1;
      continue;
    }
    if (
      author.status === 'removed' &&
      (author.removedEpoch === undefined || msg.epoch >= author.removedEpoch)
    ) {
      failed += 1;
      continue;
    }
    if (msg.epoch < targetMember.joinedEpoch) {
      failed += 1;
      continue;
    }
    if (targetMember.removedEpoch !== undefined && msg.epoch >= targetMember.removedEpoch) {
      failed += 1;
      continue;
    }

    const dataPacket = buildDataPacket(request.sourcePeerId, room.roomId, msg);
    const res = await sendToPeer(request.targetPeerId, dataPacket);
    if (res.ok) {
      forwarded += 1;
    } else {
      failed += 1;
    }
  }

  return { forwarded, failed };
}

/** Roster sync packet for membership synchronization on reconnect. */
export type RosterSyncPacket = Extract<LanWirePacket, { type: 'roster_sync' }>;

export function canonicalRosterSyncPayload(params: {
  roomId: RoomId;
  senderId: AuthorId;
  epoch: Epoch;
  members: RosterSyncPacket['members'];
  delegations?: Record<AuthorId, AdminDelegation>;
  revokedDelegationVersions?: Record<AuthorId, number>;
}): string {
  return stableStringify({
    domain: 'devchat:roster_sync:v1',
    roomId: params.roomId,
    senderId: params.senderId,
    epoch: params.epoch,
    members: params.members,
    delegations: params.delegations ?? {},
    revokedDelegationVersions: params.revokedDelegationVersions ?? {},
  });
}

/** Creates a deterministically signed roster sync packet for active members. */
export async function createRosterSyncPacket(params: {
  senderIdentity: LocalIdentity;
  room: RoomData;
}): Promise<RosterSyncPacket> {
  const { senderIdentity, room } = params;
  const senderMember = room.members[senderIdentity.authorId];
  if (!senderMember || senderMember.status !== 'active') {
    throw new Error('Only active room members can create a roster sync packet');
  }

  const members: RosterSyncPacket['members'] = {};
  for (const [id, member] of Object.entries(room.members)) {
    if (member.status !== 'active') continue;
    members[id] = {
      member,
      ...(room.memberAnnouncements?.[id]
        ? { announcement: room.memberAnnouncements[id] }
        : {}),
    };
  }

  const delegations = room.adminDelegations ? { ...room.adminDelegations } : undefined;
  const revokedDelegationVersions = room.revokedDelegationVersions
    ? { ...room.revokedDelegationVersions }
    : undefined;

  const signatureHex = await signPayload(
    senderIdentity.privateKeyJwk,
    canonicalRosterSyncPayload({
      roomId: room.roomId,
      senderId: senderIdentity.authorId,
      epoch: room.currentEpoch,
      members,
      delegations,
      revokedDelegationVersions,
    }),
  );

  return {
    type: 'roster_sync',
    senderId: senderIdentity.authorId,
    roomId: room.roomId,
    epoch: room.currentEpoch,
    members,
    ...(delegations ? { delegations } : {}),
    ...(revokedDelegationVersions ? { revokedDelegationVersions } : {}),
    signatureHex,
  };
}

export interface VerifiedRosterSyncResult {
  members: Record<AuthorId, Member>;
  announcements: Record<AuthorId, MemberJoinedPacket>;
  delegations: Record<AuthorId, AdminDelegation>;
  revokedDelegationVersions: Record<AuthorId, number>;
}

/**
 * Cryptographically verifies a `roster_sync` packet before any local membership
 * or Admin delegation mutation:
 * - Verifies sender identity key binding + active status + ECDSA signature.
 * - Verifies every member entry's public key binds to its AuthorId.
 * - For previously unknown members: requires either a valid Owner/Admin-signed
 *   `MemberJoinedPacket` announcement OR an Owner/delegated-Admin roster sender.
 * - Rejects any attempt to alter the Owner or resurrect removed members.
 * - Verifies any attached `AdminDelegation` records directly against Owner's key.
 */
export async function verifyRosterSyncPacket(params: {
  room: RoomData;
  packet: RosterSyncPacket;
}): Promise<VerifiedRosterSyncResult> {
  const { room, packet } = params;
  if (packet.roomId !== room.roomId) {
    throw new Error('Roster sync belongs to a different room');
  }
  if (!Number.isSafeInteger(packet.epoch) || packet.epoch <= 0 || packet.epoch !== room.currentEpoch) {
    throw new Error('Roster sync epoch does not match current room epoch');
  }

  const sender = room.members[packet.senderId];
  if (!sender || sender.status !== 'active' || !isValidEcP256PublicJwk(sender.publicKeyJwk)) {
    throw new Error('Roster sync sender is not an active room member');
  }
  const derivedSender = await deriveAuthorId(sender.publicKeyJwk);
  if (derivedSender !== packet.senderId) {
    throw new Error('Roster sync sender identity mismatch');
  }

  const sigValid = await verifyPayload(
    sender.publicKeyJwk,
    canonicalRosterSyncPayload({
      roomId: packet.roomId,
      senderId: packet.senderId,
      epoch: packet.epoch,
      members: packet.members,
      delegations: packet.delegations,
      revokedDelegationVersions: packet.revokedDelegationVersions,
    }),
    packet.signatureHex,
  );
  if (!sigValid) {
    throw new Error('Roster sync signature is invalid');
  }

  const senderAuth = await verifyRoomDelegationAuthority({
    room,
    actorId: packet.senderId,
    requiredPermission: 'manage_join_requests',
  });

  const owner = room.members[room.ownerId];
  if (!owner || !isValidEcP256PublicJwk(owner.publicKeyJwk)) {
    throw new Error('Room owner public key is unavailable');
  }
  const ownerFingerprint = await computePublicKeyFingerprint(owner.publicKeyJwk);

  const verifiedMembers: Record<AuthorId, Member> = {};
  const verifiedAnnouncements: Record<AuthorId, MemberJoinedPacket> = {};

  for (const [id, entry] of Object.entries(packet.members)) {
    const candidate = entry.member;
    if (!candidate || candidate.id !== id || candidate.status !== 'active') {
      continue;
    }
    if (id === room.ownerId) {
      // Never overwrite owner identity or role from a remote roster sync.
      continue;
    }
    if (room.members[id]?.status === 'removed') {
      // Never resurrect removed members.
      continue;
    }
    if (!isValidEcP256PublicJwk(candidate.publicKeyJwk)) {
      throw new Error(`Member ${id} lacks a valid public key`);
    }
    const derivedMember = await deriveAuthorId(candidate.publicKeyJwk);
    if (derivedMember !== id) {
      throw new Error(`Member ${id} public key binding mismatch`);
    }

    if (entry.announcement) {
      const verified = await verifyMemberJoined({ room, packet: entry.announcement });
      if (verified.id !== id) {
        throw new Error(`Announcement member id mismatch for ${id}`);
      }
      verifiedMembers[id] = verified;
      verifiedAnnouncements[id] = entry.announcement;
    } else if (room.members[id] || senderAuth.ok) {
      verifiedMembers[id] = {
        ...candidate,
        role: candidate.role === 'owner' ? 'member' : candidate.role,
        slot: candidate.slot === 'host' ? undefined : candidate.slot,
      };
    } else {
      throw new Error(`Unauthenticated new member ${id} without signed announcement`);
    }
  }

  const verifiedDelegations: Record<AuthorId, AdminDelegation> = {};
  if (packet.delegations) {
    for (const [adminId, del] of Object.entries(packet.delegations)) {
      if (adminId === room.ownerId || del.adminId !== adminId) continue;
      if (room.members[adminId]?.status === 'removed') continue;
      const version = del.version ?? 1;
      const minRevoked = Math.max(
        room.revokedDelegationVersions?.[adminId] ?? 0,
        packet.revokedDelegationVersions?.[adminId] ?? 0,
      );
      if (version <= minRevoked || del.status === 'revoked') continue;
      if (del.ownerFingerprint !== ownerFingerprint) {
        throw new Error(`Delegation for ${adminId} has mismatched owner fingerprint`);
      }
      const cleanPerms = Array.from(new Set(del.permissions)).sort();
      const delOk = await verifyPayload(
        owner.publicKeyJwk,
        canonicalAdminDelegationPayload({
          roomId: room.roomId,
          senderId: room.ownerId,
          adminId,
          permissions: cleanPerms,
          issuedAtMs: del.issuedAtMs,
          expiresAtMs: del.expiresAtMs,
          version,
        }),
        del.ownerSignatureHex,
      );
      if (!delOk) {
        throw new Error(`Delegation signature invalid for ${adminId}`);
      }
      verifiedDelegations[adminId] = { ...del, permissions: cleanPerms };
    }
  }

  return {
    members: verifiedMembers,
    announcements: verifiedAnnouncements,
    delegations: verifiedDelegations,
    revokedDelegationVersions: packet.revokedDelegationVersions ?? {},
  };
}

/** Merges verified roster sync state without downgrading presence/roles, altering local self, or resurrecting removed peers. */
export function applyVerifiedRosterSyncToRoom(
  room: RoomData,
  verified: VerifiedRosterSyncResult,
  localAuthorId?: AuthorId,
): { room: RoomData; addedMemberIds: AuthorId[]; changed: boolean } {
  const nextMembers = { ...room.members };
  const nextLogs = { ...room.logs };
  const nextAnnouncements = { ...(room.memberAnnouncements ?? {}) };
  const addedMemberIds: AuthorId[] = [];
  let changed = false;

  for (const [id, candidate] of Object.entries(verified.members)) {
    const existing = nextMembers[id];
    if (existing?.status === 'removed' || id === room.ownerId || (localAuthorId && id === localAuthorId)) {
      continue;
    }
    if (!existing) {
      const candidateSlotNum = parseNumericMemberSlot(candidate.slot);
      const slotUsedByAny =
        candidateSlotNum !== null &&
        Object.values(nextMembers).some((m) => parseNumericMemberSlot(m.slot) === candidateSlotNum);
      const assignedSlot =
        candidateSlotNum !== null && !slotUsedByAny
          ? candidate.slot
          : allocateNextMemberSlot({ ...room, members: nextMembers }).slot;
      nextMembers[id] = { ...candidate, slot: assignedSlot, presence: 'offline' };
      nextLogs[id] = nextLogs[id] ?? createEmptyLogState();
      addedMemberIds.push(id);
      changed = true;
    }
    const ann = verified.announcements[id];
    if (ann && !nextAnnouncements[id]) {
      nextAnnouncements[id] = ann;
      changed = true;
    }
  }

  const nextRevoked = { ...(room.revokedDelegationVersions ?? {}) };
  for (const [adminId, ver] of Object.entries(verified.revokedDelegationVersions)) {
    if (Number.isSafeInteger(ver) && ver > (nextRevoked[adminId] ?? 0)) {
      nextRevoked[adminId] = ver;
      changed = true;
    }
  }

  const nextDelegations = { ...(room.adminDelegations ?? {}) };
  for (const [adminId, del] of Object.entries(verified.delegations)) {
    const currentVer = nextDelegations[adminId]?.version ?? 0;
    const minRevoked = nextRevoked[adminId] ?? 0;
    const newVer = del.version ?? 1;
    if (newVer > minRevoked && newVer > currentVer) {
      nextDelegations[adminId] = del;
      if (nextMembers[adminId]?.status === 'active') {
        nextMembers[adminId] = { ...nextMembers[adminId], role: 'admin' };
      }
      changed = true;
    }
  }

  if (!changed) {
    return { room, addedMemberIds: [], changed: false };
  }

  return {
    room: normalizeRoomMemberSlots({
      ...room,
      members: nextMembers,
      logs: nextLogs,
      memberAnnouncements: nextAnnouncements,
      adminDelegations: nextDelegations,
      revokedDelegationVersions: nextRevoked,
    }),
    addedMemberIds,
    changed: true,
  };
}

/** Request a roster sync from a peer. */
export function createRosterRequestPacket(params: {
  senderId: AuthorId;
  targetId: AuthorId;
  roomId: RoomId;
  currentEpoch?: Epoch;
}): SyncRequestPacket {
  return {
    type: 'sync_request',
    senderId: params.senderId,
    targetId: params.targetId,
    roomId: params.roomId,
    currentEpoch: params.currentEpoch ?? 1,
  };
}
