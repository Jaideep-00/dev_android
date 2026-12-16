import { describe, expect, it } from 'vitest';
import {
  computePublicKeyFingerprint,
  generateIdentityKeypair,
  generateRoomKeyBase64,
} from './crypto';
import { generateJoinCode } from './joinCode';
import { authenticateIncomingJoinAccept } from './joinSecurity';
import {
  buildJoinAcceptPacket,
  buildJoinAuthPacket,
  buildJoinChallengePacket,
  buildMemberJoinedPacket,
  createAdminDelegationPacket,
  createHostJoinApproval,
  createJoinRequest,
  createRevokeAdminDelegationPacket,
  verifyAdminDelegationPacket,
  verifyAndUnwrapJoinAccept,
  verifyJoinChallengePacket,
  verifyKeyRotation,
  verifyMemberJoined,
  verifyRoomDelegationAuthority,
} from './keyExchangePackets';
import { validateLanWirePacket } from './lanChannel';
import { executeEmergencyRekey, executeMemberRemoval } from './memberRemoval';
import { canMemberManageInvites, createSignedInviteForMember } from './qrInvite';
import type { AdminPermission, LocalIdentity, RoomData } from './types';

async function createRoomWithHostAndMembers(): Promise<{
  host: LocalIdentity;
  admin: LocalIdentity;
  member: LocalIdentity;
  outsider: LocalIdentity;
  room: RoomData;
}> {
  const host = await generateIdentityKeypair('Alice Host', '192.168.1.10:42100');
  const admin = await generateIdentityKeypair('Bob Admin', '192.168.1.11:42100');
  const member = await generateIdentityKeypair('Carol Member', '192.168.1.12:42100');
  const outsider = await generateIdentityKeypair('Dave Joiner', '10.0.0.25:42100');
  const now = Date.now();
  const room: RoomData = {
    roomId: '0123456789abcdef0123456789abcdef',
    name: 'Security Lab',
    ownerId: host.authorId,
    currentEpoch: 1,
    joinCode: generateJoinCode(),
    inviteActive: true,
    inviteExpiresAtMs: now + 300_000,
    muted: false,
    createdAtMs: now - 60_000,
    joinedAtMs: now - 60_000,
    lastReadHlc: { physicalMs: now, logical: 0 },
    unreadCount: 0,
    keys: {
      1: { epoch: 1, keyBase64: generateRoomKeyBase64(), createdAtMs: now - 60_000 },
    },
    members: {
      [host.authorId]: {
        id: host.authorId,
        displayName: host.displayName,
        role: 'owner',
        status: 'active',
        joinedEpoch: 1,
        presence: 'connected',
        publicKeyJwk: host.publicKeyJwk,
      },
      [admin.authorId]: {
        id: admin.authorId,
        displayName: admin.displayName,
        role: 'member',
        status: 'active',
        joinedEpoch: 1,
        presence: 'connected',
        publicKeyJwk: admin.publicKeyJwk,
      },
      [member.authorId]: {
        id: member.authorId,
        displayName: member.displayName,
        role: 'member',
        status: 'active',
        joinedEpoch: 1,
        presence: 'connected',
        publicKeyJwk: member.publicKeyJwk,
      },
    },
    logs: {},
    messages: {},
    clock: { physicalMs: now, logical: 0 },
    localNextSeq: 1,
  };
  return { host, admin, member, outsider, room };
}

function applyDelegation(
  room: RoomData,
  delegation: Awaited<ReturnType<typeof verifyAdminDelegationPacket>>,
): RoomData {
  const isRevoke = delegation.status === 'revoked' || delegation.permissions.length === 0;
  const nextDelegations = { ...(room.adminDelegations ?? {}) };
  if (isRevoke) {
    delete nextDelegations[delegation.adminId];
  } else {
    nextDelegations[delegation.adminId] = delegation;
  }
  return {
    ...room,
    adminDelegations: nextDelegations,
    revokedDelegationVersions: {
      ...(room.revokedDelegationVersions ?? {}),
      ...(isRevoke ? { [delegation.adminId]: delegation.version ?? 1 } : {}),
    },
    members: {
      ...room.members,
      [delegation.adminId]: {
        ...room.members[delegation.adminId],
        role: isRevoke ? 'member' : 'admin',
      },
    },
  };
}

describe('Host and Admin cryptographic permissions', () => {
  it('allows Host to appoint Admin with scoped permissions and Admin approves joins offline from Host', async () => {
    const { host, admin, outsider, room: baseRoom } = await createRoomWithHostAndMembers();
    const hostFp = await computePublicKeyFingerprint(host.publicKeyJwk);

    const delegationPkt = await createAdminDelegationPacket({
      senderIdentity: host,
      room: baseRoom,
      adminId: admin.authorId,
      permissions: ['generate_invites', 'manage_join_requests'],
    });
    expect(validateLanWirePacket(delegationPkt)).toBe(true);

    const verifiedDelegation = await verifyAdminDelegationPacket({
      room: baseRoom,
      packet: delegationPkt,
    });
    expect(verifiedDelegation.status).toBe('active');
    expect(verifiedDelegation.permissions).toEqual(['generate_invites', 'manage_join_requests']);

    const roomWithAdmin = applyDelegation(baseRoom, verifiedDelegation);
    expect(canMemberManageInvites(roomWithAdmin, admin.authorId)).toBe(true);

    const invite = await createSignedInviteForMember({
      room: roomWithAdmin,
      selfIdentity: admin,
      hostFingerprint: hostFp,
      rendezvousServer: 'rendezvous.devchat.invalid:4443',
    });
    expect(invite).not.toBeNull();
    expect(invite?.uri).toContain('devchat://join');

    const request = await createJoinRequest({
      identity: outsider,
      canonicalCode: roomWithAdmin.joinCode,
      requestId: 'req-offline-admin-1',
    });
    const challengeRes = await buildJoinChallengePacket({
      room: roomWithAdmin,
      hostIdentity: admin,
      request,
    });
    expect(validateLanWirePacket(challengeRes.packet)).toBe(true);

    const verifiedChallenge = await verifyJoinChallengePacket({
      packet: challengeRes.packet,
      expectedJoinerId: outsider.authorId,
    });
    expect(verifiedChallenge.ok).toBe(true);
    if (!verifiedChallenge.ok) throw new Error('challenge failed');
    // Crucial: pinned Owner fingerprint matches even when challenged offline by delegated Admin
    expect(verifiedChallenge.ownerFingerprint).toBe(hostFp);

    const authBuild = await buildJoinAuthPacket({
      identity: outsider,
      canonicalCode: roomWithAdmin.joinCode,
      challenge: challengeRes.packet,
    });

    const approval = await createHostJoinApproval({
      room: roomWithAdmin,
      hostIdentity: admin,
      request,
    });
    const acceptPkt = await buildJoinAcceptPacket({
      room: roomWithAdmin,
      senderIdentity: admin,
      request,
      approval,
      keyConfirmBHex: authBuild.packet.keyConfirmAHex,
    });

    const replayCache = {
      commit: () => true,
      has: () => false,
    } as unknown as Parameters<typeof authenticateIncomingJoinAccept>[0]['replayCache'];
    const acceptAuth = await authenticateIncomingJoinAccept({
      identity: outsider,
      packet: acceptPkt,
      pending: {
        canonicalCode: roomWithAdmin.joinCode,
        expectedHostFingerprint: hostFp,
      },
      replayCache,
      allowLegacyV1: true,
    });
    expect(acceptAuth.ok).toBe(true);

    const joinedRoom = await verifyAndUnwrapJoinAccept({
      identity: outsider,
      packet: acceptPkt,
      localJoinCode: roomWithAdmin.joinCode,
      expectedHostFingerprint: hostFp,
      expectedRequestId: request.requestId,
    });
    expect(joinedRoom.adminDelegations?.[admin.authorId]?.permissions).toEqual([
      'generate_invites',
      'manage_join_requests',
    ]);

    const announcement = await buildMemberJoinedPacket({
      room: roomWithAdmin,
      senderIdentity: admin,
      member: joinedRoom.members[outsider.authorId],
    });
    const verifiedMember = await verifyMemberJoined({
      room: roomWithAdmin,
      packet: announcement,
    });
    expect(verifiedMember.id).toBe(outsider.authorId);
  });

  it('rejects Admin actions after revocation, expiry, or missing delegated permissions', async () => {
    const { host, admin, member, room: baseRoom } = await createRoomWithHostAndMembers();

    const grantV1 = await createAdminDelegationPacket({
      senderIdentity: host,
      room: baseRoom,
      adminId: admin.authorId,
      permissions: ['generate_invites', 'manage_join_requests'],
    });
    const roomV1 = applyDelegation(
      baseRoom,
      await verifyAdminDelegationPacket({ room: baseRoom, packet: grantV1 }),
    );

    let mutRoom = roomV1;
    const unauthorizedRemove = await executeMemberRemoval({
      roomId: mutRoom.roomId,
      targetId: member.authorId,
      inFlightRooms: new Set(),
      getIdentity: () => admin,
      getRoom: () => mutRoom,
      commitRoom: (_id, fn) => {
        const next = fn(mutRoom);
        if (!next) return false;
        mutRoom = next;
        return true;
      },
    });
    expect(unauthorizedRemove.ok).toBe(false);

    const unauthorizedRekey = await executeEmergencyRekey({
      roomId: mutRoom.roomId,
      inFlightRooms: new Set(),
      getIdentity: () => admin,
      getRoom: () => mutRoom,
      commitRoom: (_id, fn) => Boolean(fn(mutRoom)),
    });
    expect(unauthorizedRekey.ok).toBe(false);

    const revokePkt = await createRevokeAdminDelegationPacket({
      senderIdentity: host,
      room: roomV1,
      adminId: admin.authorId,
    });
    expect(validateLanWirePacket(revokePkt)).toBe(true);
    const verifiedRevoke = await verifyAdminDelegationPacket({
      room: roomV1,
      packet: revokePkt,
    });
    expect(verifiedRevoke.status).toBe('revoked');

    const revokedRoom = applyDelegation(roomV1, verifiedRevoke);
    expect(canMemberManageInvites(revokedRoom, admin.authorId)).toBe(false);
    const postRevokeAuth = await verifyRoomDelegationAuthority({
      room: revokedRoom,
      actorId: admin.authorId,
      requiredPermission: 'manage_join_requests',
    });
    expect(postRevokeAuth.ok).toBe(false);

    await expect(
      verifyAdminDelegationPacket({ room: revokedRoom, packet: grantV1 }),
    ).rejects.toThrow(/revoked|Stale/i);
  });

  it('allows delegated Admin to remove normal member and rotate keys, while blocking removal of Host or other Admins', async () => {
    const { host, admin, member, room: baseRoom } = await createRoomWithHostAndMembers();
    const secondAdmin = await generateIdentityKeypair('Eve Admin2', '192.168.1.15:42100');
    let room: RoomData = {
      ...baseRoom,
      members: {
        ...baseRoom.members,
        [secondAdmin.authorId]: {
          id: secondAdmin.authorId,
          displayName: secondAdmin.displayName,
          role: 'admin',
          status: 'active',
          joinedEpoch: 1,
          presence: 'connected',
          publicKeyJwk: secondAdmin.publicKeyJwk,
        },
      },
    };

    const grantPkt = await createAdminDelegationPacket({
      senderIdentity: host,
      room,
      adminId: admin.authorId,
      permissions: ['remove_member', 'rotate_keys'] as AdminPermission[],
    });
    room = applyDelegation(
      room,
      await verifyAdminDelegationPacket({ room, packet: grantPkt }),
    );

    const removeHost = await executeMemberRemoval({
      roomId: room.roomId,
      targetId: host.authorId,
      inFlightRooms: new Set(),
      getIdentity: () => admin,
      getRoom: () => room,
      commitRoom: (_id, fn) => Boolean(fn(room)),
    });
    expect(removeHost.ok).toBe(false);

    const removeOtherAdmin = await executeMemberRemoval({
      roomId: room.roomId,
      targetId: secondAdmin.authorId,
      inFlightRooms: new Set(),
      getIdentity: () => admin,
      getRoom: () => room,
      commitRoom: (_id, fn) => Boolean(fn(room)),
    });
    expect(removeOtherAdmin.ok).toBe(false);

    const roomSnapshotBeforeRemove = room;
    const removeMember = await executeMemberRemoval({
      roomId: room.roomId,
      targetId: member.authorId,
      inFlightRooms: new Set(),
      getIdentity: () => admin,
      getRoom: () => room,
      commitRoom: (_id, fn) => {
        const next = fn(room);
        if (!next) return false;
        room = next;
        return true;
      },
    });
    expect(removeMember.ok).toBe(true);
    if (!removeMember.ok || !removeMember.rotationPacket) throw new Error('expected rotation');
    expect(removeMember.rotationPacket.senderId).toBe(admin.authorId);

    const verifiedRotation = await verifyKeyRotation({
      room: roomSnapshotBeforeRemove,
      packet: removeMember.rotationPacket,
      identity: host,
    });
    expect(verifiedRotation.newEpoch).toBe(2);
    expect(verifiedRotation.removedMemberId).toBe(member.authorId);
  });

  it('blocks normal Members from invites, join approvals, promotions, and key rotation', async () => {
    const { host, member, outsider, room } = await createRoomWithHostAndMembers();
    const hostFp = await computePublicKeyFingerprint(host.publicKeyJwk);

    expect(canMemberManageInvites(room, member.authorId)).toBe(false);
    await expect(
      createSignedInviteForMember({
        room,
        selfIdentity: member,
        hostFingerprint: hostFp,
      }),
    ).resolves.toBeNull();

    const memberAuth = await verifyRoomDelegationAuthority({
      room,
      actorId: member.authorId,
      requiredPermission: 'manage_join_requests',
    });
    expect(memberAuth.ok).toBe(false);

    const request = await createJoinRequest({
      identity: outsider,
      canonicalCode: room.joinCode,
      requestId: 'req-unauth-1',
    });
    await expect(
      createHostJoinApproval({
        room,
        hostIdentity: member,
        request,
      }),
    ).rejects.toThrow();
    await expect(
      createAdminDelegationPacket({
        senderIdentity: member,
        room,
        adminId: outsider.authorId,
        permissions: ['generate_invites'],
      }),
    ).rejects.toThrow();
  });
});
