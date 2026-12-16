import { describe, expect, it } from 'vitest';
import { generateIdentityKeypair, generateRoomKeyBase64 } from './crypto';
import { generateJoinCode } from './joinCode';
import {
  GENESIS_MEMBER_LOG_HASH,
  computeMemberLogEntryHash,
  createSignedMemberLogEntry,
  mergeAndApplyMemberLog,
} from './memberLog';
import type { LocalIdentity, MemberLogEntry, RoomData } from './types';

function makeBaseRoom(host: LocalIdentity): RoomData {
  const now = Date.now();
  return {
    roomId: 'abcdef0123456789abcdef0123456789',
    name: 'Member Log Room',
    ownerId: host.authorId,
    currentEpoch: 1,
    nextMemberSlot: 1,
    joinCode: generateJoinCode(),
    inviteActive: true,
    inviteExpiresAtMs: now + 300_000,
    muted: false,
    createdAtMs: now,
    joinedAtMs: now,
    lastReadHlc: { physicalMs: now, logical: 0 },
    unreadCount: 0,
    keys: {
      1: { epoch: 1, keyBase64: generateRoomKeyBase64(), createdAtMs: now },
    },
    members: {
      [host.authorId]: {
        id: host.authorId,
        displayName: host.displayName,
        role: 'owner',
        slot: 'host',
        status: 'active',
        joinedEpoch: 1,
        presence: 'connected',
        publicKeyJwk: host.publicKeyJwk,
      },
    },
    memberLog: [],
    memberLogHeadHash: GENESIS_MEMBER_LOG_HASH,
    logs: {},
    messages: {},
    clock: { physicalMs: now, logical: 0 },
    localNextSeq: 1,
  };
}

describe('Phase 2 — Signed hash-linked member log & conflict resolution', () => {
  it('chains signed add_member / add_admin / remove_admin / remove_member entries and syncs offline peers', async () => {
    const host = await generateIdentityKeypair('Host');
    const alice = await generateIdentityKeypair('Alice');
    const bob = await generateIdentityKeypair('Bob');

    let hostRoom = makeBaseRoom(host);

    // 1. Add Alice (#1)
    const e1 = await createSignedMemberLogEntry({
      room: hostRoom,
      actorIdentity: host,
      operation: 'add_member',
      targetMemberId: alice.authorId,
      targetDisplayName: alice.displayName,
      targetSlot: '1',
      targetPublicKeyJwk: alice.publicKeyJwk,
    });
    hostRoom = (await mergeAndApplyMemberLog({ room: hostRoom, incomingEntries: [e1] })).room;
    expect(hostRoom.members[alice.authorId]?.status).toBe('active');
    expect(hostRoom.members[alice.authorId]?.slot).toBe('1');

    // Alice clones room state before going offline.
    const aliceOfflineRoom: RoomData = structuredClone(hostRoom);

    // 2. Host adds Bob (#2), appoints Bob as Admin, then removes Bob.
    const e2 = await createSignedMemberLogEntry({
      room: hostRoom,
      actorIdentity: host,
      operation: 'add_member',
      targetMemberId: bob.authorId,
      targetDisplayName: bob.displayName,
      targetSlot: '2',
      targetPublicKeyJwk: bob.publicKeyJwk,
    });
    hostRoom = (await mergeAndApplyMemberLog({ room: hostRoom, incomingEntries: [e2] })).room;

    const e3 = await createSignedMemberLogEntry({
      room: hostRoom,
      actorIdentity: host,
      operation: 'add_admin',
      targetMemberId: bob.authorId,
      permissions: ['generate_invites', 'manage_join_requests'],
      delegationVersion: 1,
    });
    hostRoom = (await mergeAndApplyMemberLog({ room: hostRoom, incomingEntries: [e3] })).room;
    expect(hostRoom.members[bob.authorId]?.role).toBe('admin');

    const e4 = await createSignedMemberLogEntry({
      room: hostRoom,
      actorIdentity: host,
      operation: 'remove_member',
      targetMemberId: bob.authorId,
      epoch: 2,
    });
    hostRoom = (await mergeAndApplyMemberLog({ room: hostRoom, incomingEntries: [e4] })).room;
    expect(hostRoom.members[bob.authorId]?.status).toBe('removed');
    expect(hostRoom.memberLog).toHaveLength(4);
    expect(hostRoom.memberLogHeadHash).toBe(computeMemberLogEntryHash(e4));

    // Offline Alice recovers missing log entries (even if relayed by a third party) and rejects tampering.
    const tampered: MemberLogEntry = { ...e2, targetDisplayName: 'Mallory' };
    const tamperRes = await mergeAndApplyMemberLog({
      room: aliceOfflineRoom,
      incomingEntries: [tampered],
    });
    expect(tamperRes.appliedCount).toBe(0);
    expect(tamperRes.rejectedCount).toBeGreaterThan(0);

    const catchUp = await mergeAndApplyMemberLog({
      room: aliceOfflineRoom,
      incomingEntries: [e2, e3, e4],
    });
    expect(catchUp.appliedCount).toBe(3);
    expect(catchUp.room.members[bob.authorId]?.status).toBe('removed');
    expect(catchUp.room.memberLogHeadHash).toBe(hostRoom.memberLogHeadHash);
  });

  it('rejects broken prevHash links, unauthorized actors, and resolves concurrent conflicts in favor of Host', async () => {
    const host = await generateIdentityKeypair('Host');
    const admin = await generateIdentityKeypair('Admin');
    const outsider = await generateIdentityKeypair('Outsider');
    const joinerA = await generateIdentityKeypair('JoinerA');
    const joinerB = await generateIdentityKeypair('JoinerB');

    let room = makeBaseRoom(host);

    const e1 = await createSignedMemberLogEntry({
      room,
      actorIdentity: host,
      operation: 'add_member',
      targetMemberId: admin.authorId,
      targetDisplayName: admin.displayName,
      targetSlot: '1',
      targetPublicKeyJwk: admin.publicKeyJwk,
    });
    room = (await mergeAndApplyMemberLog({ room, incomingEntries: [e1] })).room;

    const e2 = await createSignedMemberLogEntry({
      room,
      actorIdentity: host,
      operation: 'add_admin',
      targetMemberId: admin.authorId,
      permissions: ['manage_join_requests'],
      delegationVersion: 1,
    });
    room = (await mergeAndApplyMemberLog({ room, incomingEntries: [e2] })).room;

    // Broken prevHash is rejected.
    const brokenHash = await createSignedMemberLogEntry({
      room,
      actorIdentity: host,
      operation: 'add_member',
      targetMemberId: joinerA.authorId,
      targetDisplayName: joinerA.displayName,
      targetSlot: '2',
      targetPublicKeyJwk: joinerA.publicKeyJwk,
    });
    const forgedLink: MemberLogEntry = { ...brokenHash, prevHash: 'f'.repeat(64) };
    const linkRes = await mergeAndApplyMemberLog({ room, incomingEntries: [forgedLink] });
    expect(linkRes.appliedCount).toBe(0);

    // Unauthorized ordinary/outsider signature is rejected.
    const badActor = await createSignedMemberLogEntry({
      room,
      actorIdentity: outsider,
      operation: 'add_member',
      targetMemberId: joinerA.authorId,
      targetDisplayName: joinerA.displayName,
      targetSlot: '2',
      targetPublicKeyJwk: joinerA.publicKeyJwk,
    });
    const unauthRes = await mergeAndApplyMemberLog({ room, incomingEntries: [badActor] });
    expect(unauthRes.appliedCount).toBe(0);

    // Conflicting version 3: delegated Admin proposes JoinerB, Host proposes JoinerA -> Host decision wins identically on all peers.
    const adminEntry = await createSignedMemberLogEntry({
      room,
      actorIdentity: admin,
      operation: 'add_member',
      targetMemberId: joinerB.authorId,
      targetDisplayName: joinerB.displayName,
      targetSlot: '2',
      targetPublicKeyJwk: joinerB.publicKeyJwk,
    });
    const hostEntry = await createSignedMemberLogEntry({
      room,
      actorIdentity: host,
      operation: 'add_member',
      targetMemberId: joinerA.authorId,
      targetDisplayName: joinerA.displayName,
      targetSlot: '2',
      targetPublicKeyJwk: joinerA.publicKeyJwk,
    });

    const mergedOrder1 = await mergeAndApplyMemberLog({
      room,
      incomingEntries: [adminEntry, hostEntry],
    });
    const mergedOrder2 = await mergeAndApplyMemberLog({
      room,
      incomingEntries: [hostEntry, adminEntry],
    });
    expect(mergedOrder1.room.members[joinerA.authorId]?.status).toBe('active');
    expect(mergedOrder1.room.members[joinerB.authorId]).toBeUndefined();
    expect(mergedOrder2.room.memberLogHeadHash).toBe(mergedOrder1.room.memberLogHeadHash);
  });
});
