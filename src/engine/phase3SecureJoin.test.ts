import { describe, expect, it } from 'vitest';
import {
  generateIdentityKeypair,
  generateRoomKeyBase64,
} from './crypto';
import {
  deriveDailyCodesForAuthorizedViewer,
  getUtcDateBucket,
} from './dailyCodes';
import {
  createHistorySharePacket,
  verifyAndDecryptHistorySharePacket,
} from './historyShare';
import { generateJoinCode } from './joinCode';
import {
  buildJoinAcceptPacket,
  createAdminDelegationPacket,
  createHostJoinApproval,
  createJoinRequest,
  unwrapDelegatedAdminSecret,
  verifyAdminDelegationPacket,
  verifyAndUnwrapJoinAccept,
} from './keyExchangePackets';
import { signMessage } from './messageAuth';
import {
  PENDING_JOIN_TTL_MS,
  computeNextJoinBackoffMs,
  getDuePendingJoins,
  loadPendingJoins,
  markPendingJoinOutcome,
  recordPendingJoinRetryAttempt,
  upsertPendingJoin,
  type KeyValueLike,
} from './pendingJoin';
import { createRosterSyncPacket, verifyRosterSyncPacket } from './syncHandler';
import type { LocalIdentity, Message, RoomData } from './types';

function makeMemoryStorage(): KeyValueLike {
  const map = new Map<string, string>();
  return {
    getItem: (k) => map.get(k) ?? null,
    setItem: (k, v) => {
      map.set(k, v);
    },
  };
}

function makeHostRoom(host: LocalIdentity, allowHistoryOnJoin = true): RoomData {
  const now = Date.now();
  return {
    roomId: '0123456789abcdef0123456789abcdef',
    name: 'Phase 3 Room',
    ownerId: host.authorId,
    currentEpoch: 1,
    nextMemberSlot: 1,
    joinCode: generateJoinCode(),
    adminSecretBase64: generateRoomKeyBase64(),
    allowHistoryOnJoin,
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
    logs: {},
    messages: {},
    clock: { physicalMs: now, logical: 0 },
    localNextSeq: 1,
  };
}

describe('Phase 3 — Daily codes, pending join retries, and host-controlled history sharing', () => {
  it('rotates daily join/security codes at UTC midnight and hides them from ordinary members', async () => {
    const host = await generateIdentityKeypair('Host');
    const admin = await generateIdentityKeypair('Admin');
    const member = await generateIdentityKeypair('Member');
    const hostRoom = makeHostRoom(host);

    // Admit Admin & ordinary Member via real join flow.
    const admit = async (peer: LocalIdentity) => {
      const req = await createJoinRequest({
        identity: peer,
        canonicalCode: hostRoom.joinCode.replace(/-/g, ''),
        requestId: `req-${peer.authorId.slice(0, 6)}`,
      });
      const approval = await createHostJoinApproval({ room: hostRoom, hostIdentity: host, request: req });
      const accept = await buildJoinAcceptPacket({
        room: hostRoom,
        senderIdentity: host,
        request: req,
        approval,
      });
      const joined = await verifyAndUnwrapJoinAccept({
        identity: peer,
        packet: accept,
        localJoinCode: hostRoom.joinCode,
        expectedHostFingerprint: await (await import('./crypto')).computePublicKeyFingerprint(
          host.publicKeyJwk,
        ),
        expectedRequestId: req.requestId,
      });
      hostRoom.members[peer.authorId] = joined.members[peer.authorId];
      return joined;
    };

    const adminRoom = await admit(admin);
    const memberRoom = await admit(member);

    // Ordinary members cannot compute or view daily codes, nor retrieve adminSecretBase64 via join/roster sync.
    expect(memberRoom.adminSecretBase64).toBeUndefined();
    expect(deriveDailyCodesForAuthorizedViewer({ room: memberRoom, selfId: member.authorId })).toBeNull();

    const rosterPkt = await createRosterSyncPacket({ senderIdentity: host, room: hostRoom });
    expect(JSON.stringify(rosterPkt)).not.toContain(hostRoom.adminSecretBase64!);
    await expect(verifyRosterSyncPacket({ room: memberRoom, packet: rosterPkt })).resolves.toBeTruthy();

    // Host appoints Admin and encloses wrappedAdminSecret for Admin only.
    const delPkt = await createAdminDelegationPacket({
      senderIdentity: host,
      room: hostRoom,
      adminId: admin.authorId,
      permissions: ['generate_invites', 'manage_join_requests'],
    });
    const verifiedDel = await verifyAdminDelegationPacket({ room: hostRoom, packet: delPkt });
    const unwrappedAdminSecret = await unwrapDelegatedAdminSecret({ identity: admin, packet: delPkt });
    expect(unwrappedAdminSecret).toBe(hostRoom.adminSecretBase64);

    adminRoom.members[admin.authorId] = { ...adminRoom.members[admin.authorId], role: 'admin' };
    adminRoom.adminDelegations = { [admin.authorId]: verifiedDel };
    adminRoom.adminSecretBase64 = unwrappedAdminSecret ?? undefined;

    const day1 = Date.UTC(2026, 5, 10, 23, 59, 0);
    const day2 = Date.UTC(2026, 5, 11, 0, 1, 0);
    expect(getUtcDateBucket(day1).utcDate).toBe('2026-06-10');
    expect(getUtcDateBucket(day2).utcDate).toBe('2026-06-11');

    const hostCodesDay1 = deriveDailyCodesForAuthorizedViewer({
      room: hostRoom,
      selfId: host.authorId,
      nowMs: day1,
    });
    const adminCodesDay1 = deriveDailyCodesForAuthorizedViewer({
      room: adminRoom,
      selfId: admin.authorId,
      nowMs: day1,
    });
    const hostCodesDay2 = deriveDailyCodesForAuthorizedViewer({
      room: hostRoom,
      selfId: host.authorId,
      nowMs: day2,
    });

    expect(hostCodesDay1).not.toBeNull();
    expect(adminCodesDay1?.dailyJoinCode).toBe(hostCodesDay1?.dailyJoinCode);
    expect(adminCodesDay1?.dailySecurityCode).toBe(hostCodesDay1?.dailySecurityCode);
    expect(hostCodesDay2?.dailyJoinCode).not.toBe(hostCodesDay1?.dailyJoinCode);
  });

  it('persists pending join requests across restarts with bounded backoff and prevents duplicate acceptance', () => {
    const storage = makeMemoryStorage();
    const t0 = 1_700_000_000_000;
    upsertPendingJoin(
      'author-b',
      {
        requestId: 'req-1',
        roomIdHint: 'room-1',
        canonicalCode: 'ABCDEFGHJKLM',
        expectedHostFingerprint: 'f'.repeat(64),
        manualAddr: null,
        p2pHint: { roomId: 'room-1', endpointId: 'eid-host' },
        createdAtMs: t0,
        expiresAtMs: t0 + PENDING_JOIN_TTL_MS,
        attemptCount: 0,
        nextRetryAtMs: t0,
        status: 'pending',
      },
      t0,
      storage,
    );

    expect(getDuePendingJoins({ authorId: 'author-b', joinedRoomIds: new Set(), nowMs: t0, storage })).toHaveLength(1);
    recordPendingJoinRetryAttempt('author-b', 'req-1', t0, storage);
    const afterAttempt = loadPendingJoins('author-b', t0 + 1000, storage);
    expect(afterAttempt[0].attemptCount).toBe(1);
    expect(computeNextJoinBackoffMs(1)).toBe(6_000);

    // Once room is joined locally, duplicate retries stop even before outcome marker arrives.
    expect(
      getDuePendingJoins({
        authorId: 'author-b',
        joinedRoomIds: new Set(['room-1']),
        nowMs: t0 + 20_000,
        storage,
      }),
    ).toHaveLength(0);

    markPendingJoinOutcome('author-b', 'req-1', 'accepted', { roomId: 'room-1', nowMs: t0, storage });
    expect(loadPendingJoins('author-b', t0, storage)[0].status).toBe('accepted');
  });

  it('shares existing signed history encrypted strictly to joiner without exposing old room keys', async () => {
    const host = await generateIdentityKeypair('Host');
    const joiner = await generateIdentityKeypair('Joiner');
    const room = makeHostRoom(host, true);

    const oldEpoch1Key = room.keys[1].keyBase64;
    const msg: Message = {
      id: `${host.authorId}:1`,
      roomId: room.roomId,
      epoch: 1,
      authorId: host.authorId,
      authorName: host.displayName,
      sequence: 1,
      hlc: { physicalMs: Date.now() - 10_000, logical: 0 },
      kind: { type: 'text' },
      body: 'Welcome to historical notes',
      ciphertextHex: 'deadbeef',
      signatureHex: '',
      verified: true,
      deliveredTo: 1,
    };
    msg.signatureHex = await signMessage(host.privateKeyJwk, msg);
    room.messages[msg.id] = msg;

    const req = await createJoinRequest({
      identity: joiner,
      canonicalCode: room.joinCode.replace(/-/g, ''),
      requestId: 'req-hist',
    });
    const approval = await createHostJoinApproval({ room, hostIdentity: host, request: req });
    const accept = await buildJoinAcceptPacket({
      room,
      senderIdentity: host,
      request: req,
      approval,
    });
    const joinerRoom = await verifyAndUnwrapJoinAccept({
      identity: joiner,
      packet: accept,
      localJoinCode: room.joinCode,
      expectedHostFingerprint: await (await import('./crypto')).computePublicKeyFingerprint(
        host.publicKeyJwk,
      ),
      expectedRequestId: req.requestId,
    });
    room.members[joiner.authorId] = joinerRoom.members[joiner.authorId];

    const historyPkt = await createHistorySharePacket({
      room,
      senderIdentity: host,
      targetId: joiner.authorId,
    });
    expect(historyPkt).not.toBeNull();
    // Ensure old epoch key is NEVER exposed in wire payload.
    expect(JSON.stringify(historyPkt)).not.toContain(oldEpoch1Key);

    const decrypted = await verifyAndDecryptHistorySharePacket({
      room: joinerRoom,
      packet: historyPkt!,
      recipientIdentity: joiner,
    });
    expect(decrypted.rejectedCount).toBe(0);
    expect(decrypted.verifiedMessages).toHaveLength(1);
    expect(decrypted.verifiedMessages[0].id).toBe(msg.id);
    expect(decrypted.verifiedMessages[0].authorId).toBe(host.authorId);
    expect(decrypted.verifiedMessages[0].signatureHex).toBe(msg.signatureHex);
    expect(decrypted.verifiedMessages[0].body).toBe('Welcome to historical notes');
  });
});
