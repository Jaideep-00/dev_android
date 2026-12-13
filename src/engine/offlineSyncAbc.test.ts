import { describe, expect, it } from 'vitest';
import {
  decryptRoomPayload,
  encryptRoomPayload,
  generateIdentityKeypair,
  generateRoomKeyBase64,
} from './crypto';
import {
  MAX_AUTO_RETRY_ATTEMPTS,
  applyMessageAckToRoom,
  applySendOutcomeToRoom,
  buildMessageAckPacket,
  getMessagesDueForRetry,
  requeueUnackedMessagesOnReconnect,
  verifyMessageAckPacket,
} from './delivery';
import { generateJoinCode } from './joinCode';
import {
  buildMemberJoinedPacket,
  getCatchUpPacketsForPeer,
  verifyMemberJoined,
} from './keyExchangePackets';
import { validateLanWirePacket, wireMessageToMessage, type LanWirePacket } from './lanChannel';
import { signMessage, verifyMessage } from './messageAuth';
import { INITIAL_DIAGNOSTICS } from './seed';
import {
  buildHaveSummary,
  computeWants,
  createEmptyLogState,
  filterMessagesForSync,
  getOrderedMessages,
  ingestMessage,
  reconcileWorkspaceOnRestart,
  recordSequence,
} from './sync';
import {
  applyVerifiedRosterSyncToRoom,
  createRosterSyncPacket,
  forwardMessages,
  verifyRosterSyncPacket,
} from './syncHandler';
import type { LocalIdentity, Member, Message, RoomData } from './types';

const NOW = 1_700_100_000_000;

function makeMember(identity: LocalIdentity, role: 'owner' | 'member', epoch = 1): Member {
  return {
    id: identity.authorId,
    displayName: identity.displayName,
    role,
    status: 'active',
    joinedEpoch: epoch,
    presence: 'connected',
    publicKeyJwk: identity.publicKeyJwk,
  };
}

async function createSignedTextMsg(
  room: RoomData,
  author: LocalIdentity,
  sequence: number,
  body: string,
  physicalMs: number,
  deliveryStatus: Message['deliveryStatus'] = 'sending',
): Promise<Message> {
  const key = room.keys[room.currentEpoch].keyBase64;
  const aad = `${room.roomId}:${room.currentEpoch}:${author.authorId}:${sequence}`;
  const ciphertextHex = await encryptRoomPayload(key, aad, body);
  const msg: Message = {
    id: `${author.authorId}:${sequence}`,
    roomId: room.roomId,
    epoch: room.currentEpoch,
    authorId: author.authorId,
    authorName: author.displayName,
    sequence,
    hlc: { physicalMs, logical: 0 },
    kind: { type: 'text' },
    body,
    ciphertextHex,
    signatureHex: '',
    verified: true,
    deliveredTo: 0,
    deliveryStatus,
  };
  msg.signatureHex = await signMessage(author.privateKeyJwk, msg);
  return msg;
}

function storeLocalMessage(room: RoomData, msg: Message): RoomData {
  const rec = recordSequence(room.logs[msg.authorId] ?? createEmptyLogState(), msg.sequence);
  return {
    ...room,
    logs: { ...room.logs, [msg.authorId]: rec.next },
    messages: { ...room.messages, [msg.id]: msg },
    localNextSeq:
      msg.authorId === room.ownerId ? Math.max(room.localNextSeq, msg.sequence + 1) : room.localNextSeq,
  };
}

describe('Offline synchronization (A/B/C scenario & durable outbox)', () => {
  it('delivers missed messages authored by C to B when B reconnects at the same epoch without duplicates', async () => {
    const a = await generateIdentityKeypair('Alice A');
    const b = await generateIdentityKeypair('Bob B');
    const c = await generateIdentityKeypair('Carol C');
    const roomKey = generateRoomKeyBase64();
    const joinCode = generateJoinCode();

    let roomA: RoomData = {
      roomId: 'room-abc-sync',
      name: 'ABC Sync',
      ownerId: a.authorId,
      currentEpoch: 1,
      joinCode,
      inviteActive: true,
      inviteExpiresAtMs: NOW + 300_000,
      muted: false,
      createdAtMs: NOW - 60_000,
      joinedAtMs: NOW - 60_000,
      lastReadHlc: { physicalMs: NOW, logical: 0 },
      unreadCount: 0,
      keys: { 1: { epoch: 1, keyBase64: roomKey, createdAtMs: NOW - 60_000 } },
      members: {
        [a.authorId]: makeMember(a, 'owner'),
        [b.authorId]: makeMember(b, 'member'),
      },
      logs: {},
      messages: {},
      clock: { physicalMs: NOW, logical: 0 },
      localNextSeq: 1,
    };

    // Clone initial A+B state for B (same Epoch 1)
    let roomB: RoomData = {
      ...roomA,
      members: {
        [a.authorId]: makeMember(a, 'owner'),
        [b.authorId]: makeMember(b, 'member'),
      },
      logs: {},
      messages: {},
      localNextSeq: 1,
    };

    // Step 3: A and B exchange messages before B disconnects
    const msgA1 = await createSignedTextMsg(roomA, a, 1, 'Hello B from A', NOW + 1000, 'sent');
    roomA = storeLocalMessage(roomA, msgA1);
    const msgB1 = await createSignedTextMsg(roomB, b, 1, 'Hi A from B', NOW + 2000, 'sent');
    roomB = storeLocalMessage(roomB, msgB1);

    roomB = ingestMessage(roomB, INITIAL_DIAGNOSTICS, msgA1, await verifyMessage(a.publicKeyJwk, msgA1, msgA1.signatureHex), true).room;
    roomA = ingestMessage(roomA, INITIAL_DIAGNOSTICS, msgB1, await verifyMessage(b.publicKeyJwk, msgB1, msgB1.signatureHex), true).room;

    // Step 4-5: B disconnects; A accepts C while B is offline (room remains Epoch 1!)
    const memberC = makeMember(c, 'member');
    const joinNoticeC = await buildMemberJoinedPacket({
      room: roomA,
      senderIdentity: a,
      member: memberC,
    });
    roomA = {
      ...roomA,
      members: { ...roomA.members, [c.authorId]: memberC },
      logs: { ...roomA.logs, [c.authorId]: createEmptyLogState() },
      memberAnnouncements: { ...(roomA.memberAnnouncements ?? {}), [c.authorId]: joinNoticeC },
    };

    // Step 6: A and C exchange messages while B is offline
    const msgC1 = await createSignedTextMsg(roomA, c, 1, 'Hey A, first message from C', NOW + 3000, 'sent');
    const msgA2 = await createSignedTextMsg(roomA, a, 2, 'Welcome C!', NOW + 4000, 'sent');
    const msgC2 = await createSignedTextMsg(roomA, c, 2, 'Thanks A, hope B sees this later', NOW + 5000, 'sent');
    roomA = storeLocalMessage(roomA, msgC1);
    roomA = storeLocalMessage(roomA, msgA2);
    roomA = storeLocalMessage(roomA, msgC2);

    // Confirm B does not know C yet
    expect(roomB.members[c.authorId]).toBeUndefined();

    // Step 7: B reconnects at Epoch 1. Even with peerEpoch === 1 === roomA.currentEpoch,
    // A's catch-up & roster_sync MUST advertise C to B!
    const catchUp = getCatchUpPacketsForPeer(roomA, b.authorId, roomB.currentEpoch);
    expect(catchUp).toHaveLength(1);
    expect(catchUp[0].type).toBe('member_joined');
    if (catchUp[0].type !== 'member_joined') throw new Error('expected member_joined');
    const verifiedMemberC = await verifyMemberJoined({ room: roomB, packet: catchUp[0] });
    expect(verifiedMemberC.id).toBe(c.authorId);

    // Also verify signed roster_sync
    const rosterPkt = await createRosterSyncPacket({ senderIdentity: a, room: roomA });
    expect(validateLanWirePacket(rosterPkt)).toBe(true);
    const verifiedRoster = await verifyRosterSyncPacket({ room: roomB, packet: rosterPkt });
    const appliedRoster = applyVerifiedRosterSyncToRoom(roomB, verifiedRoster);
    expect(appliedRoster.addedMemberIds).toEqual([c.authorId]);
    roomB = appliedRoster.room;
    expect(roomB.members[c.authorId]?.status).toBe('active');

    // Step 8: B exchanges have/want with A and pulls ONLY missing messages (A:2, C:1, C:2)
    const haveFromA = buildHaveSummary(roomA);
    const wantsB = computeWants(roomB.logs, haveFromA, 32);
    expect(wantsB).toEqual([
      { authorId: a.authorId, start: 2, end: 2 },
      { authorId: c.authorId, start: 1, end: 2 },
    ]);

    const toForward = filterMessagesForSync(roomA, b.authorId, wantsB, 64);
    expect(toForward.map((m) => m.id)).toEqual([msgA2.id, msgC1.id, msgC2.id]);

    // A forwards C's (and A's) messages via forwardMessages() preserving original authorId + signature
    const sentPackets: LanWirePacket[] = [];
    const fwdResult = await forwardMessages(
      roomA,
      {
        sourcePeerId: a.authorId,
        targetPeerId: b.authorId,
        roomId: roomA.roomId,
        messageIds: toForward.map((m) => m.id),
      },
      async (_target, pkt) => {
        sentPackets.push(pkt);
        return { ok: true, serializedBytes: 256, transports: { broadcastChannel: true, nativeUdp: false } };
      },
    );
    expect(fwdResult).toEqual({ forwarded: 3, failed: 0 });

    // B ingests all forwarded packets cleanly
    for (const pkt of sentPackets) {
      expect(pkt.type).toBe('data');
      if (pkt.type !== 'data') continue;
      // Forwarder is A, original author for C:1 & C:2 is C!
      expect(pkt.senderId).toBe(a.authorId);
      const authorMember = roomB.members[pkt.message.authorId];
      expect(authorMember?.publicKeyJwk).toBeDefined();
      const plain = await decryptRoomPayload(
        roomB.keys[pkt.message.epoch].keyBase64,
        `${pkt.roomId}:${pkt.message.epoch}:${pkt.message.authorId}:${pkt.message.sequence}`,
        pkt.message.ciphertextHex,
      );
      const localMsg = wireMessageToMessage(pkt.message, plain);
      const sigOk = await verifyMessage(authorMember!.publicKeyJwk!, localMsg, localMsg.signatureHex);
      const ingest = ingestMessage(roomB, INITIAL_DIAGNOSTICS, localMsg, sigOk, true);
      expect(ingest.accepted).toBe(true);
      roomB = ingest.room;

      // Signed ACK back to original author
      const ack = await buildMessageAckPacket({
        roomId: roomB.roomId,
        targetId: localMsg.authorId,
        messageId: localMsg.id,
        epoch: localMsg.epoch,
        sequence: localMsg.sequence,
        senderIdentity: b,
      });
      if (localMsg.authorId === a.authorId) {
        expect(await verifyMessageAckPacket({ room: roomA, packet: ack })).toBe(true);
        roomA = applyMessageAckToRoom(roomA, b.authorId, localMsg.id);
      }
    }

    // Verify B has all 5 messages in exact order, without duplicates
    const orderedBodies = getOrderedMessages(roomB).map((m) => `${m.authorName}:${m.sequence}:${m.body}`);
    expect(orderedBodies).toEqual([
      'Alice A:1:Hello B from A',
      'Bob B:1:Hi A from B',
      'Carol C:1:Hey A, first message from C',
      'Alice A:2:Welcome C!',
      'Carol C:2:Thanks A, hope B sees this later',
    ]);

    // Re-ingesting a duplicate C:1 must be rejected as duplicate without changing state
    const dupRes = ingestMessage(roomB, INITIAL_DIAGNOSTICS, roomB.messages[msgC1.id], true, true);
    expect(dupRes.accepted).toBe(false);
    expect(dupRes.dropReason).toBe('duplicate');
  });

  it('recovers unacknowledged outbox messages across restart and peer reconnect, and rejects forged/removed roster updates', async () => {
    const a = await generateIdentityKeypair('Alice');
    const b = await generateIdentityKeypair('Bob');
    const c = await generateIdentityKeypair('Carol');
    const roomKey = generateRoomKeyBase64();

    let room: RoomData = {
      roomId: 'room-outbox-test',
      name: 'Outbox Test',
      ownerId: a.authorId,
      currentEpoch: 1,
      joinCode: generateJoinCode(),
      inviteActive: false,
      inviteExpiresAtMs: null,
      muted: false,
      createdAtMs: NOW - 60_000,
      joinedAtMs: NOW - 60_000,
      lastReadHlc: { physicalMs: NOW, logical: 0 },
      unreadCount: 0,
      keys: { 1: { epoch: 1, keyBase64: roomKey, createdAtMs: NOW - 60_000 } },
      members: {
        [a.authorId]: makeMember(a, 'owner'),
        [b.authorId]: makeMember(b, 'member'),
        [c.authorId]: { ...makeMember(c, 'member'), status: 'removed', removedEpoch: 1 },
      },
      logs: {},
      messages: {},
      clock: { physicalMs: NOW, logical: 0 },
      localNextSeq: 1,
    };

    const m1 = await createSignedTextMsg(room, a, 1, 'Offline outbox message', NOW, 'sending');
    room = storeLocalMessage(room, m1);
    for (let i = 0; i <= MAX_AUTO_RETRY_ATTEMPTS; i++) {
      room = applySendOutcomeToRoom(
        room,
        m1.id,
        { ok: false, reason: 'transport_error', error: 'peer offline' },
        a.authorId,
        false,
        { nowMs: NOW + i * 1000, allowAutoRetry: true },
      );
    }
    expect(room.messages[m1.id].deliveryStatus).toBe('failed');

    // Simulate restart + reconnect recovery
    const restarted = reconcileWorkspaceOnRestart({ rooms: { [room.roomId]: room } }, a.authorId, NOW + 90_000);
    expect(restarted.preservedFailedCount).toBe(1);
    const requeued = requeueUnackedMessagesOnReconnect(
      restarted.workspace.rooms[room.roomId],
      a.authorId,
      NOW + 91_000,
    );
    expect(requeued.requeuedIds).toEqual([m1.id]);
    expect(requeued.room.messages[m1.id].deliveryStatus).toBe('pending');
    expect(requeued.room.messages[m1.id].retryCount).toBe(0);
    expect(getMessagesDueForRetry(requeued.room, a.authorId, NOW + 91_000).map((m) => m.id)).toEqual([m1.id]);

    // Forged roster_sync from B trying to inject/tamper fails signature verification,
    // and valid roster_sync from A never resurrects removed member C
    const validRoster = await createRosterSyncPacket({ senderIdentity: a, room });
    const tamperedRoster = { ...validRoster, epoch: 2 };
    await expect(verifyRosterSyncPacket({ room, packet: tamperedRoster })).rejects.toThrow();

    const verifiedValid = await verifyRosterSyncPacket({ room, packet: validRoster });
    const applied = applyVerifiedRosterSyncToRoom(room, verifiedValid);
    expect(applied.room.members[c.authorId].status).toBe('removed');
  });
});
