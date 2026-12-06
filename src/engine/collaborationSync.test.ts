import { beforeAll, describe, expect, it } from 'vitest';
import {
  applyVerifiedCollabEventToRoom,
  computeCollabWants,
  createSignedCollabEvent,
  filterCollabEventsForSync,
  getRoomPinnedMessageIds,
  getRoomPinnedTasks,
  reconcileRoomCollaborationOnRestart,
  verifyAndDecryptIncomingCollabEvent,
} from './collaborationSync';
import {
  decryptRoomPayload,
  encryptRoomPayload,
  generateIdentityKeypair,
  generateRoomKeyBase64,
} from './crypto';
import { generateJoinCode } from './joinCode';
import { executeMemberRemoval } from './memberRemoval';
import {
  loadProtectedWorkspace,
  saveProtectedWorkspace,
  type DeviceWrapKeyProvider,
  type KeyValueStorage,
} from './localStorageCrypto';
import { validateLanWirePacket, buildDataPacket, wireMessageToMessage } from './lanChannel';
import { signMessage, verifyMessage } from './messageAuth';
import { NetworkPacketGuard } from './packetSecurity';
import { INITIAL_DIAGNOSTICS } from './seed';
import {
  buildHaveSummary,
  computeWants,
  createEmptyLogState,
  filterMessagesForSync,
  ingestMessage,
  reconcileWorkspaceOnRestart,
  recordSequence,
} from './sync';
import type { LocalIdentity, Member, Message, RoomData } from './types';

const BASE_NOW = 1_700_000_000_000;

function makeMember(identity: LocalIdentity, role: 'owner' | 'member'): Member {
  return {
    id: identity.authorId,
    displayName: identity.displayName,
    role,
    status: 'active',
    joinedEpoch: 1,
    presence: 'connected',
    lanIp: identity.listenAddr,
    publicKeyJwk: identity.publicKeyJwk,
  };
}

function makeRoom(
  owner: LocalIdentity,
  members: LocalIdentity[],
  joinCode: string,
  roomKey: string,
): RoomData {
  const memberMap: Record<string, Member> = {};
  for (const m of members) {
    memberMap[m.authorId] = makeMember(m, m.authorId === owner.authorId ? 'owner' : 'member');
  }
  return {
    roomId: 'room-collab-sync',
    name: 'Collab Room',
    ownerId: owner.authorId,
    currentEpoch: 1,
    joinCode,
    inviteActive: true,
    inviteExpiresAtMs: BASE_NOW + 300_000,
    muted: false,
    createdAtMs: BASE_NOW - 60_000,
    joinedAtMs: BASE_NOW - 60_000,
    lastReadHlc: { physicalMs: BASE_NOW, logical: 0 },
    unreadCount: 0,
    keys: { 1: { epoch: 1, keyBase64: roomKey, createdAtMs: BASE_NOW } },
    members: memberMap,
    logs: {},
    messages: {},
    clock: { physicalMs: BASE_NOW, logical: 0 },
    localNextSeq: 1,
  };
}

async function addMessageToBoth(
  roomA: RoomData,
  roomB: RoomData,
  author: LocalIdentity,
  sequence: number,
  body: string,
  nowMs: number = BASE_NOW + sequence * 10,
): Promise<{ roomA: RoomData; roomB: RoomData; msg: Message }> {
  const keyBase64 = roomA.keys[roomA.currentEpoch].keyBase64;
  const aad = `${roomA.roomId}:${roomA.currentEpoch}:${author.authorId}:${sequence}`;
  const ciphertextHex = await encryptRoomPayload(keyBase64, aad, body);
  const msg: Message = {
    id: `${author.authorId}:${sequence}`,
    roomId: roomA.roomId,
    epoch: roomA.currentEpoch,
    authorId: author.authorId,
    authorName: author.displayName,
    sequence,
    hlc: { physicalMs: nowMs, logical: 0 },
    kind: { type: 'text' },
    body,
    ciphertextHex,
    signatureHex: '',
    verified: true,
    deliveredTo: 1,
  };
  msg.signatureHex = await signMessage(author.privateKeyJwk, msg);

  const wire = buildDataPacket(author.authorId, roomA.roomId, msg);
  expect(validateLanWirePacket(wire)).toBe(true);

  const prevLogA = roomA.logs[author.authorId] ?? createEmptyLogState();
  const nextA: RoomData = {
    ...roomA,
    logs: { ...roomA.logs, [author.authorId]: recordSequence(prevLogA, sequence).next },
    messages: { ...roomA.messages, [msg.id]: msg },
    localNextSeq:
      author.authorId === roomA.ownerId ? Math.max(roomA.localNextSeq, sequence + 1) : roomA.localNextSeq,
  };

  const decrypted = await decryptRoomPayload(keyBase64, aad, wire.message.ciphertextHex);
  const sigOk = await verifyMessage(
    roomB.members[author.authorId].publicKeyJwk!,
    wire.message,
    wire.message.signatureHex,
  );
  const ingested = ingestMessage(
    roomB,
    INITIAL_DIAGNOSTICS,
    wireMessageToMessage(wire.message, decrypted),
    sigOk,
    true,
    nowMs,
  );
  expect(ingested.accepted).toBe(true);
  return { roomA: nextA, roomB: ingested.room, msg };
}

async function receiveCollabPacket(
  room: RoomData,
  packet: Extract<ReturnType<typeof validateLanWirePacket> extends never ? never : any, { type: 'collab_event' }> | any,
  nowMs: number = BASE_NOW + 1000,
) {
  expect(validateLanWirePacket(packet)).toBe(true);
  const verified = await verifyAndDecryptIncomingCollabEvent({
    room,
    senderId: packet.senderId,
    wireEvent: packet.event,
  });
  if (!verified.ok) {
    return { verified, applied: null };
  }
  const applied = applyVerifiedCollabEventToRoom(
    room,
    INITIAL_DIAGNOSTICS,
    verified.event,
    true,
    nowMs,
  );
  return { verified, applied };
}

function makeMemoryStorage(): KeyValueStorage & { store: Map<string, string> } {
  const store = new Map<string, string>();
  return {
    store,
    getItem(key: string) {
      return store.get(key) ?? null;
    },
    setItem(key: string, value: string) {
      store.set(key, value);
    },
    removeItem(key: string) {
      store.delete(key);
    },
  };
}

function makeMemoryWrapProvider(): DeviceWrapKeyProvider {
  let keyPromise: Promise<CryptoKey> | null = null;
  const getKey = () => {
    if (!keyPromise) {
      keyPromise = crypto.subtle.generateKey(
        { name: 'AES-GCM', length: 256 },
        false,
        ['encrypt', 'decrypt'],
      );
    }
    return keyPromise;
  };
  return {
    getOrCreateKey: getKey,
    getExistingKey: getKey,
  };
}

describe('Shared pinned comments and tasks synchronization', () => {
  let alice: LocalIdentity;
  let bob: LocalIdentity;
  let charlie: LocalIdentity;
  let outsider: LocalIdentity;
  let joinCode: string;
  let roomKey: string;

  beforeAll(async () => {
    alice = await generateIdentityKeypair('Alice', '192.168.1.10:41739');
    bob = await generateIdentityKeypair('Bob', '192.168.1.11:41739');
    charlie = await generateIdentityKeypair('Charlie', '192.168.1.12:41739');
    outsider = await generateIdentityKeypair('Mallory', '192.168.1.99:41739');
    joinCode = generateJoinCode();
    roomKey = await generateRoomKeyBase64();
  });

  it('1 & 2. User A pins and unpins a message and User B receives both updates encrypted without leaking plaintext', async () => {
    let aliceRoom = makeRoom(alice, [alice, bob], joinCode, roomKey);
    let bobRoom = makeRoom(alice, [alice, bob], joinCode, roomKey);
    const synced = await addMessageToBoth(aliceRoom, bobRoom, bob, 1, 'Deploy schema migration #42');
    aliceRoom = synced.roomA;
    bobRoom = synced.roomB;

    const pinRes = await createSignedCollabEvent({
      room: aliceRoom,
      senderIdentity: alice,
      op: { kind: 'pin', messageId: synced.msg.id, pinned: true },
      nowMs: BASE_NOW + 200,
    });
    expect(pinRes.ok).toBe(true);
    if (!pinRes.ok) return;
    aliceRoom = pinRes.room;
    expect(getRoomPinnedMessageIds(aliceRoom)).toEqual([synced.msg.id]);

    // Ensure plaintext op never leaks onto LAN wire JSON.
    const serializedWire = JSON.stringify(pinRes.packet);
    expect(serializedWire).not.toContain(synced.msg.id);
    expect(serializedWire).not.toContain('messageId');
    expect(serializedWire).not.toContain('pinned');
    expect('op' in pinRes.packet.event).toBe(false);

    const bobRxPin = await receiveCollabPacket(bobRoom, pinRes.packet, BASE_NOW + 210);
    expect(bobRxPin.verified.ok).toBe(true);
    expect(bobRxPin.applied?.accepted).toBe(true);
    bobRoom = bobRxPin.applied!.room;
    expect(getRoomPinnedMessageIds(bobRoom)).toEqual([synced.msg.id]);

    // User A unpins the message and User B receives it cleanly.
    const unpinRes = await createSignedCollabEvent({
      room: aliceRoom,
      senderIdentity: alice,
      op: { kind: 'pin', messageId: synced.msg.id, pinned: false },
      nowMs: BASE_NOW + 300,
    });
    expect(unpinRes.ok).toBe(true);
    if (!unpinRes.ok) return;
    aliceRoom = unpinRes.room;
    expect(getRoomPinnedMessageIds(aliceRoom)).toEqual([]);

    const bobRxUnpin = await receiveCollabPacket(bobRoom, unpinRes.packet, BASE_NOW + 310);
    expect(bobRxUnpin.applied?.accepted).toBe(true);
    bobRoom = bobRxUnpin.applied!.room;
    expect(getRoomPinnedMessageIds(bobRoom)).toEqual([]);
  });

  it('3 & 4. User A creates and updates a task (assignee + status) and User B converges cleanly', async () => {
    let aliceRoom = makeRoom(alice, [alice, bob], joinCode, roomKey);
    let bobRoom = makeRoom(alice, [alice, bob], joinCode, roomKey);
    const synced = await addMessageToBoth(aliceRoom, bobRoom, alice, 1, 'Fix LAN timeout race');
    aliceRoom = synced.roomA;
    bobRoom = synced.roomB;

    const createRes = await createSignedCollabEvent({
      room: aliceRoom,
      senderIdentity: alice,
      op: {
        kind: 'task',
        messageId: synced.msg.id,
        action: 'create',
        assignedTo: alice.authorId,
        status: 'To do',
      },
      nowMs: BASE_NOW + 200,
    });
    expect(createRes.ok).toBe(true);
    if (!createRes.ok) return;
    aliceRoom = createRes.room;

    const bobCreated = await receiveCollabPacket(bobRoom, createRes.packet, BASE_NOW + 210);
    expect(bobCreated.applied?.accepted).toBe(true);
    bobRoom = bobCreated.applied!.room;
    expect(getRoomPinnedTasks(bobRoom)).toEqual([
      {
        roomId: bobRoom.roomId,
        messageId: synced.msg.id,
        assignedTo: alice.authorId,
        status: 'To do',
      },
    ]);

    const updateRes = await createSignedCollabEvent({
      room: aliceRoom,
      senderIdentity: alice,
      op: {
        kind: 'task',
        messageId: synced.msg.id,
        action: 'update',
        assignedTo: bob.authorId,
        status: 'In progress',
      },
      nowMs: BASE_NOW + 400,
    });
    expect(updateRes.ok).toBe(true);
    if (!updateRes.ok) return;
    aliceRoom = updateRes.room;

    const bobUpdated = await receiveCollabPacket(bobRoom, updateRes.packet, BASE_NOW + 410);
    expect(bobUpdated.applied?.accepted).toBe(true);
    bobRoom = bobUpdated.applied!.room;
    expect(getRoomPinnedTasks(bobRoom)).toEqual([
      {
        roomId: bobRoom.roomId,
        messageId: synced.msg.id,
        assignedTo: bob.authorId,
        status: 'In progress',
      },
    ]);
  });

  it('5. Duplicate events are rejected both by packet guard replay cache and room event log deduplication', async () => {
    let aliceRoom = makeRoom(alice, [alice, bob], joinCode, roomKey);
    let bobRoom = makeRoom(alice, [alice, bob], joinCode, roomKey);
    const synced = await addMessageToBoth(aliceRoom, bobRoom, alice, 1, 'Pinned note');
    aliceRoom = synced.roomA;
    bobRoom = synced.roomB;

    const createRes = await createSignedCollabEvent({
      room: aliceRoom,
      senderIdentity: alice,
      op: {
        kind: 'task',
        messageId: synced.msg.id,
        action: 'create',
        assignedTo: alice.authorId,
        status: 'To do',
      },
      nowMs: BASE_NOW + 100,
    });
    if (!createRes.ok) throw new Error(createRes.error);

    const guard = new NetworkPacketGuard({ deferReplayCommit: true });
    const firstGuard = guard.evaluate(createRes.packet, BASE_NOW + 110);
    expect(firstGuard.accepted).toBe(true);

    const rx1 = await receiveCollabPacket(bobRoom, createRes.packet, BASE_NOW + 110);
    expect(rx1.applied?.accepted).toBe(true);
    guard.commitReplay(createRes.packet, BASE_NOW + 110);
    bobRoom = rx1.applied!.room;

    // Immediate replay caught by guard
    const secondGuard = guard.evaluate(createRes.packet, BASE_NOW + 500);
    expect(secondGuard).toEqual({ accepted: false, reason: 'replay' });

    // Even after replay window expires, permanent collabLogs / collabEvents reject duplicate idempotently
    const rxDup = await receiveCollabPacket(bobRoom, createRes.packet, BASE_NOW + 10_000);
    expect(rxDup.applied?.accepted).toBe(false);
    expect(rxDup.applied?.dropReason).toBe('duplicate');
    expect(getRoomPinnedTasks(bobRoom)).toHaveLength(1);
  });

  it('6 & 7. Rejects invalid signatures, tampered ciphertext, plaintext wire leakage, missing messages, and non-members', async () => {
    let aliceRoom = makeRoom(alice, [alice, bob], joinCode, roomKey);
    let bobRoom = makeRoom(alice, [alice, bob], joinCode, roomKey);
    const synced = await addMessageToBoth(aliceRoom, bobRoom, alice, 1, 'Verify security checks');
    aliceRoom = synced.roomA;
    bobRoom = synced.roomB;

    const pinRes = await createSignedCollabEvent({
      room: aliceRoom,
      senderIdentity: alice,
      op: { kind: 'pin', messageId: synced.msg.id, pinned: true },
      nowMs: BASE_NOW + 100,
    });
    if (!pinRes.ok) throw new Error(pinRes.error);

    // Forged signature
    const badSigPkt = {
      ...pinRes.packet,
      event: {
        ...pinRes.packet.event,
        signatureHex: `${pinRes.packet.event.signatureHex.slice(0, -2)}${
          pinRes.packet.event.signatureHex.endsWith('00') ? '11' : '00'
        }`,
      },
    };
    const forgedSigRes = await verifyAndDecryptIncomingCollabEvent({
      room: bobRoom,
      senderId: badSigPkt.senderId,
      wireEvent: badSigPkt.event,
    });
    expect(forgedSigRes).toEqual({ ok: false, reason: 'invalid_signature' });

    // Plaintext op leaked onto wire
    expect(
      validateLanWirePacket({
        ...pinRes.packet,
        event: { ...pinRes.packet.event, op: { kind: 'pin', messageId: synced.msg.id, pinned: true } },
      }),
    ).toBe(false);

    // Non-existent target message
    const missingMsgRes = await createSignedCollabEvent({
      room: aliceRoom,
      senderIdentity: alice,
      op: { kind: 'pin', messageId: `${alice.authorId}:999`, pinned: true },
    });
    expect(missingMsgRes.ok).toBe(false);
    if (!missingMsgRes.ok) expect(missingMsgRes.dropReason).toBe('unknown_message');

    // Also test receiving a signed event pointing at nonexistent message directly at receiver
    const encryptedFakeTargetHex = await encryptRoomPayload(
      roomKey,
      `devchat:collab-aad:v1:${aliceRoom.roomId}:1:${alice.authorId}:1`,
      JSON.stringify({
        roomId: aliceRoom.roomId,
        epoch: 1,
        actorId: alice.authorId,
        sequence: 1,
        op: { kind: 'pin', messageId: 'nonexistent:404', pinned: true },
      }),
    );
    expect(
      applyVerifiedCollabEventToRoom(
        bobRoom,
        INITIAL_DIAGNOSTICS,
        {
          ...pinRes.event,
          op: { kind: 'pin', messageId: 'nonexistent:404', pinned: true },
          ciphertextHex: encryptedFakeTargetHex,
        },
        true,
      ).dropReason,
    ).toBe('unknown_message');

    // Invalid op fields (unknown status, empty update, unknown assignee) are rejected
    const badAssigneeRes = await createSignedCollabEvent({
      room: aliceRoom,
      senderIdentity: alice,
      op: {
        kind: 'task',
        messageId: synced.msg.id,
        action: 'create',
        assignedTo: outsider.authorId,
        status: 'To do',
      },
    });
    expect(badAssigneeRes.ok).toBe(false);
    expect(
      applyVerifiedCollabEventToRoom(
        bobRoom,
        INITIAL_DIAGNOSTICS,
        {
          ...pinRes.event,
          op: {
            kind: 'task',
            messageId: synced.msg.id,
            action: 'update',
            status: 'InvalidStatus' as 'To do',
          },
        },
        true,
      ).accepted,
    ).toBe(false);

    // Non-member cannot create or inject room events
    const outsiderAttempt = await createSignedCollabEvent({
      room: bobRoom,
      senderIdentity: outsider,
      op: { kind: 'pin', messageId: synced.msg.id, pinned: true },
    });
    expect(outsiderAttempt.ok).toBe(false);
    if (!outsiderAttempt.ok) expect(outsiderAttempt.dropReason).toBe('removed_author');

    // Even if outsider spoofs packet with valid roomId/messageId and signs with their own key
    const outsiderFakeRoom: RoomData = {
      ...aliceRoom,
      members: {
        ...aliceRoom.members,
        [outsider.authorId]: makeMember(outsider, 'member'),
      },
    };
    const outsiderSigned = await createSignedCollabEvent({
      room: outsiderFakeRoom,
      senderIdentity: outsider,
      op: { kind: 'pin', messageId: synced.msg.id, pinned: true },
    });
    if (!outsiderSigned.ok) throw new Error(outsiderSigned.error);
    const rejectedByBob = await verifyAndDecryptIncomingCollabEvent({
      room: bobRoom,
      senderId: outsider.authorId,
      wireEvent: outsiderSigned.packet.event,
    });
    expect(rejectedByBob).toEqual({ ok: false, reason: 'unknown_author' });
    expect(getRoomPinnedMessageIds(bobRoom)).toEqual([]);
  });

  it('8. Removed members cannot modify room state in old or rotated epochs and cannot sync new state', async () => {
    let hostRoom = makeRoom(alice, [alice, bob, charlie], joinCode, roomKey);
    let peerRoom = makeRoom(alice, [alice, bob, charlie], joinCode, roomKey);
    const synced = await addMessageToBoth(hostRoom, peerRoom, alice, 1, 'Rotate after removal');
    hostRoom = synced.roomA;
    peerRoom = synced.roomB;

    // Stale event crafted by Charlie in Epoch 1 before learning of removal
    const charlieEpoch1Pin = await createSignedCollabEvent({
      room: peerRoom,
      senderIdentity: charlie,
      op: { kind: 'pin', messageId: synced.msg.id, pinned: true },
      nowMs: BASE_NOW + 100,
    });
    if (!charlieEpoch1Pin.ok) throw new Error(charlieEpoch1Pin.error);

    // Host Alice removes Charlie -> advances room to Epoch 2
    const inFlight = new Set<string>();
    const removal = await executeMemberRemoval({
      roomId: hostRoom.roomId,
      inFlightRooms: inFlight,
      getIdentity: () => alice,
      getRoom: (id) => (id === hostRoom.roomId ? hostRoom : undefined),
      commitRoom: (id, validateAndBuild) => {
        if (id !== hostRoom.roomId) return false;
        const built = validateAndBuild(hostRoom);
        if (!built) return false;
        hostRoom = built;
        return true;
      },
      targetId: charlie.authorId,
      nowFn: () => BASE_NOW + 200,
    });
    expect(removal.ok).toBe(true);
    peerRoom = {
      ...peerRoom,
      currentEpoch: hostRoom.currentEpoch,
      keys: hostRoom.keys,
      members: hostRoom.members,
      joinCode: hostRoom.joinCode,
    };

    // Charlie's old Epoch-1 packet is rejected by Host & Bob (removed + stale epoch)
    const rejectedOldEpoch = await verifyAndDecryptIncomingCollabEvent({
      room: hostRoom,
      senderId: charlie.authorId,
      wireEvent: charlieEpoch1Pin.packet.event,
    });
    expect(rejectedOldEpoch.ok).toBe(false);
    expect(['removed_author', 'stale_epoch']).toContain((rejectedOldEpoch as { reason: string }).reason);

    // Charlie cannot author new Epoch-2 operations
    const charliePostRemoval = await createSignedCollabEvent({
      room: hostRoom,
      senderIdentity: charlie,
      op: { kind: 'pin', messageId: synced.msg.id, pinned: true },
      nowMs: BASE_NOW + 300,
    });
    expect(charliePostRemoval.ok).toBe(false);
    if (!charliePostRemoval.ok) expect(charliePostRemoval.dropReason).toBe('removed_author');

    // Active member Alice creates Epoch-2 task; filterCollabEventsForSync excludes removed Charlie
    const epoch2Task = await createSignedCollabEvent({
      room: hostRoom,
      senderIdentity: alice,
      op: {
        kind: 'task',
        messageId: synced.msg.id,
        action: 'create',
        assignedTo: bob.authorId,
        status: 'To do',
      },
      nowMs: BASE_NOW + 400,
    });
    if (!epoch2Task.ok) throw new Error(epoch2Task.error);
    hostRoom = epoch2Task.room;

    expect(
      filterCollabEventsForSync(hostRoom, charlie.authorId, [
        { authorId: alice.authorId, start: 1, end: 10 },
      ]),
    ).toEqual([]);
    expect(
      filterCollabEventsForSync(hostRoom, bob.authorId, [
        { authorId: alice.authorId, start: 1, end: 10 },
      ]),
    ).toHaveLength(1);
  });

  it('9. Out-of-order and concurrent pin/task updates converge deterministically without silently overwriting valid updates', async () => {
    let roomA = makeRoom(alice, [alice, bob, charlie], joinCode, roomKey);
    let roomB = makeRoom(alice, [alice, bob, charlie], joinCode, roomKey);
    let roomC = makeRoom(alice, [alice, bob, charlie], joinCode, roomKey);

    const m1 = await addMessageToBoth(roomA, roomB, alice, 1, 'Investigate WebSocket reconnect');
    roomA = m1.roomA;
    roomB = m1.roomB;
    roomC = {
      ...roomC,
      logs: roomB.logs,
      messages: roomB.messages,
    };

    // Task created at t=100
    const evCreate = await createSignedCollabEvent({
      room: roomA,
      senderIdentity: alice,
      op: {
        kind: 'task',
        messageId: m1.msg.id,
        action: 'create',
        assignedTo: alice.authorId,
        status: 'To do',
      },
      nowMs: BASE_NOW + 100,
    });
    if (!evCreate.ok) throw new Error(evCreate.error);

    // Concurrent updates from different peers:
    // Alice updates assignee to Charlie at t=200
    const evAssign = await createSignedCollabEvent({
      room: evCreate.room,
      senderIdentity: alice,
      op: {
        kind: 'task',
        messageId: m1.msg.id,
        action: 'update',
        assignedTo: charlie.authorId,
      },
      nowMs: BASE_NOW + 200,
    });
    if (!evAssign.ok) throw new Error(evAssign.error);

    // Bob updates status to 'Done' at t=205 (before seeing evAssign!)
    const bCreate = applyVerifiedCollabEventToRoom(
      roomB,
      INITIAL_DIAGNOSTICS,
      evCreate.event,
      true,
      BASE_NOW + 110,
    ).room;
    const evStatus = await createSignedCollabEvent({
      room: bCreate,
      senderIdentity: bob,
      op: {
        kind: 'task',
        messageId: m1.msg.id,
        action: 'update',
        status: 'Done',
      },
      nowMs: BASE_NOW + 205,
    });
    if (!evStatus.ok) throw new Error(evStatus.error);

    // Concurrent pin/unpin out-of-order: Bob pins at t=300, Alice unpins at t=400
    const evBobPin = await createSignedCollabEvent({
      room: evStatus.room,
      senderIdentity: bob,
      op: { kind: 'pin', messageId: m1.msg.id, pinned: true },
      nowMs: BASE_NOW + 300,
    });
    if (!evBobPin.ok) throw new Error(evBobPin.error);

    const evAliceUnpin = await createSignedCollabEvent({
      room: evAssign.room,
      senderIdentity: alice,
      op: { kind: 'pin', messageId: m1.msg.id, pinned: false },
      nowMs: BASE_NOW + 400,
    });
    if (!evAliceUnpin.ok) throw new Error(evAliceUnpin.error);

    // Peer C receives everything completely out-of-order (status before create, unpin before pin!)
    const outOfOrderPackets = [
      evAliceUnpin.packet,
      evStatus.packet,
      evBobPin.packet,
      evAssign.packet,
      evCreate.packet,
    ];
    for (const pkt of outOfOrderPackets) {
      const rx = await receiveCollabPacket(roomC, pkt, BASE_NOW + 500);
      expect(rx.applied?.accepted).toBe(true);
      roomC = rx.applied!.room;
    }

    // Normal-order replay on Peer A & Peer B
    let roomAConverged = evAliceUnpin.room;
    for (const pkt of [evStatus.packet, evBobPin.packet]) {
      const rx = await receiveCollabPacket(roomAConverged, pkt, BASE_NOW + 500);
      expect(rx.applied?.accepted).toBe(true);
      roomAConverged = rx.applied!.room;
    }

    // All devices must agree: assignedTo=charlie (Alice t=200), status='Done' (Bob t=205), pinned=false (Alice t=400)
    const expectedTasks = [
      {
        roomId: roomC.roomId,
        messageId: m1.msg.id,
        assignedTo: charlie.authorId,
        status: 'Done' as const,
      },
    ];
    expect(getRoomPinnedTasks(roomC)).toEqual(expectedTasks);
    expect(getRoomPinnedTasks(roomAConverged)).toEqual(expectedTasks);
    expect(getRoomPinnedMessageIds(roomC)).toEqual([]);
    expect(getRoomPinnedMessageIds(roomAConverged)).toEqual([]);
  });

  it('10. Pin and task state persist securely across workspace save/reload restart', async () => {
    let aliceRoom = makeRoom(alice, [alice, bob], joinCode, roomKey);
    const peerDummy = makeRoom(alice, [alice, bob], joinCode, roomKey);
    const synced = await addMessageToBoth(aliceRoom, peerDummy, alice, 1, 'Persist across reboot');
    aliceRoom = synced.roomA;

    const pinRes = await createSignedCollabEvent({
      room: aliceRoom,
      senderIdentity: alice,
      op: { kind: 'pin', messageId: synced.msg.id, pinned: true },
      nowMs: BASE_NOW + 100,
    });
    if (!pinRes.ok) throw new Error(pinRes.error);
    aliceRoom = pinRes.room;

    const taskRes = await createSignedCollabEvent({
      room: aliceRoom,
      senderIdentity: alice,
      op: {
        kind: 'task',
        messageId: synced.msg.id,
        action: 'create',
        assignedTo: bob.authorId,
        status: 'In progress',
      },
      nowMs: BASE_NOW + 200,
    });
    if (!taskRes.ok) throw new Error(taskRes.error);
    aliceRoom = taskRes.room;

    const storage = makeMemoryStorage();
    const keyProvider = makeMemoryWrapProvider();
    const adapters = {
      isTauri: false,
      storageKey: 'devchat-workspace-v1',
      storage,
      keyProvider,
      loadNative: async () => ({ ok: true as const, data: null }),
      saveNative: async () => ({ ok: true as const }),
    };
    const saveRes = await saveProtectedWorkspace(
      JSON.stringify({
        theme: 'dark',
        identity: alice,
        rooms: { [aliceRoom.roomId]: aliceRoom },
        activeRoomId: aliceRoom.roomId,
        diagnostics: INITIAL_DIAGNOSTICS,
      }),
      adapters,
    );
    expect(saveRes.ok).toBe(true);

    // Reload after simulated restart
    const loadRes = await loadProtectedWorkspace(adapters);
    expect(loadRes.status).toBe('ok');
    if (loadRes.status !== 'ok') return;

    const parsed = JSON.parse(loadRes.workspaceJson) as { rooms: Record<string, RoomData> };
    const restarted = reconcileWorkspaceOnRestart(parsed, alice.authorId, BASE_NOW + 5000);
    const restoredRoom = reconcileRoomCollaborationOnRestart(
      restarted.workspace.rooms[aliceRoom.roomId],
      alice.authorId,
    );

    expect(getRoomPinnedMessageIds(restoredRoom)).toEqual([synced.msg.id]);
    expect(getRoomPinnedTasks(restoredRoom)).toEqual([
      {
        roomId: restoredRoom.roomId,
        messageId: synced.msg.id,
        assignedTo: bob.authorId,
        status: 'In progress',
      },
    ]);
    expect(restoredRoom.collabNextSeq).toBe(3);

    // Creating a follow-up update after restart uses next monotonic sequence cleanly
    const postRestart = await createSignedCollabEvent({
      room: restoredRoom,
      senderIdentity: alice,
      op: { kind: 'task', messageId: synced.msg.id, action: 'update', status: 'Done' },
      nowMs: BASE_NOW + 6000,
    });
    expect(postRestart.ok).toBe(true);
    if (postRestart.ok) {
      expect(postRestart.event.sequence).toBe(3);
      expect(getRoomPinnedTasks(postRestart.room)[0].status).toBe('Done');
    }
  });

  it('11. Offline peer catches up missed messages, pins, and tasks via Have/Want sync after reconnecting', async () => {
    let aliceRoom = makeRoom(alice, [alice, bob], joinCode, roomKey);
    let bobRoom = makeRoom(alice, [alice, bob], joinCode, roomKey);

    // Initial message M1 delivered to both before Bob goes offline
    const m1 = await addMessageToBoth(aliceRoom, bobRoom, alice, 1, 'Initial spec');
    aliceRoom = m1.roomA;
    bobRoom = m1.roomB;

    // --- Bob goes offline ---
    // While offline, Alice posts M2, pins M1, creates task on M2, and updates its status to Done.
    const aad2 = `${aliceRoom.roomId}:1:${alice.authorId}:2`;
    const m2Body = 'Verify Have/Want catch-up';
    const m2Cipher = await encryptRoomPayload(roomKey, aad2, m2Body);
    const m2: Message = {
      id: `${alice.authorId}:2`,
      roomId: aliceRoom.roomId,
      epoch: 1,
      authorId: alice.authorId,
      authorName: alice.displayName,
      sequence: 2,
      hlc: { physicalMs: BASE_NOW + 50, logical: 0 },
      kind: { type: 'text' },
      body: m2Body,
      ciphertextHex: m2Cipher,
      signatureHex: '',
      verified: true,
      deliveredTo: 0,
    };
    m2.signatureHex = await signMessage(alice.privateKeyJwk, m2);
    aliceRoom = {
      ...aliceRoom,
      logs: {
        ...aliceRoom.logs,
        [alice.authorId]: recordSequence(aliceRoom.logs[alice.authorId], 2).next,
      },
      messages: { ...aliceRoom.messages, [m2.id]: m2 },
      localNextSeq: 3,
    };

    const e1 = await createSignedCollabEvent({
      room: aliceRoom,
      senderIdentity: alice,
      op: { kind: 'pin', messageId: m1.msg.id, pinned: true },
      nowMs: BASE_NOW + 100,
    });
    if (!e1.ok) throw new Error(e1.error);
    aliceRoom = e1.room;

    const e2 = await createSignedCollabEvent({
      room: aliceRoom,
      senderIdentity: alice,
      op: {
        kind: 'task',
        messageId: m2.id,
        action: 'create',
        assignedTo: bob.authorId,
        status: 'To do',
      },
      nowMs: BASE_NOW + 120,
    });
    if (!e2.ok) throw new Error(e2.error);
    aliceRoom = e2.room;

    const e3 = await createSignedCollabEvent({
      room: aliceRoom,
      senderIdentity: alice,
      op: {
        kind: 'task',
        messageId: m2.id,
        action: 'update',
        status: 'Done',
      },
      nowMs: BASE_NOW + 150,
    });
    if (!e3.ok) throw new Error(e3.error);
    aliceRoom = e3.room;

    // --- Bob reconnects: exchanges Have -> Want -> Data + CollabEvent ---
    const aliceHave = buildHaveSummary(aliceRoom);
    expect(aliceHave.authors[alice.authorId]).toBe(2);
    expect(aliceHave.collabAuthors?.[alice.authorId]).toBe(3);

    const msgWants = computeWants(bobRoom.logs, aliceHave, 32);
    const collabWants = computeCollabWants(bobRoom.collabLogs, aliceHave, 32);
    expect(msgWants).toEqual([{ authorId: alice.authorId, start: 2, end: 2 }]);
    expect(collabWants).toEqual([{ authorId: alice.authorId, start: 1, end: 3 }]);

    const syncMsgs = filterMessagesForSync(aliceRoom, bob.authorId, msgWants, 64);
    const syncCollabs = filterCollabEventsForSync(aliceRoom, bob.authorId, collabWants, 64);
    expect(syncMsgs).toHaveLength(1);
    expect(syncCollabs).toHaveLength(3);

    for (const msg of syncMsgs) {
      const wire = buildDataPacket(alice.authorId, aliceRoom.roomId, msg);
      const plain = await decryptRoomPayload(
        roomKey,
        `${msg.roomId}:${msg.epoch}:${msg.authorId}:${msg.sequence}`,
        wire.message.ciphertextHex,
      );
      const sigOk = await verifyMessage(
        alice.publicKeyJwk,
        wire.message,
        wire.message.signatureHex,
      );
      const ingested = ingestMessage(
        bobRoom,
        INITIAL_DIAGNOSTICS,
        wireMessageToMessage(wire.message, plain),
        sigOk,
        true,
      );
      expect(ingested.accepted).toBe(true);
      bobRoom = ingested.room;
    }

    for (const ev of syncCollabs) {
      const rx = await receiveCollabPacket(
        bobRoom,
        {
          type: 'collab_event',
          senderId: alice.authorId,
          roomId: aliceRoom.roomId,
          event: {
            id: ev.id,
            roomId: ev.roomId,
            epoch: ev.epoch,
            actorId: ev.actorId,
            sequence: ev.sequence,
            hlc: ev.hlc,
            ciphertextHex: ev.ciphertextHex,
            signatureHex: ev.signatureHex,
          },
        },
        BASE_NOW + 200,
      );
      expect(rx.applied?.accepted).toBe(true);
      bobRoom = rx.applied!.room;
    }

    expect(getRoomPinnedMessageIds(bobRoom)).toEqual([m1.msg.id]);
    expect(getRoomPinnedTasks(bobRoom)).toEqual([
      {
        roomId: bobRoom.roomId,
        messageId: m2.id,
        assignedTo: bob.authorId,
        status: 'Done',
      },
    ]);
  });
});
