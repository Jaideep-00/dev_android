import { describe, it, expect, beforeAll } from 'vitest';
import {
  computePublicKeyFingerprint,
  decryptRoomPayload,
  encryptRoomPayload,
  generateIdentityKeypair,
  generateRoomKeyBase64,
} from './crypto';
import { generateJoinCode, parseJoinCode } from './joinCode';
import {
  applyKeyRotation,
  buildJoinAcceptPacket,
  buildKeyRotationPacket,
  createHostJoinApproval,
  createJoinRequest,
  createSyncRequest,
  matchJoinRequest,
  verifyAndUnwrapJoinAccept,
  verifyKeyRotation,
} from './keyExchangePackets';
import { buildDataPacket, validateLanWirePacket, wireMessageToMessage } from './lanChannel';
import { signMessage, verifyMessage } from './messageAuth';
import { buildHaveSummary, computeWants, createEmptyLogState, ingestMessage, recordSequence } from './sync';
import { INITIAL_DIAGNOSTICS } from './seed';
import type { LocalIdentity, Member, Message, RoomData } from './types';

function grouped(code: string): string {
  const parsed = parseJoinCode(code);
  if (!parsed.ok) throw new Error(parsed.error);
  return parsed.grouped;
}

function canonical(code: string): string {
  const parsed = parseJoinCode(code);
  if (!parsed.ok) throw new Error(parsed.error);
  return parsed.canonical;
}

const NOW = 1_700_000_000_000;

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

function makeRoom(owner: LocalIdentity, members: LocalIdentity[], joinCode: string, roomKey: string): RoomData {
  const memberMap: Record<string, Member> = {};
  for (const identity of members) {
    memberMap[identity.authorId] = makeMember(
      identity,
      identity.authorId === owner.authorId ? 'owner' : 'member',
    );
  }
  return {
    roomId: 'room-e2e',
    name: 'E2E Room',
    ownerId: owner.authorId,
    currentEpoch: 1,
    joinCode,
    inviteActive: true,
    inviteExpiresAtMs: NOW + 5 * 60_000,
    muted: false,
    createdAtMs: NOW - 60_000,
    joinedAtMs: NOW - 60_000,
    lastReadHlc: { physicalMs: NOW, logical: 0 },
    unreadCount: 0,
    keys: { 1: { epoch: 1, keyBase64: roomKey, createdAtMs: NOW } },
    members: memberMap,
    logs: {},
    messages: {},
    clock: { physicalMs: NOW, logical: 0 },
    localNextSeq: 1,
  };
}

async function makeSignedMessage(
  room: RoomData,
  author: LocalIdentity,
  epoch: number,
  keyBase64: string,
  sequence: number,
  body: string,
): Promise<Message> {
  const aad = `${room.roomId}:${epoch}:${author.authorId}:${sequence}`;
  const ciphertextHex = await encryptRoomPayload(keyBase64, aad, body);
  const message: Message = {
    id: `${author.authorId}:${sequence}`,
    roomId: room.roomId,
    epoch,
    authorId: author.authorId,
    authorName: author.displayName,
    sequence,
    hlc: { physicalMs: NOW + sequence, logical: 0 },
    kind: { type: 'text' },
    body,
    ciphertextHex,
    signatureHex: '',
    verified: true,
    deliveredTo: 2,
  };
  message.signatureHex = await signMessage(author.privateKeyJwk, message);
  return message;
}

function storeMessage(room: RoomData, message: Message): RoomData {
  return {
    ...room,
    logs: {
      ...room.logs,
      [message.authorId]: recordSequence(
        room.logs[message.authorId] ?? createEmptyLogState(),
        message.sequence,
      ).next,
    },
    messages: { ...room.messages, [message.id]: message },
  };
}

describe('LAN end-to-end flow - join, sync, rotate, encrypted messaging', () => {
  let host: LocalIdentity;
  let bob: LocalIdentity;
  let mallory: LocalIdentity;
  let roomKey: string;
  let joinCode: string;

  beforeAll(async () => {
    host = await generateIdentityKeypair('Host');
    bob = await generateIdentityKeypair('Bob');
    mallory = await generateIdentityKeypair('Mallory');
    roomKey = generateRoomKeyBase64();
    joinCode = generateJoinCode();
  });

  async function makeFreshHostRoom(): Promise<RoomData> {
    const room = makeRoom(host, [host, bob, mallory], joinCode, roomKey);
    return storeMessage(room, await makeSignedMessage(room, host, 1, roomKey, 1, 'Welcome to the room'));
  }

  it('lets a joiner pull and decrypt existing history over have/want/data', async () => {
    const hostRoom = await makeFreshHostRoom();
    // 1. Bob proves knowledge of the code and the host accepts.
    const request = await createJoinRequest({ includeProof: true,
      identity: bob,
      canonicalCode: joinCode,
      requestId: 'e2e-join-1',
      timestampMs: NOW,
    });
    expect(validateLanWirePacket(request)).toBe(true);

    const match = await matchJoinRequest({
      rooms: { [hostRoom.roomId]: hostRoom },
      hostId: host.authorId,
      senderId: request.senderId,
      displayName: request.displayName,
      requestId: request.requestId,
      timestampMs: request.timestampMs,
      proofHex: request.proofHex!,
      nowMs: NOW,
    });
    expect(match.status).toBe('ok');
    if (match.status !== 'ok') throw new Error('expected an open room');

    const approval = await createHostJoinApproval({
      room: match.room,
      hostIdentity: host,
      request,
      nowMs: NOW,
    });
    const accept = await buildJoinAcceptPacket({
      room: match.room,
      senderIdentity: host,
      request,
      approval,
      nowMs: NOW,
    });
    expect(validateLanWirePacket(accept)).toBe(true);

    let bobRoom = await verifyAndUnwrapJoinAccept({
      identity: bob,
      packet: accept,
      localJoinCode: joinCode,
      expectedHostFingerprint: await computePublicKeyFingerprint(host.publicKeyJwk),
      expectedRequestId: request.requestId,
      nowMs: NOW,
    });
    expect(bobRoom.messages).toEqual({});

    // 2. Bob asks the host for its have summary.
    const syncRequest = createSyncRequest({
      senderId: bob.authorId,
      targetId: host.authorId,
      roomId: bobRoom.roomId,
    });
    expect(validateLanWirePacket(syncRequest)).toBe(true);

    // Host handler: respond with have.
    const have = { type: 'have' as const, senderId: host.authorId, summary: buildHaveSummary(hostRoom) };
    expect(validateLanWirePacket(have)).toBe(true);

    // 3. Bob computes wants from the host summary.
    const wants = computeWants(bobRoom.logs, have.summary, 32);
    expect(wants).toEqual([{ authorId: host.authorId, start: 1, end: 1 }]);

    // 4. Host handler: answer want with data packets.
    const wireMessage = hostRoom.messages[`${host.authorId}:1`];
    const dataPacket = buildDataPacket(host.authorId, hostRoom.roomId, wireMessage);
    expect(validateLanWirePacket(dataPacket)).toBe(true);
    expect(JSON.stringify(dataPacket)).not.toContain('Welcome to the room');

    // 5. Bob receives data, verifies the signature, decrypts, and ingests.
    const wire = dataPacket.message;
    const member = bobRoom.members[wire.authorId];
    expect(member).toBeDefined();
    expect(await verifyMessage(member.publicKeyJwk!, wire, wire.signatureHex)).toBe(true);

    const aad = `${wire.roomId}:${wire.epoch}:${wire.authorId}:${wire.sequence}`;
    const body = await decryptRoomPayload(
      bobRoom.keys[wire.epoch].keyBase64,
      aad,
      wire.ciphertextHex,
    );
    expect(body).toBe('Welcome to the room');

    const ingest = ingestMessage(
      bobRoom,
      INITIAL_DIAGNOSTICS,
      wireMessageToMessage(wire, body),
      true,
      true,
    );
    expect(ingest.accepted).toBe(true);
    bobRoom = ingest.room;
    expect(bobRoom.messages[wire.id].body).toBe('Welcome to the room');

    // 6. Bob's own message is accepted by the host after the announcement.
    const bobMessage = await makeSignedMessage(bobRoom, bob, 1, bobRoom.keys[1].keyBase64, 1, 'Hi host');
    const hostWithBob = { ...hostRoom, members: { ...hostRoom.members, [bob.authorId]: makeMember(bob, 'member') } };
    const bobPacket = buildDataPacket(bob.authorId, bobRoom.roomId, bobMessage);
    expect(await verifyMessage(bob.publicKeyJwk, bobPacket.message, bobPacket.message.signatureHex)).toBe(true);
    const bobIngest = ingestMessage(
      hostWithBob,
      INITIAL_DIAGNOSTICS,
      wireMessageToMessage(
        bobPacket.message,
        await decryptRoomPayload(
          hostWithBob.keys[1].keyBase64,
          `${bobPacket.message.roomId}:1:${bob.authorId}:1`,
          bobPacket.message.ciphertextHex,
        ),
      ),
      true,
      true,
    );
    expect(bobIngest.accepted).toBe(true);
  });

  it('rotates the key, keeps active members working, and blocks the removed member', async () => {
    let hostRoom = await makeFreshHostRoom();
    const newKey = generateRoomKeyBase64();
    const newCode = generateJoinCode();

    const rotationPacket = await buildKeyRotationPacket({
      room: hostRoom,
      senderIdentity: host,
      removedMemberId: mallory.authorId,
      newEpoch: 2,
      newKeyBase64: newKey,
      newJoinCode: newCode,
    });
    expect(validateLanWirePacket(rotationPacket)).toBe(true);

    // Host applies locally.
    const hostRotation = await verifyKeyRotation({
      room: hostRoom,
      packet: rotationPacket,
      identity: host,
    });
    hostRoom = applyKeyRotation(hostRoom, hostRotation, NOW + 1000);
    expect(hostRoom.currentEpoch).toBe(2);

    // Bob applies the rotation to his existing epoch-1 room.
    const bobRoomBefore = makeRoom(host, [host, bob, mallory], joinCode, roomKey);
    const bobRotation = await verifyKeyRotation({
      room: bobRoomBefore,
      packet: rotationPacket,
      identity: bob,
    });
    const bobRoom = applyKeyRotation(bobRoomBefore, bobRotation, NOW + 1000);
    expect(bobRoom.currentEpoch).toBe(2);
    expect(bobRoom.members[mallory.authorId].status).toBe('removed');

    // Mallory cannot install the new key.
    const malloryRoom = makeRoom(host, [host, bob, mallory], joinCode, roomKey);
    await expect(
      verifyKeyRotation({ room: malloryRoom, packet: rotationPacket, identity: mallory }),
    ).rejects.toThrow(/Removed members cannot receive/);

    // Host sends an epoch-2 message; Bob decrypts it, Mallory cannot.
    const epoch2 = await makeSignedMessage(hostRoom, host, 2, newKey, 2, 'Epoch two secret');
    hostRoom = storeMessage(hostRoom, epoch2);

    const packet = buildDataPacket(host.authorId, hostRoom.roomId, epoch2);
    const wire = packet.message;
    const aad = `${wire.roomId}:2:${host.authorId}:2`;
    expect(
      await decryptRoomPayload(bobRoom.keys[2].keyBase64, aad, wire.ciphertextHex),
    ).toBe('Epoch two secret');
    await expect(
      decryptRoomPayload(malloryRoom.keys[1].keyBase64, aad, wire.ciphertextHex),
    ).rejects.toThrow();

    const ingest = ingestMessage(
      bobRoom,
      INITIAL_DIAGNOSTICS,
      wireMessageToMessage(
        wire,
        await decryptRoomPayload(bobRoom.keys[2].keyBase64, aad, wire.ciphertextHex),
      ),
      true,
      true,
    );
    expect(ingest.accepted).toBe(true);
    expect(ingest.room.currentEpoch).toBe(2);
    expect(ingest.room.messages[wire.id].body).toBe('Epoch two secret');
  });

  it('rejects old-epoch messages after rotation', async () => {
    const hostRoom = await makeFreshHostRoom();
    const newKey = generateRoomKeyBase64();
    const newCode = generateJoinCode();

    const rotationPacket = await buildKeyRotationPacket({
      room: hostRoom,
      senderIdentity: host,
      removedMemberId: mallory.authorId,
      newEpoch: 2,
      newKeyBase64: newKey,
      newJoinCode: newCode,
    });

    // Host applies locally.
    const hostRotation = await verifyKeyRotation({
      room: hostRoom,
      packet: rotationPacket,
      identity: host,
    });
    const rotatedHostRoom = applyKeyRotation(hostRoom, hostRotation, NOW + 1000);

    // Bob applies the rotation.
    const bobRoomBefore = makeRoom(host, [host, bob, mallory], joinCode, roomKey);
    const bobRotation = await verifyKeyRotation({
      room: bobRoomBefore,
      packet: rotationPacket,
      identity: bob,
    });
    const bobRoom = applyKeyRotation(bobRoomBefore, bobRotation, NOW + 1000);

    // Host tries to send an epoch-1 message after rotation - should be rejected by recipients.
    const staleMsg = await makeSignedMessage(rotatedHostRoom, host, 1, roomKey, 3, 'Stale epoch-1 message');
    const stalePacket = buildDataPacket(host.authorId, rotatedHostRoom.roomId, staleMsg);

    // Bob receives the stale message - should be rejected due to stale epoch.
    const wire = stalePacket.message;
    const aad = `${wire.roomId}:${wire.epoch}:${wire.authorId}:${wire.sequence}`;
    const body = await decryptRoomPayload(bobRoom.keys[1].keyBase64, aad, wire.ciphertextHex);
    const ingest = ingestMessage(
      bobRoom,
      INITIAL_DIAGNOSTICS,
      wireMessageToMessage(wire, body),
      true,
      true,
    );
    expect(ingest.accepted).toBe(false);
    expect(ingest.dropReason).toBe('stale_epoch');
  });

  it('simulates offline member missing rotation - cannot decrypt new messages', async () => {
    const hostRoom = await makeFreshHostRoom();
    const newKey = generateRoomKeyBase64();
    const newCode = generateJoinCode();

    const rotationPacket = await buildKeyRotationPacket({
      room: hostRoom,
      senderIdentity: host,
      removedMemberId: mallory.authorId,
      newEpoch: 2,
      newKeyBase64: newKey,
      newJoinCode: newCode,
    });

    // Host applies locally.
    const hostRotation = await verifyKeyRotation({
      room: hostRoom,
      packet: rotationPacket,
      identity: host,
    });
    const rotatedHostRoom = applyKeyRotation(hostRoom, hostRotation, NOW + 1000);

    // Bob applies the rotation.
    const bobRoomBefore = makeRoom(host, [host, bob, mallory], joinCode, roomKey);
    const bobRotation = await verifyKeyRotation({
      room: bobRoomBefore,
      packet: rotationPacket,
      identity: bob,
    });
    const bobRoom = applyKeyRotation(bobRoomBefore, bobRotation, NOW + 1000);

    // Mallory was OFFLINE during rotation - she has the old room state.
    const malloryRoom = makeRoom(host, [host, bob, mallory], joinCode, roomKey);
    // Mallory never receives the rotation packet, so her room stays at epoch 1.

    // Host sends an epoch-2 message.
    const epoch2Msg = await makeSignedMessage(rotatedHostRoom, host, 2, newKey, 2, 'Epoch two secret');
    const rotatedHostRoomWithMsg = storeMessage(rotatedHostRoom, epoch2Msg);

    const packet = buildDataPacket(host.authorId, rotatedHostRoomWithMsg.roomId, epoch2Msg);
    const wire = packet.message;
    const aad = `${wire.roomId}:2:${host.authorId}:2`;

    // Bob can decrypt (he has the new key).
    expect(
      await decryptRoomPayload(bobRoom.keys[2].keyBase64, aad, wire.ciphertextHex),
    ).toBe('Epoch two secret');

    // Mallory CANNOT decrypt (she only has epoch-1 key).
    await expect(
      decryptRoomPayload(malloryRoom.keys[1].keyBase64, aad, wire.ciphertextHex),
    ).rejects.toThrow();

    // Mallory's room lacks the epoch-2 key, so the mesh handler would drop the packet
    // before reaching ingestMessage. Verify the key is missing.
    expect(malloryRoom.keys[2]).toBeUndefined();
  });

  it('persists rotation state across workspace serialization', async () => {
    const hostRoom = await makeFreshHostRoom();
    const newKey = generateRoomKeyBase64();
    const newCode = generateJoinCode();

    const rotationPacket = await buildKeyRotationPacket({
      room: hostRoom,
      senderIdentity: host,
      removedMemberId: mallory.authorId,
      newEpoch: 2,
      newKeyBase64: newKey,
      newJoinCode: newCode,
    });

    const hostRotation = await verifyKeyRotation({
      room: hostRoom,
      packet: rotationPacket,
      identity: host,
    });
    const rotatedHostRoom = applyKeyRotation(hostRoom, hostRotation, NOW + 1000);

    // Serialize the workspace (simulating app restart).
    const workspace = {
      theme: 'dark' as const,
      identity: host,
      rooms: { [rotatedHostRoom.roomId]: rotatedHostRoom },
      activeRoomId: rotatedHostRoom.roomId,
      diagnostics: INITIAL_DIAGNOSTICS,
    };
    const serialized = JSON.stringify(workspace);
    const parsed = JSON.parse(serialized) as typeof workspace;

    // Verify persisted state.
    const restoredRoom = parsed.rooms[rotatedHostRoom.roomId];
    expect(restoredRoom.currentEpoch).toBe(2);
    expect(restoredRoom.keys[2].keyBase64).toBe(newKey);
    expect(restoredRoom.joinCode).toBe(newCode);
    expect(restoredRoom.inviteActive).toBe(false);
    expect(restoredRoom.members[mallory.authorId].status).toBe('removed');
    expect(restoredRoom.members[mallory.authorId].removedEpoch).toBe(2);

    // Verify the restored key works for new messages.
    const epoch2Msg = await makeSignedMessage(
      restoredRoom as RoomData,
      host,
      2,
      newKey,
      2,
      'After restart secret',
    );
    const aad = `${restoredRoom.roomId}:2:${host.authorId}:2`;
    const ciphertext = await encryptRoomPayload(newKey, aad, 'After restart secret');
    expect(await decryptRoomPayload(restoredRoom.keys[2].keyBase64, aad, ciphertext)).toBe(
      'After restart secret',
    );

    // Verify the old key no longer works for new epoch.
    await expect(
      decryptRoomPayload(roomKey, aad, ciphertext),
    ).rejects.toThrow();
  });

  it('ensures no plaintext keys or join codes in any rotation packet', async () => {
    const hostRoom = await makeFreshHostRoom();
    const newKey = generateRoomKeyBase64();
    const newCode = generateJoinCode();

    const rotationPacket = await buildKeyRotationPacket({
      room: hostRoom,
      senderIdentity: host,
      removedMemberId: mallory.authorId,
      newEpoch: 2,
      newKeyBase64: newKey,
      newJoinCode: newCode,
    });

    const serialized = JSON.stringify(rotationPacket);
    // No plaintext room key.
    expect(serialized).not.toContain(newKey);
    // No plaintext join code (canonical or grouped).
    expect(serialized).not.toContain(newCode);
    // No property names that would leak secrets.
    expect(serialized).not.toContain('roomKeyBase64');
    expect(serialized).not.toContain('newKeyBase64');
    expect(serialized).not.toContain('newJoinCode');

    // Also verify join_accept doesn't leak.
    const request = await createJoinRequest({ includeProof: true,
      identity: bob,
      canonicalCode: joinCode,
      requestId: 'req-persist',
      timestampMs: NOW,
    });
    const match = await matchJoinRequest({
      rooms: { [hostRoom.roomId]: hostRoom },
      hostId: host.authorId,
      senderId: request.senderId,
      displayName: request.displayName,
      requestId: request.requestId,
      timestampMs: request.timestampMs,
      proofHex: request.proofHex!,
      nowMs: NOW,
    });
    expect(match.status).toBe('ok');
    if (match.status !== 'ok') throw new Error('expected an open room');
    const approval = await createHostJoinApproval({
      room: match.room,
      hostIdentity: host,
      request,
      nowMs: NOW,
    });
    const accept = await buildJoinAcceptPacket({
      room: match.room,
      senderIdentity: host,
      request,
      approval,
      nowMs: NOW,
    });
    const acceptSerialized = JSON.stringify(accept);
    expect(acceptSerialized).not.toContain(roomKey);
    expect(acceptSerialized).not.toContain(canonical(joinCode));
    expect(acceptSerialized).not.toContain(grouped(joinCode));
  });
});
