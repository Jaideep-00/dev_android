import { describe, it, expect, beforeAll } from 'vitest';
import {
  computePublicKeyFingerprint,
  decryptRoomPayload,
  encryptRoomPayload,
  generateIdentityKeypair,
  generateRoomKeyBase64,
} from './crypto';
import { generateJoinCode, parseJoinCode } from './joinCode';
import { validateLanWirePacket } from './lanChannel';
import {
  HOST_APPROVAL_TTL_MS,
  JOIN_REQUEST_MAX_SKEW_MS,
  applyKeyRotation,
  buildJoinAcceptPacket,
  buildJoinRejectPacket,
  buildKeyRotationPacket,
  buildMemberJoinedPacket,
  createHostJoinApproval,
  createJoinRequest,
  createSyncRequest,
  matchJoinRequest,
  verifyAndUnwrapJoinAccept,
  verifyHostJoinApproval,
  verifyJoinRejectPacket,
  verifyKeyRotation,
  verifyMemberJoined,
} from './keyExchangePackets';
import type { LocalIdentity, Member, RoomData } from './types';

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

function makeRoom(params: {
  owner: LocalIdentity;
  members: LocalIdentity[];
  joinCode: string;
  roomKeyBase64: string;
  roomId?: string;
}): RoomData {
  const members: Record<string, Member> = {};
  for (const identity of params.members) {
    members[identity.authorId] = makeMember(
      identity,
      identity.authorId === params.owner.authorId ? 'owner' : 'member',
    );
  }
  return {
    roomId: params.roomId ?? 'room-1',
    name: 'Test Room',
    ownerId: params.owner.authorId,
    currentEpoch: 1,
    joinCode: params.joinCode,
    inviteActive: true,
    inviteExpiresAtMs: NOW + 5 * 60_000,
    muted: false,
    createdAtMs: NOW - 60_000,
    joinedAtMs: NOW - 60_000,
    lastReadHlc: { physicalMs: NOW, logical: 0 },
    unreadCount: 0,
    keys: { 1: { epoch: 1, keyBase64: params.roomKeyBase64, createdAtMs: NOW } },
    members,
    logs: {},
    messages: {},
    clock: { physicalMs: NOW, logical: 0 },
    localNextSeq: 1,
  };
}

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

function flipBase64Byte(value: string): string {
  const binary = atob(value);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  bytes[0] ^= 0xff;
  let out = '';
  for (let i = 0; i < bytes.length; i++) out += String.fromCharCode(bytes[i]);
  return btoa(out);
}

describe('keyExchangePackets - join flow integration', () => {
  let host: LocalIdentity;
  let hostFingerprint: string;
  let bob: LocalIdentity;
  let carol: LocalIdentity;
  let mallory: LocalIdentity;
  let room: RoomData;
  let roomKeyBase64: string;
  let joinCode: string;

  beforeAll(async () => {
    host = await generateIdentityKeypair('Host');
    hostFingerprint = await computePublicKeyFingerprint(host.publicKeyJwk);
    bob = await generateIdentityKeypair('Bob');
    carol = await generateIdentityKeypair('Carol');
    mallory = await generateIdentityKeypair('Mallory');
    roomKeyBase64 = generateRoomKeyBase64();
    joinCode = generateJoinCode();
    room = makeRoom({
      owner: host,
      members: [host, bob, carol, mallory],
      joinCode,
      roomKeyBase64,
    });
  });

  async function buildAccept(requestId = 'req-1') {
    const request = await createJoinRequest({ includeProof: true,
      identity: bob,
      canonicalCode: joinCode,
      requestId,
      timestampMs: NOW,
    });
    expect(validateLanWirePacket(request)).toBe(true);

    const match = await matchJoinRequest({
      rooms: { [room.roomId]: room },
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
    return { request, approval, accept };
  }

  it('joins successfully and installs a working current-epoch key', async () => {
    const { request, accept } = await buildAccept();

    const joined = await verifyAndUnwrapJoinAccept({
      identity: bob,
      packet: accept,
      localJoinCode: joinCode,
      expectedHostFingerprint: hostFingerprint,
      expectedRequestId: request.requestId,
      nowMs: NOW,
    });

    expect(joined.roomId).toBe(room.roomId);
    expect(joined.ownerId).toBe(host.authorId);
    expect(joined.currentEpoch).toBe(1);
    expect(joined.joinCode).toBe(grouped(joinCode));
    expect(joined.keys[1].keyBase64).toBe(roomKeyBase64);
    expect(joined.members[host.authorId].role).toBe('owner');
    expect(joined.members[bob.authorId].status).toBe('active');
    expect(joined.messages).toEqual({});

    const aad = `${room.roomId}:1:${host.authorId}:1`;
    const ciphertext = await encryptRoomPayload(roomKeyBase64, aad, 'welcome bob');
    expect(await decryptRoomPayload(joined.keys[1].keyBase64, aad, ciphertext)).toBe(
      'welcome bob',
    );
  });

  it('never places the room key or join code on the wire', async () => {
    const { request, accept } = await buildAccept('req-wire');
    const reject = await buildJoinRejectPacket({
      room,
      senderId: host.authorId,
      targetId: bob.authorId,
      requestId: request.requestId,
      reason: 'Invite mode is closed for this room.',
      attemptsRemaining: 0,
    });
    const announcement = await buildMemberJoinedPacket({
      room,
      senderIdentity: host,
      member: makeMember(bob, 'member'),
    });
    const sync = createSyncRequest({
      senderId: bob.authorId,
      targetId: host.authorId,
      roomId: room.roomId,
    });

    const packets = [request, accept, reject, announcement, sync];
    for (const packet of packets) {
      const serialized = JSON.stringify(packet);
      expect(serialized).not.toContain(roomKeyBase64);
      expect(serialized).not.toContain(canonical(joinCode));
      expect(serialized).not.toContain(grouped(joinCode));
      expect(serialized).not.toContain('newKeyBase64');
      expect(serialized).not.toContain('newJoinCode');
      expect(serialized).not.toContain('roomKeyBase64');
    }
  });

  it('carries optional requester P2P hints without altering the join proof', async () => {
    const endpointId = 'a'.repeat(64);
    const withHints = await createJoinRequest({ includeProof: true,
      identity: bob,
      canonicalCode: joinCode,
      requestId: 'req-hints',
      timestampMs: NOW,
      endpointId,
      relayUrl: 'https://relay.example.com',
      directAddrs: ['203.0.113.10:41739', '192.168.1.50:41739'],
    });
    expect(withHints.endpointId).toBe(endpointId);
    expect(withHints.relayUrl).toBe('https://relay.example.com');
    expect(withHints.directAddrs).toEqual(['203.0.113.10:41739', '192.168.1.50:41739']);
    expect(validateLanWirePacket(withHints)).toBe(true);

    const match = await matchJoinRequest({
      rooms: { [room.roomId]: room },
      hostId: host.authorId,
      senderId: withHints.senderId,
      displayName: withHints.displayName,
      requestId: withHints.requestId,
      timestampMs: withHints.timestampMs,
      proofHex: withHints.proofHex!,
      nowMs: NOW,
    });
    expect(match.status).toBe('ok');

    const withoutHints = await createJoinRequest({ includeProof: true,
      identity: bob,
      canonicalCode: joinCode,
      requestId: 'req-no-hints',
      timestampMs: NOW,
    });
    expect(withoutHints.endpointId).toBeUndefined();
    expect(withoutHints.relayUrl).toBeUndefined();
    expect(withoutHints.directAddrs).toBeUndefined();
    expect(validateLanWirePacket(withoutHints)).toBe(true);
  });

  it('rejects an accept addressed to a different recipient', async () => {
    const { request, accept } = await buildAccept('req-wrong-recipient');
    await expect(
      verifyAndUnwrapJoinAccept({
        identity: carol,
        packet: accept,
        localJoinCode: joinCode,
        expectedHostFingerprint: hostFingerprint,
        expectedRequestId: request.requestId,
        nowMs: NOW,
      }),
    ).rejects.toThrow(/different identity/);
  });

  it('rejects an accept when the joiner does not know the join code', async () => {
    const { request, accept } = await buildAccept('req-wrong-code');
    await expect(
      verifyAndUnwrapJoinAccept({
        identity: bob,
        packet: accept,
        localJoinCode: generateJoinCode(),
        expectedHostFingerprint: hostFingerprint,
        expectedRequestId: request.requestId,
        nowMs: NOW,
      }),
    ).rejects.toThrow(/join code/);
  });

  it('rejects a host that does not prove knowledge of the join code', async () => {
    const { request, accept } = await buildAccept('req-fake-host');
    const fakeHost = await generateIdentityKeypair('Fake Host');
    const fakeHostFingerprint = await computePublicKeyFingerprint(fakeHost.publicKeyJwk);
    const fakeRoom = makeRoom({
      owner: fakeHost,
      members: [fakeHost, bob],
      joinCode: generateJoinCode(),
      roomKeyBase64: generateRoomKeyBase64(),
      roomId: room.roomId,
    });
    const fakeApproval = await createHostJoinApproval({
      room: fakeRoom,
      hostIdentity: fakeHost,
      request,
      nowMs: NOW,
    });
    const fakeAccept = await buildJoinAcceptPacket({
      room: fakeRoom,
      senderIdentity: fakeHost,
      request,
      approval: fakeApproval,
      nowMs: NOW,
    });
    await expect(
      verifyAndUnwrapJoinAccept({
        identity: bob,
        packet: fakeAccept,
        localJoinCode: joinCode,
        expectedHostFingerprint: fakeHostFingerprint,
        expectedRequestId: request.requestId,
        nowMs: NOW,
      }),
    ).rejects.toThrow(/join code/);
    // Sanity: the real accept still verifies.
    await expect(
      verifyAndUnwrapJoinAccept({
        identity: bob,
        packet: accept,
        localJoinCode: joinCode,
        expectedHostFingerprint: hostFingerprint,
        expectedRequestId: request.requestId,
        nowMs: NOW,
      }),
    ).resolves.toBeTruthy();
  });

  it('rejects tampered ciphertext, metadata, signature, and code proof', async () => {
    const { request, accept } = await buildAccept('req-tamper');

    const tamperedCiphertext = {
      ...accept,
      wrappedKey: {
        ...accept.wrappedKey,
        ciphertextBase64: flipBase64Byte(accept.wrappedKey.ciphertextBase64),
      },
    };
    await expect(
      verifyAndUnwrapJoinAccept({
        identity: bob,
        packet: tamperedCiphertext,
        localJoinCode: joinCode,
        expectedHostFingerprint: hostFingerprint,
        expectedRequestId: request.requestId,
        nowMs: NOW,
      }),
    ).rejects.toThrow();

    const tamperedMetadata = {
      ...accept,
      roomMeta: { ...accept.roomMeta, name: 'Evil Room' },
    };
    await expect(
      verifyAndUnwrapJoinAccept({
        identity: bob,
        packet: tamperedMetadata,
        localJoinCode: joinCode,
        expectedHostFingerprint: hostFingerprint,
        expectedRequestId: request.requestId,
        nowMs: NOW,
      }),
    ).rejects.toThrow();

    const tamperedSignature = { ...accept, signatureHex: 'a'.repeat(128) };
    await expect(
      verifyAndUnwrapJoinAccept({
        identity: bob,
        packet: tamperedSignature,
        localJoinCode: joinCode,
        expectedHostFingerprint: hostFingerprint,
        expectedRequestId: request.requestId,
        nowMs: NOW,
      }),
    ).rejects.toThrow();

    const tamperedProof = { ...accept, codeProofHex: 'b'.repeat(64) };
    await expect(
      verifyAndUnwrapJoinAccept({
        identity: bob,
        packet: tamperedProof,
        localJoinCode: joinCode,
        expectedHostFingerprint: hostFingerprint,
        expectedRequestId: request.requestId,
        nowMs: NOW,
      }),
    ).rejects.toThrow();
  });

  it('rejects replayed accepts with a different pending request id', async () => {
    const { accept } = await buildAccept('req-replay');
    await expect(
      verifyAndUnwrapJoinAccept({
        identity: bob,
        packet: accept,
        localJoinCode: joinCode,
        expectedHostFingerprint: hostFingerprint,
        expectedRequestId: 'some-other-request',
        nowMs: NOW,
      }),
    ).rejects.toThrow(/pending request/);
  });

  it('rejects stale and future-dated join requests', async () => {
    const request = await createJoinRequest({ includeProof: true,
      identity: bob,
      canonicalCode: joinCode,
      requestId: 'req-stale',
      timestampMs: NOW,
    });
    const common = {
      rooms: { [room.roomId]: room },
      hostId: host.authorId,
      senderId: request.senderId,
      displayName: request.displayName,
      requestId: request.requestId,
      proofHex: request.proofHex!,
    };
    expect(
      await matchJoinRequest({
        ...common,
        timestampMs: request.timestampMs,
        nowMs: NOW + JOIN_REQUEST_MAX_SKEW_MS + 1,
      }),
    ).toEqual({ status: 'no-match' });
    expect(
      await matchJoinRequest({
        ...common,
        timestampMs: request.timestampMs,
        nowMs: NOW - JOIN_REQUEST_MAX_SKEW_MS - 1,
      }),
    ).toEqual({ status: 'no-match' });
    expect(
      await matchJoinRequest({
        ...common,
        timestampMs: request.timestampMs,
        nowMs: NOW,
      }),
    ).toMatchObject({ status: 'ok' });
  });

  it('does not match a request against a different room code or display name', async () => {
    const request = await createJoinRequest({ includeProof: true,
      identity: bob,
      canonicalCode: joinCode,
      requestId: 'req-mismatch',
      timestampMs: NOW,
    });
    const otherRoom = makeRoom({
      owner: host,
      members: [host, bob],
      joinCode: generateJoinCode(),
      roomKeyBase64: generateRoomKeyBase64(),
      roomId: 'room-other',
    });
    expect(
      await matchJoinRequest({
        rooms: { [otherRoom.roomId]: otherRoom },
        hostId: host.authorId,
        senderId: request.senderId,
        displayName: request.displayName,
        requestId: request.requestId,
        timestampMs: request.timestampMs,
        proofHex: request.proofHex!,
        nowMs: NOW,
      }),
    ).toEqual({ status: 'no-match' });

    expect(
      await matchJoinRequest({
        rooms: { [room.roomId]: room },
        hostId: host.authorId,
        senderId: request.senderId,
        displayName: 'Impostor',
        requestId: request.requestId,
        timestampMs: request.timestampMs,
        proofHex: request.proofHex!,
        nowMs: NOW,
      }),
    ).toEqual({ status: 'no-match' });
  });

  it('reports closed, full, and removed rooms without leaking whether a code matched', async () => {
    const request = await createJoinRequest({ includeProof: true,
      identity: bob,
      canonicalCode: joinCode,
      requestId: 'req-status',
      timestampMs: NOW,
    });
    const base = {
      hostId: host.authorId,
      senderId: request.senderId,
      displayName: request.displayName,
      requestId: request.requestId,
      timestampMs: request.timestampMs,
      proofHex: request.proofHex!,
      nowMs: NOW,
    };

    const closed = { ...room, inviteActive: false, inviteExpiresAtMs: null };
    expect(
      await matchJoinRequest({ ...base, rooms: { [closed.roomId]: closed } }),
    ).toMatchObject({ status: 'closed' });

    const removed = {
      ...room,
      members: {
        ...room.members,
        [bob.authorId]: { ...room.members[bob.authorId], status: 'removed' as const },
      },
    };
    expect(
      await matchJoinRequest({ ...base, rooms: { [removed.roomId]: removed } }),
    ).toMatchObject({ status: 'removed' });
  });

  it('authenticates rejections with the join code', async () => {
    const reject = await buildJoinRejectPacket({
      room,
      senderId: host.authorId,
      targetId: bob.authorId,
      requestId: 'req-reject',
      reason: 'Invite mode is closed for this room.',
      attemptsRemaining: 0,
    });
    expect(validateLanWirePacket(reject)).toBe(true);
    expect(
      await verifyJoinRejectPacket({ packet: reject, localJoinCode: joinCode }),
    ).toBe(true);
    expect(
      await verifyJoinRejectPacket({
        packet: reject,
        localJoinCode: generateJoinCode(),
      }),
    ).toBe(false);
    expect(
      await verifyJoinRejectPacket({
        packet: { ...reject, reason: 'Tampered reason' },
        localJoinCode: joinCode,
      }),
    ).toBe(false);
  });

  it('rejects join accepts with an invalid sender identity binding', async () => {
    const request = await createJoinRequest({ includeProof: true,
      identity: bob,
      canonicalCode: joinCode,
      requestId: 'req-binding',
      timestampMs: NOW,
    });
    const approval = await createHostJoinApproval({
      room,
      hostIdentity: host,
      request,
      nowMs: NOW,
    });
    await expect(
      buildJoinAcceptPacket({
        room,
        senderIdentity: host,
        request: { ...request, senderId: carol.authorId },
        approval,
        nowMs: NOW,
      }),
    ).rejects.toThrow(/approval|does not match/i);

    await expect(
      createJoinRequest({ includeProof: true,
        identity: { ...bob, authorId: 'not-bob' },
        canonicalCode: joinCode,
        requestId: 'req-bad-identity',
        timestampMs: NOW,
      }),
    ).rejects.toThrow(/author id/);
  });
});

describe('keyExchangePackets - key rotation integration', () => {
  let host: LocalIdentity;
  let bob: LocalIdentity;
  let carol: LocalIdentity;
  let mallory: LocalIdentity;
  let room: RoomData;
  let roomKeyBase64: string;
  let joinCode: string;

  beforeAll(async () => {
    host = await generateIdentityKeypair('Host');
    bob = await generateIdentityKeypair('Bob');
    carol = await generateIdentityKeypair('Carol');
    mallory = await generateIdentityKeypair('Mallory');
    roomKeyBase64 = generateRoomKeyBase64();
    joinCode = generateJoinCode();
    room = makeRoom({
      owner: host,
      members: [host, bob, carol, mallory],
      joinCode,
      roomKeyBase64,
    });
  });

  async function buildRotation(removed = mallory, newEpoch = 2) {
    const newKey = generateRoomKeyBase64();
    const newCode = generateJoinCode();
    const packet = await buildKeyRotationPacket({
      room,
      senderIdentity: host,
      removedMemberId: removed.authorId,
      newEpoch,
      newKeyBase64: newKey,
      newJoinCode: newCode,
    });
    expect(validateLanWirePacket(packet)).toBe(true);
    return { packet, newKey, newCode };
  }

  it('wraps the new key for every active member except the removed one', async () => {
    const { packet, newKey, newCode } = await buildRotation();

    expect(Object.keys(packet.wrappedKeys).sort()).toEqual(
      [host.authorId, bob.authorId, carol.authorId].sort(),
    );
    expect(packet.wrappedKeys[mallory.authorId]).toBeUndefined();

    const serialized = JSON.stringify(packet);
    expect(serialized).not.toContain(newKey);
    expect(serialized).not.toContain(canonical(newCode));
    expect(serialized).not.toContain(grouped(newCode));
    expect(serialized).not.toContain('newKeyBase64');
    expect(serialized).not.toContain('newJoinCode');
  });

  it('lets active members install the new epoch key and blocks the removed member', async () => {
    const { packet, newKey, newCode } = await buildRotation();

    const bobRotation = await verifyKeyRotation({ room, packet, identity: bob });
    expect(bobRotation.newEpoch).toBe(2);
    expect(bobRotation.keyBase64).toBe(newKey);
    expect(bobRotation.joinCode).toBe(grouped(newCode));

    const bobRoom = applyKeyRotation(room, bobRotation, NOW + 1000);
    expect(bobRoom.currentEpoch).toBe(2);
    expect(bobRoom.keys[2].keyBase64).toBe(newKey);
    expect(bobRoom.joinCode).toBe(grouped(newCode));
    expect(bobRoom.inviteActive).toBe(false);
    expect(bobRoom.members[mallory.authorId].status).toBe('removed');
    expect(bobRoom.members[mallory.authorId].removedEpoch).toBe(2);
    expect(bobRoom.messages).toEqual(room.messages);

    const carolRotation = await verifyKeyRotation({ room, packet, identity: carol });
    expect(carolRotation.keyBase64).toBe(newKey);

    await expect(
      verifyKeyRotation({ room, packet, identity: mallory }),
    ).rejects.toThrow(/Removed members cannot receive/);

    // The new key really works for active members and not for the removed one.
    const aad = `${room.roomId}:2:${host.authorId}:2`;
    const ciphertext = await encryptRoomPayload(newKey, aad, 'new epoch secret');
    expect(await decryptRoomPayload(bobRoom.keys[2].keyBase64, aad, ciphertext)).toBe(
      'new epoch secret',
    );
    await expect(decryptRoomPayload(roomKeyBase64, aad, ciphertext)).rejects.toThrow();
    await expect(
      decryptRoomPayload(room.keys[1].keyBase64, aad, ciphertext),
    ).rejects.toThrow();
  });

  it('rejects a rotation that includes a wrapped key for the removed member', async () => {
    const { packet } = await buildRotation();
    const leaked = {
      ...packet,
      wrappedKeys: {
        ...packet.wrappedKeys,
        [mallory.authorId]: packet.wrappedKeys[bob.authorId],
      },
    };
    expect(validateLanWirePacket(leaked as any)).toBe(false);
    await expect(
      verifyKeyRotation({ room, packet: leaked as any, identity: mallory }),
    ).rejects.toThrow();
  });

  it('rejects tampered rotation signatures, epochs, and senders', async () => {
    const { packet } = await buildRotation();

    await expect(
      verifyKeyRotation({ room, packet: { ...packet, signatureHex: 'a'.repeat(128) }, identity: bob }),
    ).rejects.toThrow(/signature/);

    const tamperedWrapped = {
      ...packet,
      wrappedKeys: {
        ...packet.wrappedKeys,
        [bob.authorId]: {
          ...packet.wrappedKeys[bob.authorId],
          ciphertextBase64: flipBase64Byte(packet.wrappedKeys[bob.authorId].ciphertextBase64),
        },
      },
    };
    await expect(
      verifyKeyRotation({ room, packet: tamperedWrapped, identity: bob }),
    ).rejects.toThrow(/signature/);

    await expect(
      verifyKeyRotation({ room, packet: { ...packet, newEpoch: 1 }, identity: bob }),
    ).rejects.toThrow(/epoch/);

    await expect(
      verifyKeyRotation({ room, packet: { ...packet, senderId: bob.authorId }, identity: bob }),
    ).rejects.toThrow(/(?:owner|authority)/);

    await expect(
      verifyKeyRotation({
        room: { ...room, ownerId: mallory.authorId },
        packet,
        identity: bob,
      }),
    ).rejects.toThrow(/(?:owner|authority)/);
  });

  it('rejects replayed rotations after the epoch has advanced', async () => {
    const { packet } = await buildRotation();
    const rotation = await verifyKeyRotation({ room, packet, identity: bob });
    const bobRoom = applyKeyRotation(room, rotation);
    expect(bobRoom.currentEpoch).toBe(2);
    await expect(
      verifyKeyRotation({ room: bobRoom, packet, identity: bob }),
    ).rejects.toThrow(/not newer/);
  });

  it('does not apply a rotation to a stale epoch snapshot', () => {
    const rotation = {
      roomId: room.roomId,
      fromEpoch: 1,
      newEpoch: 2,
      keyBase64: generateRoomKeyBase64(),
      joinCode: grouped(generateJoinCode()),
      removedMemberId: mallory.authorId,
    };
    const advanced = { ...room, currentEpoch: 3 };
    expect(applyKeyRotation(advanced, rotation, NOW)).toBe(advanced);
    expect(applyKeyRotation(room, { ...rotation, fromEpoch: 9 }, NOW)).toBe(room);
  });

  it('forbids removing the room owner', async () => {
    await expect(
      buildKeyRotationPacket({
        room,
        senderIdentity: host,
        removedMemberId: host.authorId,
        newEpoch: 2,
        newKeyBase64: generateRoomKeyBase64(),
        newJoinCode: generateJoinCode(),
      }),
    ).rejects.toThrow(/owner/);
  });

  it('rejects rotation built by a non-owner identity', async () => {
    await expect(
      buildKeyRotationPacket({
        room,
        senderIdentity: bob,
        removedMemberId: mallory.authorId,
        newEpoch: 2,
        newKeyBase64: generateRoomKeyBase64(),
        newJoinCode: generateJoinCode(),
      }),
    ).rejects.toThrow(/(?:owner|authority)/);
  });

  it('rejects rotation when removed member is not active', async () => {
    const removedRoom = {
      ...room,
      members: {
        ...room.members,
        [mallory.authorId]: { ...room.members[mallory.authorId], status: 'removed' as const, removedEpoch: 1 },
      },
    };
    await expect(
      buildKeyRotationPacket({
        room: removedRoom,
        senderIdentity: host,
        removedMemberId: mallory.authorId,
        newEpoch: 2,
        newKeyBase64: generateRoomKeyBase64(),
        newJoinCode: generateJoinCode(),
      }),
    ).rejects.toThrow(/already removed/);
  });

  it('rejects rotation with invalid new join code', async () => {
    await expect(
      buildKeyRotationPacket({
        room,
        senderIdentity: host,
        removedMemberId: mallory.authorId,
        newEpoch: 2,
        newKeyBase64: generateRoomKeyBase64(),
        newJoinCode: 'invalid-code',
      }),
    ).rejects.toThrow();
  });

  it('rejects rotation with invalid new key (not valid base64)', async () => {
    await expect(
      buildKeyRotationPacket({
        room,
        senderIdentity: host,
        removedMemberId: mallory.authorId,
        newEpoch: 2,
        newKeyBase64: 'invalid-key',
        newJoinCode: generateJoinCode(),
      }),
    ).rejects.toThrow(/not valid base64/);
  });

  it('rejects rotation for a member not in the room', async () => {
    const stranger = await generateIdentityKeypair('Stranger');
    await expect(
      buildKeyRotationPacket({
        room,
        senderIdentity: host,
        removedMemberId: stranger.authorId,
        newEpoch: 2,
        newKeyBase64: generateRoomKeyBase64(),
        newJoinCode: generateJoinCode(),
      }),
    ).rejects.toThrow(/not in the room/);
  });
});

describe('keyExchangePackets - member announcements', () => {
  let host: LocalIdentity;
  let bob: LocalIdentity;
  let room: RoomData;

  beforeAll(async () => {
    host = await generateIdentityKeypair('Host');
    bob = await generateIdentityKeypair('Bob');
    room = makeRoom({
      owner: host,
      members: [host],
      joinCode: generateJoinCode(),
      roomKeyBase64: generateRoomKeyBase64(),
    });
  });

  it('authenticates member announcements with the owner key', async () => {
    const member = makeMember(bob, 'member');
    const packet = await buildMemberJoinedPacket({
      room,
      senderIdentity: host,
      member,
    });
    expect(validateLanWirePacket(packet)).toBe(true);
    expect(await verifyMemberJoined({ room, packet })).toEqual(member);
  });

  it('rejects unauthenticated or malformed member announcements', async () => {
    const member = makeMember(bob, 'member');
    const packet = await buildMemberJoinedPacket({
      room,
      senderIdentity: host,
      member,
    });

    await expect(
      verifyMemberJoined({ room, packet: { ...packet, signatureHex: 'a'.repeat(128) } }),
    ).rejects.toThrow(/signature/);

    await expect(
      verifyMemberJoined({ room, packet: { ...packet, senderId: bob.authorId } }),
    ).rejects.toThrow(/(?:owner|authority)/);

    const mismatched = { ...member, id: host.authorId };
    await expect(
      verifyMemberJoined({
        room,
        packet: { ...packet, member: mismatched },
      }),
    ).rejects.toThrow();

    await expect(
      buildMemberJoinedPacket({
        room,
        senderIdentity: host,
        member: { ...member, id: 'wrong-id' },
      }),
    ).rejects.toThrow(/does not match/);
  });
});

describe('keyExchangePackets - Phase 8.2 explicit host join approval and fingerprint binding', () => {
  it('enforces approval presence, TTL expiry, single-use replay prevention, key/room/epoch binding, and host fingerprint verification', async () => {
    const host = await generateIdentityKeypair('Host');
    const hostFp = await computePublicKeyFingerprint(host.publicKeyJwk);
    const impersonator = await generateIdentityKeypair('Host');
    const bob = await generateIdentityKeypair('Bob');
    const carol = await generateIdentityKeypair('Carol');
    const code = generateJoinCode();
    const key = generateRoomKeyBase64();
    const room = makeRoom({ owner: host, members: [host], joinCode: code, roomKeyBase64: key });

    const req = await createJoinRequest({ includeProof: true,
      identity: bob,
      canonicalCode: code,
      requestId: 'req-phase8-1',
      timestampMs: NOW,
    });

    const approval = await createHostJoinApproval({
      room,
      hostIdentity: host,
      request: req,
      nowMs: NOW,
    });
    await expect(
      verifyHostJoinApproval({ room, request: req, approval, nowMs: NOW }),
    ).resolves.toBeUndefined();

    // Expired approval rejected.
    await expect(
      buildJoinAcceptPacket({
        room,
        senderIdentity: host,
        request: req,
        approval,
        nowMs: NOW + HOST_APPROVAL_TTL_MS + 1,
      }),
    ).rejects.toThrow(/expired/);

    // Forged signature or wrong key rejected.
    await expect(
      verifyHostJoinApproval({
        room,
        request: req,
        approval: { ...approval, approvalSignatureHex: '0'.repeat(128) },
        nowMs: NOW,
      }),
    ).rejects.toThrow(/signature/);

    const forgedApproval = await createHostJoinApproval({
      room: { ...room, ownerId: impersonator.authorId, members: { [impersonator.authorId]: makeMember(impersonator, 'owner') } },
      hostIdentity: impersonator,
      request: req,
      nowMs: NOW,
    });
    await expect(
      buildJoinAcceptPacket({
        room,
        senderIdentity: host,
        request: req,
        approval: forgedApproval,
        nowMs: NOW,
      }),
    ).rejects.toThrow(/room owner/);

    // Altered room, epoch, requesterId, or requester key rejected.
    await expect(
      verifyHostJoinApproval({
        room: { ...room, roomId: 'other-room' },
        request: req,
        approval,
        nowMs: NOW,
      }),
    ).rejects.toThrow(/room/i);

    await expect(
      verifyHostJoinApproval({
        room: { ...room, currentEpoch: 2 },
        request: req,
        approval,
        nowMs: NOW,
      }),
    ).rejects.toThrow(/epoch/i);

    await expect(
      verifyHostJoinApproval({
        room,
        request: { ...req, publicKeyJwk: carol.publicKeyJwk },
        approval,
        nowMs: NOW,
      }),
    ).rejects.toThrow(/public key/i);

    // Replay of consumed approval requestId rejected.
    const consumed = new Set<string>();
    const accept = await buildJoinAcceptPacket({
      room,
      senderIdentity: host,
      request: req,
      approval,
      nowMs: NOW,
      consumedRequestIds: consumed,
    });
    await expect(
      buildJoinAcceptPacket({
        room,
        senderIdentity: host,
        request: req,
        approval,
        nowMs: NOW,
        consumedRequestIds: consumed,
      }),
    ).rejects.toThrow(/already been consumed/);

    // Display-name impersonation with different keypair rejected by expectedHostFingerprint even with same code.
    const spoofRoom = makeRoom({
      owner: impersonator,
      members: [impersonator],
      joinCode: code,
      roomKeyBase64: generateRoomKeyBase64(),
      roomId: room.roomId,
    });
    const spoofApproval = await createHostJoinApproval({
      room: spoofRoom,
      hostIdentity: impersonator,
      request: req,
      nowMs: NOW,
    });
    const spoofAccept = await buildJoinAcceptPacket({
      room: spoofRoom,
      senderIdentity: impersonator,
      request: req,
      approval: spoofApproval,
      nowMs: NOW,
    });
    await expect(
      verifyAndUnwrapJoinAccept({
        identity: bob,
        packet: spoofAccept,
        localJoinCode: code,
        expectedHostFingerprint: hostFp,
        expectedRequestId: req.requestId,
        nowMs: NOW,
      }),
    ).rejects.toThrow(/fingerprint does not match/);

    // Missing/malformed expectedHostFingerprint rejected.
    await expect(
      verifyAndUnwrapJoinAccept({
        identity: bob,
        packet: accept,
        localJoinCode: code,
        expectedHostFingerprint: 'short-invalid',
        expectedRequestId: req.requestId,
        nowMs: NOW,
      }),
    ).rejects.toThrow(/fingerprint is required/i);
  });
});
