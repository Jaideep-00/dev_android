import { describe, it, expect, beforeAll } from 'vitest';
import {
  decryptRoomPayload,
  encryptRoomPayload,
  generateIdentityKeypair,
  generateRoomKeyBase64,
} from './crypto';
import { generateJoinCode, parseJoinCode } from './joinCode';
import {
  applyKeyRotation,
  applySelfRemovalNotice,
  buildJoinAcceptPacket,
  buildKeyRotateAckPacket,
  buildKeyRotationPacket,
  buildMemberJoinedPacket,
  createHostJoinApproval,
  createJoinRequest,
  createSyncRequest,
  getCatchUpPacketsForPeer,
  getPendingRotationPacketsForRetry,
  markRotationAcked,
  matchJoinRequest,
  verifyKeyRotateAckPacket,
  verifyKeyRotation,
  verifyMemberJoined,
  verifySelfRemovalNotice,
} from './keyExchangePackets';
import {
  EMERGENCY_REKEY_SENTINEL_ID,
  buildDataPacket,
  validateLanWirePacket,
  wireMessageToMessage,
} from './lanChannel';
import { executeEmergencyRekey, executeMemberRemoval } from './memberRemoval';
import { signMessage, verifyMessage } from './messageAuth';
import { INITIAL_DIAGNOSTICS } from './seed';
import {
  buildHaveSummary,
  computeWants,
  createEmptyLogState,
  filterMessagesForSync,
  ingestMessage,
  recordSequence,
} from './sync';
import type { LocalIdentity, Member, Message, RoomData } from './types';

const NOW = 1_700_000_000_000;

function canonical(code: string): string {
  const parsed = parseJoinCode(code);
  if (!parsed.ok) throw new Error(parsed.error);
  return parsed.canonical;
}

function grouped(code: string): string {
  const parsed = parseJoinCode(code);
  if (!parsed.ok) throw new Error(parsed.error);
  return parsed.grouped;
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

function makeMember(identity: LocalIdentity, role: 'owner' | 'member', joinedEpoch = 1): Member {
  return {
    id: identity.authorId,
    displayName: identity.displayName,
    role,
    status: 'active',
    joinedEpoch,
    presence: 'connected',
    lanIp: identity.listenAddr,
    publicKeyJwk: identity.publicKeyJwk,
  };
}

function makeRoom(
  owner: LocalIdentity,
  members: LocalIdentity[],
  joinCode: string,
  roomKeyBase64: string,
  roomId = 'room-phase4',
): RoomData {
  const memberMap: Record<string, Member> = {};
  for (const m of members) {
    memberMap[m.authorId] = makeMember(m, m.authorId === owner.authorId ? 'owner' : 'member');
  }
  return {
    roomId,
    name: 'Phase 4 Security Room',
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
    keys: { 1: { epoch: 1, keyBase64: roomKeyBase64, createdAtMs: NOW } },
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
  const msg: Message = {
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
    deliveredTo: 3,
  };
  msg.signatureHex = await signMessage(author.privateKeyJwk, msg);
  return msg;
}

function storeMessage(room: RoomData, msg: Message): RoomData {
  return {
    ...room,
    logs: {
      ...room.logs,
      [msg.authorId]: recordSequence(
        room.logs[msg.authorId] ?? createEmptyLogState(),
        msg.sequence,
      ).next,
    },
    messages: { ...room.messages, [msg.id]: msg },
  };
}

describe('Phase 4 - Secure Member Removal and Room-Key Rotation', () => {
  let host: LocalIdentity;
  let bob: LocalIdentity;
  let carol: LocalIdentity;
  let dave: LocalIdentity;
  let mallory: LocalIdentity;
  let epoch1Key: string;
  let epoch1Code: string;

  beforeAll(async () => {
    host = await generateIdentityKeypair('Host');
    bob = await generateIdentityKeypair('Bob');
    carol = await generateIdentityKeypair('Carol');
    dave = await generateIdentityKeypair('Dave');
    mallory = await generateIdentityKeypair('Mallory');
    epoch1Key = generateRoomKeyBase64();
    epoch1Code = generateJoinCode();
  });

  it('rejects unauthorized member removal attempts (build and verify)', async () => {
    const room = makeRoom(host, [host, bob, carol, mallory], epoch1Code, epoch1Key);
    const newKey = generateRoomKeyBase64();
    const newCode = generateJoinCode();

    // Non-owner cannot build a valid rotation packet.
    await expect(
      buildKeyRotationPacket({
        room,
        senderIdentity: bob,
        removedMemberId: mallory.authorId,
        newEpoch: 2,
        newKeyBase64: newKey,
        newJoinCode: newCode,
      }),
    ).rejects.toThrow(/(?:Only the room owner|authority)/);

    // Forged rotation signed by Bob but claiming senderId = host fails verification.
    const forgedRoom: RoomData = {
      ...room,
      ownerId: bob.authorId,
      members: {
        ...room.members,
        [bob.authorId]: { ...room.members[bob.authorId], role: 'owner' },
      },
    };
    const forgedByBob = await buildKeyRotationPacket({
      room: forgedRoom,
      senderIdentity: bob,
      removedMemberId: mallory.authorId,
      newEpoch: 2,
      newKeyBase64: newKey,
      newJoinCode: newCode,
    });
    await expect(
      verifyKeyRotation({ room, packet: forgedByBob, identity: carol }),
    ).rejects.toThrow(/unauthorized|owner|remove_member/i);

    const spoofedSender = { ...forgedByBob, senderId: host.authorId };
    await expect(
      verifyKeyRotation({ room, packet: spoofedSender, identity: carol }),
    ).rejects.toThrow(/signature/);

    // Forged self-removal notice is also rejected.
    await expect(
      verifySelfRemovalNotice({ room, packet: spoofedSender, identity: mallory }),
    ).rejects.toThrow(/signature/);
  });

  it('performs authorized member removal, delivers fresh key to remaining members, and blocks removed member', async () => {
    let hostRoom = makeRoom(host, [host, bob, carol, mallory], epoch1Code, epoch1Key);
    hostRoom = storeMessage(
      hostRoom,
      await makeSignedMessage(hostRoom, host, 1, epoch1Key, 1, 'Epoch 1 pre-removal message'),
    );
    let bobRoom = makeRoom(host, [host, bob, carol, mallory], epoch1Code, epoch1Key);
    let carolRoom = makeRoom(host, [host, bob, carol, mallory], epoch1Code, epoch1Key);
    let malloryRoom = makeRoom(host, [host, bob, carol, mallory], epoch1Code, epoch1Key);

    const epoch2Key = generateRoomKeyBase64();
    const epoch2Code = generateJoinCode();
    const rotPacket = await buildKeyRotationPacket({
      room: hostRoom,
      senderIdentity: host,
      removedMemberId: mallory.authorId,
      newEpoch: 2,
      newKeyBase64: epoch2Key,
      newJoinCode: epoch2Code,
    });
    expect(validateLanWirePacket(rotPacket)).toBe(true);
    expect(Object.keys(rotPacket.wrappedKeys).sort()).toEqual(
      [host.authorId, bob.authorId, carol.authorId].sort(),
    );
    expect(rotPacket.wrappedKeys[mallory.authorId]).toBeUndefined();

    // Host applies rotation locally with pending ack tracking.
    const hostVerified = await verifyKeyRotation({ room: hostRoom, packet: rotPacket, identity: host });
    hostRoom = applyKeyRotation(hostRoom, hostVerified, NOW + 1000, {
      packet: rotPacket,
      pendingAckIds: [bob.authorId, carol.authorId],
    });
    expect(hostRoom.currentEpoch).toBe(2);
    expect(hostRoom.keys[2].keyBase64).toBe(epoch2Key);
    expect(hostRoom.members[mallory.authorId].status).toBe('removed');
    expect(hostRoom.members[mallory.authorId].removedEpoch).toBe(2);

    // Remaining active members Bob and Carol verify, apply, and send signed acks.
    const bobVerified = await verifyKeyRotation({ room: bobRoom, packet: rotPacket, identity: bob });
    bobRoom = applyKeyRotation(bobRoom, bobVerified, NOW + 1000, { packet: rotPacket });
    const carolVerified = await verifyKeyRotation({ room: carolRoom, packet: rotPacket, identity: carol });
    carolRoom = applyKeyRotation(carolRoom, carolVerified, NOW + 1000, { packet: rotPacket });

    expect(bobRoom.keys[2].keyBase64).toBe(epoch2Key);
    expect(carolRoom.keys[2].keyBase64).toBe(epoch2Key);
    expect(bobRoom.joinCode).toBe(grouped(epoch2Code));
    expect(carolRoom.joinCode).toBe(grouped(epoch2Code));

    const bobAck = await buildKeyRotateAckPacket({
      roomId: hostRoom.roomId,
      targetId: host.authorId,
      epoch: 2,
      senderIdentity: bob,
    });
    expect(validateLanWirePacket(bobAck)).toBe(true);
    expect(await verifyKeyRotateAckPacket({ room: hostRoom, packet: bobAck })).toBe(true);
    hostRoom = markRotationAcked(hostRoom, bob.authorId, 2);
    expect(hostRoom.pendingRotationAcks?.[2]).toEqual([carol.authorId]);

    const carolAck = await buildKeyRotateAckPacket({
      roomId: hostRoom.roomId,
      targetId: host.authorId,
      epoch: 2,
      senderIdentity: carol,
    });
    expect(await verifyKeyRotateAckPacket({ room: hostRoom, packet: carolAck })).toBe(true);
    hostRoom = markRotationAcked(hostRoom, carol.authorId, 2);
    expect(hostRoom.pendingRotationAcks).toBeUndefined();

    // Mallory cannot unwrap a new key; self-removal notice marks her removed locally with no epoch-2 key.
    await expect(
      verifyKeyRotation({ room: malloryRoom, packet: rotPacket, identity: mallory }),
    ).rejects.toThrow(/Removed members cannot receive/);
    const removalNotice = await verifySelfRemovalNotice({
      room: malloryRoom,
      packet: rotPacket,
      identity: mallory,
    });
    malloryRoom = applySelfRemovalNotice(malloryRoom, removalNotice);
    expect(malloryRoom.members[mallory.authorId].status).toBe('removed');
    expect(malloryRoom.keys[2]).toBeUndefined();

    // Post-rotation message uses Epoch 2 and new key: Bob & Carol read it, Mallory cannot.
    const msg2 = await makeSignedMessage(hostRoom, host, 2, epoch2Key, 2, 'Post-removal Epoch 2 secret');
    hostRoom = storeMessage(hostRoom, msg2);
    const dataPkt = buildDataPacket(host.authorId, hostRoom.roomId, msg2);
    const aad = `${dataPkt.message.roomId}:2:${host.authorId}:2`;

    const carolBody = await decryptRoomPayload(carolRoom.keys[2].keyBase64, aad, dataPkt.message.ciphertextHex);
    expect(carolBody).toBe('Post-removal Epoch 2 secret');
    const carolIngest = ingestMessage(
      carolRoom,
      INITIAL_DIAGNOSTICS,
      wireMessageToMessage(dataPkt.message, carolBody),
      await verifyMessage(host.publicKeyJwk, dataPkt.message, dataPkt.message.signatureHex),
      true,
    );
    expect(carolIngest.accepted).toBe(true);

    // Mallory cannot decrypt with Epoch 1 key.
    await expect(
      decryptRoomPayload(malloryRoom.keys[1].keyBase64, aad, dataPkt.message.ciphertextHex),
    ).rejects.toThrow();

    // Mallory cannot pull post-removal messages through want/sync or catch-up.
    const syncForMallory = filterMessagesForSync(hostRoom, mallory.authorId, [
      { authorId: host.authorId, start: 1, end: 10 },
    ]);
    expect(syncForMallory).toEqual([]);
    expect(getCatchUpPacketsForPeer(hostRoom, mallory.authorId, 1)).toEqual([]);

    // Mallory cannot rejoin even if she somehow learns the new join code.
    const rejoinReq = await createJoinRequest({ includeProof: true,
      identity: mallory,
      canonicalCode: epoch2Code,
      requestId: 'mallory-rejoin',
      timestampMs: NOW,
    });
    const reopenInviteRoom = { ...hostRoom, inviteActive: true, inviteExpiresAtMs: NOW + 60_000 };
    const rejoinMatch = await matchJoinRequest({
      rooms: { [reopenInviteRoom.roomId]: reopenInviteRoom },
      hostId: host.authorId,
      senderId: rejoinReq.senderId,
      displayName: rejoinReq.displayName,
      requestId: rejoinReq.requestId,
      timestampMs: rejoinReq.timestampMs,
      proofHex: rejoinReq.proofHex!,
      nowMs: NOW,
    });
    expect(rejoinMatch.status).toBe('removed');
    const approval = await createHostJoinApproval({
      room: reopenInviteRoom,
      hostIdentity: host,
      request: rejoinReq,
      nowMs: NOW,
    });
    await expect(
      buildJoinAcceptPacket({
        room: reopenInviteRoom,
        senderIdentity: host,
        request: rejoinReq,
        approval,
        nowMs: NOW,
      }),
    ).rejects.toThrow(/Removed members cannot rejoin/);

    // Any post-removal message sent by Mallory is dropped by active members.
    const malloryMsg = await makeSignedMessage(malloryRoom, mallory, 2, epoch1Key, 1, 'I am still here');
    const malloryIngest = ingestMessage(hostRoom, INITIAL_DIAGNOSTICS, malloryMsg, true, true);
    expect(malloryIngest.accepted).toBe(false);
    expect(malloryIngest.dropReason).toBe('removed_author');
  });

  it('rejects old-epoch messages, invalid epochs, and epoch rollback', async () => {
    let room = makeRoom(host, [host, bob, mallory], epoch1Code, epoch1Key);
    const epoch2Key = generateRoomKeyBase64();
    const epoch2Code = generateJoinCode();
    const rot2 = await buildKeyRotationPacket({
      room,
      senderIdentity: host,
      removedMemberId: mallory.authorId,
      newEpoch: 2,
      newKeyBase64: epoch2Key,
      newJoinCode: epoch2Code,
    });
    room = applyKeyRotation(room, await verifyKeyRotation({ room, packet: rot2, identity: host }), NOW);

    // Old-epoch (epoch 1) message from active member is rejected after rotation.
    const oldEpochMsg = await makeSignedMessage(room, bob, 1, epoch1Key, 1, 'Old epoch 1');
    const oldIngest = ingestMessage(room, INITIAL_DIAGNOSTICS, oldEpochMsg, true, true);
    expect(oldIngest.accepted).toBe(false);
    expect(oldIngest.dropReason).toBe('stale_epoch');

    // Invalid/future epoch (epoch 3 before rotation, epoch 0, negative epoch) is rejected.
    const futureMsg = await makeSignedMessage(room, bob, 3, epoch2Key, 2, 'Future epoch 3');
    expect(ingestMessage(room, INITIAL_DIAGNOSTICS, futureMsg, true, true).dropReason).toBe('stale_epoch');
    const zeroMsg = await makeSignedMessage(room, bob, 0, epoch2Key, 3, 'Zero epoch');
    expect(ingestMessage(room, INITIAL_DIAGNOSTICS, zeroMsg, true, true).dropReason).toBe('stale_epoch');

    // buildKeyRotationPacket & verifyKeyRotation reject rollback and skipped epochs.
    await expect(
      buildKeyRotationPacket({
        room,
        senderIdentity: host,
        removedMemberId: bob.authorId,
        newEpoch: 1,
        newKeyBase64: generateRoomKeyBase64(),
        newJoinCode: generateJoinCode(),
      }),
    ).rejects.toThrow(/greater than the current epoch/);

    await expect(
      buildKeyRotationPacket({
        room,
        senderIdentity: host,
        removedMemberId: bob.authorId,
        newEpoch: 4,
        newKeyBase64: generateRoomKeyBase64(),
        newJoinCode: generateJoinCode(),
      }),
    ).rejects.toThrow(/sequentially/);

    const baseEpoch1 = makeRoom(host, [host, bob, carol, mallory], epoch1Code, epoch1Key);
    await expect(
      verifyKeyRotation({ room: baseEpoch1, packet: { ...rot2, newEpoch: 1 }, identity: bob }),
    ).rejects.toThrow(/not newer/);
    await expect(
      verifyKeyRotation({ room: baseEpoch1, packet: { ...rot2, newEpoch: 3 }, identity: bob }),
    ).rejects.toThrow(/sequentially/);
    await expect(
      verifyKeyRotation({ room: baseEpoch1, packet: { ...rot2, newEpoch: 0 }, identity: bob }),
    ).rejects.toThrow(/not newer/);
  });

  it('rejects duplicate, replayed, and tampered rotation packets', async () => {
    const baseRoom = makeRoom(host, [host, bob, carol, mallory], epoch1Code, epoch1Key);
    const epoch2Key = generateRoomKeyBase64();
    const epoch2Code = generateJoinCode();
    const rot2 = await buildKeyRotationPacket({
      room: baseRoom,
      senderIdentity: host,
      removedMemberId: mallory.authorId,
      newEpoch: 2,
      newKeyBase64: epoch2Key,
      newJoinCode: epoch2Code,
    });

    // Apply once on Bob.
    const verified = await verifyKeyRotation({ room: baseRoom, packet: rot2, identity: bob });
    const bobEpoch2 = applyKeyRotation(baseRoom, verified, NOW);

    // Replaying exact or older rotation packet after Epoch 2 is rejected.
    await expect(
      verifyKeyRotation({ room: bobEpoch2, packet: rot2, identity: bob }),
    ).rejects.toThrow(/not newer/);

    // Replaying into a different room is rejected.
    const otherRoom = makeRoom(host, [host, bob, carol, mallory], epoch1Code, epoch1Key, 'other-room');
    await expect(
      verifyKeyRotation({ room: otherRoom, packet: rot2, identity: bob }),
    ).rejects.toThrow(/different room/);

    // Tampered fields fail signature/authentication checks.
    await expect(
      verifyKeyRotation({
        room: baseRoom,
        packet: { ...rot2, removedMemberId: carol.authorId },
        identity: bob,
      }),
    ).rejects.toThrow(/signature/);

    await expect(
      verifyKeyRotation({
        room: baseRoom,
        packet: {
          ...rot2,
          wrappedKeys: {
            ...rot2.wrappedKeys,
            [bob.authorId]: {
              ...rot2.wrappedKeys[bob.authorId],
              ivBase64: flipBase64Byte(rot2.wrappedKeys[bob.authorId].ivBase64),
            },
          },
        },
        identity: bob,
      }),
    ).rejects.toThrow(/signature/);

    await expect(
      verifyKeyRotation({
        room: baseRoom,
        packet: {
          ...rot2,
          wrappedKeys: {
            ...rot2.wrappedKeys,
            [bob.authorId]: {
              ...rot2.wrappedKeys[bob.authorId],
              ciphertextBase64: flipBase64Byte(rot2.wrappedKeys[bob.authorId].ciphertextBase64),
            },
          },
        },
        identity: bob,
      }),
    ).rejects.toThrow(/signature/);

    // Tampered key_rotate_ack is rejected.
    const bobAck = await buildKeyRotateAckPacket({
      roomId: baseRoom.roomId,
      targetId: host.authorId,
      epoch: 2,
      senderIdentity: bob,
    });
    expect(validateLanWirePacket(bobAck)).toBe(true);
    expect(validateLanWirePacket({ ...bobAck, epoch: 0 })).toBe(false);
    expect(validateLanWirePacket({ ...bobAck, signatureHex: 'bad' })).toBe(false);
    expect(
      await verifyKeyRotateAckPacket({
        room: baseRoom,
        packet: { ...bobAck, epoch: 3 },
      }),
    ).toBe(false);
    expect(
      await verifyKeyRotateAckPacket({
        room: baseRoom,
        packet: { ...bobAck, senderId: carol.authorId },
      }),
    ).toBe(false);
  });

  it('recovers an offline active member across missed joins, multiple rotations, and retries', async () => {
    // Host, Carol, Mallory start at Epoch 1; Carol goes offline before Dave joins and before 2 rotations.
    let hostRoom = makeRoom(host, [host, carol, mallory], epoch1Code, epoch1Key);
    let carolRoom = makeRoom(host, [host, carol, mallory], epoch1Code, epoch1Key);

    // Dave joins at Epoch 1 while Carol is offline.
    const daveMember = makeMember(dave, 'member', 1);
    const daveJoined = await buildMemberJoinedPacket({
      room: hostRoom,
      senderIdentity: host,
      member: daveMember,
    });
    hostRoom = {
      ...hostRoom,
      members: { ...hostRoom.members, [dave.authorId]: daveMember },
      memberAnnouncements: { [dave.authorId]: daveJoined },
    };

    // Host removes Mallory (Epoch 1 -> 2) while Carol is offline.
    const epoch2Key = generateRoomKeyBase64();
    const epoch2Code = generateJoinCode();
    const rot2 = await buildKeyRotationPacket({
      room: hostRoom,
      senderIdentity: host,
      removedMemberId: mallory.authorId,
      newEpoch: 2,
      newKeyBase64: epoch2Key,
      newJoinCode: epoch2Code,
    });
    hostRoom = applyKeyRotation(
      hostRoom,
      await verifyKeyRotation({ room: hostRoom, packet: rot2, identity: host }),
      NOW + 1000,
      { packet: rot2, pendingAckIds: [carol.authorId, dave.authorId] },
    );

    // Host removes Dave (Epoch 2 -> 3) while Carol is STILL offline, then sends an Epoch 3 message.
    const epoch3Key = generateRoomKeyBase64();
    const epoch3Code = generateJoinCode();
    const rot3 = await buildKeyRotationPacket({
      room: hostRoom,
      senderIdentity: host,
      removedMemberId: dave.authorId,
      newEpoch: 3,
      newKeyBase64: epoch3Key,
      newJoinCode: epoch3Code,
    });
    hostRoom = applyKeyRotation(
      hostRoom,
      await verifyKeyRotation({ room: hostRoom, packet: rot3, identity: host }),
      NOW + 2000,
      { packet: rot3, pendingAckIds: [carol.authorId] },
    );
    const epoch3Msg = await makeSignedMessage(hostRoom, host, 3, epoch3Key, 1, 'Epoch 3 after offline');
    hostRoom = storeMessage(hostRoom, epoch3Msg);

    // Retry helper queues pending rotations for Carol (excluding removed Dave).
    const retryPkts = getPendingRotationPacketsForRetry(hostRoom);
    expect(retryPkts.map((p) => p.newEpoch)).toEqual([2, 3]);

    // Carol comes back online at Epoch 1 and sends sync_request(currentEpoch: 1).
    const syncReq = createSyncRequest({
      senderId: carol.authorId,
      targetId: host.authorId,
      roomId: carolRoom.roomId,
      currentEpoch: carolRoom.currentEpoch,
    });
    expect(validateLanWirePacket(syncReq)).toBe(true);

    // Host computes catch-up packets in order: [member_joined(Dave), rot2, rot3].
    const catchUp = getCatchUpPacketsForPeer(hostRoom, carol.authorId, syncReq.currentEpoch!);
    expect(catchUp).toHaveLength(3);
    expect(catchUp[0].type).toBe('member_joined');
    expect(catchUp[1].type).toBe('key_rotate');
    expect(catchUp[2].type).toBe('key_rotate');

    // Carol applies catch-up packets sequentially.
    for (const pkt of catchUp) {
      if (pkt.type === 'member_joined') {
        const verifiedMember = await verifyMemberJoined({ room: carolRoom, packet: pkt });
        carolRoom = {
          ...carolRoom,
          members: { ...carolRoom.members, [verifiedMember.id]: verifiedMember },
          memberAnnouncements: { ...(carolRoom.memberAnnouncements ?? {}), [verifiedMember.id]: pkt },
        };
      } else {
        const verifiedRot = await verifyKeyRotation({ room: carolRoom, packet: pkt, identity: carol });
        carolRoom = applyKeyRotation(carolRoom, verifiedRot, NOW + 3000, { packet: pkt });
      }
    }

    expect(carolRoom.currentEpoch).toBe(3);
    expect(carolRoom.members[mallory.authorId].status).toBe('removed');
    expect(carolRoom.members[dave.authorId].status).toBe('removed');
    expect(carolRoom.keys[3].keyBase64).toBe(epoch3Key);

    // Carol now pulls the Epoch 3 message via have/want/data.
    const hostHave = buildHaveSummary(hostRoom);
    expect(hostHave.currentEpoch).toBe(3);
    const wants = computeWants(carolRoom.logs, hostHave, 32);
    const syncMsgs = filterMessagesForSync(hostRoom, carol.authorId, wants);
    expect(syncMsgs).toHaveLength(1);
    const dataPkt = buildDataPacket(host.authorId, hostRoom.roomId, syncMsgs[0]);
    const body = await decryptRoomPayload(
      carolRoom.keys[dataPkt.message.epoch].keyBase64,
      `${dataPkt.message.roomId}:3:${host.authorId}:1`,
      dataPkt.message.ciphertextHex,
    );
    expect(body).toBe('Epoch 3 after offline');
    const ingest = ingestMessage(carolRoom, INITIAL_DIAGNOSTICS, wireMessageToMessage(dataPkt.message, body), true, true);
    expect(ingest.accepted).toBe(true);

    // Neither Mallory nor Dave can obtain catch-up rotations.
    expect(getCatchUpPacketsForPeer(hostRoom, mallory.authorId, 1)).toEqual([]);
    expect(getCatchUpPacketsForPeer(hostRoom, dave.authorId, 1)).toEqual([]);
  });

  it('persists removal, rotation history, and pending acks across restart and never leaks secrets on wire', async () => {
    let hostRoom = makeRoom(host, [host, bob, carol, mallory], epoch1Code, epoch1Key);
    const epoch2Key = generateRoomKeyBase64();
    const epoch2Code = generateJoinCode();
    const rot2 = await buildKeyRotationPacket({
      room: hostRoom,
      senderIdentity: host,
      removedMemberId: mallory.authorId,
      newEpoch: 2,
      newKeyBase64: epoch2Key,
      newJoinCode: epoch2Code,
    });
    hostRoom = applyKeyRotation(
      hostRoom,
      await verifyKeyRotation({ room: hostRoom, packet: rot2, identity: host }),
      NOW + 1000,
      { packet: rot2, pendingAckIds: [bob.authorId, carol.authorId] },
    );

    // Simulate workspace persistence & restart.
    const persisted = JSON.stringify({ room: hostRoom });
    const restoredHostRoom = (JSON.parse(persisted) as { room: RoomData }).room;

    expect(restoredHostRoom.currentEpoch).toBe(2);
    expect(restoredHostRoom.members[mallory.authorId].status).toBe('removed');
    expect(restoredHostRoom.members[mallory.authorId].removedEpoch).toBe(2);
    expect(restoredHostRoom.keys[2].keyBase64).toBe(epoch2Key);
    expect(restoredHostRoom.joinCode).toBe(grouped(epoch2Code));

    // Pending retries & offline catch-up still work after restart!
    expect(getPendingRotationPacketsForRetry(restoredHostRoom)).toHaveLength(1);
    const catchUpForCarol = getCatchUpPacketsForPeer(restoredHostRoom, carol.authorId, 1);
    expect(catchUpForCarol).toHaveLength(1);

    // Verify no transmitted packet ever exposes plaintext room keys or join codes.
    const ackPkt = await buildKeyRotateAckPacket({
      roomId: restoredHostRoom.roomId,
      targetId: host.authorId,
      epoch: 2,
      senderIdentity: bob,
    });
    const syncReq = createSyncRequest({
      senderId: carol.authorId,
      targetId: host.authorId,
      roomId: restoredHostRoom.roomId,
      currentEpoch: 1,
    });
    const havePkt = {
      type: 'have' as const,
      senderId: host.authorId,
      summary: buildHaveSummary(restoredHostRoom),
    };
    for (const pkt of [rot2, ackPkt, syncReq, havePkt]) {
      const raw = JSON.stringify(pkt);
      expect(raw).not.toContain(epoch1Key);
      expect(raw).not.toContain(epoch2Key);
      expect(raw).not.toContain(canonical(epoch1Code));
      expect(raw).not.toContain(grouped(epoch1Code));
      expect(raw).not.toContain(canonical(epoch2Code));
      expect(raw).not.toContain(grouped(epoch2Code));
    }
  });
});

describe('Phase 4 Fixes - Issue 1: Secure Key Rotation Acknowledgements', () => {
  let host: LocalIdentity;
  let bob: LocalIdentity;
  let carol: LocalIdentity;
  let dave: LocalIdentity;
  let mallory: LocalIdentity;
  let epoch1Key: string;
  let epoch1Code: string;

  beforeAll(async () => {
    host = await generateIdentityKeypair('Host');
    bob = await generateIdentityKeypair('Bob');
    carol = await generateIdentityKeypair('Carol');
    dave = await generateIdentityKeypair('Dave');
    mallory = await generateIdentityKeypair('Mallory');
    epoch1Key = generateRoomKeyBase64();
    epoch1Code = generateJoinCode();
  });

  async function buildTwoEpochRoom(): Promise<RoomData> {
    let room = makeRoom(host, [host, bob, carol, dave, mallory], epoch1Code, epoch1Key);
    const rot2 = await buildKeyRotationPacket({
      room,
      senderIdentity: host,
      removedMemberId: mallory.authorId,
      newEpoch: 2,
      newKeyBase64: generateRoomKeyBase64(),
      newJoinCode: generateJoinCode(),
    });
    room = applyKeyRotation(
      room,
      await verifyKeyRotation({ room, packet: rot2, identity: host }),
      NOW + 1000,
      { packet: rot2, pendingAckIds: [bob.authorId, carol.authorId, dave.authorId] },
    );

    const rot3 = await buildKeyRotationPacket({
      room,
      senderIdentity: host,
      removedMemberId: dave.authorId,
      newEpoch: 3,
      newKeyBase64: generateRoomKeyBase64(),
      newJoinCode: generateJoinCode(),
    });
    room = applyKeyRotation(
      room,
      await verifyKeyRotation({ room, packet: rot3, identity: host }),
      NOW + 2000,
      { packet: rot3, pendingAckIds: [bob.authorId, carol.authorId] },
    );
    return room;
  }

  it('accepts valid pending ack and rejects invalid sig, unknown epoch, future epoch, non-pending, and removed member', async () => {
    const room = await buildTwoEpochRoom();

    // Valid pending ack for Epoch 3 by Bob.
    const validAck = await buildKeyRotateAckPacket({
      roomId: room.roomId,
      targetId: host.authorId,
      epoch: 3,
      senderIdentity: bob,
    });
    expect(await verifyKeyRotateAckPacket({ room, packet: validAck })).toBe(true);

    // Invalid signature is rejected.
    const tamperedSig = validAck.signatureHex.slice(0, -2) + (validAck.signatureHex.endsWith('00') ? 'ff' : '00');
    expect(
      await verifyKeyRotateAckPacket({ room, packet: { ...validAck, signatureHex: tamperedSig } }),
    ).toBe(false);

    // Unknown epoch (epoch 1 has no rotationHistory entry) is rejected.
    const unknownEpochAck = await buildKeyRotateAckPacket({
      roomId: room.roomId,
      targetId: host.authorId,
      epoch: 1,
      senderIdentity: bob,
    });
    expect(await verifyKeyRotateAckPacket({ room, packet: unknownEpochAck })).toBe(false);

    // Future epoch (epoch 4 not yet reached by owner) is rejected.
    const futureEpochAck = await buildKeyRotateAckPacket({
      roomId: room.roomId,
      targetId: host.authorId,
      epoch: 4,
      senderIdentity: bob,
    });
    expect(await verifyKeyRotateAckPacket({ room, packet: futureEpochAck })).toBe(false);

    // Non-pending ack (owner or already-cleared member) is rejected.
    const afterBobCleared = markRotationAcked(room, bob.authorId, 3);
    expect(await verifyKeyRotateAckPacket({ room: afterBobCleared, packet: validAck })).toBe(false);

    const ownerSelfAck = await buildKeyRotateAckPacket({
      roomId: room.roomId,
      targetId: host.authorId,
      epoch: 3,
      senderIdentity: host,
    });
    expect(await verifyKeyRotateAckPacket({ room, packet: ownerSelfAck })).toBe(false);

    // Removed member ack is rejected (even for Epoch 2 or Epoch 3).
    const malloryAck = await buildKeyRotateAckPacket({
      roomId: room.roomId,
      targetId: host.authorId,
      epoch: 2,
      senderIdentity: mallory,
    });
    expect(await verifyKeyRotateAckPacket({ room, packet: malloryAck })).toBe(false);
    const daveAck = await buildKeyRotateAckPacket({
      roomId: room.roomId,
      targetId: host.authorId,
      epoch: 2,
      senderIdentity: dave,
    });
    expect(await verifyKeyRotateAckPacket({ room, packet: daveAck })).toBe(false);
  });

  it('acknowledging one epoch does not clear another epoch and handles duplicate acks safely', async () => {
    const room = await buildTwoEpochRoom();
    expect(room.pendingRotationAcks?.[2]).toContain(bob.authorId);
    expect(room.pendingRotationAcks?.[3]).toContain(bob.authorId);

    // Bob acknowledges Epoch 3 -> Epoch 2 pending ack MUST NOT be cleared!
    const afterEpoch3Ack = markRotationAcked(room, bob.authorId, 3);
    expect(afterEpoch3Ack.pendingRotationAcks?.[3]).toEqual([carol.authorId]);
    expect(afterEpoch3Ack.pendingRotationAcks?.[2]).toContain(bob.authorId);
    expect(getPendingRotationPacketsForRetry(afterEpoch3Ack).map((p) => p.newEpoch)).toEqual([2, 3]);

    // Duplicate ack for Epoch 3 is a safe no-op and does not clear Epoch 2 or Carol's Epoch 3 ack.
    const afterDuplicate = markRotationAcked(afterEpoch3Ack, bob.authorId, 3);
    expect(afterDuplicate).toBe(afterEpoch3Ack);

    // Attempting to clear a future epoch (99) is also ignored.
    expect(markRotationAcked(afterEpoch3Ack, carol.authorId, 99)).toBe(afterEpoch3Ack);
  });
});

describe('Phase 4 Fixes - Issue 2: Prevent Concurrent Member-Removal Races', () => {
  let host: LocalIdentity;
  let bob: LocalIdentity;
  let carol: LocalIdentity;
  let mallory: LocalIdentity;
  let epoch1Key: string;
  let epoch1Code: string;

  beforeAll(async () => {
    host = await generateIdentityKeypair('Host');
    bob = await generateIdentityKeypair('Bob');
    carol = await generateIdentityKeypair('Carol');
    mallory = await generateIdentityKeypair('Mallory');
    epoch1Key = generateRoomKeyBase64();
    epoch1Code = generateJoinCode();
  });

  it('allows only one simultaneous removal per room, emits no packet for rejected attempt, and sequences follow-up removal cleanly', async () => {
    let liveRoom: RoomData | undefined = makeRoom(
      host,
      [host, bob, carol, mallory],
      epoch1Code,
      epoch1Key,
    );
    const lockSet = new Set<string>();
    const sentPackets: Array<{ kind: 'rotate' | 'data'; epoch: number; seq?: number }> = [];
    let commitCalls = 0;

    // Slow rotation builder to overlap two simultaneous removal calls.
    let releaseCrypto!: () => void;
    const cryptoGate = new Promise<void>((resolve) => {
      releaseCrypto = resolve;
    });

    const firstPromise = executeMemberRemoval({
      roomId: liveRoom.roomId,
      targetId: mallory.authorId,
      inFlightRooms: lockSet,
      getIdentity: () => host,
      getRoom: (id) => (liveRoom?.roomId === id ? liveRoom : undefined),
      commitRoom: (id, validateAndBuild) => {
        if (!liveRoom || liveRoom.roomId !== id) return false;
        const next = validateAndBuild(liveRoom);
        if (!next) return false;
        commitCalls += 1;
        liveRoom = next;
        return true;
      },
      buildRotation: async (args) => {
        await cryptoGate;
        return buildKeyRotationPacket(args);
      },
    }).then((res) => {
      if (res.ok && res.rotationPacket && res.systemMessage) {
        sentPackets.push({ kind: 'rotate', epoch: res.rotationPacket.newEpoch });
        sentPackets.push({
          kind: 'data',
          epoch: res.systemMessage.epoch,
          seq: res.systemMessage.sequence,
        });
      }
      return res;
    });

    // Trigger a second concurrent removal in the same room before the first commits.
    const secondResult = await executeMemberRemoval({
      roomId: liveRoom.roomId,
      targetId: carol.authorId,
      inFlightRooms: lockSet,
      getIdentity: () => host,
      getRoom: (id) => (liveRoom?.roomId === id ? liveRoom : undefined),
      commitRoom: () => {
        commitCalls += 1;
        return true;
      },
    });
    expect(secondResult.ok).toBe(false);
    expect(secondResult.error).toMatch(/already in progress/);
    expect(secondResult.rotationPacket).toBeUndefined();
    expect(secondResult.systemMessage).toBeUndefined();
    expect(sentPackets).toHaveLength(0);

    // Let the first removal finish.
    releaseCrypto();
    const firstResult = await firstPromise;
    expect(firstResult.ok).toBe(true);
    expect(commitCalls).toBe(1);
    expect(liveRoom.currentEpoch).toBe(2);
    expect(liveRoom.localNextSeq).toBe(2);
    expect(liveRoom.members[mallory.authorId].status).toBe('removed');
    expect(liveRoom.members[carol.authorId].status).toBe('active');
    expect(Object.keys(liveRoom.messages)).toHaveLength(1);
    expect(sentPackets).toEqual([
      { kind: 'rotate', epoch: 2 },
      { kind: 'data', epoch: 2, seq: 1 },
    ]);

    // A second removal AFTER the first succeeds uses Epoch 3 and sequence 2 cleanly.
    const followUp = await executeMemberRemoval({
      roomId: liveRoom.roomId,
      targetId: carol.authorId,
      inFlightRooms: lockSet,
      getIdentity: () => host,
      getRoom: (id) => (liveRoom?.roomId === id ? liveRoom : undefined),
      commitRoom: (id, validateAndBuild) => {
        if (!liveRoom || liveRoom.roomId !== id) return false;
        const next = validateAndBuild(liveRoom);
        if (!next) return false;
        liveRoom = next;
        return true;
      },
    });
    expect(followUp.ok).toBe(true);
    expect(followUp.rotationPacket?.newEpoch).toBe(3);
    expect(followUp.systemMessage?.epoch).toBe(3);
    expect(followUp.systemMessage?.sequence).toBe(2);
    expect(liveRoom.currentEpoch).toBe(3);
    expect(liveRoom.localNextSeq).toBe(3);
    expect(liveRoom.members[carol.authorId].status).toBe('removed');
    expect(Object.keys(liveRoom.messages)).toHaveLength(2);
  });

  it('leaves room unchanged and sends no packets when crypto fails or state changes mid-operation', async () => {
    const initialRoom = makeRoom(host, [host, bob, carol, mallory], epoch1Code, epoch1Key);
    let liveRoom = initialRoom;
    const lockSet = new Set<string>();

    // Failure during rotation generation leaves room untouched and releases lock.
    const failed = await executeMemberRemoval({
      roomId: liveRoom.roomId,
      targetId: mallory.authorId,
      inFlightRooms: lockSet,
      getIdentity: () => host,
      getRoom: () => liveRoom,
      commitRoom: () => true,
      buildRotation: async () => {
        throw new Error('Simulated key wrap failure');
      },
    });
    expect(failed.ok).toBe(false);
    expect(failed.error).toContain('Simulated key wrap failure');
    expect(failed.rotationPacket).toBeUndefined();
    expect(failed.systemMessage).toBeUndefined();
    expect(liveRoom).toBe(initialRoom);
    expect(lockSet.has(liveRoom.roomId)).toBe(false);

    // State change (e.g. localNextSeq changed concurrently during async step) aborts commit safely.
    const aborted = await executeMemberRemoval({
      roomId: liveRoom.roomId,
      targetId: mallory.authorId,
      inFlightRooms: lockSet,
      getIdentity: () => host,
      getRoom: () => liveRoom,
      buildRotation: async (args) => {
        liveRoom = { ...liveRoom, localNextSeq: liveRoom.localNextSeq + 1 };
        return buildKeyRotationPacket(args);
      },
      commitRoom: (_id, validateAndBuild) => {
        const next = validateAndBuild(liveRoom);
        if (!next) return false;
        liveRoom = next;
        return true;
      },
    });
    expect(aborted.ok).toBe(false);
    expect(aborted.rotationPacket).toBeUndefined();
    expect(aborted.systemMessage).toBeUndefined();
    expect(liveRoom.currentEpoch).toBe(1);
    expect(liveRoom.members[mallory.authorId].status).toBe('active');

    // Non-owner and removed members cannot initiate removals.
    const nonOwner = await executeMemberRemoval({
      roomId: liveRoom.roomId,
      targetId: mallory.authorId,
      inFlightRooms: lockSet,
      getIdentity: () => bob,
      getRoom: () => liveRoom,
      commitRoom: () => true,
    });
    expect(nonOwner.ok).toBe(false);
    expect(nonOwner.error).toMatch(/owner/);
  });
});

describe('Phase 4 Fixes - Issue 3: Self-Removal Notice Verification', () => {
  let host: LocalIdentity;
  let bob: LocalIdentity;
  let carol: LocalIdentity;
  let mallory: LocalIdentity;
  let epoch1Key: string;
  let epoch1Code: string;

  beforeAll(async () => {
    host = await generateIdentityKeypair('Host');
    bob = await generateIdentityKeypair('Bob');
    carol = await generateIdentityKeypair('Carol');
    mallory = await generateIdentityKeypair('Mallory');
    epoch1Key = generateRoomKeyBase64();
    epoch1Code = generateJoinCode();
  });

  it('verifies valid self-removal notice, installs no key, and is idempotent on duplicate apply', async () => {
    const malloryRoom = makeRoom(host, [host, bob, carol, mallory], epoch1Code, epoch1Key);
    const epoch2Key = generateRoomKeyBase64();
    const rot2 = await buildKeyRotationPacket({
      room: malloryRoom,
      senderIdentity: host,
      removedMemberId: mallory.authorId,
      newEpoch: 2,
      newKeyBase64: epoch2Key,
      newJoinCode: generateJoinCode(),
    });

    const notice = await verifySelfRemovalNotice({
      room: malloryRoom,
      packet: rot2,
      identity: mallory,
    });
    expect(notice).toEqual({
      roomId: malloryRoom.roomId,
      fromEpoch: 1,
      newEpoch: 2,
      removedMemberId: mallory.authorId,
    });

    const updated = applySelfRemovalNotice(malloryRoom, notice);
    expect(updated.currentEpoch).toBe(2);
    expect(updated.inviteActive).toBe(false);
    expect(updated.members[mallory.authorId].status).toBe('removed');
    expect(updated.members[mallory.authorId].removedEpoch).toBe(2);
    expect(updated.keys[2]).toBeUndefined();

    // Duplicate apply is strictly idempotent.
    expect(applySelfRemovalNotice(updated, notice)).toBe(updated);

    // Re-verifying same packet after epoch 2 is rejected as stale.
    await expect(
      verifySelfRemovalNotice({ room: updated, packet: rot2, identity: mallory }),
    ).rejects.toThrow(/not newer/);
  });

  it('rejects wrong sender, wrong room, wrong removed id, bad sig, epoch jump, stale epoch, and wrapped key for removed member', async () => {
    const malloryRoom = makeRoom(host, [host, bob, carol, mallory], epoch1Code, epoch1Key);
    const rot2 = await buildKeyRotationPacket({
      room: malloryRoom,
      senderIdentity: host,
      removedMemberId: mallory.authorId,
      newEpoch: 2,
      newKeyBase64: generateRoomKeyBase64(),
      newJoinCode: generateJoinCode(),
    });

    // Wrong sender.
    await expect(
      verifySelfRemovalNotice({
        room: malloryRoom,
        packet: { ...rot2, senderId: bob.authorId },
        identity: mallory,
      }),
    ).rejects.toThrow(/(?:owner|unauthorized)/);

    // Wrong room.
    await expect(
      verifySelfRemovalNotice({
        room: malloryRoom,
        packet: { ...rot2, roomId: 'other-room' },
        identity: mallory,
      }),
    ).rejects.toThrow(/different room/);

    // Wrong removed-member ID.
    await expect(
      verifySelfRemovalNotice({
        room: malloryRoom,
        packet: { ...rot2, removedMemberId: carol.authorId },
        identity: mallory,
      }),
    ).rejects.toThrow(/not for this identity/);

    // Invalid signature.
    await expect(
      verifySelfRemovalNotice({
        room: malloryRoom,
        packet: { ...rot2, signatureHex: 'a'.repeat(128) },
        identity: mallory,
      }),
    ).rejects.toThrow(/signature/);

    // Epoch jump (1 -> 3).
    await expect(
      verifySelfRemovalNotice({
        room: malloryRoom,
        packet: { ...rot2, newEpoch: 3 },
        identity: mallory,
      }),
    ).rejects.toThrow(/sequentially/);

    // Same or older epoch.
    await expect(
      verifySelfRemovalNotice({
        room: malloryRoom,
        packet: { ...rot2, newEpoch: 1 },
        identity: mallory,
      }),
    ).rejects.toThrow(/not newer/);

    // Wrapped key included for the removed member is explicitly rejected.
    await expect(
      verifySelfRemovalNotice({
        room: malloryRoom,
        packet: {
          ...rot2,
          wrappedKeys: {
            ...rot2.wrappedKeys,
            [mallory.authorId]: rot2.wrappedKeys[bob.authorId],
          },
        },
        identity: mallory,
      }),
    ).rejects.toThrow(/must not include a wrapped key/);
  });
});

describe('Phase 8.3 & 8.4 emergency room re-keying, catch-up, and wire secrecy', () => {
  let host: LocalIdentity;
  let bob: LocalIdentity;
  let carol: LocalIdentity;
  let mallory: LocalIdentity;

  beforeAll(async () => {
    host = await generateIdentityKeypair('Host');
    bob = await generateIdentityKeypair('Bob');
    carol = await generateIdentityKeypair('Carol');
    mallory = await generateIdentityKeypair('Mallory');
  });

  it('executes atomic emergency re-key, rotates key/join code/epoch, excludes removed members, blocks old-epoch sends, and recovers missed rotations', async () => {
    const epoch1Key = generateRoomKeyBase64();
    const epoch1Code = generateJoinCode();
    let hostRoom = makeRoom(host, [host, bob, carol, mallory], epoch1Code, epoch1Key);
    let bobRoom = structuredClone(hostRoom);
    let carolRoom = structuredClone(hostRoom);
    const inFlight = new Set<string>();

    // Non-owner cannot emergency re-key.
    const bobAttempt = await executeEmergencyRekey({
      roomId: hostRoom.roomId,
      inFlightRooms: inFlight,
      getIdentity: () => bob,
      getRoom: () => hostRoom,
      commitRoom: () => true,
    });
    expect(bobAttempt.ok).toBe(false);
    expect(bobAttempt.error).toMatch(/owner/);

    // Lock contention blocks concurrent rotation safely.
    inFlight.add(hostRoom.roomId);
    const concurrent = await executeEmergencyRekey({
      roomId: hostRoom.roomId,
      inFlightRooms: inFlight,
      getIdentity: () => host,
      getRoom: () => hostRoom,
      commitRoom: () => true,
    });
    expect(concurrent.ok).toBe(false);
    expect(concurrent.error).toMatch(/progress/);
    inFlight.delete(hostRoom.roomId);

    // First remove Mallory (Epoch 1 -> 2), then trigger emergency re-key (Epoch 2 -> 3).
    const commitHost = (_roomId: string, fn: (latest: RoomData) => RoomData | null) => {
      const next = fn(hostRoom);
      if (!next) return false;
      hostRoom = next;
      return true;
    };

    const removeRes = await executeMemberRemoval({
      roomId: hostRoom.roomId,
      targetId: mallory.authorId,
      inFlightRooms: inFlight,
      getIdentity: () => host,
      getRoom: () => hostRoom,
      commitRoom: commitHost,
      nowFn: () => NOW + 1000,
    });
    expect(removeRes.ok).toBe(true);
    expect(removeRes.rotationPacket?.newEpoch).toBe(2);

    const rekeyRes = await executeEmergencyRekey({
      roomId: hostRoom.roomId,
      inFlightRooms: inFlight,
      getIdentity: () => host,
      getRoom: () => hostRoom,
      commitRoom: commitHost,
      nowFn: () => NOW + 2000,
    });
    expect(rekeyRes.ok).toBe(true);
    const rekeyPkt = rekeyRes.rotationPacket!;
    expect(rekeyPkt.newEpoch).toBe(3);
    expect(rekeyPkt.rotationKind).toBe('emergency_rekey');
    expect(rekeyPkt.removedMemberId).toBe(EMERGENCY_REKEY_SENTINEL_ID);
    expect(validateLanWirePacket(rekeyPkt)).toBe(true);
    expect(hostRoom.currentEpoch).toBe(3);
    expect(hostRoom.joinCode).not.toBe(epoch1Code);
    expect(hostRoom.keys[3].keyBase64).not.toBe(hostRoom.keys[2].keyBase64);

    // Excluded removed member Mallory must NOT receive a wrapped key during emergency re-key.
    expect(rekeyPkt.wrappedKeys[mallory.authorId]).toBeUndefined();
    expect(rekeyPkt.wrappedKeys[bob.authorId]).toBeDefined();
    expect(rekeyPkt.wrappedKeys[carol.authorId]).toBeDefined();

    // Wire secrecy: serialized rotation packet never exposes plaintext room keys or join codes.
    const serialized = JSON.stringify(rekeyPkt);
    expect(serialized).not.toContain(hostRoom.keys[3].keyBase64);
    expect(serialized).not.toContain(hostRoom.keys[2].keyBase64);
    expect(serialized).not.toContain(hostRoom.joinCode.replace(/-/g, ''));

    // Bob was online for Epoch 2 and 3; Carol missed Epoch 2 and catches up via sync_request -> Epoch 3.
    bobRoom = applyKeyRotation(
      bobRoom,
      await verifyKeyRotation({ room: bobRoom, packet: removeRes.rotationPacket!, identity: bob }),
      NOW + 1000,
    );
    bobRoom = applyKeyRotation(
      bobRoom,
      await verifyKeyRotation({ room: bobRoom, packet: rekeyPkt, identity: bob }),
      NOW + 2000,
    );
    expect(bobRoom.currentEpoch).toBe(3);
    expect(bobRoom.keys[3].keyBase64).toBe(hostRoom.keys[3].keyBase64);

    // Carol missed Epoch 2 and receives sync catch-up from host in epoch order.
    const syncReq = createSyncRequest({
      senderId: carol.authorId,
      targetId: host.authorId,
      roomId: carolRoom.roomId,
      currentEpoch: carolRoom.currentEpoch,
    });
    const catchUp = getCatchUpPacketsForPeer(
      hostRoom,
      carol.authorId,
      syncReq.currentEpoch!,
    ).filter((p) => p.type === 'key_rotate');
    expect(catchUp.map((p) => p.newEpoch)).toEqual([2, 3]);
    for (const stepPkt of catchUp) {
      const verified = await verifyKeyRotation({ room: carolRoom, packet: stepPkt, identity: carol });
      carolRoom = applyKeyRotation(carolRoom, verified, NOW + 2500);
    }
    expect(carolRoom.currentEpoch).toBe(3);
    expect(carolRoom.keys[3].keyBase64).toBe(hostRoom.keys[3].keyBase64);

    // Active member ack works for Epoch 3; old-epoch (Epoch 2) messages are rejected at Epoch 3.
    const ack = await buildKeyRotateAckPacket({
      roomId: hostRoom.roomId,
      targetId: host.authorId,
      epoch: 3,
      senderIdentity: carol,
    });
    expect(await verifyKeyRotateAckPacket({ room: hostRoom, packet: ack })).toBe(true);

    const oldEpochMsg = await makeSignedMessage(bobRoom, bob, 2, hostRoom.keys[2].keyBase64, 1, 'Stale epoch 2');
    const oldIngest = ingestMessage(carolRoom, INITIAL_DIAGNOSTICS, oldEpochMsg, true, true);
    expect(oldIngest.accepted).toBe(false);
    expect(oldIngest.dropReason).toBe('stale_epoch');

    const freshMsg = await makeSignedMessage(bobRoom, bob, 3, hostRoom.keys[3].keyBase64, 2, 'Fresh epoch 3');
    const freshWire = buildDataPacket(bob.authorId, bobRoom.roomId, freshMsg);
    expect(JSON.stringify(freshWire)).not.toContain('Fresh epoch 3');
    const aad = `${freshWire.message.roomId}:${freshWire.message.epoch}:${freshWire.message.authorId}:${freshWire.message.sequence}`;
    const plaintext = await decryptRoomPayload(
      carolRoom.keys[freshWire.message.epoch].keyBase64,
      aad,
      freshWire.message.ciphertextHex,
    );
    const recovered = wireMessageToMessage(freshWire.message, plaintext);
    const freshIngest = ingestMessage(carolRoom, INITIAL_DIAGNOSTICS, recovered, true, true);
    expect(freshIngest.accepted).toBe(true);
  });
});
