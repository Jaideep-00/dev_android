import { describe, expect, it } from 'vitest';
import {
  computePublicKeyFingerprint,
  decryptRoomPayload,
  encryptRoomPayload,
  generateIdentityKeypair,
  generateRoomKeyBase64,
} from './crypto';
import {
  applyMessageAckToRoom,
  buildMessageAckPacket,
  prepareDataPacketForSend,
  verifyMessageAckPacket,
} from './delivery';
import {
  FileTransferManager,
  MAX_CONCURRENT_INBOUND_TRANSFERS,
  MAX_CONCURRENT_OUTBOUND_TRANSFERS,
  buildFileAcceptPacket,
  encryptAndSignFileChunk,
  validateIncomingFileOfferMetadata,
  validateOutgoingFileCandidate,
  verifyAndDecryptFileChunk,
} from './fileTransfer';
import { generateJoinCode } from './joinCode';
import {
  applyKeyRotation,
  buildJoinAcceptPacket,
  buildKeyRotationPacket,
  createHostJoinApproval,
  createJoinRequest,
  matchJoinRequest,
  verifyAndUnwrapJoinAccept,
  verifyKeyRotation,
} from './keyExchangePackets';
import { EMERGENCY_REKEY_SENTINEL_ID, wireMessageToMessage } from './lanChannel';
import { signMessage, verifyMessage } from './messageAuth';
import { NetworkPacketGuard } from './packetSecurity';
import { INITIAL_DIAGNOSTICS } from './seed';
import {
  MAX_TRACKED_SYNC_KEYS,
  PeerSyncCoordinator,
  buildHaveSummary,
  computeWants,
  filterRoomMessagesByQuery,
  getOrderedMessages,
  ingestMessage,
  reconcileWorkspaceOnRestart,
} from './sync';
import type { LocalIdentity, Member, Message, MessageKind, RoomData } from './types';

function makeMember(identity: LocalIdentity, role: Member['role'], epoch = 1): Member {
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

describe('Phase 13 — Three-device security, sync, and rotation end-to-end audit', () => {
  it('completes 3-device authenticated join, encrypted chat, ACKs, sync catch-up, removal/rekey, and restart recovery', async () => {
    const alice = await generateIdentityKeypair('Alice');
    const bob = await generateIdentityKeypair('Bob');
    const carol = await generateIdentityKeypair('Carol');

    const now = 1_700_000_000_000;
    const joinCode = generateJoinCode();
    const epoch1Key = generateRoomKeyBase64();
    const aliceFingerprint = await computePublicKeyFingerprint(alice.publicKeyJwk);

    let aliceRoom: RoomData = {
      roomId: 'room-phase13-audit',
      name: 'Release Audit Room',
      githubRepoUrl: 'https://github.com/Jaideep-00/dev',
      ownerId: alice.authorId,
      currentEpoch: 1,
      joinCode,
      inviteActive: true,
      inviteExpiresAtMs: null,
      muted: false,
      createdAtMs: now,
      joinedAtMs: now,
      lastReadHlc: { physicalMs: now, logical: 0 },
      unreadCount: 0,
      keys: {
        1: { epoch: 1, keyBase64: epoch1Key, createdAtMs: now },
      },
      members: {
        [alice.authorId]: makeMember(alice, 'owner', 1),
      },
      logs: {},
      messages: {},
      clock: { physicalMs: now, logical: 0 },
      localNextSeq: 1,
    };

    // Bob and Carol join via HMAC proof + explicit host approval + host fingerprint check
    const consumedRequestIds = new Set<string>();
    for (const [idx, joiner] of [bob, carol].entries()) {
      const requestId = `req-${idx + 1}-${joiner.authorId.slice(0, 8)}`;
      const req = await createJoinRequest({ includeProof: true,
        identity: joiner,
        canonicalCode: joinCode,
        requestId,
        timestampMs: now,
      });
      const matched = await matchJoinRequest({
        rooms: { [aliceRoom.roomId]: aliceRoom },
        hostId: alice.authorId,
        senderId: req.senderId,
        displayName: req.displayName,
        requestId: req.requestId,
        timestampMs: req.timestampMs,
        proofHex: req.proofHex!,
        nowMs: now,
      });
      expect(matched.status).toBe('ok');

      const approval = await createHostJoinApproval({
        room: aliceRoom,
        hostIdentity: alice,
        request: req,
        nowMs: now,
      });
      const accept = await buildJoinAcceptPacket({
        room: aliceRoom,
        senderIdentity: alice,
        request: req,
        approval,
        nowMs: now,
        consumedRequestIds,
      });
      aliceRoom = {
        ...aliceRoom,
        members: {
          ...aliceRoom.members,
          [joiner.authorId]: makeMember(joiner, 'member', 1),
        },
      };
      const verifiedJoin = await verifyAndUnwrapJoinAccept({
        identity: joiner,
        packet: accept,
        localJoinCode: joinCode,
        expectedHostFingerprint: aliceFingerprint,
        expectedRequestId: req.requestId,
        nowMs: now,
      });
      expect(verifiedJoin.roomId).toBe(aliceRoom.roomId);
      expect(verifiedJoin.keys[1].keyBase64).toBe(epoch1Key);
    }

    const bobRoom: RoomData = structuredClone(aliceRoom);
    let carolRoom: RoomData = structuredClone(aliceRoom);

    async function createMsg(
      sender: LocalIdentity,
      room: RoomData,
      seq: number,
      body: string,
    ): Promise<Message> {
      const key = room.keys[room.currentEpoch].keyBase64;
      const aad = `${room.roomId}:${room.currentEpoch}:${sender.authorId}:${seq}`;
      const ciphertextHex = await encryptRoomPayload(key, aad, body);
      const unsigned = {
        id: `${sender.authorId}:${seq}`,
        roomId: room.roomId,
        epoch: room.currentEpoch,
        authorId: sender.authorId,
        authorName: sender.displayName,
        sequence: seq,
        hlc: { physicalMs: now + seq * 100, logical: 0 },
        kind: { type: 'text' } as MessageKind,
        body,
        ciphertextHex,
        verified: true,
        deliveredTo: 0,
      };
      const signatureHex = await signMessage(sender.privateKeyJwk, unsigned);
      return { ...unsigned, signatureHex };
    }

    // Alice sends seq 1 & seq 2; Carol misses seq 1 and heals via have/want gap computation
    const m1 = await createMsg(alice, aliceRoom, 1, 'First Epoch 1 audit message');
    const m2 = await createMsg(alice, aliceRoom, 2, 'Second Epoch 1 audit message');
    aliceRoom = ingestMessage(aliceRoom, INITIAL_DIAGNOSTICS, m1, true, true, now + 100).room;
    aliceRoom = ingestMessage(aliceRoom, INITIAL_DIAGNOSTICS, m2, true, true, now + 200).room;

    // Out-of-order m2 arrives on Carol first
    const wire2 = prepareDataPacketForSend(alice.authorId, aliceRoom.roomId, m2);
    expect(wire2.ok).toBe(true);
    if (!wire2.ok) return;
    const dec2 = await decryptRoomPayload(
      carolRoom.keys[1].keyBase64,
      `${carolRoom.roomId}:1:${alice.authorId}:2`,
      wire2.packet.message.ciphertextHex,
    );
    const carolMsg2 = wireMessageToMessage(wire2.packet.message, dec2);
    expect(await verifyMessage(alice.publicKeyJwk, carolMsg2, carolMsg2.signatureHex)).toBe(true);
    carolRoom = ingestMessage(carolRoom, INITIAL_DIAGNOSTICS, carolMsg2, true, true, now + 200).room;

    const wants = computeWants(carolRoom.logs, buildHaveSummary(aliceRoom));
    expect(wants).toEqual([{ authorId: alice.authorId, start: 1, end: 1 }]);

    // Catch-up m1 arrives and resolves contiguous log + ACKs back to Alice
    carolRoom = ingestMessage(carolRoom, INITIAL_DIAGNOSTICS, m1, true, true, now + 300).room;
    expect(carolRoom.logs[alice.authorId].highestContiguous).toBe(2);

    const carolAck = await buildMessageAckPacket({
      roomId: aliceRoom.roomId,
      targetId: alice.authorId,
      messageId: m2.id,
      epoch: 1,
      sequence: 2,
      senderIdentity: carol,
    });
    expect(await verifyMessageAckPacket({ room: aliceRoom, packet: carolAck })).toBe(true);
    aliceRoom = applyMessageAckToRoom(aliceRoom, carol.authorId, m2.id);
    expect(aliceRoom.messages[m2.id].deliveryStatus).toBe('delivered');

    // Crash/restart reconciliation preserves delivered status and resets pending/sending safely
    aliceRoom = {
      ...aliceRoom,
      messages: {
        ...aliceRoom.messages,
        [m1.id]: { ...aliceRoom.messages[m1.id], deliveryStatus: 'sending' },
      },
    };
    const reconciled = reconcileWorkspaceOnRestart(
      { rooms: { [aliceRoom.roomId]: aliceRoom } },
      alice.authorId,
      now + 500,
    );
    expect(reconciled.recoveredPendingCount).toBe(1);
    expect(reconciled.workspace.rooms[aliceRoom.roomId].messages[m1.id].deliveryStatus).toBe('pending');
    expect(reconciled.workspace.rooms[aliceRoom.roomId].messages[m2.id].deliveryStatus).toBe('delivered');

    // Remove Bob & trigger rotation to Epoch 2; Bob cannot unwrap or decrypt Epoch 2
    const epoch2Key = generateRoomKeyBase64();
    const rotPkt = await buildKeyRotationPacket({
      room: aliceRoom,
      senderIdentity: alice,
      removedMemberId: bob.authorId,
      rotationKind: 'member_removal',
      newEpoch: 2,
      newKeyBase64: epoch2Key,
      newJoinCode: generateJoinCode(),
    });
    expect(rotPkt.wrappedKeys[bob.authorId]).toBeUndefined();
    expect(rotPkt.wrappedKeys[carol.authorId]).toBeDefined();

    const verifiedRot = await verifyKeyRotation({
      room: carolRoom,
      packet: rotPkt,
      identity: carol,
    });
    carolRoom = applyKeyRotation(carolRoom, verifiedRot, now + 600, { packet: rotPkt });
    expect(carolRoom.currentEpoch).toBe(2);

    // Emergency rekey sentinel also advances epoch cleanly without re-including Bob
    const emergPkt = await buildKeyRotationPacket({
      room: carolRoom,
      senderIdentity: alice,
      removedMemberId: EMERGENCY_REKEY_SENTINEL_ID,
      rotationKind: 'emergency_rekey',
      newEpoch: 3,
      newKeyBase64: generateRoomKeyBase64(),
      newJoinCode: generateJoinCode(),
    });
    expect(emergPkt.wrappedKeys[bob.authorId]).toBeUndefined();
    expect(emergPkt.wrappedKeys[carol.authorId]).toBeDefined();

    // Epoch 2 ciphertext is undecryptable with Bob's Epoch 1 key
    const epoch2Msg = await createMsg(carol, carolRoom, 1, 'Confidential post-removal secret');
    await expect(
      decryptRoomPayload(
        bobRoom.keys[1].keyBase64,
        `${carolRoom.roomId}:2:${carol.authorId}:1`,
        epoch2Msg.ciphertextHex,
      ),
    ).rejects.toThrow();
    expect(
      await decryptRoomPayload(
        carolRoom.keys[2].keyBase64,
        `${carolRoom.roomId}:2:${carol.authorId}:1`,
        epoch2Msg.ciphertextHex,
      ),
    ).toBe('Confidential post-removal secret');
  });
});

describe('Phase 13 — Performance benchmarks & bounded memory/queue guarantees', () => {
  it('handles 5,000 messages in room history/search and caps guard & sync caches', async () => {
    const alice = await generateIdentityKeypair('Alice');
    const now = 1_700_000_000_000;
    const bulkMessages: Record<string, Message> = {};
    for (let seq = 1; seq <= 4500; seq++) {
      bulkMessages[`${alice.authorId}:${seq}`] = {
        id: `${alice.authorId}:${seq}`,
        roomId: 'room-perf-5k',
        epoch: 1,
        authorId: alice.authorId,
        authorName: alice.displayName,
        sequence: seq,
        hlc: { physicalMs: now + seq, logical: 0 },
        kind: { type: 'text' },
        body: `Historical encrypted log #${seq}`,
        ciphertextHex: 'aa'.repeat(32),
        signatureHex: 'bb'.repeat(64),
        verified: true,
        deliveredTo: 0,
      };
    }

    let room: RoomData = {
      roomId: 'room-perf-5k',
      name: 'Large History Benchmark',
      ownerId: alice.authorId,
      currentEpoch: 1,
      joinCode: 'PERF-0001',
      inviteActive: true,
      inviteExpiresAtMs: null,
      muted: false,
      createdAtMs: now,
      joinedAtMs: now,
      lastReadHlc: { physicalMs: now, logical: 0 },
      unreadCount: 0,
      keys: {
        1: { epoch: 1, keyBase64: generateRoomKeyBase64(), createdAtMs: now },
      },
      members: {
        [alice.authorId]: makeMember(alice, 'owner', 1),
      },
      logs: {
        [alice.authorId]: { highestContiguous: 4500, outOfOrder: [] },
      },
      messages: bulkMessages,
      clock: { physicalMs: now + 4500, logical: 0 },
      localNextSeq: 4501,
    };

    const startIngest = performance.now();
    for (let seq = 4501; seq <= 5000; seq++) {
      const msg: Message = {
        id: `${alice.authorId}:${seq}`,
        roomId: room.roomId,
        epoch: 1,
        authorId: alice.authorId,
        authorName: alice.displayName,
        sequence: seq,
        hlc: { physicalMs: now + seq, logical: 0 },
        kind: { type: 'text' },
        body: seq === 4888 ? 'Needle release audit performance token #4888' : `Message payload ${seq}`,
        ciphertextHex: 'aa'.repeat(32),
        signatureHex: 'bb'.repeat(64),
        verified: true,
        deliveredTo: 0,
      };
      room = ingestMessage(room, INITIAL_DIAGNOSTICS, msg, true, true, now + seq).room;
    }
    const ingestMs = performance.now() - startIngest;
    expect(Object.keys(room.messages).length).toBe(5000);
    expect(ingestMs).toBeLessThan(3000);

    const startSearch = performance.now();
    const ordered = getOrderedMessages(room);
    const hits = filterRoomMessagesByQuery(ordered, 'Needle #4888');
    const searchMs = performance.now() - startSearch;
    expect(hits).toHaveLength(1);
    expect(searchMs).toBeLessThan(500);

    // Stress NetworkPacketGuard replay cache & tracked senders under 6,000 synthetic senders
    const guard = new NetworkPacketGuard({
      globalMaxPackets: 10_000,
      senderMaxPackets: 100,
      maxTrackedSenders: 512,
      maxReplayCacheEntries: 4096,
    });
    for (let i = 0; i < 6000; i++) {
      guard.evaluate(
        {
          type: 'data',
          senderId: `sender-${i}`,
          roomId: room.roomId,
          message: {
            id: `sender-${i}:1`,
            roomId: room.roomId,
            epoch: 1,
            authorId: `sender-${i}`,
            authorName: 'Peer',
            sequence: 1,
            hlc: { physicalMs: now + i, logical: 0 },
            kind: { type: 'text' },
            ciphertextHex: 'aa'.repeat(32),
            signatureHex: 'bb'.repeat(64),
          },
        },
        now + i,
      );
    }
    expect((guard as unknown as { senders: Map<string, unknown> }).senders.size).toBeLessThanOrEqual(512);
    expect((guard as unknown as { replayCache: Map<string, unknown> }).replayCache.size).toBeLessThanOrEqual(4096);

    const syncCoord = new PeerSyncCoordinator();
    for (let i = 0; i < MAX_TRACKED_SYNC_KEYS + 500; i++) {
      syncCoord.shouldSendSync(`sync-key-${i}`, now + i);
    }
    expect((syncCoord as unknown as { cooldowns: Map<string, number> }).cooldowns.size).toBeLessThanOrEqual(
      MAX_TRACKED_SYNC_KEYS,
    );
  });

  it('encrypts, transfers, verifies SHA-256, and bounds concurrent sessions for a 1 MiB binary payload', async () => {
    const sender = await generateIdentityKeypair('Sender');
    const receiver = await generateIdentityKeypair('Receiver');
    const roomKey = generateRoomKeyBase64();
    const room: RoomData = {
      roomId: 'room-file-perf',
      name: 'File Throughput Room',
      ownerId: sender.authorId,
      currentEpoch: 1,
      joinCode: 'FILE-1111',
      inviteActive: true,
      inviteExpiresAtMs: null,
      muted: false,
      createdAtMs: 1_700_000_000_000,
      joinedAtMs: 1_700_000_000_000,
      lastReadHlc: { physicalMs: 1_700_000_000_000, logical: 0 },
      unreadCount: 0,
      keys: {
        1: { epoch: 1, keyBase64: roomKey, createdAtMs: 1_700_000_000_000 },
      },
      members: {
        [sender.authorId]: makeMember(sender, 'owner', 1),
        [receiver.authorId]: makeMember(receiver, 'member', 1),
      },
      logs: {},
      messages: {},
      clock: { physicalMs: 1_700_000_000_000, logical: 0 },
      localNextSeq: 1,
    };

    const oneMib = new Uint8Array(1024 * 1024);
    for (let i = 0; i < oneMib.length; i++) {
      oneMib[i] = (i * 31) & 0xff;
    }

    const start = performance.now();
    const mgrOut = new FileTransferManager();
    const mgrIn = new FileTransferManager();

    const candidate = await validateOutgoingFileCandidate({
      rawName: 'bundle-1mib.bin',
      size: oneMib.byteLength,
      mimeType: 'application/octet-stream',
      bytes: oneMib,
    });
    mgrOut.registerOutgoingOffer(room.roomId, sender.authorId, candidate, 1000);

    const parsedOffer = validateIncomingFileOfferMetadata({
      type: 'file_offer',
      fileId: candidate.fileId,
      hash: candidate.hashHex,
      name: candidate.sanitizedName,
      rawName: candidate.rawName,
      size: candidate.size,
      mimeType: candidate.mimeType,
      totalChunks: candidate.totalChunks,
      chunkSize: candidate.chunkSize,
      state: 'offered',
    });
    const accept = await buildFileAcceptPacket({
      roomId: room.roomId,
      targetId: sender.authorId,
      fileId: parsedOffer.fileId,
      epoch: 1,
      senderIdentity: receiver,
    });
    expect(mgrOut.handleIncomingAccept(accept.fileId, room.roomId, receiver.authorId)).toBe(true);
    mgrIn.startIncomingTransfer(room.roomId, sender.authorId, parsedOffer, 1000);

    const allIndices = Array.from({ length: candidate.totalChunks }, (_, idx) => idx);
    const bundle = mgrOut.getOutgoingChunkSlices({
      fileId: candidate.fileId,
      roomId: room.roomId,
      requesterId: receiver.authorId,
      chunkIndices: allIndices,
    });
    expect(bundle).not.toBeNull();

    for (const slice of bundle!.slices) {
      const pkt = await encryptAndSignFileChunk({
        room,
        senderIdentity: sender,
        recipientId: receiver.authorId,
        fileId: candidate.fileId,
        fileHashHex: candidate.hashHex,
        fileSize: candidate.size,
        totalChunks: candidate.totalChunks,
        chunkIndex: slice.chunkIndex,
        plaintextChunk: slice.bytes,
      });
      const plain = await verifyAndDecryptFileChunk({
        room,
        localIdentity: receiver,
        expectedFileHashHex: parsedOffer.hashHex,
        expectedFileSize: parsedOffer.size,
        expectedTotalChunks: parsedOffer.totalChunks,
        expectedChunkSize: parsedOffer.chunkSize,
        expectedSenderId: sender.authorId,
        packet: pkt,
      });
      const stored = await mgrIn.receiveVerifiedChunk({
        fileId: parsedOffer.fileId,
        chunkIndex: pkt.chunkIndex,
        chunkBytes: plain,
      });
      if (slice.chunkIndex === candidate.totalChunks - 1) {
        expect(stored.status).toBe('completed');
        if (stored.status === 'completed') {
          expect(stored.bytes).toEqual(oneMib);
        }
      }
    }

    const elapsedMs = performance.now() - start;
    expect(elapsedMs).toBeLessThan(10_000);
    expect(MAX_CONCURRENT_OUTBOUND_TRANSFERS).toBe(3);
    expect(MAX_CONCURRENT_INBOUND_TRANSFERS).toBe(3);
  });
});
