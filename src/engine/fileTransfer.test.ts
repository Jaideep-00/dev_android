import { describe, expect, it } from 'vitest';
import {
  CHUNK_RETRY_TIMEOUT_MS,
  FileTransferManager,
  MAX_CONCURRENT_INBOUND_TRANSFERS,
  MAX_CONCURRENT_OUTBOUND_TRANSFERS,
  TRANSFER_IDLE_TIMEOUT_MS,
  buildFileAcceptPacket,
  buildFileCancelPacket,
  buildFileChunkReqPacket,
  encryptAndSignFileChunk,
  normalizeMimeType,
  runWithConcurrency,
  validateIncomingFileOfferMetadata,
  validateOutgoingFileCandidate,
  verifyAndAssembleChunks,
  verifyAndDecryptFileChunk,
  verifyFileControlPacket,
} from './fileTransfer';
import { generateIdentityKeypair, generateRoomKeyBase64 } from './crypto';
import { generateJoinCode } from './joinCode';
import { validateLanWirePacket, type LanWirePacket } from './lanChannel';
import { NetworkPacketGuard } from './packetSecurity';
import {
  FILE_CHUNK_CONCURRENCY,
  FILE_CHUNK_PIPELINE_LOW_WATER,
  FILE_CHUNK_RAW_BYTES,
  FILE_CHUNK_TCP_BYTES,
  FILE_CHUNK_WINDOW,
  MAX_FILE_BYTES,
  MAX_FILE_CHUNK_BYTES,
  MAX_UDP_PACKET_BYTES,
  type LocalIdentity,
  type Member,
  type MessageKind,
  type RoomData,
} from './types';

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

function makeRoom(
  owner: LocalIdentity,
  members: LocalIdentity[],
  roomKeyBase64: string,
  roomId = 'room-file-10',
): RoomData {
  const memberMap: Record<string, Member> = {};
  for (const m of members) {
    memberMap[m.authorId] = makeMember(m, m.authorId === owner.authorId ? 'owner' : 'member');
  }
  return {
    roomId,
    name: 'File Transfer Room',
    ownerId: owner.authorId,
    currentEpoch: 1,
    joinCode: generateJoinCode(),
    inviteActive: false,
    inviteExpiresAtMs: null,
    muted: false,
    createdAtMs: 1_700_000_000_000,
    joinedAtMs: 1_700_000_000_000,
    lastReadHlc: { physicalMs: 1_700_000_000_000, logical: 0 },
    unreadCount: 0,
    keys: { 1: { epoch: 1, keyBase64: roomKeyBase64, createdAtMs: 1_700_000_000_000 } },
    members: memberMap,
    logs: {},
    messages: {},
    clock: { physicalMs: 1_700_000_000_000, logical: 0 },
    localNextSeq: 1,
  };
}

function makePatternBytes(size: number, seed = 17): Uint8Array {
  const buf = new Uint8Array(size);
  for (let i = 0; i < size; i++) {
    buf[i] = (i * 31 + seed) & 0xff;
  }
  return buf;
}

describe('Phase 10.1–10.3 – Encrypted chunked file transfer, authentication, and SHA-256 verification', () => {
  it('transfers small and multi-chunk large files encrypted under unique nonces with zero plaintext exposure', async () => {
    const alice = await generateIdentityKeypair('Alice');
    const bob = await generateIdentityKeypair('Bob');
    const room = makeRoom(alice, [alice, bob], generateRoomKeyBase64());

    for (const fileSize of [512, FILE_CHUNK_RAW_BYTES * 6 + 321]) {
      const originalBytes = makePatternBytes(fileSize, fileSize & 0xff);
      const sentinelAscii = 'PLAINTEXT_FILE_SECRET_DO_NOT_LEAK_ON_WIRE';
      const sentinelBytes = new TextEncoder().encode(sentinelAscii);
      originalBytes.set(sentinelBytes, 0);

      const senderMgr = new FileTransferManager();
      const recvMgr = new FileTransferManager();

      const offer = await validateOutgoingFileCandidate({
        rawName: 'design-spec.bin',
        size: originalBytes.byteLength,
        mimeType: 'application/octet-stream',
        bytes: originalBytes,
      });
      senderMgr.registerOutgoingOffer(room.roomId, alice.authorId, offer, 1000);

      const offerKind: Extract<MessageKind, { type: 'file_offer' }> = {
        type: 'file_offer',
        fileId: offer.fileId,
        hash: offer.hashHex,
        name: offer.sanitizedName,
        rawName: offer.rawName,
        size: offer.size,
        mimeType: offer.mimeType,
        totalChunks: offer.totalChunks,
        chunkSize: offer.chunkSize,
        state: 'offered',
      };
      const parsedOffer = validateIncomingFileOfferMetadata(offerKind);

      // Recipient accepts explicitly
      const acceptPkt = await buildFileAcceptPacket({
        roomId: room.roomId,
        targetId: alice.authorId,
        fileId: parsedOffer.fileId,
        epoch: room.currentEpoch,
        senderIdentity: bob,
      });
      expect(validateLanWirePacket(acceptPkt)).toBe(true);
      expect(
        await verifyFileControlPacket({ room, localAuthorId: alice.authorId, packet: acceptPkt }),
      ).toBe(true);
      expect(senderMgr.handleIncomingAccept(acceptPkt.fileId, room.roomId, bob.authorId)).toBe(true);

      recvMgr.startIncomingTransfer(room.roomId, alice.authorId, parsedOffer, 1000);

      const seenIvs = new Set<string>();
      while (true) {
        const missing = recvMgr.getMissingChunkWindow(parsedOffer.fileId);
        if (missing.length === 0) break;

        const reqPkt = await buildFileChunkReqPacket({
          roomId: room.roomId,
          targetId: alice.authorId,
          fileId: parsedOffer.fileId,
          epoch: room.currentEpoch,
          chunkIndices: missing,
          senderIdentity: bob,
        });
        expect(validateLanWirePacket(reqPkt)).toBe(true);
        expect(
          await verifyFileControlPacket({ room, localAuthorId: alice.authorId, packet: reqPkt }),
        ).toBe(true);

        const bundle = senderMgr.getOutgoingChunkSlices({
          fileId: reqPkt.fileId,
          roomId: room.roomId,
          requesterId: bob.authorId,
          chunkIndices: reqPkt.chunkIndices,
        });
        expect(bundle).not.toBeNull();

        for (const slice of bundle!.slices) {
          const chunkPkt = await encryptAndSignFileChunk({
            room,
            senderIdentity: alice,
            recipientId: bob.authorId,
            fileId: offer.fileId,
            fileHashHex: offer.hashHex,
            fileSize: offer.size,
            totalChunks: offer.totalChunks,
            chunkIndex: slice.chunkIndex,
            plaintextChunk: slice.bytes,
          });
          expect(validateLanWirePacket(chunkPkt)).toBe(true);

          const wireJson = JSON.stringify(chunkPkt);
          expect(new TextEncoder().encode(wireJson).length).toBeLessThanOrEqual(MAX_UDP_PACKET_BYTES);
          expect(wireJson).not.toContain(sentinelAscii);

          // Unique nonce enforced per chunk encryption
          expect(seenIvs.has(chunkPkt.ivBase64)).toBe(false);
          seenIvs.add(chunkPkt.ivBase64);

          const plain = await verifyAndDecryptFileChunk({
            room,
            localIdentity: bob,
            expectedFileHashHex: parsedOffer.hashHex,
            expectedFileSize: parsedOffer.size,
            expectedTotalChunks: parsedOffer.totalChunks,
            expectedChunkSize: parsedOffer.chunkSize,
            expectedSenderId: alice.authorId,
            packet: chunkPkt,
          });
          const res = await recvMgr.receiveVerifiedChunk({
            fileId: parsedOffer.fileId,
            chunkIndex: chunkPkt.chunkIndex,
            chunkBytes: plain,
          });
          if (res.status === 'completed') {
            expect(res.sha256Hex).toBe(offer.hashHex);
            expect(res.bytes).toEqual(originalBytes);
          }
        }
      }

      const verified = recvMgr.getVerifiedFile(parsedOffer.fileId);
      expect(verified).not.toBeNull();
      expect(verified!.bytes).toEqual(originalBytes);
    }
  });

  it('rejects corrupted chunks, reordered/substituted chunks, forged signatures, and SHA-256 mismatches', async () => {
    const alice = await generateIdentityKeypair('Alice');
    const bob = await generateIdentityKeypair('Bob');
    const carol = await generateIdentityKeypair('Carol');
    const room = makeRoom(alice, [alice, bob, carol], generateRoomKeyBase64());

    const bytes = makePatternBytes(FILE_CHUNK_RAW_BYTES * 2 + 100);
    const offer = await validateOutgoingFileCandidate({
      rawName: 'archive.tar',
      size: bytes.byteLength,
      bytes,
    });

    const chunk0 = await encryptAndSignFileChunk({
      room,
      senderIdentity: alice,
      recipientId: bob.authorId,
      fileId: offer.fileId,
      fileHashHex: offer.hashHex,
      fileSize: offer.size,
      totalChunks: offer.totalChunks,
      chunkIndex: 0,
      plaintextChunk: bytes.subarray(0, FILE_CHUNK_RAW_BYTES),
    });

    const chunk1 = await encryptAndSignFileChunk({
      room,
      senderIdentity: alice,
      recipientId: bob.authorId,
      fileId: offer.fileId,
      fileHashHex: offer.hashHex,
      fileSize: offer.size,
      totalChunks: offer.totalChunks,
      chunkIndex: 1,
      plaintextChunk: bytes.subarray(FILE_CHUNK_RAW_BYTES, FILE_CHUNK_RAW_BYTES * 2),
    });

    // Corrupted ciphertext
    const mid = Math.floor(chunk0.ciphertextBase64.length / 2);
    const badChar = chunk0.ciphertextBase64[mid] === 'A' ? 'B' : 'A';
    await expect(
      verifyAndDecryptFileChunk({
        room,
        localIdentity: bob,
        expectedFileHashHex: offer.hashHex,
        expectedFileSize: offer.size,
        expectedTotalChunks: offer.totalChunks,
        expectedChunkSize: offer.chunkSize,
        expectedSenderId: alice.authorId,
        packet: {
          ...chunk0,
          ciphertextBase64:
            chunk0.ciphertextBase64.slice(0, mid) +
            badChar +
            chunk0.ciphertextBase64.slice(mid + 1),
        },
      }),
    ).rejects.toThrow();

    // Reordered chunk (claim chunk0 is at index 1)
    await expect(
      verifyAndDecryptFileChunk({
        room,
        localIdentity: bob,
        expectedFileHashHex: offer.hashHex,
        expectedFileSize: offer.size,
        expectedTotalChunks: offer.totalChunks,
        expectedChunkSize: offer.chunkSize,
        expectedSenderId: alice.authorId,
        packet: { ...chunk0, chunkIndex: 1 },
      }),
    ).rejects.toThrow();

    // Redirected recipient (chunk encrypted for Bob inspected by Carol)
    await expect(
      verifyAndDecryptFileChunk({
        room,
        localIdentity: carol,
        expectedFileHashHex: offer.hashHex,
        expectedFileSize: offer.size,
        expectedTotalChunks: offer.totalChunks,
        expectedChunkSize: offer.chunkSize,
        expectedSenderId: alice.authorId,
        packet: chunk0,
      }),
    ).rejects.toThrow(/different recipient/);

    // Substituted chunk from wrong file hash
    await expect(
      verifyAndDecryptFileChunk({
        room,
        localIdentity: bob,
        expectedFileHashHex: 'f'.repeat(64),
        expectedFileSize: offer.size,
        expectedTotalChunks: offer.totalChunks,
        expectedChunkSize: offer.chunkSize,
        expectedSenderId: alice.authorId,
        packet: chunk0,
      }),
    ).rejects.toThrow();

    // Forged sender signature
    await expect(
      verifyAndDecryptFileChunk({
        room,
        localIdentity: bob,
        expectedFileHashHex: offer.hashHex,
        expectedFileSize: offer.size,
        expectedTotalChunks: offer.totalChunks,
        expectedChunkSize: offer.chunkSize,
        expectedSenderId: alice.authorId,
        packet: { ...chunk1, signatureHex: '0'.repeat(128) },
      }),
    ).rejects.toThrow(/signature/);

    // Missing chunk & SHA-256 mismatch rejected by verifyAndAssembleChunks
    const map = new Map<number, Uint8Array>([[0, bytes.subarray(0, FILE_CHUNK_RAW_BYTES)]]);
    await expect(
      verifyAndAssembleChunks({
        chunks: map,
        expectedTotalChunks: offer.totalChunks,
        expectedFileSize: offer.size,
        expectedHashHex: offer.hashHex,
      }),
    ).rejects.toThrow(/Incomplete/);

    map.set(1, bytes.subarray(FILE_CHUNK_RAW_BYTES, FILE_CHUNK_RAW_BYTES * 2));
    map.set(2, new Uint8Array(100)); // zeroed tail instead of real pattern
    await expect(
      verifyAndAssembleChunks({
        chunks: map,
        expectedTotalChunks: offer.totalChunks,
        expectedFileSize: offer.size,
        expectedHashHex: offer.hashHex,
      }),
    ).rejects.toThrow(/SHA-256 integrity verification failed/);
  });
});

describe('Phase 10.4–10.5 – Cancellation, safe resume, unauthorized recipients, concurrency, and filename/metadata hardening', () => {
  it('supports interrupted transfer resume, cancellation cleanup, expiration, and blocks unauthorized/removed recipients', async () => {
    const alice = await generateIdentityKeypair('Alice');
    const bob = await generateIdentityKeypair('Bob');
    const mallory = await generateIdentityKeypair('Mallory');
    let room = makeRoom(alice, [alice, bob, mallory], generateRoomKeyBase64());

    const bytes = makePatternBytes(FILE_CHUNK_RAW_BYTES * 4 + 50, 99);
    const offer = await validateOutgoingFileCandidate({
      rawName: 'patch.diff',
      size: bytes.byteLength,
      bytes,
    });
    const senderMgr = new FileTransferManager();
    const recvMgr = new FileTransferManager();

    senderMgr.registerOutgoingOffer(room.roomId, alice.authorId, offer, 1000);
    senderMgr.handleIncomingAccept(offer.fileId, room.roomId, bob.authorId, 1000);
    recvMgr.startIncomingTransfer(
      room.roomId,
      alice.authorId,
      validateIncomingFileOfferMetadata({
        type: 'file_offer',
        fileId: offer.fileId,
        hash: offer.hashHex,
        name: offer.sanitizedName,
        rawName: offer.rawName,
        size: offer.size,
        mimeType: offer.mimeType,
        totalChunks: offer.totalChunks,
        chunkSize: offer.chunkSize,
        state: 'offered',
      }),
      1000,
    );

    // Deliver only chunks 0 and 2 before disconnecting
    for (const idx of [0, 2]) {
      const start = idx * FILE_CHUNK_RAW_BYTES;
      const chunk = bytes.subarray(start, Math.min(start + FILE_CHUNK_RAW_BYTES, bytes.byteLength));
      const pkt = await encryptAndSignFileChunk({
        room,
        senderIdentity: alice,
        recipientId: bob.authorId,
        fileId: offer.fileId,
        fileHashHex: offer.hashHex,
        fileSize: offer.size,
        totalChunks: offer.totalChunks,
        chunkIndex: idx,
        plaintextChunk: chunk,
      });
      const plain = await verifyAndDecryptFileChunk({
        room,
        localIdentity: bob,
        expectedFileHashHex: offer.hashHex,
        expectedFileSize: offer.size,
        expectedTotalChunks: offer.totalChunks,
        expectedChunkSize: offer.chunkSize,
        expectedSenderId: alice.authorId,
        packet: pkt,
      });
      await recvMgr.receiveVerifiedChunk({ fileId: offer.fileId, chunkIndex: idx, chunkBytes: plain, nowMs: 2000 });
    }

    // Pause during disconnect and verify missing chunk list preserves [1, 3, 4] safely
    recvMgr.pauseInboundTransfer(offer.fileId, 'WiFi lost');
    expect(recvMgr.getProgress(offer.fileId)?.status).toBe('paused');
    const missingAfterResume = recvMgr.resumeInboundTransfer(offer.fileId, 3000);
    expect(missingAfterResume).toEqual([1, 3, 4]);

    // Finish remaining chunks after resume -> SHA-256 passes
    for (const idx of missingAfterResume) {
      const start = idx * FILE_CHUNK_RAW_BYTES;
      const chunk = bytes.subarray(start, Math.min(start + FILE_CHUNK_RAW_BYTES, bytes.byteLength));
      const pkt = await encryptAndSignFileChunk({
        room,
        senderIdentity: alice,
        recipientId: bob.authorId,
        fileId: offer.fileId,
        fileHashHex: offer.hashHex,
        fileSize: offer.size,
        totalChunks: offer.totalChunks,
        chunkIndex: idx,
        plaintextChunk: chunk,
      });
      const plain = await verifyAndDecryptFileChunk({
        room,
        localIdentity: bob,
        expectedFileHashHex: offer.hashHex,
        expectedFileSize: offer.size,
        expectedTotalChunks: offer.totalChunks,
        expectedChunkSize: offer.chunkSize,
        expectedSenderId: alice.authorId,
        packet: pkt,
      });
      await recvMgr.receiveVerifiedChunk({ fileId: offer.fileId, chunkIndex: idx, chunkBytes: plain, nowMs: 4000 });
    }
    expect(recvMgr.getVerifiedFile(offer.fileId)?.bytes).toEqual(bytes);

    // Removed/unauthorized recipient rejected
    room = {
      ...room,
      members: {
        ...room.members,
        [mallory.authorId]: {
          ...room.members[mallory.authorId],
          status: 'removed',
          removedEpoch: 1,
        },
      },
    };
    const malloryAccept = await buildFileAcceptPacket({
      roomId: room.roomId,
      targetId: alice.authorId,
      fileId: offer.fileId,
      epoch: 1,
      senderIdentity: mallory,
    });
    expect(
      await verifyFileControlPacket({ room, localAuthorId: alice.authorId, packet: malloryAccept }),
    ).toBe(false);
    await expect(
      encryptAndSignFileChunk({
        room,
        senderIdentity: alice,
        recipientId: mallory.authorId,
        fileId: offer.fileId,
        fileHashHex: offer.hashHex,
        fileSize: offer.size,
        totalChunks: offer.totalChunks,
        chunkIndex: 0,
        plaintextChunk: bytes.subarray(0, 100),
      }),
    ).rejects.toThrow(/not an active authorized member/);

    // Cancellation clears sender permission and inbound buffers immediately
    const cancelPkt = await buildFileCancelPacket({
      roomId: room.roomId,
      targetId: alice.authorId,
      fileId: offer.fileId,
      epoch: 1,
      reason: 'User cancelled',
      senderIdentity: bob,
    });
    expect(
      await verifyFileControlPacket({ room, localAuthorId: alice.authorId, packet: cancelPkt }),
    ).toBe(true);
    senderMgr.cancelTransfer(offer.fileId, bob.authorId, 'User cancelled');
    expect(
      senderMgr.getOutgoingChunkSlices({
        fileId: offer.fileId,
        roomId: room.roomId,
        requesterId: bob.authorId,
        chunkIndices: [0],
      }),
    ).toBeNull();

    // Abandoned transfer expires cleanly after idle timeout
    const staleOffer = await validateOutgoingFileCandidate({ rawName: 'idle.txt', size: 10, bytes: makePatternBytes(10) });
    senderMgr.registerOutgoingOffer(room.roomId, alice.authorId, staleOffer, 10_000);
    expect(senderMgr.expireAbandonedTransfers(10_000 + TRANSFER_IDLE_TIMEOUT_MS + 1, TRANSFER_IDLE_TIMEOUT_MS)).toContain(
      staleOffer.fileId,
    );
  });

  it('enforces concurrency caps, sanitizes malicious filenames/MIME types, and rejects oversized metadata', async () => {
    const alice = await generateIdentityKeypair('Alice');
    const bob = await generateIdentityKeypair('Bob');
    const senderMgr = new FileTransferManager();
    const recvMgr = new FileTransferManager();

    // Concurrency limit on outbound & inbound transfers (max 3 active)
    for (let i = 0; i < MAX_CONCURRENT_OUTBOUND_TRANSFERS; i++) {
      const f = await validateOutgoingFileCandidate({
        rawName: `file-${i}.txt`,
        size: 64,
        bytes: makePatternBytes(64, i),
      });
      senderMgr.registerOutgoingOffer('room-1', alice.authorId, f, 1000);
    }
    const extraOut = await validateOutgoingFileCandidate({
      rawName: 'overflow.txt',
      size: 64,
      bytes: makePatternBytes(64, 9),
    });
    expect(() => senderMgr.registerOutgoingOffer('room-1', alice.authorId, extraOut, 1000)).toThrow(
      /Maximum concurrent outbound transfers/,
    );

    for (let i = 0; i < MAX_CONCURRENT_INBOUND_TRANSFERS; i++) {
      recvMgr.startIncomingTransfer(
        'room-1',
        alice.authorId,
        {
          fileId: `in-${i}`,
          rawName: `in-${i}.bin`,
          sanitizedName: `in-${i}.bin`,
          size: 100,
          mimeType: 'application/octet-stream',
          hashHex: 'a'.repeat(64),
          chunkSize: FILE_CHUNK_RAW_BYTES,
          totalChunks: 1,
        },
        1000,
      );
    }
    expect(() =>
      recvMgr.startIncomingTransfer(
        'room-1',
        alice.authorId,
        {
          fileId: 'in-overflow',
          rawName: 'in-overflow.bin',
          sanitizedName: 'in-overflow.bin',
          size: 100,
          mimeType: 'application/octet-stream',
          hashHex: 'b'.repeat(64),
          chunkSize: FILE_CHUNK_RAW_BYTES,
          totalChunks: 1,
        },
        1000,
      ),
    ).toThrow(/Maximum concurrent incoming downloads/);

    // Path traversal, reserved Windows device names, executable blocking, and malicious MIME types
    const traversal = await validateOutgoingFileCandidate({
      rawName: '..\\..\\Windows\\System32\\CON.txt',
      size: 10,
      mimeType: 'text/html<script>alert(1)</script>',
      bytes: makePatternBytes(10),
    });
    expect(traversal.sanitizedName).toBe('_CON.txt');
    expect(traversal.mimeType).toBe('application/octet-stream');
    expect(traversal.warning).toContain('Unsafe filename');
    await expect(
      validateOutgoingFileCandidate({
        rawName: '..\\..\\evil.exe',
        size: 10,
        bytes: makePatternBytes(10),
      }),
    ).rejects.toThrow(/Blocked executable/);
    await expect(
      validateOutgoingFileCandidate({
        rawName: 'disguised.png',
        size: 4,
        bytes: new Uint8Array([0x4d, 0x5a, 0x90, 0x00]),
      }),
    ).rejects.toThrow(/pe-executable/);
    await expect(
      validateOutgoingFileCandidate({
        rawName: 'disguised-elf.bin',
        size: 4,
        bytes: new Uint8Array([0x7f, 0x45, 0x4c, 0x46]),
      }),
    ).rejects.toThrow(/elf-binary/);
    expect(normalizeMimeType('application/json; charset=utf-8')).toBe('application/octet-stream');
    expect(normalizeMimeType('text/plain')).toBe('text/plain');

    // Empty, oversized, NUL-byte, and mismatched totalChunks rejected
    await expect(
      validateOutgoingFileCandidate({ rawName: 'bad\0name.txt', size: 10, bytes: makePatternBytes(10) }),
    ).rejects.toThrow(/NUL/);
    await expect(
      validateOutgoingFileCandidate({ rawName: 'empty.txt', size: 0, bytes: new Uint8Array(0) }),
    ).rejects.toThrow(/between 1 byte/);
    await expect(
      validateOutgoingFileCandidate({ rawName: 'huge.bin', size: MAX_FILE_BYTES + 1, bytes: new Uint8Array(10) }),
    ).rejects.toThrow(/File size/);
    expect(() =>
      validateIncomingFileOfferMetadata({
        type: 'file_offer',
        fileId: 'f1',
        hash: 'c'.repeat(64),
        name: 'bad.bin',
        rawName: 'bad.bin',
        size: 100,
        chunkSize: 100,
        totalChunks: 99,
        state: 'offered',
      }),
    ).toThrow(/Inconsistent totalChunks/);
    expect(
      validateLanWirePacket({
        type: 'file_chunk_req',
        senderId: bob.authorId,
        targetId: alice.authorId,
        roomId: 'room-1',
        fileId: 'f1',
        epoch: 1,
        chunkIndices: [0, 0], // duplicate chunk index
        signatureHex: 'a'.repeat(128),
      }),
    ).toBe(false);
    expect(
      validateLanWirePacket({
        type: 'file_chunk',
        senderId: alice.authorId,
        targetId: bob.authorId,
        roomId: 'room-1',
        fileId: 'f1',
        epoch: 1,
        chunkIndex: 0,
        totalChunks: 1,
        ivBase64: 'A'.repeat(16),
        ciphertextBase64: 'B'.repeat(48),
        signatureHex: 'a'.repeat(128),
        data: 'plaintext-forbidden',
      }),
    ).toBe(false);
  });

  it('supports multiple chunk sizes (24/44/64/128/256 KiB), sliding-window pipelining, and selective retry on missing ack/loss', async () => {
    const alice = await generateIdentityKeypair('Alice');
    const bob = await generateIdentityKeypair('Bob');
    const room = makeRoom(alice, [alice, bob], generateRoomKeyBase64());

    for (const chunkBytes of [
      24 * 1024,
      FILE_CHUNK_RAW_BYTES,
      64 * 1024,
      FILE_CHUNK_TCP_BYTES,
      MAX_FILE_CHUNK_BYTES,
    ]) {
      const size = chunkBytes * 3 + 111;
      const payload = makePatternBytes(size, chunkBytes & 0xff);
      const offer = await validateOutgoingFileCandidate({
        rawName: `multi-${chunkBytes}.bin`,
        size,
        bytes: payload,
        chunkSize: chunkBytes,
      });
      expect(offer.chunkSize).toBe(chunkBytes);
      expect(offer.totalChunks).toBe(4);

      const senderMgr = new FileTransferManager();
      const recvMgr = new FileTransferManager();
      senderMgr.registerOutgoingOffer(room.roomId, alice.authorId, offer, 1_000);
      senderMgr.handleIncomingAccept(offer.fileId, room.roomId, bob.authorId, 1_000);

      const offerMeta = validateIncomingFileOfferMetadata({
        type: 'file_offer',
        fileId: offer.fileId,
        hash: offer.hashHex,
        name: offer.sanitizedName,
        rawName: offer.rawName,
        size: offer.size,
        chunkSize: offer.chunkSize,
        totalChunks: offer.totalChunks,
        state: 'offered',
      });
      recvMgr.startIncomingTransfer(room.roomId, alice.authorId, offerMeta, 1_000);

      const isUdpCompatible = chunkBytes <= FILE_CHUNK_RAW_BYTES;
      const batch = recvMgr.getNextPipelineBatch(
        offer.fileId,
        FILE_CHUNK_WINDOW,
        FILE_CHUNK_PIPELINE_LOW_WATER,
        1_000,
      );
      expect(batch).toEqual([0, 1, 2, 3]);

      const slices = senderMgr.getOutgoingChunkSlices({
        fileId: offer.fileId,
        roomId: room.roomId,
        requesterId: bob.authorId,
        chunkIndices: batch,
      })!;

      // Drop chunk 1 intentionally to test timed-out selective retransmission
      await runWithConcurrency(slices.slices, FILE_CHUNK_CONCURRENCY, async (slice) => {
        if (slice.chunkIndex === 1) return;
        const pkt = await encryptAndSignFileChunk({
          room,
          senderIdentity: alice,
          recipientId: bob.authorId,
          fileId: offer.fileId,
          fileHashHex: offer.hashHex,
          fileSize: offer.size,
          totalChunks: offer.totalChunks,
          chunkIndex: slice.chunkIndex,
          plaintextChunk: slice.bytes,
        });
        expect(validateLanWirePacket(pkt, { allowBulkTcp: !isUdpCompatible })).toBe(true);
        const plain = await verifyAndDecryptFileChunk({
          room,
          localIdentity: bob,
          expectedFileHashHex: offerMeta.hashHex,
          expectedFileSize: offerMeta.size,
          expectedTotalChunks: offerMeta.totalChunks,
          expectedChunkSize: offerMeta.chunkSize,
          expectedSenderId: alice.authorId,
          packet: pkt,
        });
        await recvMgr.receiveVerifiedChunk({
          fileId: offer.fileId,
          chunkIndex: slice.chunkIndex,
          chunkBytes: plain,
          nowMs: 1_100,
        });
      });

      const timedOut = recvMgr.getTimedOutInFlightChunks(
        offer.fileId,
        1_000 + CHUNK_RETRY_TIMEOUT_MS + 10,
      );
      expect(timedOut).toEqual([1]);

      const retrySlice = senderMgr.getOutgoingChunkSlices({
        fileId: offer.fileId,
        roomId: room.roomId,
        requesterId: bob.authorId,
        chunkIndices: timedOut,
      })!.slices[0];
      const retryPkt = await encryptAndSignFileChunk({
        room,
        senderIdentity: alice,
        recipientId: bob.authorId,
        fileId: offer.fileId,
        fileHashHex: offer.hashHex,
        fileSize: offer.size,
        totalChunks: offer.totalChunks,
        chunkIndex: 1,
        plaintextChunk: retrySlice.bytes,
      });
      const retryPlain = await verifyAndDecryptFileChunk({
        room,
        localIdentity: bob,
        expectedFileHashHex: offerMeta.hashHex,
        expectedFileSize: offerMeta.size,
        expectedTotalChunks: offerMeta.totalChunks,
        expectedChunkSize: offerMeta.chunkSize,
        expectedSenderId: alice.authorId,
        packet: retryPkt,
      });
      const finalRes = await recvMgr.receiveVerifiedChunk({
        fileId: offer.fileId,
        chunkIndex: 1,
        chunkBytes: retryPlain,
        nowMs: 1_500,
      });
      expect(finalRes.status).toBe('completed');
      expect(recvMgr.getVerifiedFile(offer.fileId)?.bytes).toEqual(payload);
    }
  });

  it('handles simultaneous transfers, speed/ETA tracking, and leaves messaging unstarved in PacketGuard', async () => {
    const alice = await generateIdentityKeypair('Alice');
    const bob = await generateIdentityKeypair('Bob');
    const room = makeRoom(alice, [alice, bob], generateRoomKeyBase64());
    const senderMgr = new FileTransferManager();
    const recvMgr = new FileTransferManager();

    // Two concurrent multi-chunk transfers interleaved
    const f1Bytes = makePatternBytes(FILE_CHUNK_RAW_BYTES * 2 + 123, 11);
    const f2Bytes = makePatternBytes(FILE_CHUNK_RAW_BYTES * 2 + 456, 77);
    const offer1 = await validateOutgoingFileCandidate({
      rawName: 'concurrent-a.bin',
      size: f1Bytes.byteLength,
      bytes: f1Bytes,
    });
    const offer2 = await validateOutgoingFileCandidate({
      rawName: 'concurrent-b.bin',
      size: f2Bytes.byteLength,
      bytes: f2Bytes,
    });
    senderMgr.registerOutgoingOffer(room.roomId, alice.authorId, offer1, 1000);
    senderMgr.registerOutgoingOffer(room.roomId, alice.authorId, offer2, 1000);
    senderMgr.handleIncomingAccept(offer1.fileId, room.roomId, bob.authorId, 1000);
    senderMgr.handleIncomingAccept(offer2.fileId, room.roomId, bob.authorId, 1000);

    recvMgr.startIncomingTransfer(
      room.roomId,
      alice.authorId,
      validateIncomingFileOfferMetadata({
        type: 'file_offer',
        fileId: offer1.fileId,
        hash: offer1.hashHex,
        name: offer1.sanitizedName,
        rawName: offer1.rawName,
        size: offer1.size,
        chunkSize: offer1.chunkSize,
        totalChunks: offer1.totalChunks,
        state: 'offered',
      }),
      1000,
    );
    recvMgr.startIncomingTransfer(
      room.roomId,
      alice.authorId,
      validateIncomingFileOfferMetadata({
        type: 'file_offer',
        fileId: offer2.fileId,
        hash: offer2.hashHex,
        name: offer2.sanitizedName,
        rawName: offer2.rawName,
        size: offer2.size,
        chunkSize: offer2.chunkSize,
        totalChunks: offer2.totalChunks,
        state: 'offered',
      }),
      1000,
    );

    const guard = new NetworkPacketGuard({ deferReplayCommit: true });

    // Deliver all chunks of both files concurrently while also admitting normal chat traffic
    await Promise.all(
      [
        { offer: offer1, bytes: f1Bytes },
        { offer: offer2, bytes: f2Bytes },
      ].map(async ({ offer }) => {
        const batch = recvMgr.getNextPipelineBatch(offer.fileId);
        const bundle = senderMgr.getOutgoingChunkSlices({
          fileId: offer.fileId,
          roomId: room.roomId,
          requesterId: bob.authorId,
          chunkIndices: batch,
          nowMs: 1200,
        })!;
        for (const slice of bundle.slices) {
          const pkt = await encryptAndSignFileChunk({
            room,
            senderIdentity: alice,
            recipientId: bob.authorId,
            fileId: offer.fileId,
            fileHashHex: offer.hashHex,
            fileSize: offer.size,
            totalChunks: offer.totalChunks,
            chunkIndex: slice.chunkIndex,
            plaintextChunk: slice.bytes,
          });
          expect(guard.evaluate(pkt, 1300).accepted).toBe(true);
          const plain = await verifyAndDecryptFileChunk({
            room,
            localIdentity: bob,
            expectedFileHashHex: offer.hashHex,
            expectedFileSize: offer.size,
            expectedTotalChunks: offer.totalChunks,
            expectedChunkSize: offer.chunkSize,
            expectedSenderId: alice.authorId,
            packet: pkt,
          });
          await recvMgr.receiveVerifiedChunk({
            fileId: offer.fileId,
            chunkIndex: slice.chunkIndex,
            chunkBytes: plain,
            nowMs: 1300 + slice.chunkIndex * 50,
          });
        }
      }),
    );

    expect(recvMgr.getVerifiedFile(offer1.fileId)?.bytes).toEqual(f1Bytes);
    expect(recvMgr.getVerifiedFile(offer2.fileId)?.bytes).toEqual(f2Bytes);
    const p1 = recvMgr.getProgress(offer1.fileId);
    expect(p1?.status).toBe('completed');
    expect(p1?.bytesPerSec).toBeGreaterThan(0);

    // Verify 300 file_chunk packets do NOT starve general chat packets from the same sender
    for (let i = 0; i < 300; i++) {
      const dummyFileChunk: LanWirePacket = {
        type: 'file_chunk',
        senderId: alice.authorId,
        targetId: bob.authorId,
        roomId: room.roomId,
        fileId: 'flood-check',
        epoch: 1,
        chunkIndex: i,
        totalChunks: 400,
        ivBase64: `iv-${i}`.padEnd(16, 'A'),
        ciphertextBase64: 'B'.repeat(48),
        signatureHex: 'a'.repeat(128),
      };
      expect(guard.evaluate(dummyFileChunk, 5_000 + i).accepted).toBe(true);
    }
    const chatPacket: LanWirePacket = {
      type: 'data',
      senderId: alice.authorId,
      roomId: room.roomId,
      message: {
        id: `${alice.authorId}:1`,
        roomId: room.roomId,
        epoch: 1,
        authorId: alice.authorId,
        authorName: alice.displayName,
        sequence: 1,
        hlc: { physicalMs: 5_500, logical: 0 },
        kind: { type: 'text' },
        ciphertextHex: 'a1b2c3d4e5f6',
        signatureHex: 'a'.repeat(128),
      },
    };
    expect(guard.evaluate(chatPacket, 5_500).accepted).toBe(true);
  });
});
