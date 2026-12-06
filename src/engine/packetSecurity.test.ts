import { describe, expect, it } from 'vitest';
import {
  applySendOutcomeToRoom,
  markMessageDeliveryPending,
  prepareDataPacketForSend,
} from './delivery';
import {
  decryptRoomPayload,
  encryptRoomPayload,
  generateIdentityKeypair,
  generateRoomKeyBase64,
} from './crypto';
import { wrapRoomKeyForRecipient, keyExchangeContext } from './keyExchange';
import { JOIN_REQUEST_MAX_SKEW_MS } from './keyExchangePackets';
import {
  BrowserLanMesh,
  MAX_CIPHERTEXT_HEX_CHARS,
  MAX_HAVE_AUTHORS,
  MAX_LAN_PACKET_BYTES,
  MAX_SYNC_RANGE_SPAN,
  MAX_WANT_RANGES,
  buildDataPacket,
  getPacketSerializedByteLength,
  isSafeExternalHttpsUrl,
  isValidGitHubRepoUrl,
  validateLanWirePacket,
  type LanWireMessage,
  type LanWirePacket,
} from './lanChannel';
import { signMessage } from './messageAuth';
import { NetworkPacketGuard } from './packetSecurity';
import {
  MAX_OUT_OF_ORDER_PER_AUTHOR,
  MAX_SEQUENCE_GAP,
  MAX_SYNC_BATCH,
  MAX_SYNC_WANT_RANGES,
  computeWants,
  createEmptyLogState,
  filterMessagesForSync,
  ingestMessage,
  recordSequence,
} from './sync';
import { broadcastNativeLanPacket } from './tauriBridge';
import {
  MAX_TEXT_MESSAGE_BYTES,
  MAX_UDP_PACKET_BYTES,
  type AuthorLogStateData,
  type DiagnosticsCounters,
  type Member,
  type Message,
  type RoomData,
} from './types';

const TEST_JWK_ALICE: JsonWebKey = {
  kty: 'EC',
  crv: 'P-256',
  x: 'LsmxAuRPxSubPtJo1gLybGQOKIVgJyC3jV0nt4Y7HHk',
  y: 'nFXlQlj2IcJQIDzIHR2WIbfPI81iZwtp0k_jCw2h2a8',
};
const TEST_JWK_BOB: JsonWebKey = {
  kty: 'EC',
  crv: 'P-256',
  x: 'pmsgX8DsOjAHTKYd-kaXdkLDoenqQANktv7Q4_INkCA',
  y: 'c8irAqXxX9T9Zs_-Rj5tP811pxltPkGPtXmjeSRZIVM',
};
const TEST_JWK_EPHEMERAL: JsonWebKey = {
  kty: 'EC',
  crv: 'P-256',
  x: 'M-RGq14CRgM_iOfOi-tBO2va9NMOqGaiq55PFoY2xNI',
  y: 'H63QISQ3m3GZfJdoXRPom03JnQ_MtKxalD01n0l22Pk',
};
const TEST_PROOF_HEX = '0123456789abcdef'.repeat(4);

function makeValidWireMessage(overrides: Partial<LanWireMessage> = {}): LanWireMessage {
  const authorId = overrides.authorId ?? 'alice';
  const sequence = overrides.sequence ?? 1;
  return {
    id: `${authorId}:${sequence}`,
    roomId: 'room-1',
    epoch: 1,
    authorId,
    authorName: 'Alice',
    sequence,
    hlc: { physicalMs: 1_700_000_000_000, logical: 0 },
    kind: { type: 'text' },
    ciphertextHex: 'a1b2c3d4e5f6',
    signatureHex: TEST_PROOF_HEX,
    ...overrides,
  };
}

function makeRoom(overrides: Partial<RoomData> = {}): RoomData {
  const members: Record<string, Member> = {
    alice: {
      id: 'alice',
      displayName: 'Alice',
      role: 'owner',
      publicKeyJwk: TEST_JWK_ALICE,
      joinedEpoch: 1,
      presence: 'connected',
      status: 'active',
    },
    bob: {
      id: 'bob',
      displayName: 'Bob',
      role: 'member',
      publicKeyJwk: TEST_JWK_BOB,
      joinedEpoch: 1,
      presence: 'connected',
      status: 'active',
    },
  };
  return {
    roomId: 'room-1',
    name: 'General',
    ownerId: 'alice',
    currentEpoch: 1,
    joinCode: 'DEV-1234',
    inviteActive: true,
    inviteExpiresAtMs: null,
    muted: false,
    createdAtMs: 1000,
    joinedAtMs: 1000,
    lastReadHlc: { physicalMs: 0, logical: 0 },
    unreadCount: 0,
    keys: { 1: { epoch: 1, keyBase64: 'AAAA', createdAtMs: 1000 } },
    members,
    logs: {},
    messages: {},
    clock: { physicalMs: 1000, logical: 0 },
    localNextSeq: 1,
    ...overrides,
  };
}

const emptyDiagnostics: DiagnosticsCounters = {
  droppedDuplicate: 0,
  droppedInvalidSignature: 0,
  droppedUnknownAuthor: 0,
  droppedRemovedAuthor: 0,
  droppedOversized: 0,
  droppedOther: 0,
};

describe('Phase 6 packet structural validation & size bounds', () => {
  it('accepts valid discovery, sync, and message packets and rejects malformed fields', () => {
    const validHello: LanWirePacket = {
      type: 'hello',
      senderId: 'alice',
      displayName: 'Alice',
      roomIds: ['room-1'],
      publicKeyJwk: TEST_JWK_ALICE,
    };
    expect(validateLanWirePacket(validHello)).toBe(true);

    const validData: LanWirePacket = {
      type: 'data',
      senderId: 'alice',
      roomId: 'room-1',
      message: makeValidWireMessage(),
    };
    expect(validateLanWirePacket(validData)).toBe(true);

    // Mismatched envelope roomId vs message.roomId
    expect(
      validateLanWirePacket({
        type: 'data',
        senderId: 'alice',
        roomId: 'room-other',
        message: makeValidWireMessage(),
      }),
    ).toBe(false);

    // Plaintext body field smuggled onto LAN wire packet
    expect(
      validateLanWirePacket({
        type: 'data',
        senderId: 'alice',
        roomId: 'room-1',
        message: { ...makeValidWireMessage(), body: 'plaintext' } as unknown as LanWireMessage,
      }),
    ).toBe(false);

    // Non-matching message ID
    expect(
      validateLanWirePacket({
        type: 'data',
        senderId: 'alice',
        roomId: 'room-1',
        message: makeValidWireMessage({ id: 'alice:999', sequence: 1 }),
      }),
    ).toBe(false);

    // Unsupported message kind
    expect(
      validateLanWirePacket({
        type: 'data',
        senderId: 'alice',
        roomId: 'room-1',
        message: makeValidWireMessage({
          kind: { type: 'admin_override' } as unknown as Message['kind'],
        }),
      }),
    ).toBe(false);
  });

  it('enforces size limits on serialized packets and ciphertext length', () => {
    const oversizedCiphertext: LanWirePacket = {
      type: 'data',
      senderId: 'alice',
      roomId: 'room-1',
      message: makeValidWireMessage({
        ciphertextHex: 'aa'.repeat(MAX_CIPHERTEXT_HEX_CHARS / 2 + 1),
      }),
    };
    expect(validateLanWirePacket(oversizedCiphertext)).toBe(false);

    const guard = new NetworkPacketGuard();
    const oversizedHello = {
      type: 'hello',
      senderId: 'alice',
      displayName: 'A'.repeat(MAX_LAN_PACKET_BYTES + 10),
      roomIds: ['room-1'],
      publicKeyJwk: TEST_JWK_ALICE,
    };
    expect(guard.evaluate(oversizedHello, 10_000)).toEqual({
      accepted: false,
      reason: 'oversized',
    });
  });

  it('rejects out-of-bounds sync ranges and author counts on wire packets', () => {
    const tooManyAuthors: Record<string, number> = {};
    for (let i = 0; i <= MAX_HAVE_AUTHORS; i += 1) {
      tooManyAuthors[`author-${i}`] = 1;
    }
    expect(
      validateLanWirePacket({
        type: 'have',
        senderId: 'alice',
        summary: { roomId: 'room-1', authors: tooManyAuthors },
      }),
    ).toBe(false);

    const hugeSpanWant: LanWirePacket = {
      type: 'want',
      senderId: 'bob',
      targetId: 'alice',
      roomId: 'room-1',
      wants: [{ authorId: 'alice', start: 1, end: MAX_SYNC_RANGE_SPAN + 1 }],
    };
    expect(validateLanWirePacket(hugeSpanWant)).toBe(false);

    const tooManyWantRanges: LanWirePacket = {
      type: 'want',
      senderId: 'bob',
      targetId: 'alice',
      roomId: 'room-1',
      wants: Array.from({ length: MAX_WANT_RANGES + 1 }, (_, i) => ({
        authorId: `a${i}`,
        start: 1,
        end: 1,
      })),
    };
    expect(validateLanWirePacket(tooManyWantRanges)).toBe(false);
  });
});

describe('Phase 6 bounded sync & resource exhaustion protection', () => {
  it('caps sequence gaps and out-of-order buffer in recordSequence and ingestMessage', () => {
    let state: AuthorLogStateData = createEmptyLogState();
    // Excessive forward gap is rejected
    expect(recordSequence(state, MAX_SEQUENCE_GAP + 1).recorded).toBe(false);

    // Fill out-of-order buffer up to MAX_OUT_OF_ORDER_PER_AUTHOR
    for (let seq = 2; seq < 2 + MAX_OUT_OF_ORDER_PER_AUTHOR; seq += 1) {
      const res = recordSequence(state, seq);
      expect(res.recorded).toBe(true);
      state = res.next;
    }
    expect(state.outOfOrder).toHaveLength(MAX_OUT_OF_ORDER_PER_AUTHOR);

    // One more out-of-order sequence is rejected while gap remains unhealed
    expect(recordSequence(state, 999).recorded).toBe(false);

    // Healing seq 1 drains out-of-order buffer contiguously
    const healed = recordSequence(state, 1);
    expect(healed.recorded).toBe(true);
    expect(healed.next.highestContiguous).toBe(MAX_OUT_OF_ORDER_PER_AUTHOR + 1);
    expect(healed.next.outOfOrder).toHaveLength(0);

    // ingestMessage enforces ID match and gap cap
    const room = makeRoom();
    const badIdMsg: Message = {
      ...makeValidWireMessage({ id: 'alice:2', sequence: 1 }),
      body: 'hi',
      verified: true,
      deliveredTo: 0,
    };
    expect(ingestMessage(room, emptyDiagnostics, badIdMsg, true, true).dropReason).toBe(
      'invalid_sequence',
    );

    const hugeGapMsg: Message = {
      ...makeValidWireMessage({ sequence: MAX_SEQUENCE_GAP + 5 }),
      body: 'hi',
      verified: true,
      deliveredTo: 0,
    };
    expect(ingestMessage(room, emptyDiagnostics, hugeGapMsg, true, true).dropReason).toBe(
      'invalid_sequence',
    );
  });

  it('bounds computeWants and filterMessagesForSync against abusive peer ranges', () => {
    const wants = computeWants(
      {},
      { roomId: 'room-1', authors: { alice: 100_000 } },
      1_000_000,
    );
    expect(wants).toEqual([{ authorId: 'alice', start: 1, end: MAX_SYNC_BATCH }]);

    // Abusive non-integer or oversized range spans are ignored safely
    const messages: Record<string, Message> = {};
    for (let seq = 1; seq <= MAX_SYNC_BATCH + 20; seq += 1) {
      const m: Message = {
        ...makeValidWireMessage({ sequence: seq }),
        body: `msg-${seq}`,
        verified: true,
        deliveredTo: 0,
      };
      messages[m.id] = m;
    }
    const room = makeRoom({ messages });
    const filtered = filterMessagesForSync(
      room,
      'bob',
      [
        { authorId: 'alice', start: 1, end: 1000 }, // rejected because span > MAX_SYNC_BATCH
        ...Array.from({ length: MAX_SYNC_WANT_RANGES + 5 }, (_, i) => ({
          authorId: 'alice',
          start: i + 1,
          end: i + 1,
        })),
      ],
      10_000,
    );
    expect(filtered.length).toBeLessThanOrEqual(MAX_SYNC_WANT_RANGES);
    expect(filtered.every((m) => m.sequence <= MAX_SYNC_WANT_RANGES)).toBe(true);
  });
});

describe('Phase 6 NetworkPacketGuard replay & rate-limit enforcement', () => {
  const validJoinRequest = (nowMs: number, requestId = 'req-1'): LanWirePacket => ({
    type: 'join_request',
    senderId: 'bob',
    displayName: 'Bob',
    publicKeyJwk: TEST_JWK_BOB,
    requestId,
    timestampMs: nowMs,
    proofHex: TEST_PROOF_HEX,
  });

  it('rejects stale timestamps and replayed join_requests', () => {
    const baseNow = 1_700_000_000_000;
    const guard = new NetworkPacketGuard({}, baseNow);

    // Outside skew window -> stale_timestamp
    expect(
      guard.evaluate(validJoinRequest(baseNow - JOIN_REQUEST_MAX_SKEW_MS - 1_000), baseNow),
    ).toEqual({ accepted: false, reason: 'stale_timestamp' });

    // Fresh join_request -> accepted once, then rejected as replay
    const fresh = validJoinRequest(baseNow, 'req-fresh');
    expect(guard.evaluate(fresh, baseNow).accepted).toBe(true);
    expect(guard.evaluate(fresh, baseNow + 500)).toEqual({
      accepted: false,
      reason: 'replay',
    });
  });

  it('blocks immediate packet replays while permitting retransmission after TTL expiry and normal bursts', () => {
    const baseNow = 1_700_000_000_000;
    const guard = new NetworkPacketGuard({}, baseNow);

    // Normal 64-message sync catch-up burst must pass cleanly
    for (let seq = 1; seq <= 64; seq += 1) {
      const pkt: LanWirePacket = {
        type: 'data',
        senderId: 'alice',
        roomId: 'room-1',
        message: makeValidWireMessage({ sequence: seq }),
      };
      expect(guard.evaluate(pkt, baseNow).accepted).toBe(true);
    }

    // Immediate duplicate within 2s data burst window is blocked as replay
    const dupPkt: LanWirePacket = {
      type: 'data',
      senderId: 'alice',
      roomId: 'room-1',
      message: makeValidWireMessage({ sequence: 1 }),
    };
    expect(guard.evaluate(dupPkt, baseNow + 100)).toEqual({
      accepted: false,
      reason: 'replay',
    });

    // Sync retransmission after 2s TTL expires succeeds again (preserving retransmit)
    expect(guard.evaluate(dupPkt, baseNow + 2_500).accepted).toBe(true);
  });

  it('enforces per-sender join/sync/control rate limits and bounded replay cache eviction', () => {
    const baseNow = 1_700_000_000_000;
    const guard = new NetworkPacketGuard(
      { joinMaxPerWindow: 2, syncMaxPerWindow: 2, maxReplayCacheEntries: 4 },
      baseNow,
    );

    // Join rate limit per sender
    expect(guard.evaluate(validJoinRequest(baseNow, 'r1'), baseNow).accepted).toBe(true);
    expect(guard.evaluate(validJoinRequest(baseNow, 'r2'), baseNow).accepted).toBe(true);
    expect(guard.evaluate(validJoinRequest(baseNow, 'r3'), baseNow)).toEqual({
      accepted: false,
      reason: 'rate_limited',
    });

    // Different sender still succeeds discovery/sync cleanly (isolation)
    const helloCarol: LanWirePacket = {
      type: 'hello',
      senderId: 'carol',
      displayName: 'Carol',
      roomIds: ['room-1'],
      publicKeyJwk: TEST_JWK_ALICE,
    };
    expect(guard.evaluate(helloCarol, baseNow).accepted).toBe(true);
    expect(guard.evaluate(helloCarol, baseNow).accepted).toBe(true);
    expect(guard.evaluate(helloCarol, baseNow)).toEqual({
      accepted: false,
      reason: 'rate_limited',
    });

    // Bounded replay cache eviction under distinct data packets
    for (let seq = 1; seq <= 10; seq += 1) {
      const pkt: LanWirePacket = {
        type: 'data',
        senderId: 'dave',
        roomId: 'room-1',
        message: makeValidWireMessage({ authorId: 'dave', sequence: seq }),
      };
      expect(guard.evaluate(pkt, baseNow + seq).accepted).toBe(true);
    }
  });

  it('routes BrowserLanMesh incoming traffic through guard and reports rejections', () => {
    const received: LanWirePacket[] = [];
    const rejected: string[] = [];
    const guard = new NetworkPacketGuard({ globalMaxPackets: 10 }, 1_000);

    // Mock BroadcastChannel locally for mesh wiring test
    const originalBC = globalThis.BroadcastChannel;
    const channels: MockBC[] = [];
    class MockBC {
      onmessage: ((event: MessageEvent) => void) | null = null;
      constructor(public name: string) {
        channels.push(this);
      }
      postMessage(data: unknown) {
        for (const ch of channels) {
          if (ch !== this && ch.onmessage) {
            ch.onmessage({ data } as MessageEvent);
          }
        }
      }
      close() {}
    }
    globalThis.BroadcastChannel = MockBC as unknown as typeof BroadcastChannel;

    try {
      const receiver = new BrowserLanMesh((pkt) => received.push(pkt), {
        guard,
        onRejected: (reason) => rejected.push(reason),
      });
      const sender = new BrowserLanMesh(() => {});

      const validHello: LanWirePacket = {
        type: 'hello',
        senderId: 'alice',
        displayName: 'Alice',
        roomIds: ['room-1'],
        publicKeyJwk: TEST_JWK_ALICE,
      };
      sender.send(validHello);
      expect(received).toHaveLength(1);

      // Directly inject malformed frame onto MockBC to verify guard catches it
      channels[0].onmessage?.({ data: { type: 'data', senderId: 'bad' } } as MessageEvent);
      expect(received).toHaveLength(1);
      expect(rejected).toEqual(['malformed']);

      sender.close();
      receiver.close();
    } finally {
      globalThis.BroadcastChannel = originalBC;
    }
  });
});

describe('Phase 6 UDP packet size consistency & outbound delivery guarantees', () => {
  it('ensures max plaintext + AES-GCM + hex + ECDSA + JSON fits inside MAX_UDP_PACKET_BYTES', async () => {
    expect(MAX_LAN_PACKET_BYTES).toBe(MAX_UDP_PACKET_BYTES);
    expect(MAX_CIPHERTEXT_HEX_CHARS).toBe((MAX_TEXT_MESSAGE_BYTES + 12 + 16) * 2);

    const identity = await generateIdentityKeypair('MaxSizeAuthor');
    const roomKey = generateRoomKeyBase64();
    const roomId = 'a'.repeat(32);
    const seq = 1;
    const aad = `${roomId}:1:${identity.authorId}:${seq}`;

    // Construct exact MAX_TEXT_MESSAGE_BYTES UTF-8 plaintext
    const maxPlaintext = 'x'.repeat(MAX_TEXT_MESSAGE_BYTES);
    expect(new TextEncoder().encode(maxPlaintext).length).toBe(MAX_TEXT_MESSAGE_BYTES);

    const ciphertextHex = await encryptRoomPayload(roomKey, aad, maxPlaintext);
    // AES-256-GCM adds 12B IV + 16B tag, then hex doubles byte length
    expect(ciphertextHex.length).toBe((MAX_TEXT_MESSAGE_BYTES + 12 + 16) * 2);
    expect(ciphertextHex.length).toBe(MAX_CIPHERTEXT_HEX_CHARS);

    const msg: Message = {
      id: `${identity.authorId}:${seq}`,
      roomId,
      epoch: 1,
      authorId: identity.authorId,
      authorName: identity.displayName,
      sequence: seq,
      hlc: { physicalMs: 1_700_000_000_000, logical: 0 },
      kind: { type: 'text' },
      body: maxPlaintext,
      ciphertextHex,
      signatureHex: '',
      verified: true,
      deliveredTo: 1,
    };
    msg.signatureHex = await signMessage(identity.privateKeyJwk, msg);

    const wirePacket = buildDataPacket(identity.authorId, roomId, msg);
    const serializedBytes = getPacketSerializedByteLength(wirePacket);
    expect(serializedBytes).not.toBeNull();
    expect(serializedBytes!).toBeGreaterThan(ciphertextHex.length);
    expect(serializedBytes!).toBeLessThanOrEqual(MAX_UDP_PACKET_BYTES);
    expect(validateLanWirePacket(wirePacket)).toBe(true);

    const guard = new NetworkPacketGuard();
    const verdict = guard.evaluate(wirePacket, 1_700_000_000_000);
    expect(verdict.accepted).toBe(true);

    // Receiver decrypts exact plaintext
    const decrypted = await decryptRoomPayload(roomKey, aad, wirePacket.message.ciphertextHex);
    expect(decrypted).toBe(maxPlaintext);
  });

  it('rejects plaintext 1 byte above MAX_TEXT_MESSAGE_BYTES (ASCII & multi-byte UTF-8) across encryption, wire validation, and ingestion', async () => {
    const roomKey = generateRoomKeyBase64();
    const aad = 'room-1:1:alice:1';

    // 1 byte over limit in ASCII
    const tooLargeAscii = 'a'.repeat(MAX_TEXT_MESSAGE_BYTES + 1);
    const ctAscii = await encryptRoomPayload(roomKey, aad, tooLargeAscii);
    expect(ctAscii.length).toBe(MAX_CIPHERTEXT_HEX_CHARS + 2);
    await expect(decryptRoomPayload(roomKey, aad, ctAscii)).rejects.toThrow('Ciphertext too long');

    expect(
      validateLanWirePacket({
        type: 'data',
        senderId: 'alice',
        roomId: 'room-1',
        message: makeValidWireMessage({ ciphertextHex: ctAscii }),
      }),
    ).toBe(false);

    // Multi-byte UTF-8 ("é" = 2 bytes) exceeding MAX_TEXT_MESSAGE_BYTES even though string.length < limit
    const tooManyUtf8Bytes = 'é'.repeat(Math.floor(MAX_TEXT_MESSAGE_BYTES / 2) + 1);
    expect(tooManyUtf8Bytes.length).toBeLessThan(MAX_TEXT_MESSAGE_BYTES);
    expect(new TextEncoder().encode(tooManyUtf8Bytes).length).toBeGreaterThan(
      MAX_TEXT_MESSAGE_BYTES,
    );

    const room = makeRoom();
    const oversizedMsg: Message = {
      ...makeValidWireMessage({ sequence: 1 }),
      body: tooManyUtf8Bytes,
      verified: true,
      deliveredTo: 0,
    };
    expect(ingestMessage(room, emptyDiagnostics, oversizedMsg, true, true).dropReason).toBe(
      'oversized_body',
    );
  });

  it('enforces exact MAX_UDP_PACKET_BYTES (65,000B) boundary and rejects 65,001B packets on send and receive', async () => {
    const baseHave: LanWirePacket = {
      type: 'have',
      senderId: 'alice',
      summary: { roomId: 'room-1', authors: { alice: 1 } },
    };
    const baseLen = getPacketSerializedByteLength(baseHave)!;
    // Construct a valid data packet whose serialized JSON is exactly MAX_UDP_PACKET_BYTES (65,000)
    const templateData: LanWirePacket = {
      type: 'data',
      senderId: 'alice',
      roomId: 'room-1',
      message: makeValidWireMessage({
        ciphertextHex: 'aa'.repeat(MAX_TEXT_MESSAGE_BYTES),
      }),
    };
    const templateLen = getPacketSerializedByteLength(templateData)!;
    const neededPadding = MAX_UDP_PACKET_BYTES - templateLen;
    expect(neededPadding).toBeGreaterThan(0);

    // Create a valid 'hello' packet right at exact boundary using allowed roomIds padding (< 64 rooms)
    // Wait: data ciphertextHex is capped at MAX_CIPHERTEXT_HEX_CHARS = 57,400 chars, so test boundary with a valid
    // packet sized via multiple valid roomIds up to 65,000B, OR verify 65,000B vs 65,001B on both data/hello.
    const exactPaddedAuthors: Record<string, number> = {};
    for (let i = 0; i < 60; i += 1) {
      exactPaddedAuthors[`peer-${String(i).padStart(2, '0')}-${'a'.repeat(110)}`] = 1;
    }
    const nearLimitHave: LanWirePacket = {
      type: 'have',
      senderId: 'alice',
      summary: { roomId: 'room-1', authors: exactPaddedAuthors },
    };
    expect(baseLen).toBeLessThan(MAX_UDP_PACKET_BYTES);
    expect(getPacketSerializedByteLength(nearLimitHave)).toBeLessThan(MAX_UDP_PACKET_BYTES);

    // Build a valid key_rotate packet using real NIST P-256 ephemeral keys and valid 4-byte-aligned Base64 ciphertexts,
    // adjusting bounded roomId length (<= MAX_ID_LENGTH = 128) to hit exact 65,000 and 65,001 bytes without malformed JWKs.
    const makeKeyRotateOfBytes = (targetBytes: number): LanWirePacket => {
      const wrappedKeys: Record<
        string,
        { version: 1; ephemeralPublicKey: JsonWebKey; ivBase64: string; ciphertextBase64: string }
      > = {};
      for (let i = 0; i < 20; i += 1) {
        wrappedKeys[`member-${String(i).padStart(2, '0')}`] = {
          version: 1,
          ephemeralPublicKey: TEST_JWK_EPHEMERAL,
          ivBase64: 'A'.repeat(16),
          ciphertextBase64: 'B'.repeat(3008),
        };
      }
      const pkt: LanWirePacket = {
        type: 'key_rotate',
        senderId: 'alice',
        roomId: 'r',
        removedMemberId: 'eve',
        newEpoch: 2,
        wrappedKeys,
        signatureHex: TEST_PROOF_HEX.repeat(2),
      };
      const baseBytes = getPacketSerializedByteLength(pkt)!;
      const diff = targetBytes - baseBytes;
      expect(diff).toBeGreaterThanOrEqual(0);
      expect(1 + diff).toBeLessThanOrEqual(128);
      pkt.roomId = 'r'.repeat(1 + diff);
      return pkt;
    };

    // Baseline is ~64,955 bytes, so both 65,000 and 65,001 fit inside valid roomId <= 128 chars
    const baseline = makeKeyRotateOfBytes(MAX_UDP_PACKET_BYTES);
    expect(getPacketSerializedByteLength(baseline)).toBe(MAX_UDP_PACKET_BYTES);
    expect(validateLanWirePacket(baseline)).toBe(true);

    const guard = new NetworkPacketGuard({}, 5_000);
    expect(guard.evaluate(baseline, 5_000).accepted).toBe(true);

    const mesh = new BrowserLanMesh(() => {});
    expect(await mesh.send(baseline)).toMatchObject({
      ok: true,
      serializedBytes: MAX_UDP_PACKET_BYTES,
    });

    const overByOne = makeKeyRotateOfBytes(MAX_UDP_PACKET_BYTES + 1);
    expect(getPacketSerializedByteLength(overByOne)).toBe(MAX_UDP_PACKET_BYTES + 1);
    expect(validateLanWirePacket(overByOne)).toBe(false);
    expect(guard.evaluate(overByOne, 5_001)).toEqual({
      accepted: false,
      reason: 'oversized',
    });

    const overSendRes = await mesh.send(overByOne);
    expect(overSendRes).toMatchObject({
      ok: false,
      reason: 'oversized',
      serializedBytes: MAX_UDP_PACKET_BYTES + 1,
    });
    mesh.close();
  });

  it('validates realistic 50-member key_rotate with genuine P-256 wrapped keys and rejects malformed P-256 keys on packets', async () => {
    const roomKey = generateRoomKeyBase64();
    const wrappedKeys: Record<
      string,
      { version: 1; ephemeralPublicKey: JsonWebKey; ivBase64: string; ciphertextBase64: string }
    > = {};
    for (let i = 0; i < 49; i += 1) {
      wrappedKeys[`m-${i}`] = await wrapRoomKeyForRecipient(
        TEST_JWK_BOB,
        roomKey,
        keyExchangeContext('key_rotate', 'room-1', 2, `m-${i}`, 'alice'),
      );
    }
    const maxMembersRotate: LanWirePacket = {
      type: 'key_rotate',
      senderId: 'alice',
      roomId: 'room-1',
      removedMemberId: 'eve',
      newEpoch: 2,
      wrappedKeys,
      signatureHex: TEST_PROOF_HEX.repeat(2),
    };
    const bytes = getPacketSerializedByteLength(maxMembersRotate)!;
    expect(bytes).toBeLessThan(MAX_UDP_PACKET_BYTES);
    expect(validateLanWirePacket(maxMembersRotate)).toBe(true);

    // Reject malformed, oversized, or off-curve P-256 keys in wire packets
    expect(
      validateLanWirePacket({
        type: 'hello',
        senderId: 'alice',
        displayName: 'Alice',
        roomIds: ['room-1'],
        publicKeyJwk: { kty: 'EC', crv: 'P-256', x: 'short', y: TEST_JWK_ALICE.y! },
      }),
    ).toBe(false);
    expect(
      validateLanWirePacket({
        type: 'hello',
        senderId: 'alice',
        displayName: 'Alice',
        roomIds: ['room-1'],
        publicKeyJwk: { kty: 'EC', crv: 'P-256', x: 'A'.repeat(256), y: TEST_JWK_ALICE.y! },
      }),
    ).toBe(false);
    expect(
      validateLanWirePacket({
        type: 'hello',
        senderId: 'alice',
        displayName: 'Alice',
        roomIds: ['room-1'],
        publicKeyJwk: { ...TEST_JWK_ALICE, d: TEST_JWK_BOB.x },
      }),
    ).toBe(false);
  });

  it('drops oversized stored messages during sync retransmission in filterMessagesForSync', () => {
    const validMsg: Message = {
      ...makeValidWireMessage({ sequence: 1 }),
      body: 'normal msg',
      verified: true,
      deliveredTo: 1,
    };
    const legacyOversizedMsg: Message = {
      ...makeValidWireMessage({
        sequence: 2,
        ciphertextHex: 'aa'.repeat(MAX_CIPHERTEXT_HEX_CHARS / 2 + 10),
      }),
      body: 'x'.repeat(MAX_TEXT_MESSAGE_BYTES + 10),
      verified: true,
      deliveredTo: 1,
    };
    const room = makeRoom({
      messages: {
        [validMsg.id]: validMsg,
        [legacyOversizedMsg.id]: legacyOversizedMsg,
      },
    });

    const synced = filterMessagesForSync(room, 'bob', [
      { authorId: 'alice', start: 1, end: 2 },
    ]);
    expect(synced).toHaveLength(1);
    expect(synced[0].id).toBe('alice:1');
  });

  it('reports native Tauri UDP transport failure as overall send failure even when BroadcastChannel runs', async () => {
    const prevWindow = (globalThis as { window?: unknown }).window;
    const originalBC = globalThis.BroadcastChannel;
    const bcSent: unknown[] = [];

    class MockBC {
      onmessage: ((event: MessageEvent) => void) | null = null;
      constructor(public name: string) {}
      postMessage(data: unknown) {
        bcSent.push(data);
      }
      close() {}
    }
    globalThis.BroadcastChannel = MockBC as unknown as typeof BroadcastChannel;

    const mockInvoke = async (cmd: string) => {
      if (cmd === 'broadcast_lan_packet') {
        throw new Error('packet exceeds maximum UDP datagram limit (65001 bytes)');
      }
      return null;
    };

    (globalThis as { window?: unknown }).window = {
      __TAURI_INTERNALS__: {
        invoke: mockInvoke,
        transformCallback: () => 0,
        unregisterListener: async () => {},
      },
    };

    try {
      const helloPkt: LanWirePacket = {
        type: 'hello',
        senderId: 'alice',
        displayName: 'Alice',
        roomIds: ['room-1'],
        publicKeyJwk: TEST_JWK_ALICE,
      };

      const bridgeRes = await broadcastNativeLanPacket(helloPkt);
      expect(bridgeRes.ok).toBe(false);
      if (!bridgeRes.ok) {
        expect(bridgeRes.error).toContain('65001');
      }

      const mesh = new BrowserLanMesh(() => {});
      const sendRes = await mesh.send(helloPkt);
      expect(bcSent).toHaveLength(1);
      expect(sendRes.ok).toBe(false);
      if (!sendRes.ok) {
        expect(sendRes.reason).toBe('transport_error');
        expect(sendRes.error).toContain('65001');
        expect(sendRes.transports).toEqual({ broadcastChannel: true, nativeUdp: false });
      }
      mesh.close();
      await Promise.resolve();
    } finally {
      globalThis.BroadcastChannel = originalBC;
      if (prevWindow === undefined) {
        delete (globalThis as { window?: unknown }).window;
      } else {
        (globalThis as { window?: unknown }).window = prevWindow;
      }
    }
  });
});

describe('Phase 6 failed-message delivery tracking and safe retry', () => {
  it('tracks pending -> failed -> retry reusing original id, ciphertext, and signature without duplicate local or remote messages', async () => {
    const alice = await generateIdentityKeypair('Alice');
    const roomKey = generateRoomKeyBase64();
    const seq = 1;
    const msgId = `${alice.authorId}:${seq}`;
    const aad = `room-1:1:${alice.authorId}:${seq}`;
    const body = 'Important build update';
    const ciphertextHex = await encryptRoomPayload(roomKey, aad, body);

    const pendingMsg: Message = {
      id: msgId,
      roomId: 'room-1',
      epoch: 1,
      authorId: alice.authorId,
      authorName: 'Alice',
      sequence: seq,
      hlc: { physicalMs: 1_700_000_000_000, logical: 0 },
      kind: { type: 'text' },
      body,
      ciphertextHex,
      signatureHex: '',
      verified: true,
      deliveredTo: 0,
      deliveryStatus: 'pending',
    };
    pendingMsg.signatureHex = await signMessage(alice.privateKeyJwk, pendingMsg);

    // Reject oversized outgoing packets before creating local room entries
    const oversizedMsg: Message = {
      ...pendingMsg,
      ciphertextHex: 'aa'.repeat(MAX_CIPHERTEXT_HEX_CHARS / 2 + 10),
    };
    expect(prepareDataPacketForSend(alice.authorId, 'room-1', oversizedMsg).ok).toBe(false);

    // Commit valid pending message locally without falsely marking delivered
    let senderRoom = makeRoom({
      ownerId: alice.authorId,
      members: {
        [alice.authorId]: {
          id: alice.authorId,
          displayName: 'Alice',
          role: 'owner',
          publicKeyJwk: alice.publicKeyJwk,
          joinedEpoch: 1,
          presence: 'connected',
          status: 'active',
        },
        bob: {
          id: 'bob',
          displayName: 'Bob',
          role: 'member',
          publicKeyJwk: TEST_JWK_BOB,
          joinedEpoch: 1,
          presence: 'connected',
          status: 'active',
        },
      },
      messages: { [msgId]: pendingMsg },
      logs: { [alice.authorId]: { highestContiguous: 1, outOfOrder: [] } },
      localNextSeq: 2,
    });
    expect(senderRoom.messages[msgId].deliveryStatus).toBe('pending');
    expect(senderRoom.messages[msgId].deliveredTo).toBe(0);

    // Simulate failed native UDP delivery
    senderRoom = applySendOutcomeToRoom(
      senderRoom,
      msgId,
      {
        ok: false,
        reason: 'transport_error',
        error: 'UDP network unreachable',
        transports: { broadcastChannel: true, nativeUdp: false },
      },
      alice.authorId,
      false,
    );
    expect(senderRoom.messages[msgId].deliveryStatus).toBe('failed');
    expect(senderRoom.messages[msgId].deliveryError).toBe('UDP network unreachable');
    expect(senderRoom.messages[msgId].deliveredTo).toBe(0);
    expect(Object.keys(senderRoom.messages)).toHaveLength(1);

    // Retry uses exact same message id, sequence, ciphertext, signature, and does not advance localNextSeq
    senderRoom = markMessageDeliveryPending(senderRoom, msgId);
    expect(senderRoom.messages[msgId].deliveryStatus).toBe('pending');
    const retryPrep = prepareDataPacketForSend(alice.authorId, 'room-1', senderRoom.messages[msgId]);
    expect(retryPrep.ok).toBe(true);
    if (!retryPrep.ok) return;

    expect(retryPrep.packet.message.id).toBe(msgId);
    expect(retryPrep.packet.message.sequence).toBe(seq);
    expect(retryPrep.packet.message.ciphertextHex).toBe(ciphertextHex);
    expect(retryPrep.packet.message.signatureHex).toBe(pendingMsg.signatureHex);
    expect(senderRoom.localNextSeq).toBe(2);
    expect(Object.keys(senderRoom.messages)).toHaveLength(1);

    // Successful local broadcast transitions message to sent (awaiting authenticated recipient ACK)
    senderRoom = applySendOutcomeToRoom(
      senderRoom,
      msgId,
      {
        ok: true,
        serializedBytes: retryPrep.serializedBytes,
        transports: { broadcastChannel: true, nativeUdp: true },
      },
      alice.authorId,
      false,
    );
    expect(senderRoom.messages[msgId].deliveryStatus).toBe('sent');
    expect(senderRoom.messages[msgId].deliveryError).toBeUndefined();
    expect(senderRoom.messages[msgId].deliveredTo).toBe(0);

    // Duplicate delivery at receiver is safely rejected without duplicating history
    const receiverRoom = makeRoom({
      ownerId: alice.authorId,
      members: senderRoom.members,
    });
    const firstIngest = ingestMessage(receiverRoom, emptyDiagnostics, pendingMsg, true, true);
    expect(firstIngest.accepted).toBe(true);
    const secondIngest = ingestMessage(
      firstIngest.room,
      firstIngest.diagnostics,
      senderRoom.messages[msgId],
      true,
      true,
    );
    expect(secondIngest.accepted).toBe(false);
    expect(secondIngest.dropReason).toBe('duplicate');
    expect(Object.keys(secondIngest.room.messages)).toHaveLength(1);
  });

  it('strictly accepts only valid HTTPS github.com repository URLs at opener and wire boundaries', () => {
    // Valid GitHub repository URLs accepted
    expect(isValidGitHubRepoUrl('https://github.com/Jaideep-00/dev')).toBe(true);
    expect(isSafeExternalHttpsUrl('https://github.com/Jaideep-00/dev')).toBe(true);
    expect(isValidGitHubRepoUrl('https://github.com/owner/repo/')).toBe(true);

    // Every unsafe or non-GitHub URL rejected
    const rejectedUrls = [
      'http://github.com/owner/repo',
      'https://evil.example/owner/repo',
      'https://github.com.evil.example/owner/repo',
      'https://user:pass@github.com/owner/repo',
      'https://github.com:8443/owner/repo',
      'javascript:alert(1)',
      'file:///C:/Windows/System32/cmd.exe',
      '',
      '   ',
      'not-a-url',
      'https://github.com',
      'https://github.com/only-owner',
      'https://github.com/owner/repo/extra/path',
      'https://github.com/../repo',
      'https://github.com/owner/repo?foo=bar',
      'https://github.com/owner/repo#frag',
      ' https://github.com/Jaideep-00/dev',
      `https://github.com/owner/${'a'.repeat(512)}`,
    ];
    for (const bad of rejectedUrls) {
      expect(isValidGitHubRepoUrl(bad)).toBe(false);
      expect(isSafeExternalHttpsUrl(bad)).toBe(false);
    }

    const baseJoinAccept = {
      type: 'join_accept' as const,
      senderId: 'alice',
      senderPublicKeyJwk: TEST_JWK_ALICE,
      targetId: 'bob',
      requestId: 'req-1',
      roomMeta: {
        roomId: 'room-1',
        name: 'Room',
        githubRepoUrl: 'https://github.com/Jaideep-00/dev',
        ownerId: 'alice',
        currentEpoch: 1,
        createdAtMs: 1000,
        members: {
          alice: {
            id: 'alice',
            displayName: 'Alice',
            role: 'owner' as const,
            status: 'active' as const,
            joinedEpoch: 1,
            presence: 'connected' as const,
            publicKeyJwk: TEST_JWK_ALICE,
          },
        },
      },
      keyEpoch: 1,
      wrappedKey: {
        version: 1 as const,
        ephemeralPublicKey: TEST_JWK_EPHEMERAL,
        ivBase64: 'A'.repeat(16),
        ciphertextBase64: 'B'.repeat(48),
      },
      signatureHex: TEST_PROOF_HEX.repeat(2),
      codeProofHex: TEST_PROOF_HEX,
    };

    expect(validateLanWirePacket(baseJoinAccept)).toBe(true);
    for (const bad of [
      'javascript:alert(1)',
      'file:///C:/Windows/System32/cmd.exe',
      'https://github.com.evil.example/owner/repo',
      'http://github.com/owner/repo',
    ]) {
      expect(
        validateLanWirePacket({
          ...baseJoinAccept,
          roomMeta: { ...baseJoinAccept.roomMeta, githubRepoUrl: bad },
        }),
      ).toBe(false);
    }
  });

  it('prevents unauthenticated replay-cache poisoning when deferReplayCommit is enabled and tracks join floods by source IP', () => {
    const baseNow = 1_700_000_000_000;
    const guard = new NetworkPacketGuard({ deferReplayCommit: true, joinMaxPerWindow: 2 }, baseNow);

    const forgedAccept: LanWirePacket = {
      type: 'join_accept',
      senderId: 'alice',
      senderPublicKeyJwk: TEST_JWK_ALICE,
      targetId: 'bob',
      requestId: 'req-target-1',
      roomMeta: {
        roomId: 'room-1',
        name: 'General',
        ownerId: 'alice',
        currentEpoch: 1,
        createdAtMs: 1000,
        members: {
          alice: {
            id: 'alice',
            displayName: 'Alice',
            role: 'owner',
            status: 'active',
            joinedEpoch: 1,
            presence: 'connected',
            publicKeyJwk: TEST_JWK_ALICE,
          },
        },
      },
      keyEpoch: 1,
      wrappedKey: {
        version: 1,
        ephemeralPublicKey: TEST_JWK_EPHEMERAL,
        ivBase64: 'A'.repeat(16),
        ciphertextBase64: 'B'.repeat(48),
      },
      signatureHex: TEST_PROOF_HEX.repeat(2),
      codeProofHex: 'ff'.repeat(32),
    };

    // Unauthenticated forged join_accept passes structural guard, handler rejects crypto and does NOT call commitReplay
    expect(guard.evaluate(forgedAccept, baseNow).accepted).toBe(true);

    // Genuine join_accept with the same (roomId, senderId, targetId, requestId) MUST NOT be poisoned!
    const validAccept = { ...forgedAccept, codeProofHex: TEST_PROOF_HEX };
    expect(guard.evaluate(validAccept, baseNow + 100).accepted).toBe(true);
    expect(guard.commitReplay(validAccept, baseNow + 100)).toBe(true);

    // Subsequent duplicate after commitReplay IS rejected as replay
    expect(guard.evaluate(validAccept, baseNow + 200)).toEqual({
      accepted: false,
      reason: 'replay',
    });

    // Source IP rate limits apply across randomized senderId claims from the same UDP host IP
    const mkJoin = (senderId: string, requestId: string): LanWirePacket => ({
      type: 'join_request',
      senderId,
      displayName: 'Spoofer',
      publicKeyJwk: TEST_JWK_BOB,
      requestId,
      timestampMs: baseNow,
      proofHex: TEST_PROOF_HEX,
    });
    expect(
      guard.evaluate(mkJoin('fake-id-1', 'rj-1'), baseNow, { sourceAddr: '192.168.1.99:51111' })
        .accepted,
    ).toBe(true);
    expect(
      guard.evaluate(mkJoin('fake-id-2', 'rj-2'), baseNow, { sourceAddr: '192.168.1.99:51112' })
        .accepted,
    ).toBe(true);
    expect(
      guard.evaluate(mkJoin('fake-id-3', 'rj-3'), baseNow, { sourceAddr: '192.168.1.99:51113' }),
    ).toEqual({
      accepted: false,
      reason: 'rate_limited',
    });
    // Distinct legitimate LAN peer IP is unaffected
    expect(
      guard.evaluate(mkJoin('bob', 'rj-4'), baseNow, { sourceAddr: '192.168.1.42:41739' }).accepted,
    ).toBe(true);
  });
});
