import { afterEach, describe, expect, it, vi } from 'vitest';
import { applySendOutcomeToRoom } from './delivery';
import {
  BrowserLanMesh,
  MAX_LAN_PACKET_BYTES,
  buildDataPacket,
  isValidLanWireMessage,
  messageToWireMessage,
  validateLanWirePacket,
  wireMessageToMessage,
  type LanWireMessage,
} from './lanChannel';
import * as tauriBridge from './tauriBridge';
import type { WrappedSecret } from './keyExchange';
import type { Message, MessageKind, RoomData } from './types';

const sampleMessage: Message = {
  id: 'author1:1',
  roomId: 'room1',
  epoch: 1,
  authorId: 'author1',
  authorName: 'Alice',
  sequence: 1,
  hlc: { physicalMs: 1000, logical: 0 },
  kind: { type: 'text' } as MessageKind,
  body: 'Hello world',
  ciphertextHex: 'a1b2c3d4e5f6',
  signatureHex: 's1g2n3a4t5u6r7e8',
  verified: true,
  deliveredTo: 2,
};

const sampleWireMessage: LanWireMessage = {
  id: 'author1:1',
  roomId: 'room1',
  epoch: 1,
  authorId: 'author1',
  authorName: 'Alice',
  sequence: 1,
  hlc: { physicalMs: 1000, logical: 0 },
  kind: { type: 'text' },
  ciphertextHex: 'a1b2c3d4e5f6',
  signatureHex: 's1g2n3a4t5u6r7e8',
};

describe('lanChannel - wire message conversion', () => {
  it('messageToWireMessage strips body', () => {
    const wire = messageToWireMessage(sampleMessage);
    expect(wire).toEqual(sampleWireMessage);
    expect('body' in wire).toBe(false);
  });

  it('wireMessageToMessage reconstructs with decrypted body', () => {
    const decryptedBody = 'Decrypted hello';
    const msg = wireMessageToMessage(sampleWireMessage, decryptedBody);
    expect(msg.body).toBe(decryptedBody);
    expect(msg.ciphertextHex).toBe(sampleWireMessage.ciphertextHex);
    expect(msg.signatureHex).toBe(sampleWireMessage.signatureHex);
    expect(msg.verified).toBe(true);
    expect(msg.deliveredTo).toBe(0);
  });

  it('roundtrip preserves all fields except body', () => {
    const wire = messageToWireMessage(sampleMessage);
    const reconstructed = wireMessageToMessage(wire, sampleMessage.body);
    expect(reconstructed.id).toBe(sampleMessage.id);
    expect(reconstructed.roomId).toBe(sampleMessage.roomId);
    expect(reconstructed.epoch).toBe(sampleMessage.epoch);
    expect(reconstructed.authorId).toBe(sampleMessage.authorId);
    expect(reconstructed.authorName).toBe(sampleMessage.authorName);
    expect(reconstructed.sequence).toBe(sampleMessage.sequence);
    expect(reconstructed.hlc).toEqual(sampleMessage.hlc);
    expect(reconstructed.kind).toEqual(sampleMessage.kind);
    expect(reconstructed.ciphertextHex).toBe(sampleMessage.ciphertextHex);
    expect(reconstructed.signatureHex).toBe(sampleMessage.signatureHex);
    expect(reconstructed.body).toBe(sampleMessage.body);
  });
});

describe('lanChannel - plaintext-free outgoing packets', () => {
  // Distinctive secret so we can assert it never appears on the wire.
  const secretBody = 'SUPER-SECRET-PLAINTEXT-BODY-DO-NOT-LEAK';

  const secretMessage: Message = {
    ...sampleMessage,
    body: secretBody,
    ciphertextHex: 'deadbeefcafebabe',
  };

  it('normal send packet does not contain plaintext body', () => {
    const packet = buildDataPacket(secretMessage.authorId, secretMessage.roomId, secretMessage);
    expect(packet.type).toBe('data');
    expect('body' in packet.message).toBe(false);

    const serialized = JSON.stringify(packet);
    expect(serialized).not.toContain(secretBody);
  });

  it('retransmission packet does not contain plaintext body', () => {
    // Retransmission (want-handler) builds packets via the same helper.
    const packet = buildDataPacket(secretMessage.authorId, secretMessage.roomId, secretMessage);
    const serialized = JSON.stringify(packet);
    expect(serialized).not.toContain(secretBody);
  });

  it('normal and retransmission packets are identical for the same message', () => {
    const normalPacket = buildDataPacket(
      secretMessage.authorId,
      secretMessage.roomId,
      secretMessage,
    );
    const retransmitPacket = buildDataPacket(
      secretMessage.authorId,
      secretMessage.roomId,
      secretMessage,
    );
    expect(normalPacket).toEqual(retransmitPacket);
  });

  it('outgoing packet carries ciphertext, signature and metadata', () => {
    const packet = buildDataPacket(secretMessage.authorId, secretMessage.roomId, secretMessage);
    expect(packet.message.ciphertextHex).toBe(secretMessage.ciphertextHex);
    expect(packet.message.signatureHex).toBe(secretMessage.signatureHex);
    expect(packet.message.roomId).toBe(secretMessage.roomId);
    expect(packet.message.epoch).toBe(secretMessage.epoch);
    expect(packet.message.authorId).toBe(secretMessage.authorId);
    expect(packet.message.sequence).toBe(secretMessage.sequence);
    expect(packet.message.hlc).toEqual(secretMessage.hlc);
    expect(packet.message.kind).toEqual(secretMessage.kind);
  });

  it('outgoing data packet passes structural validation', () => {
    const packet = buildDataPacket(secretMessage.authorId, secretMessage.roomId, secretMessage);
    expect(validateLanWirePacket(packet)).toBe(true);
  });
});

describe('lanChannel - packet validation', () => {
  const validHello = {
    type: 'hello' as const,
    senderId: 'author1',
    displayName: 'Alice',
    roomIds: ['room1', 'room2'],
    publicKeyJwk: {
      kty: 'EC',
      crv: 'P-256',
      x: 'LsmxAuRPxSubPtJo1gLybGQOKIVgJyC3jV0nt4Y7HHk',
      y: 'nFXlQlj2IcJQIDzIHR2WIbfPI81iZwtp0k_jCw2h2a8',
    },
  };

  it('accepts valid hello packet', () => {
    expect(validateLanWirePacket(validHello)).toBe(true);
  });

  it('rejects hello with missing senderId', () => {
    const pkt = { ...validHello, senderId: undefined };
    expect(validateLanWirePacket(pkt as any)).toBe(false);
  });

  it('rejects hello with non-array roomIds', () => {
    const pkt = { ...validHello, roomIds: 'not-array' };
    expect(validateLanWirePacket(pkt as any)).toBe(false);
  });

  const validData = {
    type: 'data' as const,
    senderId: 'author1',
    roomId: 'room1',
    message: sampleWireMessage,
  };

  it('accepts valid data packet with LanWireMessage', () => {
    expect(validateLanWirePacket(validData)).toBe(true);
  });

  it('rejects data packet with missing message', () => {
    const pkt = { ...validData, message: undefined };
    expect(validateLanWirePacket(pkt as any)).toBe(false);
  });

  it('rejects data packet with invalid wire message (missing ciphertextHex)', () => {
    const badWire = { ...sampleWireMessage, ciphertextHex: undefined };
    const pkt = { ...validData, message: badWire };
    expect(validateLanWirePacket(pkt as any)).toBe(false);
  });

  it('rejects data packet with non-string ciphertextHex', () => {
    const badWire = { ...sampleWireMessage, ciphertextHex: 123 };
    const pkt = { ...validData, message: badWire };
    expect(validateLanWirePacket(pkt as any)).toBe(false);
  });

  it('rejects data packet with missing signatureHex', () => {
    const badWire = { ...sampleWireMessage, signatureHex: undefined };
    const pkt = { ...validData, message: badWire };
    expect(validateLanWirePacket(pkt as any)).toBe(false);
  });

  it('rejects data packet with invalid hlc', () => {
    const badWire = { ...sampleWireMessage, hlc: { physicalMs: 'not-number', logical: 0 } };
    const pkt = { ...validData, message: badWire };
    expect(validateLanWirePacket(pkt as any)).toBe(false);
  });

  it('rejects unknown packet type', () => {
    const pkt = { type: 'unknown', senderId: 'author1' };
    expect(validateLanWirePacket(pkt as any)).toBe(false);
  });

  const validWant = {
    type: 'want' as const,
    senderId: 'author1',
    targetId: 'author2',
    roomId: 'room1',
    wants: [{ authorId: 'author2', start: 1, end: 5 }],
  };

  it('accepts valid want packet', () => {
    expect(validateLanWirePacket(validWant)).toBe(true);
  });

  it('rejects want with invalid wants array', () => {
    const pkt = { ...validWant, wants: 'not-array' };
    expect(validateLanWirePacket(pkt as any)).toBe(false);
  });

  it('rejects want with malformed want range', () => {
    const pkt = { ...validWant, wants: [{ authorId: 'author2', start: 'not-number', end: 5 }] };
    expect(validateLanWirePacket(pkt as any)).toBe(false);
  });

  const validHave = {
    type: 'have' as const,
    senderId: 'author1',
    summary: {
      roomId: 'room1',
      authors: { author1: 10, author2: 5 },
    },
  };

  it('accepts valid have packet', () => {
    expect(validateLanWirePacket(validHave)).toBe(true);
  });

  it('rejects have with missing summary', () => {
    const pkt = { ...validHave, summary: undefined };
    expect(validateLanWirePacket(pkt as any)).toBe(false);
  });
});

describe('lanChannel - isValidLanWireMessage', () => {
  it('returns true for valid wire message', () => {
    expect(isValidLanWireMessage(sampleWireMessage)).toBe(true);
  });

  it('returns false for null', () => {
    expect(isValidLanWireMessage(null)).toBe(false);
  });

  it('returns false for non-object', () => {
    expect(isValidLanWireMessage('string')).toBe(false);
  });

  it('returns false for missing required fields', () => {
    expect(isValidLanWireMessage({})).toBe(false);
  });

  it('returns false for invalid ciphertextHex type', () => {
    const msg = { ...sampleWireMessage, ciphertextHex: 123 };
    expect(isValidLanWireMessage(msg)).toBe(false);
  });

  it('returns false for invalid signatureHex type', () => {
    const msg = { ...sampleWireMessage, signatureHex: 123 };
    expect(isValidLanWireMessage(msg)).toBe(false);
  });

  it('returns false for invalid hlc', () => {
    const msg = { ...sampleWireMessage, hlc: { physicalMs: 'bad', logical: 0 } };
    expect(isValidLanWireMessage(msg)).toBe(false);
  });
});

function makeWrappedSecret(): WrappedSecret {
  const toBase64 = (bytes: Uint8Array): string => {
    let binary = '';
    for (let i = 0; i < bytes.length; i++) {
      binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary);
  };
  return {
    version: 1,
    ephemeralPublicKey: {
      kty: 'EC',
      crv: 'P-256',
      x: 'M-RGq14CRgM_iOfOi-tBO2va9NMOqGaiq55PFoY2xNI',
      y: 'H63QISQ3m3GZfJdoXRPom03JnQ_MtKxalD01n0l22Pk',
    },
    ivBase64: toBase64(new Uint8Array(12)),
    ciphertextBase64: toBase64(new Uint8Array(48)),
  };
}

const VALID_SIGNATURE = 'a'.repeat(128);
const VALID_PROOF = 'b'.repeat(64);
const TEST_PUBLIC_KEY = {
  kty: 'EC',
  crv: 'P-256',
  x: 'LsmxAuRPxSubPtJo1gLybGQOKIVgJyC3jV0nt4Y7HHk',
  y: 'nFXlQlj2IcJQIDzIHR2WIbfPI81iZwtp0k_jCw2h2a8',
};

function makeMember(id: string, role: 'owner' | 'member') {
  return {
    id,
    displayName: id,
    role,
    status: 'active' as const,
    joinedEpoch: 1,
    presence: 'connected' as const,
    publicKeyJwk: TEST_PUBLIC_KEY,
  };
}

describe('lanChannel - key exchange packets carry no plaintext secrets', () => {
  const wrappedKey = makeWrappedSecret();
  const roomKeyBase64 = 'PLAINTEXT_ROOM_KEY_MUST_NOT_LEAK_0123456789';
  const joinCode = 'JOIN-CODE-MUST-NOT-LEAK';

  const validJoinAccept = {
    type: 'join_accept' as const,
    senderId: 'alice',
    senderPublicKeyJwk: TEST_PUBLIC_KEY,
    targetId: 'bob',
    requestId: 'req-1',
    roomMeta: {
      roomId: 'room1',
      name: 'Room',
      ownerId: 'alice',
      currentEpoch: 1,
      createdAtMs: 1000,
      members: {
        alice: makeMember('alice', 'owner'),
        bob: makeMember('bob', 'member'),
      },
    },
    keyEpoch: 1,
    wrappedKey,
    signatureHex: VALID_SIGNATURE,
    codeProofHex: VALID_PROOF,
  };

  it('accepts join_accept with a wrapped key and safe metadata', () => {
    expect(validateLanWirePacket(validJoinAccept)).toBe(true);
  });

  it('rejects join_accept whose epoch disagrees with room metadata', () => {
    const pkt = { ...validJoinAccept, keyEpoch: 2 };
    expect(validateLanWirePacket(pkt)).toBe(false);
  });

  it('rejects join_accept whose owner is not an active owner member', () => {
    const pkt = {
      ...validJoinAccept,
      roomMeta: {
        ...validJoinAccept.roomMeta,
        members: {
          ...validJoinAccept.roomMeta.members,
          alice: makeMember('alice', 'member'),
        },
      },
    };
    expect(validateLanWirePacket(pkt)).toBe(false);
  });

  it('rejects join_accept with a missing signature', () => {
    const pkt = { ...validJoinAccept, signatureHex: undefined };
    expect(validateLanWirePacket(pkt as any)).toBe(false);
  });

  it('rejects legacy join_accept that carries plaintext room data', () => {
    const legacy = {
      type: 'join_accept',
      targetId: 'bob',
      requestId: 'req-1',
      room: { roomId: 'room1', keys: { 1: { keyBase64: roomKeyBase64 } } },
    };
    expect(validateLanWirePacket(legacy as any)).toBe(false);
  });

  it('rejects join_accept with a malformed wrapped key', () => {
    const pkt = { ...validJoinAccept, wrappedKey: { ...wrappedKey, version: 2 } };
    expect(validateLanWirePacket(pkt as any)).toBe(false);
  });

  it('accepts join_request carrying a proof instead of a plaintext join code', () => {
    const pkt = {
      type: 'join_request' as const,
      senderId: 'bob',
      displayName: 'Bob',
      publicKeyJwk: TEST_PUBLIC_KEY,
      requestId: 'req-1',
      timestampMs: 1000,
      proofHex: VALID_PROOF,
    };
    expect(validateLanWirePacket(pkt)).toBe(true);
    expect(JSON.stringify(pkt)).not.toContain(joinCode);
  });

  it('accepts join_request carrying valid P2P routing hints', () => {
    const pkt = {
      type: 'join_request' as const,
      senderId: 'bob',
      displayName: 'Bob',
      publicKeyJwk: TEST_PUBLIC_KEY,
      requestId: 'req-1',
      timestampMs: 1000,
      proofHex: VALID_PROOF,
      endpointId: 'a'.repeat(64),
      relayUrl: 'https://relay.example.com',
      directAddrs: ['203.0.113.10:41739', '[2001:db8::2]:41739'],
    };
    expect(validateLanWirePacket(pkt)).toBe(true);
  });

  it('rejects join_request with malformed P2P routing hints', () => {
    const base = {
      type: 'join_request' as const,
      senderId: 'bob',
      displayName: 'Bob',
      publicKeyJwk: TEST_PUBLIC_KEY,
      requestId: 'req-1',
      timestampMs: 1000,
      proofHex: VALID_PROOF,
    };
    expect(validateLanWirePacket({ ...base, endpointId: 'not-hex' })).toBe(false);
    expect(validateLanWirePacket({ ...base, relayUrl: 'http://relay.example.com' })).toBe(false);
    expect(validateLanWirePacket({ ...base, directAddrs: ['x'.repeat(129)] })).toBe(false);
    expect(
      validateLanWirePacket({
        ...base,
        directAddrs: Array.from({ length: 9 }, (_, i) => `203.0.113.${i}:41739`),
      }),
    ).toBe(false);
  });

  it('rejects legacy join_request that carries a plaintext join code', () => {
    const legacy = {
      type: 'join_request',
      senderId: 'bob',
      displayName: 'Bob',
      publicKeyJwk: TEST_PUBLIC_KEY,
      canonicalCode: 'ABCDEFGHJKLM',
      requestId: 'req-1',
    };
    expect(validateLanWirePacket(legacy as any)).toBe(false);
  });

  it('rejects join_request with a malformed proof', () => {
    const pkt = {
      type: 'join_request',
      senderId: 'bob',
      displayName: 'Bob',
      publicKeyJwk: TEST_PUBLIC_KEY,
      requestId: 'req-1',
      timestampMs: 1000,
      proofHex: 'not-hex',
    };
    expect(validateLanWirePacket(pkt as any)).toBe(false);
  });

  it('accepts key_rotate with per-recipient wrapped keys and a signature', () => {
    const pkt = {
      type: 'key_rotate' as const,
      senderId: 'alice',
      roomId: 'room1',
      removedMemberId: 'mallory',
      newEpoch: 2,
      wrappedKeys: { bob: wrappedKey, carol: wrappedKey },
      signatureHex: VALID_SIGNATURE,
    };
    expect(validateLanWirePacket(pkt)).toBe(true);
  });

  it('rejects key_rotate that includes a wrapped key for the removed member', () => {
    const pkt = {
      type: 'key_rotate' as const,
      senderId: 'alice',
      roomId: 'room1',
      removedMemberId: 'mallory',
      newEpoch: 2,
      wrappedKeys: { bob: wrappedKey, mallory: wrappedKey },
      signatureHex: VALID_SIGNATURE,
    };
    expect(validateLanWirePacket(pkt)).toBe(false);
  });

  it('rejects legacy key_rotate that carries a plaintext key', () => {
    const legacy = {
      type: 'key_rotate',
      senderId: 'alice',
      roomId: 'room1',
      removedMemberId: 'mallory',
      newEpoch: 2,
      newKeyBase64: roomKeyBase64,
      newJoinCode: joinCode,
    };
    expect(validateLanWirePacket(legacy as any)).toBe(false);
  });

  it('rejects key_rotate with any malformed wrapped key', () => {
    const pkt = {
      type: 'key_rotate',
      senderId: 'alice',
      roomId: 'room1',
      removedMemberId: 'mallory',
      newEpoch: 2,
      wrappedKeys: { bob: wrappedKey, carol: { version: 1 } },
      signatureHex: VALID_SIGNATURE,
    };
    expect(validateLanWirePacket(pkt as any)).toBe(false);
  });

  it('serialized key_rotate contains no plaintext room key or join code', () => {
    const pkt = {
      type: 'key_rotate',
      senderId: 'alice',
      roomId: 'room1',
      removedMemberId: 'mallory',
      newEpoch: 2,
      wrappedKeys: { bob: wrappedKey },
      signatureHex: VALID_SIGNATURE,
    };
    const serialized = JSON.stringify(pkt);
    expect(serialized).not.toContain(roomKeyBase64);
    expect(serialized).not.toContain(joinCode);
    expect(serialized).not.toContain('newKeyBase64');
    expect(serialized).not.toContain('newJoinCode');
  });

  it('serialized join_accept contains no plaintext room key or join code', () => {
    const serialized = JSON.stringify(validJoinAccept);
    expect(serialized).not.toContain(roomKeyBase64);
    expect(serialized).not.toContain(joinCode);
    expect(serialized).not.toContain('"keys"');
    expect(serialized).not.toContain('joinCode');
  });

  it('accepts member_joined only with an owner signature', () => {
    const valid = {
      type: 'member_joined' as const,
      senderId: 'alice',
      roomId: 'room1',
      member: makeMember('bob', 'member'),
      signatureHex: VALID_SIGNATURE,
    };
    expect(validateLanWirePacket(valid)).toBe(true);
    expect(validateLanWirePacket({ ...valid, signatureHex: undefined } as any)).toBe(false);
    expect(
      validateLanWirePacket({ ...valid, member: { ...valid.member, id: 'bob', publicKeyJwk: { kty: 'RSA' } } } as any),
    ).toBe(false);
  });

  it('accepts sync_request and rejects it with missing ids', () => {
    const valid = {
      type: 'sync_request' as const,
      senderId: 'bob',
      targetId: 'alice',
      roomId: 'room1',
    };
    expect(validateLanWirePacket(valid)).toBe(true);
    expect(validateLanWirePacket({ ...valid, targetId: '' } as any)).toBe(false);
  });
});

describe('lanChannel - Bug 2 BrowserLanMesh transport accuracy', () => {
  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  const validPacket = {
    type: 'hello' as const,
    senderId: 'alice',
    displayName: 'Alice',
    roomIds: ['room1'],
    publicKeyJwk: {
      kty: 'EC',
      crv: 'P-256',
      x: 'LsmxAuRPxSubPtJo1gLybGQOKIVgJyC3jV0nt4Y7HHk',
      y: 'nFXlQlj2IcJQIDzIHR2WIbfPI81iZwtp0k_jCw2h2a8',
    },
  };

  it('reports broadcastChannel: true when BroadcastChannel succeeds in browser mode and keeps message unacked (sent, not delivered)', async () => {
    const posted: unknown[] = [];
    class MockBroadcastChannel {
      onmessage: ((event: MessageEvent) => void) | null = null;
      postMessage(msg: unknown) {
        posted.push(msg);
      }
      close() {}
    }
    vi.stubGlobal('BroadcastChannel', MockBroadcastChannel);
    vi.spyOn(tauriBridge, 'isTauriRuntime').mockReturnValue(false);

    const mesh = new BrowserLanMesh(() => {});
    const res = await mesh.send(validPacket);
    mesh.close();

    expect(posted).toHaveLength(1);
    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(res.transports).toEqual({ broadcastChannel: true });
    }

    const room: RoomData = {
      roomId: 'room1',
      name: 'room1',
      ownerId: 'alice',
      currentEpoch: 1,
      joinCode: '2345-6789-ABCD',
      inviteActive: false,
      inviteExpiresAtMs: null,
      muted: false,
      createdAtMs: 1000,
      joinedAtMs: 1000,
      lastReadHlc: { physicalMs: 1000, logical: 0 },
      unreadCount: 0,
      keys: { 1: { epoch: 1, keyBase64: 'A'.repeat(44), createdAtMs: 1000 } },
      members: {
        alice: {
          id: 'alice',
          displayName: 'Alice',
          role: 'owner',
          status: 'active',
          joinedEpoch: 1,
          presence: 'connected',
        },
      },
      logs: {},
      messages: {
        'alice:1': { ...sampleMessage, authorId: 'alice', id: 'alice:1', deliveryStatus: 'sending', deliveredTo: 0 },
      },
      clock: { physicalMs: 1000, logical: 0 },
      localNextSeq: 2,
    };

    // Transport acceptance must transition to 'sent' (not 'delivered') until peer message_ack arrives
    const updated = applySendOutcomeToRoom(room, 'alice:1', res, 'alice', false);
    expect(updated.messages['alice:1'].deliveryStatus).toBe('sent');
    expect(updated.messages['alice:1'].deliveredTo).toBe(0);
  });

  it('fails closed when both BroadcastChannel and native UDP are unavailable', async () => {
    vi.stubGlobal('BroadcastChannel', undefined);
    vi.spyOn(tauriBridge, 'isTauriRuntime').mockReturnValue(false);

    const mesh = new BrowserLanMesh(() => {});
    const res = await mesh.send(validPacket);
    mesh.close();

    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(res.reason).toBe('transport_error');
      expect(res.transports).toEqual({ broadcastChannel: false });
    }
  });

  it('reports transport_error when BroadcastChannel.postMessage throws', async () => {
    class ThrowingBroadcastChannel {
      onmessage: ((event: MessageEvent) => void) | null = null;
      postMessage() {
        throw new Error('Channel closed');
      }
      close() {}
    }
    vi.stubGlobal('BroadcastChannel', ThrowingBroadcastChannel);
    vi.spyOn(tauriBridge, 'isTauriRuntime').mockReturnValue(false);

    const mesh = new BrowserLanMesh(() => {});
    const res = await mesh.send(validPacket);
    mesh.close();

    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(res.reason).toBe('transport_error');
      expect(res.transports).toEqual({ broadcastChannel: false });
      expect(res.error).toContain('Channel closed');
    }
  });

  it('reports nativeUdp: true and broadcastChannel: false accurately when only native UDP is available', async () => {
    vi.stubGlobal('BroadcastChannel', undefined);
    vi.spyOn(tauriBridge, 'isTauriRuntime').mockReturnValue(true);
    vi.spyOn(tauriBridge, 'subscribeNativeLanPackets').mockResolvedValue(null);
    const nativeSpy = vi
      .spyOn(tauriBridge, 'broadcastNativeLanPacket')
      .mockResolvedValue({ ok: true });

    const mesh = new BrowserLanMesh(() => {});
    const res = await mesh.send(validPacket);
    mesh.close();

    expect(nativeSpy).toHaveBeenCalledTimes(1);
    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(res.transports).toEqual({ broadcastChannel: false, nativeUdp: true });
    }
  });

  it('reports both transports accurately when both BroadcastChannel and native UDP succeed', async () => {
    class MockBroadcastChannel {
      onmessage: ((event: MessageEvent) => void) | null = null;
      postMessage() {}
      close() {}
    }
    vi.stubGlobal('BroadcastChannel', MockBroadcastChannel);
    vi.spyOn(tauriBridge, 'isTauriRuntime').mockReturnValue(true);
    vi.spyOn(tauriBridge, 'subscribeNativeLanPackets').mockResolvedValue(null);
    vi.spyOn(tauriBridge, 'broadcastNativeLanPacket').mockResolvedValue({ ok: true });

    const mesh = new BrowserLanMesh(() => {});
    const res = await mesh.send(validPacket);
    mesh.close();

    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(res.transports).toEqual({ broadcastChannel: true, nativeUdp: true });
    }
  });

  it('fails closed when native UDP returns an error even if BroadcastChannel exists or does not exist', async () => {
    class MockBroadcastChannel {
      onmessage: ((event: MessageEvent) => void) | null = null;
      postMessage() {}
      close() {}
    }
    vi.stubGlobal('BroadcastChannel', MockBroadcastChannel);
    vi.spyOn(tauriBridge, 'isTauriRuntime').mockReturnValue(true);
    vi.spyOn(tauriBridge, 'subscribeNativeLanPackets').mockResolvedValue(null);
    vi.spyOn(tauriBridge, 'broadcastNativeLanPacket').mockResolvedValue({
      ok: false,
      error: 'UDP socket unavailable',
    });

    const mesh = new BrowserLanMesh(() => {});
    const resWithBc = await mesh.send(validPacket);
    mesh.close();

    expect(resWithBc.ok).toBe(false);
    if (!resWithBc.ok) {
      expect(resWithBc.reason).toBe('transport_error');
      expect(resWithBc.transports).toEqual({ broadcastChannel: true, nativeUdp: false });
      expect(resWithBc.error).toContain('UDP socket unavailable');
    }

    vi.stubGlobal('BroadcastChannel', undefined);
    const meshNoBc = new BrowserLanMesh(() => {});
    const resNoBc = await meshNoBc.send(validPacket);
    meshNoBc.close();

    expect(resNoBc.ok).toBe(false);
    if (!resNoBc.ok) {
      expect(resNoBc.reason).toBe('transport_error');
      expect(resNoBc.transports).toEqual({ broadcastChannel: false, nativeUdp: false });
    }
  });

  it('rejects malformed, oversized, and post-close packets', async () => {
    class MockBroadcastChannel {
      onmessage: ((event: MessageEvent) => void) | null = null;
      postMessage() {}
      close() {}
    }
    vi.stubGlobal('BroadcastChannel', MockBroadcastChannel);
    vi.spyOn(tauriBridge, 'isTauriRuntime').mockReturnValue(false);

    const mesh = new BrowserLanMesh(() => {});

    const malformed = await mesh.send({ ...validPacket, senderId: '' });
    expect(malformed.ok).toBe(false);
    if (!malformed.ok) expect(malformed.reason).toBe('malformed');

    const oversized = await mesh.send({
      ...validPacket,
      displayName: 'x'.repeat(MAX_LAN_PACKET_BYTES + 100),
    });
    expect(oversized.ok).toBe(false);
    if (!oversized.ok) expect(oversized.reason).toBe('oversized');

    mesh.close();
    const afterClose = await mesh.send(validPacket);
    expect(afterClose.ok).toBe(false);
    if (!afterClose.ok) {
      expect(afterClose.reason).toBe('transport_error');
      expect(afterClose.transports).toEqual({ broadcastChannel: false });
    }
  });

  it('validates hello directAddrs bounds and propagates directAddrs through sendP2p', async () => {
    const baseHello = {
      type: 'hello' as const,
      senderId: 'author1',
      displayName: 'Alice',
      roomIds: ['room1'],
      publicKeyJwk: TEST_PUBLIC_KEY,
      endpointId: 'a'.repeat(64),
      relayUrl: 'https://relay.devchat.example',
    };
    expect(
      validateLanWirePacket({
        ...baseHello,
        directAddrs: ['203.0.113.10:41739', '192.168.1.42:41739'],
      }),
    ).toBe(true);
    expect(
      validateLanWirePacket({
        ...baseHello,
        directAddrs: Array.from({ length: 9 }, (_, i) => `192.168.1.${i + 1}:41739`),
      }),
    ).toBe(false);
    expect(
      validateLanWirePacket({
        ...baseHello,
        directAddrs: ['192.168.1.42:41739\nbad'],
      }),
    ).toBe(false);

    vi.spyOn(tauriBridge, 'isTauriRuntime').mockReturnValue(true);
    vi.spyOn(tauriBridge, 'subscribeNativeLanPackets').mockResolvedValue(null);
    const sendNativeSpy = vi
      .spyOn(tauriBridge, 'sendNativeP2pPacket')
      .mockResolvedValue({ ok: true, pathKind: 'direct_ipv4' });

    const mesh = new BrowserLanMesh(() => {});
    const res = await mesh.sendP2p({
      authorId: 'peer1',
      endpointId: 'b'.repeat(64),
      directAddrs: ['203.0.113.15:41739', '192.168.1.55:41739'],
      relayUrl: 'https://relay.devchat.example',
      lane: 'control',
      packet: validPacket,
    });
    mesh.close();

    expect(res.ok).toBe(true);
    expect(sendNativeSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        endpointId: 'b'.repeat(64),
        directAddrs: ['203.0.113.15:41739', '192.168.1.55:41739'],
        relayUrl: 'https://relay.devchat.example',
      }),
    );
  });
});
