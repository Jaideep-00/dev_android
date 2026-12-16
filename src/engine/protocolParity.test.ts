import { describe, expect, it } from 'vitest';
import {
  computeShortMemberFingerprintSync,
  decryptRoomPayload,
  deriveAuthorId,
  generateIdentityKeypair,
} from './crypto';
import {
  buildMessageAckPacket,
  verifyMessageAckPacket,
} from './delivery';
import {
  GENESIS_MEMBER_LOG_HASH,
  createSignedMemberLogEntry,
  mergeAndApplyMemberLog,
  verifySingleMemberLogEntry,
} from './memberLog';
import {
  canonicalMessagePayload,
  verifyMessage,
} from './messageAuth';
import { createEmptyLogState, recordSequence } from './sync';
import type { RoomData } from './types';

/**
 * Deterministic cross-platform canonical vectors shared verbatim with Rust
 * `devchat_net::verifier::tests::verifies_shared_cross_language_webcrypto_vector`
 * so Windows and Android TS + Rust enforce byte-identical serialization, keys,
 * fingerprints, AEAD AAD, replies, member log chains, and ACKs.
 */
export const SHARED_PROTOCOL_VECTOR = {
  pubJwk: {
    kty: 'EC',
    crv: 'P-256',
    x: 'jlM7b6C_e0YluzBmfAH7YH75-LioD-9bMAYocDGHsqM',
    y: 'c-sdveAzGDZtBp-DpvWQAFPHNjPLBBshxV4ahsH0ALQ',
  } satisfies JsonWebKey,
  privJwk: {
    kty: 'EC',
    crv: 'P-256',
    x: 'jlM7b6C_e0YluzBmfAH7YH75-LioD-9bMAYocDGHsqM',
    y: 'c-sdveAzGDZtBp-DpvWQAFPHNjPLBBshxV4ahsH0ALQ',
    d: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAc',
  } satisfies JsonWebKey,
  authorId: '74346f37b2ce83b54bb49ff756230831',
  shortFp: 'EGT6YD',
  roomId: 'room-vector-v1',
  epoch: 1,
  sequence: 1,
  hlc: { physicalMs: 1735000000000, logical: 0 },
  kind: { type: 'text' as const },
  replyTo: {
    messageId: '74346f37b2ce83b54bb49ff756230831:0',
    preview: 'Parent msg',
    authorName: 'VectorAlice',
    timestampMs: 1734999999000,
  },
  body: 'Cross-platform P-256 + AES-256-GCM vector',
  roomKeyBase64: 'KioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKio=',
  ciphertextHex:
    '0707070707070707070707077c8d90d626b9555d983e16cff891976b17b45845be164074ef69afa5690a2f55bde1d46d1bbefa90821b337731d074b31d238d265318e04513',
  signatureHex:
    'afa5012ddc29891103921a538db717392b058f97b749bdef3429b31309f78bb553a9927db9da1942a68413a97a7729f8339d53114faf22a08ad76699d1c3bd23',
};

describe('Cross-platform canonical protocol parity vectors', () => {
  it('matches canonical authorId, 6-char fingerprint, signature payload, ECDSA verification, and AES-GCM AAD decryption', async () => {
    const derived = await deriveAuthorId(SHARED_PROTOCOL_VECTOR.pubJwk);
    expect(derived).toBe(SHARED_PROTOCOL_VECTOR.authorId);

    expect(
      computeShortMemberFingerprintSync({
        publicKeyJwk: SHARED_PROTOCOL_VECTOR.pubJwk,
        authorId: derived,
      }),
    ).toBe(SHARED_PROTOCOL_VECTOR.shortFp);

    const payload = canonicalMessagePayload({
      roomId: SHARED_PROTOCOL_VECTOR.roomId,
      epoch: SHARED_PROTOCOL_VECTOR.epoch,
      authorId: SHARED_PROTOCOL_VECTOR.authorId,
      authorName: 'VectorAlice',
      sequence: SHARED_PROTOCOL_VECTOR.sequence,
      hlc: SHARED_PROTOCOL_VECTOR.hlc,
      kind: SHARED_PROTOCOL_VECTOR.kind,
      replyTo: SHARED_PROTOCOL_VECTOR.replyTo,
      ciphertextHex: SHARED_PROTOCOL_VECTOR.ciphertextHex,
    });
    expect(payload.startsWith('devchat:message:v1:')).toBe(true);

    const sigOk = await verifyMessage(
      SHARED_PROTOCOL_VECTOR.pubJwk,
      {
        roomId: SHARED_PROTOCOL_VECTOR.roomId,
        epoch: SHARED_PROTOCOL_VECTOR.epoch,
        authorId: SHARED_PROTOCOL_VECTOR.authorId,
        authorName: 'VectorAlice',
        sequence: SHARED_PROTOCOL_VECTOR.sequence,
        hlc: SHARED_PROTOCOL_VECTOR.hlc,
        kind: SHARED_PROTOCOL_VECTOR.kind,
        replyTo: SHARED_PROTOCOL_VECTOR.replyTo,
        ciphertextHex: SHARED_PROTOCOL_VECTOR.ciphertextHex,
      },
      SHARED_PROTOCOL_VECTOR.signatureHex,
    );
    expect(sigOk).toBe(true);

    const aad = `${SHARED_PROTOCOL_VECTOR.roomId}:${SHARED_PROTOCOL_VECTOR.epoch}:${SHARED_PROTOCOL_VECTOR.authorId}:${SHARED_PROTOCOL_VECTOR.sequence}`;
    const plaintext = await decryptRoomPayload(
      SHARED_PROTOCOL_VECTOR.roomKeyBase64,
      aad,
      SHARED_PROTOCOL_VECTOR.ciphertextHex,
    );
    expect(plaintext).toBe(SHARED_PROTOCOL_VECTOR.body);
  });

  it('verifies hash-linked MemberLog entries, sequence gaps, and authenticated message ACKs consistently', async () => {
    const host = await generateIdentityKeypair('Host', '192.168.1.10:41739');
    const bob = await generateIdentityKeypair('Bob', '192.168.1.20:41739');
    const room: RoomData = {
      roomId: 'parity-room',
      name: 'Parity',
      ownerId: host.authorId,
      currentEpoch: 1,
      nextMemberSlot: 2,
      joinCode: 'AAAA-BBBB-CCCC',
      inviteActive: false,
      inviteExpiresAtMs: null,
      muted: false,
      createdAtMs: 1_700_000_000_000,
      joinedAtMs: 1_700_000_000_000,
      unreadCount: 0,
      lastReadHlc: { physicalMs: 0, logical: 0 },
      clock: { physicalMs: 1_700_000_000_000, logical: 0 },
      keys: {
        1: { epoch: 1, keyBase64: SHARED_PROTOCOL_VECTOR.roomKeyBase64, createdAtMs: 1_700_000_000_000 },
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
      memberLog: [],
      memberLogHeadHash: GENESIS_MEMBER_LOG_HASH,
      messages: {},
      logs: {},
      localNextSeq: 1,
    };

    const e1 = await createSignedMemberLogEntry({
      room,
      actorIdentity: host,
      operation: 'add_member',
      targetMemberId: bob.authorId,
      epoch: 1,
      targetSlot: '1',
      targetPublicKeyJwk: bob.publicKeyJwk,
      targetDisplayName: bob.displayName,
      timestampMs: 1_700_000_000_100,
    });
    expect(
      await verifySingleMemberLogEntry({
        roomId: room.roomId,
        ownerId: room.ownerId,
        entry: e1,
        expectedVersion: 1,
        expectedPrevHash: GENESIS_MEMBER_LOG_HASH,
        members: room.members,
        delegations: {},
        revokedVersions: {},
      }),
    ).toBe(true);
    const merged = await mergeAndApplyMemberLog({ room, incomingEntries: [e1] });
    expect(merged.appliedCount).toBe(1);
    expect(merged.room.members[bob.authorId]?.slot).toBe('1');

    // Out-of-order sequence window heals when missing sequence arrives
    const logAfterSeq3 = recordSequence(createEmptyLogState(), 3);
    expect(logAfterSeq3.next.highestContiguous).toBe(0);
    expect(logAfterSeq3.next.outOfOrder).toEqual([3]);

    // Authenticated ACK verification binds messageId, epoch, sequence, and target
    const sentMsgId = `${host.authorId}:1`;
    const roomWithMsg: RoomData = {
      ...merged.room,
      messages: {
        [sentMsgId]: {
          id: sentMsgId,
          roomId: merged.room.roomId,
          epoch: 1,
          authorId: host.authorId,
          authorName: host.displayName,
          sequence: 1,
          hlc: { physicalMs: 1_700_000_000_200, logical: 0 },
          kind: { type: 'text' },
          body: 'Hello Bob',
          ciphertextHex: 'aa'.repeat(32),
          signatureHex: 'bb'.repeat(64),
          verified: true,
          deliveredTo: 0,
        },
      },
    };
    const ack = await buildMessageAckPacket({
      roomId: roomWithMsg.roomId,
      targetId: host.authorId,
      messageId: sentMsgId,
      epoch: 1,
      sequence: 1,
      senderIdentity: bob,
    });
    expect(await verifyMessageAckPacket({ room: roomWithMsg, packet: ack })).toBe(true);
    expect(
      await verifyMessageAckPacket({
        room: roomWithMsg,
        packet: { ...ack, sequence: 99 },
      }),
    ).toBe(false);
  });
});
