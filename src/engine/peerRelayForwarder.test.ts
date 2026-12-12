import { describe, expect, it } from 'vitest';
import {
  PeerRelayForwarder,
  buildRelayReceiptPacket,
  verifyRelayReceiptPacket,
} from './peerRelayForwarder';
import {
  decryptRoomPayload,
  encryptRoomPayload,
  generateIdentityKeypair,
  generateRoomKeyBase64,
  signPeerRelayEnvelope,
  verifyPeerRelayEnvelope,
} from './crypto';
import { signMessage, verifyMessage } from './messageAuth';
import { buildMessageAckPacket, verifyMessageAckPacket } from './delivery';
import { buildDataPacket, wireMessageToMessage, type LanWirePacket } from './lanChannel';
import type { LocalIdentity, Member, Message, RoomData } from './types';

const NOW = 1_700_000_000_000;

function makeMember(identity: LocalIdentity, role: 'owner' | 'member'): Member {
  return {
    id: identity.authorId,
    displayName: identity.displayName,
    role,
    status: 'active',
    joinedEpoch: 1,
    presence: 'connected',
    publicKeyJwk: identity.publicKeyJwk,
  };
}

function makeRoom(owner: LocalIdentity, members: LocalIdentity[], roomId: string): RoomData {
  const roomMembers: Record<string, Member> = {};
  for (const identity of members) {
    roomMembers[identity.authorId] = makeMember(
      identity,
      identity.authorId === owner.authorId ? 'owner' : 'member',
    );
  }
  return {
    roomId,
    name: 'relay room',
    ownerId: owner.authorId,
    currentEpoch: 1,
    joinCode: 'AAAA-BBBB-CCCC',
    inviteActive: false,
    inviteExpiresAtMs: null,
    muted: false,
    createdAtMs: NOW - 60_000,
    joinedAtMs: NOW - 60_000,
    lastReadHlc: { physicalMs: NOW, logical: 0 },
    unreadCount: 0,
    keys: { 1: { epoch: 1, keyBase64: generateRoomKeyBase64(), createdAtMs: NOW } },
    members: roomMembers,
    logs: {},
    messages: {},
    clock: { physicalMs: NOW, logical: 0 },
    localNextSeq: 1,
  };
}

async function createSignedRoomMessage(
  room: RoomData,
  author: LocalIdentity,
  sequence: number,
  body: string,
): Promise<Message> {
  const roomKey = room.keys[room.currentEpoch].keyBase64;
  const aad = `${room.roomId}:${room.currentEpoch}:${author.authorId}:${sequence}`;
  const ciphertextHex = await encryptRoomPayload(roomKey, aad, body);
  const msg: Message = {
    id: `${author.authorId}:${sequence}`,
    roomId: room.roomId,
    epoch: room.currentEpoch,
    authorId: author.authorId,
    authorName: author.displayName,
    sequence,
    hlc: { physicalMs: NOW, logical: 0 },
    kind: { type: 'text' },
    body,
    ciphertextHex,
    signatureHex: '',
    verified: true,
    deliveredTo: 0,
    deliveryStatus: 'sent',
  };
  msg.signatureHex = await signMessage(author.privateKeyJwk, msg);
  return msg;
}

interface RelayEnvelope {
  version: number;
  roomId: string;
  senderId: string;
  targetId: string;
  relayPeerId: string;
  hopCount: number;
  frameId: string;
  opaquePayloadJson: string;
  epoch: number;
  signatureHex: string;
}

async function buildEnvelope(params: {
  sender: LocalIdentity;
  roomId: string;
  targetId: string;
  relayPeerId: string;
  innerPacket: LanWirePacket;
  frameId: string;
  epoch?: number;
}): Promise<RelayEnvelope> {
  const unsigned = {
    version: 1,
    roomId: params.roomId,
    senderId: params.sender.authorId,
    targetId: params.targetId,
    relayPeerId: params.relayPeerId,
    hopCount: 1,
    frameId: params.frameId,
    opaquePayloadJson: JSON.stringify(params.innerPacket),
    epoch: params.epoch ?? 1,
  };
  const signatureHex = await signPeerRelayEnvelope(params.sender.privateKeyJwk, unsigned);
  return { ...unsigned, signatureHex };
}

/** Structural relay-policy checks mirroring the Rust PeerRelayService. */
function evaluateRelayPolicy(
  envelope: RelayEnvelope,
  localPeerId: string,
  room: RoomData,
): { ok: true } | { ok: false; reason: string } {
  if (envelope.version !== 1) return { ok: false, reason: 'unsupported envelope version' };
  if (envelope.signatureHex.length !== 128 || !/^[0-9a-fA-F]+$/.test(envelope.signatureHex)) {
    return { ok: false, reason: 'missing or malformed relay envelope signature' };
  }
  if (envelope.hopCount !== 1) return { ok: false, reason: 'multi-hop forbidden' };
  if (envelope.relayPeerId !== localPeerId) return { ok: false, reason: 'relay target mismatch' };
  if (
    envelope.senderId === envelope.targetId ||
    envelope.targetId === localPeerId ||
    envelope.senderId === localPeerId
  ) {
    return { ok: false, reason: 'invalid relay endpoints or routing loop' };
  }
  if (envelope.opaquePayloadJson.length === 0 || envelope.opaquePayloadJson.length > 256 * 1024) {
    return { ok: false, reason: 'relay payload exceeds size bounds' };
  }
  const senderMember = room.members[envelope.senderId];
  const targetMember = room.members[envelope.targetId];
  if (senderMember?.status !== 'active') return { ok: false, reason: 'sender not an active member' };
  if (targetMember?.status !== 'active') return { ok: false, reason: 'recipient not an active member' };
  return { ok: true };
}

describe('peer relay forwarder - bounded queue and retries', () => {
  it('accepts a frame, reports duplicate frame ids, and tracks bytes', () => {
    const forwarder = new PeerRelayForwarder();
    const entry = {
      frameId: 'f1',
      roomId: 'room-1',
      epoch: 1,
      innerPacketJson: '{"type":"data"}',
      targetId: 'target-1',
      originalSenderId: 'sender-1',
    };
    expect(forwarder.enqueue(entry, NOW)).toBe('accepted');
    expect(forwarder.enqueue(entry, NOW)).toBe('duplicate');
    expect(forwarder.size).toBe(1);
    expect(forwarder.bytes).toBe(entry.innerPacketJson.length);
    expect(forwarder.dueEntries(NOW)).toHaveLength(1);
  });

  it('schedules bounded exponential backoff and fails after retries exhaust', () => {
    const forwarder = new PeerRelayForwarder({ retryDelaysMs: [5_000, 15_000] });
    forwarder.enqueue(
      {
        frameId: 'f2',
        roomId: 'room-1',
        epoch: 1,
        innerPacketJson: '{}',
        targetId: 't',
        originalSenderId: 's',
      },
      NOW,
    );
    expect(forwarder.recordAttempt('f2', false, NOW)).toEqual({
      status: 'retry',
      nextAttemptAtMs: NOW + 5_000,
      attempts: 1,
    });
    expect(forwarder.dueEntries(NOW + 4_999)).toHaveLength(0);
    expect(forwarder.dueEntries(NOW + 5_000)).toHaveLength(1);
    expect(forwarder.recordAttempt('f2', false, NOW + 5_000)).toEqual({
      status: 'retry',
      nextAttemptAtMs: NOW + 20_000,
      attempts: 2,
    });
    const third = forwarder.recordAttempt('f2', false, NOW + 20_000);
    expect(third.status).toBe('failed');
    expect(forwarder.size).toBe(0);
    expect(forwarder.recordAttempt('f2', false)).toEqual({ status: 'unknown' });
  });

  it('removes a frame and reports forwarded when a recipient send succeeds', () => {
    const forwarder = new PeerRelayForwarder();
    forwarder.enqueue(
      {
        frameId: 'f3',
        roomId: 'room-1',
        epoch: 1,
        innerPacketJson: '{}',
        targetId: 't',
        originalSenderId: 's',
      },
      NOW,
    );
    expect(forwarder.recordAttempt('f3', true, NOW)).toEqual({ status: 'forwarded' });
    expect(forwarder.size).toBe(0);
  });

  it('rejects entries beyond the entry and byte bounds', () => {
    const forwarder = new PeerRelayForwarder({ maxEntries: 2, maxTotalBytes: 100 });
    const base = {
      roomId: 'room-1',
      epoch: 1,
      innerPacketJson: 'x'.repeat(40),
      targetId: 't',
      originalSenderId: 's',
    };
    expect(forwarder.enqueue({ ...base, frameId: 'a' }, NOW)).toBe('accepted');
    expect(forwarder.enqueue({ ...base, frameId: 'b' }, NOW)).toBe('accepted');
    expect(forwarder.enqueue({ ...base, frameId: 'c' }, NOW)).toBe('rejected');
    const big = new PeerRelayForwarder({ maxTotalBytes: 10 });
    expect(
      big.enqueue({ ...base, innerPacketJson: 'y'.repeat(50), frameId: 'big' }, NOW),
    ).toBe('rejected');
  });

  it('expires frames past the TTL so they can fail honestly', () => {
    const forwarder = new PeerRelayForwarder({ ttlMs: 60_000, retryDelaysMs: [70_000] });
    forwarder.enqueue(
      {
        frameId: 'f4',
        roomId: 'room-1',
        epoch: 1,
        innerPacketJson: '{}',
        targetId: 't',
        originalSenderId: 's',
      },
      NOW,
    );
    expect(forwarder.expiredEntries(NOW + 60_000)).toHaveLength(1);
    expect(forwarder.pruneExpired(NOW + 60_000)).toEqual(['f4']);
    expect(forwarder.size).toBe(0);
  });
});

describe('relay receipts - authentication', () => {
  it('round-trips a signed receipt and binds it to the expected frame', async () => {
    const relay = await generateIdentityKeypair('Relay');
    const sender = await generateIdentityKeypair('Sender');
    const receipt = await buildRelayReceiptPacket({
      relayIdentity: { authorId: relay.authorId, privateKeyJwk: relay.privateKeyJwk },
      roomId: 'room-1',
      frameId: 'frame-1',
      originalSenderId: sender.authorId,
      frameTargetId: 'target-9',
      disposition: 'queued',
      reason: 'recipient unreachable; queued with bounded retries',
      nowMs: NOW,
    });
    expect(
      (
        await verifyRelayReceiptPacket({
          packet: receipt,
          relayPublicKeyJwk: relay.publicKeyJwk,
          expectedRelayId: relay.authorId,
          expectedFrameId: 'frame-1',
          expectedOriginalSenderId: sender.authorId,
          nowMs: NOW,
        })
      ).ok,
    ).toBe(true);
  });

  it('rejects tampered dispositions, wrong relay keys, and stale receipts', async () => {
    const relay = await generateIdentityKeypair('Relay');
    const otherRelay = await generateIdentityKeypair('Other');
    const sender = await generateIdentityKeypair('Sender');
    const receipt = await buildRelayReceiptPacket({
      relayIdentity: { authorId: relay.authorId, privateKeyJwk: relay.privateKeyJwk },
      roomId: 'room-1',
      frameId: 'frame-2',
      originalSenderId: sender.authorId,
      frameTargetId: 'target-9',
      disposition: 'forwarded',
      nowMs: NOW,
    });
    const tampered = { ...receipt, disposition: 'failed' as const };
    expect(
      (
        await verifyRelayReceiptPacket({
          packet: tampered,
          relayPublicKeyJwk: relay.publicKeyJwk,
          nowMs: NOW,
        })
      ).ok,
    ).toBe(false);
    expect(
      (
        await verifyRelayReceiptPacket({
          packet: receipt,
          relayPublicKeyJwk: otherRelay.publicKeyJwk,
          nowMs: NOW,
        })
      ).ok,
    ).toBe(false);
    expect(
      (
        await verifyRelayReceiptPacket({
          packet: receipt,
          relayPublicKeyJwk: relay.publicKeyJwk,
          nowMs: NOW + 10 * 60_000,
        })
      ).ok,
    ).toBe(false);
    // A receipt is bound to its canonical payload: flipping the frame id in the
    // payload without re-signing fails.
    expect(
      (
        await verifyRelayReceiptPacket({
          packet: { ...receipt, frameId: 'frame-3' },
          relayPublicKeyJwk: relay.publicKeyJwk,
          nowMs: NOW,
        })
      ).ok,
    ).toBe(false);
    // A receipt claiming the frame was addressed to a different final
    // recipient must not verify (relay redirection detection).
    expect(
      (
        await verifyRelayReceiptPacket({
          packet: { ...receipt, frameTargetId: 'someone-else' },
          relayPublicKeyJwk: relay.publicKeyJwk,
          nowMs: NOW,
        })
      ).ok,
    ).toBe(false);
  });
});

describe('peer relay - three peer lifecycle (A -> B relay -> C)', () => {
  it('delivers the encrypted frame to C through B and returns an authenticated ACK to A', async () => {
    const alice = await generateIdentityKeypair('Alice');
    const bob = await generateIdentityKeypair('Bob');
    const carol = await generateIdentityKeypair('Carol');
    const room = makeRoom(alice, [alice, bob, carol], 'room-3peer');
    const roomKey = room.keys[1].keyBase64;

    // --- Sender A: seal an encrypted message and wrap it in a relay envelope. ---
    const msg = await createSignedRoomMessage(room, alice, 1, 'hello through the relay');
    const innerPacket = buildDataPacket(alice.authorId, room.roomId, msg);
    expect(innerPacket.type).toBe('data');

    const envelope = await buildEnvelope({
      sender: alice,
      roomId: room.roomId,
      targetId: carol.authorId,
      relayPeerId: bob.authorId,
      innerPacket,
      frameId: 'frame-lifecycle-1',
    });

    // --- Relay B: verify the sender's signature against the room roster. ---
    const senderMember = room.members[envelope.senderId];
    expect(senderMember?.publicKeyJwk).toBeDefined();
    expect(await verifyPeerRelayEnvelope(senderMember.publicKeyJwk as JsonWebKey, envelope)).toBe(true);
    expect(evaluateRelayPolicy(envelope, bob.authorId, room)).toEqual({ ok: true });

    // --- Relay B: recipient C unreachable -> queued receipt back to A. ---
    const forwarder = new PeerRelayForwarder({ retryDelaysMs: [5_000] });
    expect(
      forwarder.enqueue(
        {
          frameId: envelope.frameId,
          roomId: envelope.roomId,
          epoch: envelope.epoch,
          innerPacketJson: envelope.opaquePayloadJson,
          targetId: envelope.targetId,
          originalSenderId: envelope.senderId,
        },
        NOW,
      ),
    ).toBe('accepted');
    expect(forwarder.recordAttempt(envelope.frameId, false, NOW).status).toBe('retry');

    const queuedReceipt = await buildRelayReceiptPacket({
      relayIdentity: { authorId: bob.authorId, privateKeyJwk: bob.privateKeyJwk },
      roomId: room.roomId,
      frameId: envelope.frameId,
      originalSenderId: alice.authorId,
      frameTargetId: carol.authorId,
      disposition: 'queued',
      reason: 'recipient unreachable; queued with bounded retries',
      nowMs: NOW,
    });
    expect(
      (
        await verifyRelayReceiptPacket({
          packet: queuedReceipt,
          relayPublicKeyJwk: bob.publicKeyJwk,
          expectedFrameId: envelope.frameId,
          expectedOriginalSenderId: alice.authorId,
          nowMs: NOW,
        })
      ).ok,
    ).toBe(true);

    // --- Recipient C reconnects: B's retry forwards the still-encrypted frame. ---
    expect(forwarder.recordAttempt(envelope.frameId, true, NOW + 5_000)).toEqual({
      status: 'forwarded',
    });
    const forwardedReceipt = await buildRelayReceiptPacket({
      relayIdentity: { authorId: bob.authorId, privateKeyJwk: bob.privateKeyJwk },
      roomId: room.roomId,
      frameId: envelope.frameId,
      originalSenderId: alice.authorId,
      frameTargetId: carol.authorId,
      disposition: 'forwarded',
      nowMs: NOW + 5_000,
    });
    expect(
      (
        await verifyRelayReceiptPacket({
          packet: forwardedReceipt,
          relayPublicKeyJwk: bob.publicKeyJwk,
          expectedFrameId: envelope.frameId,
          expectedOriginalSenderId: alice.authorId,
          nowMs: NOW + 5_000,
        })
      ).ok,
    ).toBe(true);
    // The frame B forwarded is byte-identical to what A sealed (B never
    // decrypts or rewrites the payload).
    expect(envelope.opaquePayloadJson).toBe(JSON.stringify(innerPacket));

    // --- C verifies the message signature and decrypts the ciphertext. ---
    const received = wireMessageToMessage(
      innerPacket.type === 'data' ? innerPacket.message : null!,
      roomKey,
    );
    expect(received.verified).toBe(true);
    received.body = await decryptRoomPayload(
      roomKey,
      `${received.roomId}:${received.epoch}:${received.authorId}:${received.sequence}`,
      received.ciphertextHex,
    );
    expect(received.body).toBe('hello through the relay');
    const sigValid = await verifyMessage(
      alice.publicKeyJwk,
      {
        roomId: received.roomId,
        epoch: received.epoch,
        authorId: received.authorId,
        authorName: received.authorName,
        sequence: received.sequence,
        hlc: received.hlc,
        kind: received.kind,
        ciphertextHex: received.ciphertextHex,
      },
      received.signatureHex,
    );
    expect(sigValid).toBe(true);

    // --- C issues an authenticated ACK for A's message. ---
    const ack = await buildMessageAckPacket({
      roomId: room.roomId,
      targetId: alice.authorId,
      messageId: msg.id,
      epoch: 1,
      sequence: 1,
      senderIdentity: carol,
    });
    expect(ack.type).toBe('message_ack');

    // --- C's ACK returns through relay B to A (same envelope mechanism). ---
    const ackEnvelope = await buildEnvelope({
      sender: carol,
      roomId: room.roomId,
      targetId: alice.authorId,
      relayPeerId: bob.authorId,
      innerPacket: ack,
      frameId: 'frame-lifecycle-ack',
    });
    expect(
      await verifyPeerRelayEnvelope(
        room.members[carol.authorId].publicKeyJwk as JsonWebKey,
        ackEnvelope,
      ),
    ).toBe(true);
    expect(evaluateRelayPolicy(ackEnvelope, bob.authorId, room)).toEqual({ ok: true });

    // A verifies the ACK is authentic and from a room member. A's own view of
    // the room contains the originated message.
    const aRoom: RoomData = {
      ...room,
      messages: { [msg.id]: msg },
      logs: { [alice.authorId]: { highestContiguous: 1, outOfOrder: [] } },
    };
    expect(await verifyMessageAckPacket({ room: aRoom, packet: ack })).toBe(true);
    void roomKey;
  });

  it('rejects envelopes whose routing metadata was modified after signing', async () => {
    const alice = await generateIdentityKeypair('Alice');
    const mallory = await generateIdentityKeypair('Mallory');
    const bob = await generateIdentityKeypair('Bob');
    const carol = await generateIdentityKeypair('Carol');
    const room = makeRoom(alice, [alice, bob, carol], 'room-tamper');

    const msg = await createSignedRoomMessage(room, alice, 1, 'protected payload');
    const envelope = await buildEnvelope({
      sender: alice,
      roomId: room.roomId,
      targetId: carol.authorId,
      relayPeerId: bob.authorId,
      innerPacket: buildDataPacket(alice.authorId, room.roomId, msg),
      frameId: 'frame-tamper-1',
    });

    // Mallory redirects the frame to himself after signing: signature breaks.
    expect(
      await verifyPeerRelayEnvelope(alice.publicKeyJwk, {
        ...envelope,
        targetId: mallory.authorId,
      }),
    ).toBe(false);

    // Room swap: signature breaks.
    expect(
      await verifyPeerRelayEnvelope(alice.publicKeyJwk, { ...envelope, roomId: 'room-other' }),
    ).toBe(false);

    // Payload modification: signature breaks.
    expect(
      await verifyPeerRelayEnvelope(alice.publicKeyJwk, {
        ...envelope,
        opaquePayloadJson: JSON.stringify({ type: 'data', injected: true }),
      }),
    ).toBe(false);

    // Sender-id swap: signature breaks (senderId is inside the signed payload).
    expect(
      await verifyPeerRelayEnvelope(mallory.publicKeyJwk, {
        ...envelope,
        senderId: mallory.authorId,
      }),
    ).toBe(false);

    // Forged origin: Mallory signs his own envelope claiming to be Alice, but
    // verification runs against the roster's key for the CLAIMED sender id.
    const forgedUnsigned = {
      version: 1,
      roomId: room.roomId,
      senderId: alice.authorId,
      targetId: carol.authorId,
      relayPeerId: bob.authorId,
      hopCount: 1,
      frameId: 'frame-forged',
      opaquePayloadJson: '{"type":"data"}',
      epoch: 1,
    };
    const forged = {
      ...forgedUnsigned,
      signatureHex: await signPeerRelayEnvelope(mallory.privateKeyJwk, forgedUnsigned),
    };
    expect(await verifyPeerRelayEnvelope(alice.publicKeyJwk, forged)).toBe(false);

    // Structural policy: removed member, routing loop, multi-hop.
    const removedRoom: RoomData = {
      ...room,
      members: {
        ...room.members,
        [mallory.authorId]: { ...makeMember(mallory, 'member'), status: 'removed' },
      },
    };
    const removedEnvelope = await buildEnvelope({
      sender: alice,
      roomId: room.roomId,
      targetId: mallory.authorId,
      relayPeerId: bob.authorId,
      innerPacket: buildDataPacket(alice.authorId, room.roomId, msg),
      frameId: 'frame-removed',
    });
    expect(evaluateRelayPolicy(removedEnvelope, bob.authorId, removedRoom).ok).toBe(false);

    expect(evaluateRelayPolicy({ ...envelope, targetId: bob.authorId }, bob.authorId, room).ok).toBe(false);
    expect(evaluateRelayPolicy({ ...envelope, hopCount: 2 }, bob.authorId, room).ok).toBe(false);
  });
});
