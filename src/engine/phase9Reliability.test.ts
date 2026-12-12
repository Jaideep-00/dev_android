import { describe, expect, it } from 'vitest';
import {
  ACK_TIMEOUT_MS,
  BASE_RETRY_DELAY_MS,
  MAX_AUTO_RETRY_ATTEMPTS,
  MAX_RETRY_DELAY_MS,
  applyMessageAckToRoom,
  applySendOutcomeToRoom,
  buildMessageAckPacket,
  computeRetryDelayMs,
  getMessagesDueForRetry,
  markMessageDeliveryPending,
  prepareDataPacketForSend,
  verifyMessageAckPacket,
} from './delivery';
import {
  decryptRoomPayload,
  encryptRoomPayload,
  generateIdentityKeypair,
  generateRoomKeyBase64,
} from './crypto';
import { generateJoinCode } from './joinCode';
import { buildDataPacket, validateLanWirePacket, wireMessageToMessage } from './lanChannel';
import { loadProtectedWorkspace, saveProtectedWorkspace, type DeviceWrapKeyProvider, type KeyValueStorage } from './localStorageCrypto';
import { signMessage, verifyMessage } from './messageAuth';
import { NetworkPacketGuard } from './packetSecurity';
import { INITIAL_DIAGNOSTICS } from './seed';
import {
  MAX_TRACKED_SYNC_KEYS,
  PEER_OFFLINE_TIMEOUT_MS,
  PeerSyncCoordinator,
  SYNC_COOLDOWN_MS,
  buildHaveSummary,
  computeWants,
  createEmptyLogState,
  filterMessagesForSync,
  getOrderedMessages,
  ingestMessage,
  reconcileWorkspaceOnRestart,
  recordSequence,
} from './sync';
import type { LocalIdentity, Member, Message, RoomData } from './types';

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
  roomId = 'room-phase9',
): RoomData {
  const memberMap: Record<string, Member> = {};
  for (const m of members) {
    memberMap[m.authorId] = makeMember(m, m.authorId === owner.authorId ? 'owner' : 'member');
  }
  return {
    roomId,
    name: 'Phase 9 Room',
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

async function createSignedRoomMessage(
  room: RoomData,
  author: LocalIdentity,
  sequence: number,
  body: string,
  deliveryStatus: Message['deliveryStatus'] = 'sending',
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
    hlc: { physicalMs: 1_700_000_000_000 + sequence * 100, logical: 0 },
    kind: { type: 'text' },
    body,
    ciphertextHex,
    signatureHex: '',
    verified: true,
    deliveredTo: 0,
    deliveryStatus,
  };
  msg.signatureHex = await signMessage(author.privateKeyJwk, msg);
  return msg;
}

describe('Phase 9.1 – Message delivery states & authenticated recipient acknowledgements', () => {
  it('requires authenticated recipient ACKs to mark delivered, rejects forged/removed ACKs, and handles duplicate ACKs safely', async () => {
    const alice = await generateIdentityKeypair('Alice');
    const bob = await generateIdentityKeypair('Bob');
    const carol = await generateIdentityKeypair('Carol');
    const mallory = await generateIdentityKeypair('Mallory');
    const roomKey = generateRoomKeyBase64();

    let aliceRoom = makeRoom(alice, [alice, bob, carol, mallory], roomKey);
    const msg = await createSignedRoomMessage(aliceRoom, alice, 1, 'Deploy release v9');
    aliceRoom = {
      ...aliceRoom,
      messages: { [msg.id]: msg },
      logs: { [alice.authorId]: { highestContiguous: 1, outOfOrder: [] } },
      localNextSeq: 2,
    };

    // 1. Local broadcast success does NOT mark delivered; waits in 'sent' state with deliveredTo = 0
    aliceRoom = applySendOutcomeToRoom(
      aliceRoom,
      msg.id,
      { ok: true, serializedBytes: 512, transports: { broadcastChannel: true, nativeUdp: true } },
      alice.authorId,
      false,
    );
    expect(aliceRoom.messages[msg.id].deliveryStatus).toBe('sent');
    expect(aliceRoom.messages[msg.id].deliveredTo).toBe(0);

    // 2. Self-ACK, cross-room ACK, wrong epoch, wrong signature, and removed-member ACK are rejected
    await expect(
      buildMessageAckPacket({
        roomId: aliceRoom.roomId,
        targetId: alice.authorId,
        messageId: msg.id,
        epoch: 1,
        sequence: 1,
        senderIdentity: alice,
      }),
    ).rejects.toThrow(/own message/);

    const bobAck = await buildMessageAckPacket({
      roomId: aliceRoom.roomId,
      targetId: alice.authorId,
      messageId: msg.id,
      epoch: 1,
      sequence: 1,
      senderIdentity: bob,
    });
    expect(validateLanWirePacket(bobAck)).toBe(true);

    expect(
      await verifyMessageAckPacket({
        room: aliceRoom,
        packet: { ...bobAck, signatureHex: '0'.repeat(128) },
      }),
    ).toBe(false);
    expect(
      await verifyMessageAckPacket({
        room: aliceRoom,
        packet: { ...bobAck, epoch: 2 },
      }),
    ).toBe(false);
    expect(
      await verifyMessageAckPacket({
        room: aliceRoom,
        packet: { ...bobAck, roomId: 'other-room' },
      }),
    ).toBe(false);

    // Impersonation: Mallory signs an ACK claiming to be Bob
    const forgedSigAck = {
      ...bobAck,
      signatureHex: (
        await buildMessageAckPacket({
          roomId: aliceRoom.roomId,
          targetId: alice.authorId,
          messageId: msg.id,
          epoch: 1,
          sequence: 1,
          senderIdentity: mallory,
        })
      ).signatureHex,
    };
    expect(await verifyMessageAckPacket({ room: aliceRoom, packet: forgedSigAck })).toBe(false);

    // Removed member ACK is rejected
    const removedRoom: RoomData = {
      ...aliceRoom,
      members: {
        ...aliceRoom.members,
        [mallory.authorId]: {
          ...aliceRoom.members[mallory.authorId],
          status: 'removed',
          removedEpoch: 1,
        },
      },
    };
    const malloryAck = await buildMessageAckPacket({
      roomId: aliceRoom.roomId,
      targetId: alice.authorId,
      messageId: msg.id,
      epoch: 1,
      sequence: 1,
      senderIdentity: mallory,
    });
    expect(await verifyMessageAckPacket({ room: removedRoom, packet: malloryAck })).toBe(false);

    // 3. Valid Bob ACK transitions 'sent' -> 'delivered' (deliveredTo = 1)
    expect(await verifyMessageAckPacket({ room: aliceRoom, packet: bobAck })).toBe(true);
    aliceRoom = applyMessageAckToRoom(aliceRoom, bob.authorId, msg.id);
    expect(aliceRoom.messages[msg.id].deliveryStatus).toBe('delivered');
    expect(aliceRoom.messages[msg.id].deliveredTo).toBe(1);
    expect(aliceRoom.messages[msg.id].ackedBy).toEqual([bob.authorId]);

    // 4. Duplicate ACK from Bob is idempotent (no double-counting)
    const afterDupAck = applyMessageAckToRoom(aliceRoom, bob.authorId, msg.id);
    expect(afterDupAck).toBe(aliceRoom);
    expect(afterDupAck.messages[msg.id].deliveredTo).toBe(1);

    // 5. Second distinct ACK from Carol increments deliveredTo -> 2
    const carolAck = await buildMessageAckPacket({
      roomId: aliceRoom.roomId,
      targetId: alice.authorId,
      messageId: msg.id,
      epoch: 1,
      sequence: 1,
      senderIdentity: carol,
    });
    expect(await verifyMessageAckPacket({ room: aliceRoom, packet: carolAck })).toBe(true);
    aliceRoom = applyMessageAckToRoom(aliceRoom, carol.authorId, msg.id);
    expect(aliceRoom.messages[msg.id].deliveredTo).toBe(2);
    expect(aliceRoom.messages[msg.id].ackedBy).toEqual([bob.authorId, carol.authorId]);

    // 6. NetworkPacketGuard accepts valid message_ack and deduplicates immediate replay within TTL
    const guard = new NetworkPacketGuard();
    expect(guard.evaluate(bobAck, 10_000).accepted).toBe(true);
    expect(guard.evaluate(bobAck, 10_500)).toEqual({ accepted: false, reason: 'replay' });
    expect(guard.evaluate(bobAck, 13_000).accepted).toBe(true);
  });
});

describe('Phase 9.2 – Bounded exponential retry without duplication', () => {
  it('uses bounded exponential backoff, preserves id/sequence/ciphertext/signature, stops at limit, and supports manual retry', async () => {
    expect(computeRetryDelayMs(1)).toBe(BASE_RETRY_DELAY_MS);
    expect(computeRetryDelayMs(2)).toBe(BASE_RETRY_DELAY_MS * 2);
    expect(computeRetryDelayMs(3)).toBe(BASE_RETRY_DELAY_MS * 4);
    expect(computeRetryDelayMs(10)).toBe(MAX_RETRY_DELAY_MS);

    const alice = await generateIdentityKeypair('Alice');
    const bob = await generateIdentityKeypair('Bob');
    const roomKey = generateRoomKeyBase64();
    let room = makeRoom(alice, [alice, bob], roomKey);
    const msg = await createSignedRoomMessage(room, alice, 1, 'Flaky WiFi payload');
    room = {
      ...room,
      messages: { [msg.id]: msg },
      logs: { [alice.authorId]: { highestContiguous: 1, outOfOrder: [] } },
      localNextSeq: 2,
    };

    const failRes = {
      ok: false as const,
      reason: 'transport_error' as const,
      error: 'UDP socket unavailable',
    };

    let now = 1_700_000_000_000;
    for (let attempt = 1; attempt <= MAX_AUTO_RETRY_ATTEMPTS; attempt++) {
      room = applySendOutcomeToRoom(room, msg.id, failRes, alice.authorId, false, {
        nowMs: now,
        allowAutoRetry: true,
      });
      const stored = room.messages[msg.id];
      expect(stored.deliveryStatus).toBe('pending');
      expect(stored.retryCount).toBe(attempt);
      expect(stored.nextRetryAtMs).toBe(now + computeRetryDelayMs(attempt));

      // Before backoff expires, not yet due
      expect(getMessagesDueForRetry(room, alice.authorId, now + computeRetryDelayMs(attempt) - 1)).toEqual([]);
      // Once backoff elapses, scheduled cleanly and packet identity/signature stay unchanged
      const due = getMessagesDueForRetry(room, alice.authorId, now + computeRetryDelayMs(attempt));
      expect(due).toHaveLength(1);
      const prep = prepareDataPacketForSend(alice.authorId, room.roomId, due[0]);
      expect(prep.ok).toBe(true);
      if (prep.ok) {
        expect(prep.packet.message.id).toBe(msg.id);
        expect(prep.packet.message.sequence).toBe(1);
        expect(prep.packet.message.ciphertextHex).toBe(msg.ciphertextHex);
        expect(prep.packet.message.signatureHex).toBe(msg.signatureHex);
      }
      now += computeRetryDelayMs(attempt);
    }

    // Exceeding MAX_AUTO_RETRY_ATTEMPTS transitions permanently to 'failed' and halts auto-retry
    room = applySendOutcomeToRoom(room, msg.id, failRes, alice.authorId, false, {
      nowMs: now,
      allowAutoRetry: true,
    });
    expect(room.messages[msg.id].deliveryStatus).toBe('failed');
    expect(room.messages[msg.id].deliveryError).toContain(`stopped after ${MAX_AUTO_RETRY_ATTEMPTS} retries`);
    expect(getMessagesDueForRetry(room, alice.authorId, now + 60_000)).toEqual([]);
    expect(Object.keys(room.messages)).toHaveLength(1);
    expect(room.localNextSeq).toBe(2);

    // User-triggered manual retry resets retry counter without duplicating local messages
    room = markMessageDeliveryPending(room, msg.id, {
      status: 'sending',
      resetRetries: true,
      nowMs: now + 5_000,
    });
    expect(room.messages[msg.id].deliveryStatus).toBe('sending');
    expect(room.messages[msg.id].retryCount).toBe(0);
    room = applySendOutcomeToRoom(
      room,
      msg.id,
      { ok: true, serializedBytes: 400, transports: { broadcastChannel: true, nativeUdp: true } },
      alice.authorId,
      false,
      { nowMs: now + 5_100, allowAutoRetry: true },
    );
    expect(room.messages[msg.id].deliveryStatus).toBe('sent');
    expect(Object.keys(room.messages)).toHaveLength(1);
  });
});

describe('Phase 9.3 – Reconnection detection, ordered multi-device gap sync, and anti-loop bounds', () => {
  it('detects timeout offline & reconnect activity, syncs missing ranges once in order, and enforces sync cooldown', async () => {
    const alice = await generateIdentityKeypair('Alice');
    const bob = await generateIdentityKeypair('Bob');
    const roomKey = generateRoomKeyBase64();

    let aliceRoom = makeRoom(alice, [alice, bob], roomKey);
    let bobRoom = makeRoom(alice, [alice, bob], roomKey);

    // Alice composes 5 sequential messages while Bob disconnects after seq 1 & 4
    const msgs: Message[] = [];
    for (let s = 1; s <= 5; s++) {
      const m = await createSignedRoomMessage(aliceRoom, alice, s, `Msg #${s}`, 'sent');
      msgs.push(m);
      const rec = recordSequence(aliceRoom.logs[alice.authorId] ?? createEmptyLogState(), s);
      aliceRoom = {
        ...aliceRoom,
        messages: { ...aliceRoom.messages, [m.id]: m },
        logs: { ...aliceRoom.logs, [alice.authorId]: rec.next },
        localNextSeq: s + 1,
      };
    }

    // Bob receives seq 1 and out-of-order seq 4 before losing connection
    for (const m of [msgs[0], msgs[3]]) {
      const sigOk = await verifyMessage(alice.publicKeyJwk, m, m.signatureHex);
      bobRoom = ingestMessage(bobRoom, INITIAL_DIAGNOSTICS, m, sigOk, true).room;
    }

    // Peer liveness coordinator marks silent Bob offline after PEER_OFFLINE_TIMEOUT_MS
    const coord = new PeerSyncCoordinator();
    const t0 = 1_700_000_000_000;
    expect(coord.findTimedOutPeers(aliceRoom, alice.authorId, t0, PEER_OFFLINE_TIMEOUT_MS)).toEqual([]);
    const timedOut = coord.findTimedOutPeers(
      aliceRoom,
      alice.authorId,
      t0 + PEER_OFFLINE_TIMEOUT_MS + 1,
      PEER_OFFLINE_TIMEOUT_MS,
    );
    expect(timedOut).toEqual([bob.authorId]);
    aliceRoom = coord.applyPeersOffline(aliceRoom, timedOut);
    expect(aliceRoom.members[bob.authorId].presence).toBe('offline');

    // Bob reconnects and sends activity -> detected cleanly
    const activity = coord.recordPeerActivity(aliceRoom, bob.authorId, t0 + PEER_OFFLINE_TIMEOUT_MS + 500);
    expect(activity.reconnected).toBe(true);
    expect(activity.room.members[bob.authorId].presence).toBe('connected');
    aliceRoom = activity.room;

    // Anti-loop cooldown prevents overlapping sync floods
    expect(coord.shouldSendSync(`recon:${aliceRoom.roomId}:${bob.authorId}`, 50_000, SYNC_COOLDOWN_MS)).toBe(true);
    expect(coord.shouldSendSync(`recon:${aliceRoom.roomId}:${bob.authorId}`, 50_500, SYNC_COOLDOWN_MS)).toBe(false);
    expect(coord.shouldSendSync(`recon:${aliceRoom.roomId}:${bob.authorId}`, 52_500, SYNC_COOLDOWN_MS)).toBe(true);

    // Bounded sync key cache stays capped at MAX_TRACKED_SYNC_KEYS
    for (let i = 0; i < MAX_TRACKED_SYNC_KEYS + 40; i++) {
      coord.shouldSendSync(`bounded:${i}`, 60_000, 100);
    }

    // Bob computes missing non-contiguous ranges ([2..3], [5..5]) from Alice's have summary
    const have = buildHaveSummary(aliceRoom);
    const wants = computeWants(bobRoom.logs, have, 32);
    expect(wants).toEqual([
      { authorId: alice.authorId, start: 2, end: 3 },
      { authorId: alice.authorId, start: 5, end: 5 },
    ]);

    const syncMsgs = filterMessagesForSync(aliceRoom, bob.authorId, wants, 64);
    expect(syncMsgs.map((m) => m.sequence)).toEqual([2, 3, 5]);

    for (const raw of syncMsgs) {
      const wirePkt = buildDataPacket(alice.authorId, aliceRoom.roomId, raw);
      const plaintext = await decryptRoomPayload(
        bobRoom.keys[wirePkt.message.epoch].keyBase64,
        `${wirePkt.roomId}:${wirePkt.message.epoch}:${wirePkt.message.authorId}:${wirePkt.message.sequence}`,
        wirePkt.message.ciphertextHex,
      );
      const localMsg = wireMessageToMessage(wirePkt.message, plaintext);
      const valid = await verifyMessage(alice.publicKeyJwk, localMsg, localMsg.signatureHex);
      const res = ingestMessage(bobRoom, INITIAL_DIAGNOSTICS, localMsg, valid, true);
      expect(res.accepted).toBe(true);
      bobRoom = res.room;

      // Bob sends authenticated ACK back to Alice
      const ack = await buildMessageAckPacket({
        roomId: bobRoom.roomId,
        targetId: alice.authorId,
        messageId: localMsg.id,
        epoch: localMsg.epoch,
        sequence: localMsg.sequence,
        senderIdentity: bob,
      });
      if (await verifyMessageAckPacket({ room: aliceRoom, packet: ack })) {
        aliceRoom = applyMessageAckToRoom(aliceRoom, ack.senderId, ack.messageId);
      }
    }

    // Verify all 5 messages arrived once in order, logs contiguous, and ACKs recorded
    expect(getOrderedMessages(bobRoom).map((m) => m.sequence)).toEqual([1, 2, 3, 4, 5]);
    expect(bobRoom.logs[alice.authorId]).toEqual({ highestContiguous: 5, outOfOrder: [] });
    expect(aliceRoom.messages[`${alice.authorId}:2`].deliveryStatus).toBe('delivered');
    expect(aliceRoom.messages[`${alice.authorId}:5`].deliveryStatus).toBe('delivered');
  });
});

describe('Phase 9.4 – Restart reconciliation and storage error resilience', () => {
  function makeMemoryStorage(): KeyValueStorage & { store: Map<string, string>; failWrites?: boolean } {
    const store = new Map<string, string>();
    return {
      store,
      failWrites: false,
      getItem(k) {
        return store.get(k) ?? null;
      },
      setItem(k, v) {
        if (this.failWrites) throw new Error('QuotaExceededError');
        store.set(k, v);
      },
      removeItem(k) {
        store.delete(k);
      },
    };
  }

  function makeMemoryKeyProvider(): DeviceWrapKeyProvider {
    let key: CryptoKey | null = null;
    return {
      async getExistingKey() {
        return key;
      },
      async getOrCreateKey() {
        if (!key) {
          key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, [
            'encrypt',
            'decrypt',
          ]);
        }
        return key;
      },
    };
  }

  it('recovers interrupted sending messages, preserves failed/delivered states, fixes sequence counters, and surfaces write failures', async () => {
    const alice = await generateIdentityKeypair('Alice');
    const bob = await generateIdentityKeypair('Bob');
    const roomKey = generateRoomKeyBase64();
    const room = makeRoom(alice, [alice, bob], roomKey);

    const sendingMsg = await createSignedRoomMessage(room, alice, 1, 'Mid-crash message', 'sending');
    const failedMsg = await createSignedRoomMessage(room, alice, 2, 'Permanent failure', 'failed');
    failedMsg.deliveryError = 'Transport down';
    const deliveredMsg = await createSignedRoomMessage(room, alice, 3, 'Acked message', 'delivered');
    deliveredMsg.ackedBy = [bob.authorId];
    deliveredMsg.deliveredTo = 1;

    // Deliberately lag localNextSeq and logs to simulate interrupted state write
    const crashedWorkspace = {
      identity: alice,
      rooms: {
        [room.roomId]: {
          ...room,
          localNextSeq: 1,
          logs: {} as RoomData['logs'],
          messages: {
            [sendingMsg.id]: sendingMsg,
            [failedMsg.id]: failedMsg,
            [deliveredMsg.id]: deliveredMsg,
          },
        },
      },
    };

    const storage = makeMemoryStorage();
    const keyProvider = makeMemoryKeyProvider();
    const saveOk = await saveProtectedWorkspace(JSON.stringify(crashedWorkspace), {
      isTauri: false,
      storageKey: 'devchat-test-ws',
      storage,
      loadNative: async () => ({ ok: true, data: null }),
      saveNative: async () => ({ ok: false, error: 'unused' }),
      keyProvider,
    });
    expect(saveOk).toEqual({ ok: true });

    // If a subsequent save fails (e.g. disk/quota failure), previous workspace remains intact and error is surfaced
    const previousRaw = storage.getItem('devchat-test-ws');
    storage.failWrites = true;
    const failedSave = await saveProtectedWorkspace(JSON.stringify({ ...crashedWorkspace, extra: 1 }), {
      isTauri: false,
      storageKey: 'devchat-test-ws',
      storage,
      loadNative: async () => ({ ok: true, data: null }),
      saveNative: async () => ({ ok: false, error: 'unused' }),
      keyProvider,
    });
    expect(failedSave.ok).toBe(false);
    expect(failedSave.error).toContain('QuotaExceededError');
    expect(storage.getItem('devchat-test-ws')).toBe(previousRaw);

    // Load and reconcile on simulated app restart
    const loaded = await loadProtectedWorkspace({
      isTauri: false,
      storageKey: 'devchat-test-ws',
      storage,
      loadNative: async () => ({ ok: true, data: null }),
      saveNative: async () => ({ ok: false, error: 'unused' }),
      keyProvider,
    });
    expect(loaded.status).toBe('ok');
    if (loaded.status !== 'ok') return;

    const restored = JSON.parse(loaded.workspaceJson) as typeof crashedWorkspace;
    const summary = reconcileWorkspaceOnRestart(restored, alice.authorId, 1_700_000_050_000);
    const healedRoom = summary.workspace.rooms[room.roomId];

    expect(summary.recoveredPendingCount).toBe(1);
    expect(summary.preservedFailedCount).toBe(1);
    expect(summary.warnings).toEqual([]);
    expect(healedRoom.localNextSeq).toBe(4);
    expect(healedRoom.logs[alice.authorId]).toEqual({ highestContiguous: 3, outOfOrder: [] });
    expect(healedRoom.messages[sendingMsg.id].deliveryStatus).toBe('pending');
    expect(healedRoom.messages[sendingMsg.id].nextRetryAtMs).toBe(1_700_000_050_000);
    expect(healedRoom.messages[failedMsg.id].deliveryStatus).toBe('failed');
    expect(healedRoom.messages[deliveredMsg.id].deliveryStatus).toBe('delivered');
    expect(healedRoom.messages[deliveredMsg.id].ackedBy).toEqual([bob.authorId]);
  });
});

describe('Phase 9.3 – unacknowledged socket writes stay durably queued', () => {
  it('retries a sent message only after the ACK window, and never retries an acknowledged one', async () => {
    const alice = await generateIdentityKeypair('Alice');
    const bob = await generateIdentityKeypair('Bob');
    const room0 = makeRoom(alice, [alice, bob], generateRoomKeyBase64());
    const sentMsg = await createSignedRoomMessage(room0, alice, 1, 'Socket write only', 'sent');
    const attemptedAt = 1_700_000_000_000;
    sentMsg.lastAttemptAtMs = attemptedAt;
    const room: RoomData = {
      ...room0,
      logs: { [alice.authorId]: { highestContiguous: 1, outOfOrder: [] } },
      localNextSeq: 2,
      messages: { [sentMsg.id]: sentMsg },
    };

    expect(
      getMessagesDueForRetry(room, alice.authorId, attemptedAt + ACK_TIMEOUT_MS - 1),
    ).toEqual([]);
    expect(
      getMessagesDueForRetry(room, alice.authorId, attemptedAt + ACK_TIMEOUT_MS).map((m) => m.id),
    ).toEqual([sentMsg.id]);

    // A message with a verified ACK is delivered, not retried.
    const ackedRoom: RoomData = {
      ...room,
      messages: {
        [sentMsg.id]: {
          ...sentMsg,
          deliveryStatus: 'delivered',
          ackedBy: [bob.authorId],
          deliveredTo: 1,
        },
      },
    };
    expect(getMessagesDueForRetry(ackedRoom, alice.authorId, attemptedAt + 10 * ACK_TIMEOUT_MS)).toEqual(
      [],
    );
  });

  it('re-queues unacknowledged sent messages after a restart', async () => {
    const alice = await generateIdentityKeypair('Alice');
    const bob = await generateIdentityKeypair('Bob');
    const room0 = makeRoom(alice, [alice, bob], generateRoomKeyBase64());
    const sentMsg = await createSignedRoomMessage(room0, alice, 1, 'Interrupted ACK wait', 'sent');
    sentMsg.lastAttemptAtMs = 1_700_000_000_000;
    const workspace = {
      identity: alice,
      rooms: {
        [room0.roomId]: {
          ...room0,
          logs: { [alice.authorId]: { highestContiguous: 1, outOfOrder: [] } },
          localNextSeq: 2,
          messages: { [sentMsg.id]: sentMsg },
        },
      },
    };

    const restartAt = 1_700_000_100_000;
    const summary = reconcileWorkspaceOnRestart(workspace, alice.authorId, restartAt);
    const healed = summary.workspace.rooms[room0.roomId].messages[sentMsg.id];
    expect(healed.deliveryStatus).toBe('pending');
    expect(healed.nextRetryAtMs).toBe(restartAt);
    expect(summary.recoveredPendingCount).toBe(1);
    expect(
      getMessagesDueForRetry(summary.workspace.rooms[room0.roomId], alice.authorId, restartAt).map(
        (m) => m.id,
      ),
    ).toEqual([sentMsg.id]);
  });

  it('counts a failed retry of an unacknowledged send exactly once', async () => {
    const alice = await generateIdentityKeypair('Alice');
    const bob = await generateIdentityKeypair('Bob');
    const room0 = makeRoom(alice, [alice, bob], generateRoomKeyBase64());
    const sentMsg = await createSignedRoomMessage(room0, alice, 1, 'Retried send', 'sent');
    sentMsg.lastAttemptAtMs = 1_700_000_000_000;
    sentMsg.retryCount = 1;
    const room: RoomData = {
      ...room0,
      logs: { [alice.authorId]: { highestContiguous: 1, outOfOrder: [] } },
      localNextSeq: 2,
      messages: { [sentMsg.id]: sentMsg },
    };

    // attemptSendStoredMessage bumps the counter before transmitting.
    const sending = markMessageDeliveryPending(room, sentMsg.id, {
      status: 'sending',
      bumpRetry: true,
      nowMs: 1_700_000_050_000,
    });
    expect(sending.messages[sentMsg.id].retryCount).toBe(2);

    const failed = applySendOutcomeToRoom(
      sending,
      sentMsg.id,
      { ok: false, reason: 'transport_error', error: 'peer offline' },
      alice.authorId,
      false,
      {
        nowMs: 1_700_000_050_000,
        allowAutoRetry: true,
        attemptAlreadyCounted: true,
      },
    );
    expect(failed.messages[sentMsg.id].retryCount).toBe(2);
    expect(failed.messages[sentMsg.id].deliveryStatus).toBe('pending');
  });
});
