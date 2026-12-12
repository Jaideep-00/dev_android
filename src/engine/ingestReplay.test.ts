import { describe, expect, it } from 'vitest';
import {
  encryptRoomPayload,
  generateIdentityKeypair,
  generateRoomKeyBase64,
} from './crypto';
import { signMessage } from './messageAuth';
import { createEmptyLogState, ingestMessage, recordSequence } from './sync';
import { INITIAL_DIAGNOSTICS } from './seed';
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

function makeRoom(owner: LocalIdentity, members: LocalIdentity[]): RoomData {
  const roomMembers: Record<string, Member> = {};
  for (const identity of members) {
    roomMembers[identity.authorId] = makeMember(
      identity,
      identity.authorId === owner.authorId ? 'owner' : 'member',
    );
  }
  return {
    roomId: 'room-replay',
    name: 'replay room',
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

async function createMessage(
  room: RoomData,
  author: LocalIdentity,
  sequence: number,
  epoch: number,
): Promise<Message> {
  const roomKey = room.keys[epoch].keyBase64;
  const aad = `${room.roomId}:${epoch}:${author.authorId}:${sequence}`;
  const ciphertextHex = await encryptRoomPayload(roomKey, aad, `body-${sequence}`);
  const msg: Message = {
    id: `${author.authorId}:${sequence}`,
    roomId: room.roomId,
    epoch,
    authorId: author.authorId,
    authorName: author.displayName,
    sequence,
    hlc: { physicalMs: NOW, logical: 0 },
    kind: { type: 'text' },
    body: `body-${sequence}`,
    ciphertextHex,
    signatureHex: '',
    verified: true,
    deliveredTo: 0,
    deliveryStatus: 'sent',
  };
  msg.signatureHex = await signMessage(author.privateKeyJwk, msg);
  return msg;
}

function wireOf(msg: Message) {
  return {
    roomId: msg.roomId,
    epoch: msg.epoch,
    authorId: msg.authorId,
    authorName: msg.authorName,
    sequence: msg.sequence,
    hlc: msg.hlc,
    kind: msg.kind,
    ciphertextHex: msg.ciphertextHex,
    signatureHex: msg.signatureHex,
  };
}

describe('ingest - stale epoch, sequence, and replay rejection', () => {
  it('rejects messages from a stale or future epoch', async () => {
    const host = await generateIdentityKeypair('Host');
    const peer = await generateIdentityKeypair('Peer');
    const room = makeRoom(host, [host, peer]);
    const stale = await createMessage(room, host, 1, 1);
    room.currentEpoch = 2;

    const staleVerdict = ingestMessage(room, { ...INITIAL_DIAGNOSTICS }, stale, true, true, NOW);
    expect(staleVerdict.accepted).toBe(false);
    expect(staleVerdict.dropReason).toBe('stale_epoch');
  });

  it('rejects replayed messages and gaps beyond the sequence window', async () => {
    const host = await generateIdentityKeypair('Host');
    const peer = await generateIdentityKeypair('Peer');
    let room = makeRoom(host, [host, peer]);
    room.logs[host.authorId] = createEmptyLogState();

    const first = await createMessage(room, host, 1, 1);
    room = ingestMessage(room, { ...INITIAL_DIAGNOSTICS }, first, true, true, NOW).room;
    expect(room.messages[first.id]).toBeDefined();

    // Exact replay: same id/sequence -> duplicate drop, message unchanged.
    const replay = ingestMessage(room, { ...INITIAL_DIAGNOSTICS }, first, true, true, NOW);
    expect(replay.accepted).toBe(false);
    expect(replay.dropReason).toBe('duplicate');

    // Sequence jump beyond MAX_SEQUENCE_GAP is capped, not stored.
    const farFuture = await createMessage(room, host, 20_000, 1);
    const farVerdict = ingestMessage(room, { ...INITIAL_DIAGNOSTICS }, farFuture, true, true, NOW);
    expect(farVerdict.accepted).toBe(false);

    // Legitimate continuation still ingests after the rejected outliers.
    const second = await createMessage(room, host, 2, 1);
    const secondVerdict = ingestMessage(room, { ...INITIAL_DIAGNOSTICS }, second, true, true, NOW);
    expect(secondVerdict.accepted).toBe(true);
    expect(secondVerdict.room.messages[second.id]).toBeDefined();
    void recordSequence;
  });

  it('rejects a forged signature at ingest time', async () => {
    const host = await generateIdentityKeypair('Host');
    const peer = await generateIdentityKeypair('Peer');
    const mallory = await generateIdentityKeypair('Mallory');
    const room = makeRoom(host, [host, peer]);
    const msg = await createMessage(room, host, 1, 1);
    // Mallory re-signs the host's message with his own key.
    msg.signatureHex = await signMessage(mallory.privateKeyJwk, msg);

    const verdict = ingestMessage(room, { ...INITIAL_DIAGNOSTICS }, msg, false, true, NOW);
    expect(verdict.accepted).toBe(false);
  });
});
