import { describe, expect, it } from 'vitest';
import {
  encryptRoomPayload,
  generateIdentityKeypair,
  generateRoomKeyBase64,
} from './crypto';
import { signMessage } from './messageAuth';
import {
  buildHaveSummary,
  computeWants,
  createEmptyLogState,
  filterMessagesForSync,
} from './sync';
import type { LocalIdentity, Member, Message, RoomData } from './types';

const NOW = 1_700_000_000_000;

function makeMember(
  identity: LocalIdentity,
  role: 'owner' | 'member',
  opts: { status?: 'active' | 'removed'; removedEpoch?: number; joinedEpoch?: number } = {},
): Member {
  return {
    id: identity.authorId,
    displayName: identity.displayName,
    role,
    status: opts.status ?? 'active',
    joinedEpoch: opts.joinedEpoch ?? 1,
    presence: 'connected',
    publicKeyJwk: identity.publicKeyJwk,
    ...(opts.removedEpoch !== undefined ? { removedEpoch: opts.removedEpoch } : {}),
  };
}

function makeRoom(owner: LocalIdentity, members: Member[], roomId: string = 'sync-auth-room'): RoomData {
  const roomMembers: Record<string, Member> = {};
  for (const m of members) roomMembers[m.id] = m;
  return {
    roomId,
    name: 'sync room',
    ownerId: owner.authorId,
    currentEpoch: 2,
    joinCode: 'AAAA-BBBB-CCCC',
    inviteActive: false,
    inviteExpiresAtMs: null,
    muted: false,
    createdAtMs: NOW - 60_000,
    joinedAtMs: NOW - 60_000,
    lastReadHlc: { physicalMs: NOW, logical: 0 },
    unreadCount: 0,
    keys: {
      1: { epoch: 1, keyBase64: generateRoomKeyBase64(), createdAtMs: NOW - 120_000 },
      2: { epoch: 2, keyBase64: generateRoomKeyBase64(), createdAtMs: NOW },
    },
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
  const ciphertextHex = await encryptRoomPayload(roomKey, aad, `msg-${sequence}`);
  const msg: Message = {
    id: `${author.authorId}:${sequence}`,
    roomId: room.roomId,
    epoch,
    authorId: author.authorId,
    authorName: author.displayName,
    sequence,
    hlc: { physicalMs: NOW, logical: 0 },
    kind: { type: 'text' },
    body: `msg-${sequence}`,
    ciphertextHex,
    signatureHex: '',
    verified: true,
    deliveredTo: 0,
    deliveryStatus: 'sent',
  };
  msg.signatureHex = await signMessage(author.privateKeyJwk, msg);
  return msg;
}

describe('sync authorization - HAVE/WANT/DATA boundaries', () => {
  it('denies removed members history and hides messages from before their removal epoch', async () => {
    const host = await generateIdentityKeypair('Host');
    const removed = await generateIdentityKeypair('Removed');
    const active = await generateIdentityKeypair('Active');
    const room = makeRoom(host, [
      makeMember(host, 'owner'),
      // Removed in epoch 2: may not pull epoch >= 2 traffic.
      makeMember(removed, 'member', { status: 'removed', removedEpoch: 2 }),
      makeMember(active, 'member'),
    ]);

    const epoch1Msg = await createMessage(room, host, 1, 1);
    const epoch2Msg = await createMessage(room, host, 2, 2);
    room.messages[epoch1Msg.id] = epoch1Msg;
    room.messages[epoch2Msg.id] = epoch2Msg;

    // A removed member receives nothing at all, even for epoch-1 ranges.
    const removedResult = filterMessagesForSync(
      room,
      removed.authorId,
      [{ authorId: host.authorId, start: 1, end: 2 }],
      64,
    );
    expect(removedResult).toEqual([]);

    // An active member gets epoch-1 history but nothing at or past their own
    // absence boundary; here they were never removed, so both epochs flow.
    const activeResult = filterMessagesForSync(
      room,
      active.authorId,
      [{ authorId: host.authorId, start: 1, end: 2 }],
      64,
    );
    expect(activeResult.map((m) => m.sequence)).toEqual([1, 2]);
  });

  it('never returns messages from before a member joined', async () => {
    const host = await generateIdentityKeypair('Host');
    const late = await generateIdentityKeypair('Late');
    const room = makeRoom(host, [
      makeMember(host, 'owner'),
      makeMember(late, 'member', { joinedEpoch: 2 }),
    ]);
    const epoch1Msg = await createMessage(room, host, 1, 1);
    const epoch2Msg = await createMessage(room, host, 2, 2);
    room.messages[epoch1Msg.id] = epoch1Msg;
    room.messages[epoch2Msg.id] = epoch2Msg;

    const result = filterMessagesForSync(
      room,
      late.authorId,
      [{ authorId: host.authorId, start: 1, end: 2 }],
      64,
    );
    expect(result.map((m) => m.sequence)).toEqual([2]);
  });

  it('ignores malformed want ranges and enforces the batch cap', async () => {
    const host = await generateIdentityKeypair('Host');
    const peer = await generateIdentityKeypair('Peer');
    const room = makeRoom(host, [makeMember(host, 'owner'), makeMember(peer, 'member')]);
    const msgs: Message[] = [];
    for (let seq = 1; seq <= 8; seq++) {
      const m = await createMessage(room, host, seq, 2);
      room.messages[m.id] = m;
      msgs.push(m);
    }

    const malformed = filterMessagesForSync(
      room,
      peer.authorId,
      [
        // Negative/reversed/too-wide ranges and junk author ids are skipped.
        { authorId: host.authorId, start: 0, end: 3 },
        { authorId: host.authorId, start: 5, end: 2 },
        { authorId: '', start: 1, end: 2 },
        { authorId: host.authorId, start: Number.NaN, end: 4 },
        { authorId: host.authorId, start: 1, end: 1_000 },
      ],
      64,
    );
    // Every range above is malformed (start <= 0, reversed, empty author id,
    // NaN, or wider than the sync batch cap) — nothing may flow.
    expect(malformed).toEqual([]);

    // A well-formed range still flows and is capped by maxTotal.
    const valid = filterMessagesForSync(
      room,
      peer.authorId,
      [{ authorId: host.authorId, start: 1, end: 4 }],
      64,
    );
    expect(valid.map((m) => m.sequence)).toEqual([1, 2, 3, 4]);
    expect(valid.every((m) => m.authorId === host.authorId)).toBe(true);

    // Batch cap: a 64-message cap returns at most 64 even with more wanted.
    const capped = filterMessagesForSync(
      room,
      peer.authorId,
      [{ authorId: host.authorId, start: 1, end: 8 }],
      3,
    );
    expect(capped).toHaveLength(3);
    void msgs;
  });

  it('computes wants only for gaps the peer is authorized to fill', async () => {
    const host = await generateIdentityKeypair('Host');
    const peer = await generateIdentityKeypair('Peer');
    const room = makeRoom(host, [makeMember(host, 'owner'), makeMember(peer, 'member')]);
    // Host has 1, 2, 3; the peer's local log is missing 2.
    const messages: Message[] = [];
    for (const seq of [1, 2, 3]) {
      const m = await createMessage(room, host, seq, 2);
      room.messages[m.id] = m;
      messages.push(m);
    }
    room.logs[host.authorId] = { highestContiguous: 3, outOfOrder: [] };

    const summary = buildHaveSummary(room);
    expect(summary.roomId).toBe(room.roomId);
    expect(summary.authors[host.authorId]).toBe(3);

    // The peer has 1 and 3 out-of-order; 2 is the contiguous gap.
    const wants = computeWants(
      {
        [host.authorId]: { highestContiguous: 1, outOfOrder: [3] },
      },
      summary,
    );
    const hostWants = wants.find((w) => w.authorId === host.authorId);
    expect(hostWants).toBeDefined();
    expect(hostWants!.start).toBeLessThanOrEqual(2);
    expect(hostWants!.end).toBeGreaterThanOrEqual(2);
    void messages;
  });
});
