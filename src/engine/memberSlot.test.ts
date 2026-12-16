import { describe, expect, it } from 'vitest';
import {
  computeShortMemberFingerprint,
  computeShortMemberFingerprintSync,
  formatMemberWithFingerprint,
  generateIdentityKeypair,
  generateRoomKeyBase64,
} from './crypto';
import { generateJoinCode } from './joinCode';
import {
  buildJoinAcceptPacket,
  createHostJoinApproval,
  createJoinRequest,
  verifyAndUnwrapJoinAccept,
} from './keyExchangePackets';
import { allocateNextMemberSlot, getMemberSlotLabel, normalizeRoomMemberSlots } from './memberSlot';
import { executeMemberRemoval } from './memberRemoval';
import type { LocalIdentity, RoomData } from './types';

function makeHostRoom(host: LocalIdentity): RoomData {
  const now = Date.now();
  return {
    roomId: '0123456789abcdef0123456789abcdef',
    name: 'Slot Test Room',
    ownerId: host.authorId,
    currentEpoch: 1,
    nextMemberSlot: 1,
    joinCode: generateJoinCode(),
    inviteActive: true,
    inviteExpiresAtMs: now + 300_000,
    muted: false,
    createdAtMs: now,
    joinedAtMs: now,
    lastReadHlc: { physicalMs: now, logical: 0 },
    unreadCount: 0,
    keys: {
      1: { epoch: 1, keyBase64: generateRoomKeyBase64(), createdAtMs: now },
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
    logs: {},
    messages: {},
    clock: { physicalMs: now, logical: 0 },
    localNextSeq: 1,
  };
}

describe('Phase 1 — Short member fingerprints and permanent slots', () => {
  it('derives identical 6-char fingerprints from the public key regardless of display name', async () => {
    const ravi = await generateIdentityKeypair('Ravi');
    const impersonator = await generateIdentityKeypair('Ravi');

    const asyncFp = await computeShortMemberFingerprint(ravi.publicKeyJwk);
    const syncFp = computeShortMemberFingerprintSync({
      publicKeyJwk: ravi.publicKeyJwk,
      authorId: ravi.authorId,
    });
    const renamedFp = computeShortMemberFingerprintSync({
      publicKeyJwk: ravi.publicKeyJwk,
    });
    const forgedFp = computeShortMemberFingerprintSync({
      publicKeyJwk: impersonator.publicKeyJwk,
      authorId: impersonator.authorId,
    });

    expect(asyncFp).toMatch(/^[0-9A-HJKMNP-TV-Z]{6}$/);
    expect(syncFp).toBe(asyncFp);
    expect(renamedFp).toBe(asyncFp);
    expect(forgedFp).not.toBe(asyncFp);
    expect(
      formatMemberWithFingerprint('Ravi', { publicKeyJwk: ravi.publicKeyJwk }),
    ).toBe(`Ravi · ${asyncFp}`);
  });

  it('allocates sequential permanent slots (host, 1, 2, 3) and never reuses removed slots', async () => {
    const host = await generateIdentityKeypair('Host');
    const alice = await generateIdentityKeypair('Alice');
    const bob = await generateIdentityKeypair('Bob');
    const carol = await generateIdentityKeypair('Carol');

    let room = makeHostRoom(host);
    expect(getMemberSlotLabel(room.members[host.authorId], room.ownerId)).toBe('host');

    const joinPeer = async (joiner: LocalIdentity) => {
      const req = await createJoinRequest({
        identity: joiner,
        canonicalCode: room.joinCode.replace(/-/g, ''),
        requestId: `req-${joiner.authorId.slice(0, 8)}`,
      });
      const approval = await createHostJoinApproval({
        room,
        hostIdentity: host,
        request: req,
      });
      const accept = await buildJoinAcceptPacket({
        room,
        senderIdentity: host,
        request: req,
        approval,
      });
      const unwrapped = await verifyAndUnwrapJoinAccept({
        identity: joiner,
        packet: accept,
        localJoinCode: room.joinCode,
        expectedHostFingerprint: await (await import('./crypto')).computePublicKeyFingerprint(
          host.publicKeyJwk,
        ),
        expectedRequestId: req.requestId,
      });
      const admitted = unwrapped.members[joiner.authorId];
      room = {
        ...room,
        nextMemberSlot: unwrapped.nextMemberSlot,
        members: { ...room.members, [admitted.id]: admitted },
      };
      return admitted.slot;
    };

    expect(await joinPeer(alice)).toBe('1');
    expect(await joinPeer(bob)).toBe('2');

    // Remove Alice (#1) and rotate key.
    const removal = await executeMemberRemoval({
      roomId: room.roomId,
      targetId: alice.authorId,
      inFlightRooms: new Set(),
      getIdentity: () => host,
      getRoom: () => room,
      commitRoom: (_id, fn) => {
        const next = fn(room);
        if (!next) return false;
        room = next;
        return true;
      },
    });
    expect(removal.ok).toBe(true);
    expect(room.members[alice.authorId].status).toBe('removed');
    expect(room.members[alice.authorId].slot).toBe('1');

    // Admitting Carol must assign slot '3', NEVER reusing Alice's removed slot '1'.
    expect(await joinPeer(carol)).toBe('3');
    expect(allocateNextMemberSlot(room)).toEqual({ slot: '4', nextMemberSlot: 5 });
  });

  it('normalizes legacy rooms without reusing removed slots or allowing non-owners to claim host', async () => {
    const host = await generateIdentityKeypair('Host');
    const legacy = makeHostRoom(host);
    const peerA = await generateIdentityKeypair('PeerA');
    const peerB = await generateIdentityKeypair('PeerB');
    legacy.nextMemberSlot = undefined;
    legacy.members[host.authorId].slot = undefined;
    legacy.members[peerA.authorId] = {
      id: peerA.authorId,
      displayName: 'PeerA',
      role: 'member',
      slot: 'host',
      status: 'removed',
      joinedEpoch: 1,
      removedEpoch: 2,
      presence: 'offline',
      publicKeyJwk: peerA.publicKeyJwk,
    };
    legacy.members[peerB.authorId] = {
      id: peerB.authorId,
      displayName: 'PeerB',
      role: 'member',
      status: 'active',
      joinedEpoch: 2,
      presence: 'offline',
      publicKeyJwk: peerB.publicKeyJwk,
    };

    const normalized = normalizeRoomMemberSlots(legacy);
    expect(normalized.members[host.authorId].slot).toBe('host');
    expect(normalized.members[peerA.authorId].slot).toBe('1');
    expect(normalized.members[peerB.authorId].slot).toBe('2');
    expect(normalized.nextMemberSlot).toBe(3);
  });
});
