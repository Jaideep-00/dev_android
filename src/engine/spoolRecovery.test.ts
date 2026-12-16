import { describe, expect, it } from 'vitest';
import { generateIdentityKeypair } from './crypto';
import { GENESIS_MEMBER_LOG_HASH } from './memberLog';
import { INITIAL_DIAGNOSTICS } from './seed';
import { SPOOL_DEFER_MAX_AGE_MS, recoverSpooledVerifiedRecords } from './spoolRecovery';
import type { RoomData } from './types';

function makeTestRoom(params: {
  roomId: string;
  ownerId: string;
  senderId: string;
  senderName: string;
  includeEpoch1Key?: boolean;
  includeSender?: boolean;
}): RoomData {
  return {
    roomId: params.roomId,
    name: 'Spool Room',
    ownerId: params.ownerId,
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
    keys: params.includeEpoch1Key
      ? { 1: { epoch: 1, keyBase64: 'KioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKio=', createdAtMs: 1_700_000_000_000 } }
      : {},
    members: {
      ...(params.includeSender
        ? {
            [params.senderId]: {
              id: params.senderId,
              displayName: params.senderName,
              role: 'member' as const,
              slot: '1' as const,
              status: 'active' as const,
              joinedEpoch: 1,
              presence: 'offline' as const,
            },
          }
        : {}),
    },
    memberLog: [],
    memberLogHeadHash: GENESIS_MEMBER_LOG_HASH,
    messages: {},
    logs: {},
    localNextSeq: 1,
  };
}

describe('Rust spool recovery edge cases & durability', () => {
  it('reconstructs replyTo, defers missing room/key entries without dropping, isolates corrupt JSON, and expires stale entries', async () => {
    const alice = await generateIdentityKeypair('Alice', '192.168.1.10:41739');
    const now = 1_735_000_010_000;

    const validVerifiedJson = JSON.stringify({
      spoolId: 'sp1',
      messageId: `${alice.authorId}:1`,
      roomId: 'room-ready',
      epoch: 1,
      authorId: alice.authorId,
      authorName: alice.displayName,
      sequence: 1,
      hlc: { physicalMs: now - 500, logical: 0 },
      kindJson: JSON.stringify({ type: 'text' }),
      replyToJson: JSON.stringify({
        messageId: `${alice.authorId}:0`,
        preview: 'Original parent',
        authorName: alice.displayName,
      }),
      plaintextBody: 'Recovered after crash!',
      ciphertextHex: 'aa'.repeat(32),
      signatureHex: 'bb'.repeat(64),
    });

    const missingRoomJson = JSON.stringify({
      spoolId: 'sp-missing-room',
      messageId: `${alice.authorId}:1`,
      roomId: 'room-not-loaded-yet',
      epoch: 1,
      authorId: alice.authorId,
      authorName: alice.displayName,
      sequence: 1,
      hlc: { physicalMs: now - 400, logical: 0 },
      kindJson: JSON.stringify({ type: 'text' }),
      plaintextBody: 'Waiting on room',
      ciphertextHex: 'aa'.repeat(32),
      signatureHex: 'bb'.repeat(64),
    });

    const missingKeyRoomJson = JSON.stringify({
      spoolId: 'sp-missing-key',
      messageId: `${alice.authorId}:2`,
      roomId: 'room-no-key',
      epoch: 1,
      authorId: alice.authorId,
      authorName: alice.displayName,
      sequence: 2,
      hlc: { physicalMs: now - 300, logical: 0 },
      kindJson: JSON.stringify({ type: 'text' }),
      plaintextBody: 'Waiting on epoch key',
      ciphertextHex: 'aa'.repeat(32),
      signatureHex: 'bb'.repeat(64),
    });

    const staleExpiredMissingRoomJson = JSON.stringify({
      spoolId: 'sp-stale',
      messageId: `${alice.authorId}:3`,
      roomId: 'room-never-joined',
      epoch: 1,
      authorId: alice.authorId,
      authorName: alice.displayName,
      sequence: 3,
      hlc: { physicalMs: now - SPOOL_DEFER_MAX_AGE_MS - 10_000, logical: 0 },
      kindJson: JSON.stringify({ type: 'text' }),
      plaintextBody: 'Expired orphan',
      ciphertextHex: 'aa'.repeat(32),
      signatureHex: 'bb'.repeat(64),
    });

    const rooms = {
      'room-ready': makeTestRoom({
        roomId: 'room-ready',
        ownerId: alice.authorId,
        senderId: alice.authorId,
        senderName: alice.displayName,
        includeEpoch1Key: true,
        includeSender: true,
      }),
      'room-no-key': makeTestRoom({
        roomId: 'room-no-key',
        ownerId: alice.authorId,
        senderId: alice.authorId,
        senderName: alice.displayName,
        includeEpoch1Key: false,
        includeSender: true,
      }),
    };

    const firstPass = recoverSpooledVerifiedRecords({
      records: [
        {
          spoolId: 'sp-corrupt',
          roomId: 'room-ready',
          messageId: 'bad',
          authorId: alice.authorId,
          verifiedJson: '{corrupted-json',
          receivedAtMs: now - 1000,
        },
        {
          spoolId: 'sp1',
          roomId: 'room-ready',
          messageId: `${alice.authorId}:1`,
          authorId: alice.authorId,
          verifiedJson: validVerifiedJson,
          receivedAtMs: now - 500,
        },
        {
          spoolId: 'sp-missing-room',
          roomId: 'room-not-loaded-yet',
          messageId: `${alice.authorId}:1`,
          authorId: alice.authorId,
          verifiedJson: missingRoomJson,
          receivedAtMs: now - 400,
        },
        {
          spoolId: 'sp-missing-key',
          roomId: 'room-no-key',
          messageId: `${alice.authorId}:2`,
          authorId: alice.authorId,
          verifiedJson: missingKeyRoomJson,
          receivedAtMs: now - 300,
        },
        {
          spoolId: 'sp-stale',
          roomId: 'room-never-joined',
          messageId: `${alice.authorId}:3`,
          authorId: alice.authorId,
          verifiedJson: staleExpiredMissingRoomJson,
          receivedAtMs: now - SPOOL_DEFER_MAX_AGE_MS - 10_000,
        },
      ],
      rooms,
      diagnostics: INITIAL_DIAGNOSTICS,
      nowMs: now,
    });

    expect(firstPass.corruptSpoolIds).toEqual(['sp-corrupt']);
    expect(firstPass.expiredSpoolIds).toEqual(['sp-stale']);
    expect(firstPass.recoveredCount).toBe(1);
    expect(firstPass.ackableItems.map((i) => i.spoolId)).toEqual(['sp1']);
    expect(firstPass.rooms['room-ready'].messages[`${alice.authorId}:1`]?.replyTo?.preview).toBe(
      'Original parent',
    );
    // Missing-room & missing-key entries MUST stay deferred (never ACKed before save/recovery!)
    expect(firstPass.deferredRecords.map((r) => r.spoolId)).toEqual([
      'sp-missing-room',
      'sp-missing-key',
    ]);

    // Second pass after duplicate ingestion marks already-persisted entry ackable
    const dupPass = recoverSpooledVerifiedRecords({
      records: [
        {
          spoolId: 'sp1',
          roomId: 'room-ready',
          messageId: `${alice.authorId}:1`,
          authorId: alice.authorId,
          verifiedJson: validVerifiedJson,
          receivedAtMs: now - 500,
        },
      ],
      rooms: firstPass.rooms,
      diagnostics: firstPass.diagnostics,
      nowMs: now,
    });
    expect(dupPass.recoveredCount).toBe(0);
    expect(dupPass.ackableItems.map((i) => i.spoolId)).toEqual(['sp1']);
  });

  it('prevents one missing room from starving deferred entries for other rooms', async () => {
    const alice = await generateIdentityKeypair('Alice', '192.168.1.10:41739');
    const now = 1_735_000_010_000;
    const records = [];
    for (let i = 1; i <= 50; i++) {
      records.push({
        spoolId: `sp-flood-${i}`,
        roomId: 'room-flood',
        messageId: `${alice.authorId}:${i}`,
        authorId: alice.authorId,
        verifiedJson: JSON.stringify({
          spoolId: `sp-flood-${i}`,
          messageId: `${alice.authorId}:${i}`,
          roomId: 'room-flood',
          epoch: 1,
          authorId: alice.authorId,
          authorName: alice.displayName,
          sequence: i,
          hlc: { physicalMs: now - 1000 + i, logical: 0 },
          kindJson: JSON.stringify({ type: 'text' }),
          plaintextBody: `flood-${i}`,
          ciphertextHex: 'aa'.repeat(32),
          signatureHex: 'bb'.repeat(64),
        }),
        receivedAtMs: now - 1000 + i,
      });
    }
    records.push({
      spoolId: 'sp-other-room',
      roomId: 'room-other',
      messageId: `${alice.authorId}:1`,
      authorId: alice.authorId,
      verifiedJson: JSON.stringify({
        spoolId: 'sp-other-room',
        messageId: `${alice.authorId}:1`,
        roomId: 'room-other',
        epoch: 1,
        authorId: alice.authorId,
        authorName: alice.displayName,
        sequence: 1,
        hlc: { physicalMs: now - 10, logical: 0 },
        kindJson: JSON.stringify({ type: 'text' }),
        plaintextBody: 'other room waiting on key',
        ciphertextHex: 'aa'.repeat(32),
        signatureHex: 'bb'.repeat(64),
      }),
      receivedAtMs: now - 10,
    });

    const outcome = recoverSpooledVerifiedRecords({
      records,
      rooms: {},
      diagnostics: INITIAL_DIAGNOSTICS,
      nowMs: now,
    });

    expect(outcome.deferredRecords.some((r) => r.spoolId === 'sp-other-room')).toBe(true);
  });
});
