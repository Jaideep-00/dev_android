import { describe, expect, it } from 'vitest';
import { generateIdentityKeypair } from './crypto';
import { GENESIS_MEMBER_LOG_HASH } from './memberLog';
import { INITIAL_DIAGNOSTICS } from './seed';
import {
  MAX_DEFERRED_PER_ROOM,
  MAX_DEFERRED_SPOOL_ITEMS,
  SPOOL_DEFER_MAX_AGE_MS,
  mergeAndDeduplicateDeferredSpool,
  recoverSpooledVerifiedRecords,
  sweepNativeSpoolPages,
  type SpooledRecordInput,
} from './spoolRecovery';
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
    expect(outcome.deferredOverflow).toBe(true);
  });

  it('accumulates and deduplicates deferred records across pages without starving sibling rooms', async () => {
    const alice = await generateIdentityKeypair('Alice', '192.168.1.10:41739');
    const now = 1_735_000_020_000;
    const makeRec = (spoolId: string, roomId: string, seq: number): SpooledRecordInput => ({
      spoolId,
      roomId,
      messageId: `${alice.authorId}:${seq}`,
      authorId: alice.authorId,
      verifiedJson: JSON.stringify({
        spoolId,
        messageId: `${alice.authorId}:${seq}`,
        roomId,
        epoch: 1,
        authorId: alice.authorId,
        authorName: alice.displayName,
        sequence: seq,
        hlc: { physicalMs: now - 100 + seq, logical: 0 },
        kindJson: JSON.stringify({ type: 'text' }),
        plaintextBody: `msg-${seq}`,
        ciphertextHex: 'aa'.repeat(32),
        signatureHex: 'bb'.repeat(64),
      }),
      receivedAtMs: now - 100 + seq,
    });

    // Page 1 defers r1:1, Page 2 defers r2:1 and duplicate r1:1 (same spoolId AND another duplicate messageId)
    const p1 = recoverSpooledVerifiedRecords({
      records: [makeRec('sp-r1-1', 'room-1', 1)],
      rooms: {},
      diagnostics: INITIAL_DIAGNOSTICS,
      nowMs: now,
    });
    const p2 = recoverSpooledVerifiedRecords({
      records: [makeRec('sp-r1-1', 'room-1', 1), makeRec('sp-r1-1-dup-spool', 'room-1', 1), makeRec('sp-r2-1', 'room-2', 1)],
      rooms: p1.rooms,
      diagnostics: p1.diagnostics,
      nowMs: now,
    });
    const merged = mergeAndDeduplicateDeferredSpool({
      existing: p1.deferredRecords,
      incoming: p2.deferredRecords,
      nowMs: now,
    });
    expect(merged.records.map((r) => r.spoolId)).toEqual(['sp-r1-1', 'sp-r2-1']);
    expect(merged.overflowed).toBe(false);

    // Overflow beyond MAX_DEFERRED_PER_ROOM sets overflowed=true while keeping room-2 fair
    const floodIncoming: SpooledRecordInput[] = [];
    for (let i = 1; i <= MAX_DEFERRED_PER_ROOM + 10; i++) {
      floodIncoming.push(makeRec(`sp-flood-${i}`, 'room-flood', i));
    }
    floodIncoming.push(makeRec('sp-fair-b', 'room-b', 1));
    const mergedOverflow = mergeAndDeduplicateDeferredSpool({
      existing: [],
      incoming: floodIncoming,
      nowMs: now,
    });
    expect(mergedOverflow.overflowed).toBe(true);
    expect(mergedOverflow.records.some((r) => r.spoolId === 'sp-fair-b')).toBe(true);
    expect(mergedOverflow.records.length).toBeLessThanOrEqual(MAX_DEFERRED_SPOOL_ITEMS);

    // When room-1 becomes available, retrying accumulated deferred records recovers room-1 and leaves room-2 deferred
    const readyRooms = {
      'room-1': makeTestRoom({
        roomId: 'room-1',
        ownerId: alice.authorId,
        senderId: alice.authorId,
        senderName: alice.displayName,
        includeEpoch1Key: true,
        includeSender: true,
      }),
    };
    const retryAfterRoomJoin = recoverSpooledVerifiedRecords({
      records: merged.records,
      rooms: readyRooms,
      diagnostics: INITIAL_DIAGNOSTICS,
      nowMs: now,
    });
    expect(retryAfterRoomJoin.recoveredCount).toBe(1);
    expect(retryAfterRoomJoin.ackableItems.map((i) => i.spoolId)).toEqual(['sp-r1-1']);
    expect(retryAfterRoomJoin.deferredRecords.map((r) => r.spoolId)).toEqual(['sp-r2-1']);
  });

  it('recovers 5,000+ spooled records beyond old 4,096 ceiling using cursor slices without cursor corruption', async () => {
    const alice = await generateIdentityKeypair('Alice', '192.168.1.10:41739');
    const now = 1_735_000_030_000;
    const totalRecords = 5_000;
    const allRecords: SpooledRecordInput[] = [];
    for (let i = 1; i <= totalRecords; i++) {
      allRecords.push({
        spoolId: `sp-${String(i).padStart(5, '0')}`,
        roomId: 'room-big',
        messageId: `${alice.authorId}:${i}`,
        authorId: alice.authorId,
        verifiedJson: JSON.stringify({
          spoolId: `sp-${String(i).padStart(5, '0')}`,
          messageId: `${alice.authorId}:${i}`,
          roomId: 'room-big',
          epoch: 1,
          authorId: alice.authorId,
          authorName: alice.displayName,
          sequence: i,
          hlc: { physicalMs: now - 10_000 + i, logical: 0 },
          kindJson: JSON.stringify({ type: 'text' }),
          plaintextBody: `msg-${i}`,
          ciphertextHex: 'aa'.repeat(32),
          signatureHex: 'bb'.repeat(64),
        }),
        receivedAtMs: now - 10_000 + i,
      });
    }

    let recoveredTotal = 0;
    let cursor = { afterMs: null as number | null, afterSpoolId: null as string | null };
    let completed = false;
    let slices = 0;
    while (!completed) {
      slices += 1;
      const slice = await sweepNativeSpoolPages({
        initialCursor: cursor,
        pageLimit: 128,
        maxPagesPerSlice: 8,
        loadPage: async ({ afterSpoolId, limit = 128 }) => {
          const startIdx = afterSpoolId
            ? allRecords.findIndex((r) => r.spoolId === afterSpoolId) + 1
            : 0;
          const batch = allRecords.slice(startIdx, startIdx + limit);
          const hasMore = startIdx + limit < allRecords.length;
          const last = batch[batch.length - 1];
          return {
            ok: true as const,
            page: {
              records: batch,
              unreadableSpoolIds: [],
              hasMore,
              nextCursorMs: last ? last.receivedAtMs : null,
              nextCursorId: last ? last.spoolId : null,
            },
          };
        },
        onPage: (page) => {
          recoveredTotal += page.records.length;
        },
      });
      expect(slice.error).toBeUndefined();
      cursor = slice.nextCursor;
      completed = slice.completed;
    }

    expect(completed).toBe(true);
    expect(slices).toBeGreaterThan(4); // 40 pages / 8 pages per slice = 5 slices (> 32 pages ceiling)
    expect(recoveredTotal).toBe(totalRecords);
  });

  it('propagates native SQLite read failure without advancing cursor or falsely marking recovery complete', async () => {
    const alice = await generateIdentityKeypair('Alice', '192.168.1.10:41739');
    const now = 1_735_000_040_000;
    const pages: SpooledRecordInput[][] = [
      [
        {
          spoolId: 'sp-1',
          roomId: 'r1',
          messageId: `${alice.authorId}:1`,
          authorId: alice.authorId,
          verifiedJson: '{}',
          receivedAtMs: now - 20,
        },
      ],
      [
        {
          spoolId: 'sp-2',
          roomId: 'r1',
          messageId: `${alice.authorId}:2`,
          authorId: alice.authorId,
          verifiedJson: '{}',
          receivedAtMs: now - 10,
        },
      ],
    ];

    let attempt = 0;
    const delivered: string[] = [];
    const failedPass = await sweepNativeSpoolPages({
      loadPage: async ({ afterSpoolId }) => {
        attempt += 1;
        if (!afterSpoolId) {
          return {
            ok: true as const,
            page: {
              records: pages[0],
              unreadableSpoolIds: [],
              hasMore: true,
              nextCursorMs: now - 20,
              nextCursorId: 'sp-1',
            },
          };
        }
        if (attempt === 2) {
          return { ok: false as const, error: 'sqlite I/O failure on page 2' };
        }
        return {
          ok: true as const,
          page: {
            records: pages[1],
            unreadableSpoolIds: [],
            hasMore: false,
            nextCursorMs: now - 10,
            nextCursorId: 'sp-2',
          },
        };
      },
      onPage: (page) => {
        for (const r of page.records) delivered.push(r.spoolId);
      },
    });

    expect(failedPass.completed).toBe(false);
    expect(failedPass.error).toContain('sqlite I/O failure');
    expect(failedPass.nextCursor).toEqual({ afterMs: now - 20, afterSpoolId: 'sp-1' });
    expect(delivered).toEqual(['sp-1']);

    // Retry from preserved cursor succeeds and finishes recovery cleanly.
    const retryPass = await sweepNativeSpoolPages({
      initialCursor: failedPass.nextCursor,
      loadPage: async () => ({
        ok: true as const,
        page: {
          records: pages[1],
          unreadableSpoolIds: [],
          hasMore: false,
          nextCursorMs: now - 10,
          nextCursorId: 'sp-2',
        },
      }),
      onPage: (page) => {
        for (const r of page.records) delivered.push(r.spoolId);
      },
    });
    expect(retryPass.completed).toBe(true);
    expect(retryPass.error).toBeUndefined();
    expect(delivered).toEqual(['sp-1', 'sp-2']);

    // Empty spool still marks completed=true cleanly.
    const emptyPass = await sweepNativeSpoolPages({
      loadPage: async () => ({
        ok: true as const,
        page: { records: [], unreadableSpoolIds: [], hasMore: false },
      }),
      onPage: () => {},
    });
    expect(emptyPass.completed).toBe(true);
  });
});
