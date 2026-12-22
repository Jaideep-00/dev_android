import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex } from './crypto';
import { ingestMessage, recordDrop } from './sync';
import type { CommitMessageCandidate } from './tauriBridge';
import type {
  AuthorId,
  DiagnosticsCounters,
  Epoch,
  Message,
  ReplyReference,
  RoomData,
  RoomId,
  Sequence,
} from './types';

const encoder = new TextEncoder();

export function computeMessageCommitmentHex(params: {
  roomId: RoomId;
  messageId: string;
  epoch: Epoch;
  sequence: Sequence;
  ciphertextHex: string;
  signatureHex: string;
}): string {
  const canonical = `devchat:msg-commit:v1:${params.roomId}:${params.messageId}:${params.epoch}:${params.sequence}:${params.ciphertextHex}:${params.signatureHex}`;
  return bytesToHex(sha256(encoder.encode(canonical)));
}

export interface SpooledRecordInput {
  spoolId: string;
  roomId: RoomId;
  messageId: string;
  authorId: AuthorId;
  verifiedJson: string;
  receivedAtMs: number;
}

export interface PendingPersistAckItem {
  spoolId?: string;
  roomId: RoomId;
  targetId: AuthorId;
  messageId: string;
  epoch: Epoch;
  sequence: Sequence;
  commitmentHex?: string;
}

export function selectEligibleCommitCandidates(
  queued: CommitMessageCandidate[],
  snapshotRooms: Record<RoomId, RoomData>,
): CommitMessageCandidate[] {
  const out: CommitMessageCandidate[] = [];
  const seenKeys = new Set<string>();
  const seenMessageKeys = new Set<string>();
  for (const cand of queued) {
    if (!cand.spoolId || !cand.commitmentHex || seenKeys.has(cand.spoolId)) continue;
    const msgKey = `${cand.roomId}:${cand.authorId}:${cand.messageId}`;
    if (seenMessageKeys.has(msgKey)) continue;
    if (!Number.isSafeInteger(cand.epoch) || cand.epoch <= 0) continue;
    if (!Number.isSafeInteger(cand.sequence) || cand.sequence <= 0) continue;
    const room = snapshotRooms[cand.roomId];
    const msg = room?.messages?.[cand.messageId];
    if (!msg) continue;
    if (
      msg.authorId !== cand.authorId ||
      msg.sequence !== cand.sequence ||
      msg.epoch !== cand.epoch
    ) {
      continue;
    }
    const msgCommit = computeMessageCommitmentHex({
      roomId: cand.roomId,
      messageId: msg.id,
      epoch: msg.epoch,
      sequence: msg.sequence,
      ciphertextHex: msg.ciphertextHex,
      signatureHex: msg.signatureHex,
    });
    if (msgCommit !== cand.commitmentHex) continue;
    seenKeys.add(cand.spoolId);
    seenMessageKeys.add(msgKey);
    out.push({
      spoolId: cand.spoolId,
      roomId: cand.roomId,
      messageId: cand.messageId,
      authorId: cand.authorId,
      epoch: cand.epoch,
      sequence: cand.sequence,
      commitmentHex: cand.commitmentHex,
    });
  }
  return out;
}

export const SPOOL_DEFER_MAX_AGE_MS = 72 * 60 * 60 * 1000;
export const MAX_DEFERRED_SPOOL_ITEMS = 128;
export const MAX_DEFERRED_PER_ROOM = 32;

export interface SpoolRecoveryBatchResult {
  rooms: Record<RoomId, RoomData>;
  diagnostics: DiagnosticsCounters;
  ackableItems: PendingPersistAckItem[];
  deferredRecords: SpooledRecordInput[];
  deferredOverflow: boolean;
  corruptSpoolIds: string[];
  expiredSpoolIds: string[];
  recoveredCount: number;
}

export interface SpoolLoadPageShape {
  records: SpooledRecordInput[];
  unreadableSpoolIds: string[];
  hasMore: boolean;
  nextCursorMs?: number | null;
  nextCursorId?: string | null;
}

export interface SpoolSweepCursor {
  afterMs: number | null;
  afterSpoolId: string | null;
}

export interface SpoolSweepResult {
  completed: boolean;
  pagesProcessed: number;
  recordsProcessed: number;
  nextCursor: SpoolSweepCursor;
  error?: string;
}

/**
 * Merges and deduplicates deferred spooled entries across recovery passes without
 * overwriting earlier pages, enforcing per-room fairness via round-robin selection
 * and signalling `overflowed` whenever SQLite still holds uncached deferred rows.
 */
export function mergeAndDeduplicateDeferredSpool(params: {
  existing: SpooledRecordInput[];
  incoming: SpooledRecordInput[];
  excludeSpoolIds?: ReadonlySet<string>;
  nowMs?: number;
}): {
  records: SpooledRecordInput[];
  expiredSpoolIds: string[];
  overflowed: boolean;
} {
  const nowMs = params.nowMs ?? Date.now();
  const seenSpoolIds = new Set<string>();
  const seenMessageKeys = new Set<string>();
  const perRoom = new Map<RoomId, SpooledRecordInput[]>();
  const expiredSpoolIds: string[] = [];
  let overflowed = false;

  const enqueue = (rec: SpooledRecordInput) => {
    if (params.excludeSpoolIds?.has(rec.spoolId)) {
      return;
    }
    if (seenSpoolIds.has(rec.spoolId)) {
      return;
    }
    const msgKey = `${rec.roomId}:${rec.messageId}`;
    if (rec.messageId && seenMessageKeys.has(msgKey)) {
      return;
    }
    seenSpoolIds.add(rec.spoolId);
    if (rec.messageId) {
      seenMessageKeys.add(msgKey);
    }
    if (nowMs - rec.receivedAtMs > SPOOL_DEFER_MAX_AGE_MS) {
      expiredSpoolIds.push(rec.spoolId);
      return;
    }
    const bucket = perRoom.get(rec.roomId) ?? [];
    if (bucket.length >= MAX_DEFERRED_PER_ROOM) {
      overflowed = true;
      return;
    }
    bucket.push(rec);
    perRoom.set(rec.roomId, bucket);
  };

  for (const rec of params.existing) {
    enqueue(rec);
  }
  for (const rec of params.incoming) {
    enqueue(rec);
  }

  // Round-robin across rooms so one room's backlog cannot starve sibling rooms.
  const selected: SpooledRecordInput[] = [];
  const cursors = new Map<RoomId, number>();
  const roomIds = Array.from(perRoom.keys());
  let madeProgress = true;
  while (madeProgress) {
    madeProgress = false;
    for (const rid of roomIds) {
      const bucket = perRoom.get(rid)!;
      const idx = cursors.get(rid) ?? 0;
      if (idx < bucket.length) {
        if (selected.length < MAX_DEFERRED_SPOOL_ITEMS) {
          selected.push(bucket[idx]);
          cursors.set(rid, idx + 1);
          madeProgress = true;
        } else {
          overflowed = true;
          return { records: selected, expiredSpoolIds, overflowed };
        }
      }
    }
  }

  return { records: selected, expiredSpoolIds, overflowed };
}

/**
 * Walks SQLite spooled messages using stable keyset cursor pagination without any
 * fixed record ceiling, yielding between slices and propagating read errors cleanly
 * without advancing the cursor.
 */
export async function sweepNativeSpoolPages(params: {
  loadPage: (args: {
    afterMs?: number | null;
    afterSpoolId?: string | null;
    limit?: number;
  }) => Promise<{ ok: true; page: SpoolLoadPageShape } | { ok: false; error: string }>;
  onPage: (page: SpoolLoadPageShape) => void | Promise<void>;
  initialCursor?: SpoolSweepCursor;
  pageLimit?: number;
  maxPagesPerSlice?: number;
  isCancelled?: () => boolean;
}): Promise<SpoolSweepResult> {
  let cursorMs: number | null = params.initialCursor?.afterMs ?? null;
  let cursorId: string | null = params.initialCursor?.afterSpoolId ?? null;
  const pageLimit = params.pageLimit ?? 128;
  const maxPages = params.maxPagesPerSlice ?? Number.POSITIVE_INFINITY;
  let pagesProcessed = 0;
  let recordsProcessed = 0;

  while (pagesProcessed < maxPages) {
    if (params.isCancelled?.()) {
      return {
        completed: false,
        pagesProcessed,
        recordsProcessed,
        nextCursor: { afterMs: cursorMs, afterSpoolId: cursorId },
      };
    }

    const res = await params.loadPage({
      afterMs: cursorMs,
      afterSpoolId: cursorId,
      limit: pageLimit,
    });
    if (!res.ok) {
      return {
        completed: false,
        pagesProcessed,
        recordsProcessed,
        nextCursor: { afterMs: cursorMs, afterSpoolId: cursorId },
        error: res.error,
      };
    }

    const page = res.page;
    await params.onPage(page);
    pagesProcessed += 1;
    recordsProcessed += page.records.length;

    if (!page.hasMore || page.nextCursorMs == null || !page.nextCursorId) {
      return {
        completed: true,
        pagesProcessed,
        recordsProcessed,
        nextCursor: { afterMs: null, afterSpoolId: null },
      };
    }

    cursorMs = page.nextCursorMs;
    cursorId = page.nextCursorId;
  }

  return {
    completed: false,
    pagesProcessed,
    recordsProcessed,
    nextCursor: { afterMs: cursorMs, afterSpoolId: cursorId },
  };
}

interface ParsedSpooledMessageShape {
  messageId: string;
  roomId: RoomId;
  epoch: Epoch;
  authorId: AuthorId;
  authorName: string;
  sequence: Sequence;
  hlc: { physicalMs: number; logical: number };
  kindJson: string;
  replyToJson?: string | null;
  plaintextBody: string;
  ciphertextHex: string;
  signatureHex: string;
  commitmentHex?: string;
}

function parseReplyRef(rawJson: string | null | undefined): ReplyReference | undefined {
  if (!rawJson) return undefined;
  try {
    const parsed = JSON.parse(rawJson) as ReplyReference;
    if (
      parsed &&
      typeof parsed.messageId === 'string' &&
      parsed.messageId.trim().length > 0 &&
      typeof parsed.preview === 'string'
    ) {
      return parsed;
    }
  } catch {
    // Ignore malformed optional quote hint
  }
  return undefined;
}

/**
 * Recovers Rust-verified spooled records into rooms without losing valid entries
 * when a room/key is temporarily unavailable, and without losing valid sibling rows
 * when an individual spool record is corrupted.
 */
export function recoverSpooledVerifiedRecords(params: {
  records: SpooledRecordInput[];
  rooms: Record<RoomId, RoomData>;
  diagnostics: DiagnosticsCounters;
  nowMs?: number;
}): SpoolRecoveryBatchResult {
  const nowMs = params.nowMs ?? Date.now();
  let nextRooms = params.rooms;
  let nextDiag = params.diagnostics;
  const ackableItems: PendingPersistAckItem[] = [];
  const deferredRecords: SpooledRecordInput[] = [];
  const deferredByRoom = new Map<RoomId, number>();
  const corruptSpoolIds: string[] = [];
  const expiredSpoolIds: string[] = [];
  let deferredOverflow = false;
  let recoveredCount = 0;

  const tryDefer = (rec: SpooledRecordInput, roomId: RoomId) => {
    if (nowMs - rec.receivedAtMs > SPOOL_DEFER_MAX_AGE_MS) {
      expiredSpoolIds.push(rec.spoolId);
      return;
    }
    const perRoomCount = deferredByRoom.get(roomId) ?? 0;
    if (
      perRoomCount < MAX_DEFERRED_PER_ROOM &&
      deferredRecords.length < MAX_DEFERRED_SPOOL_ITEMS
    ) {
      deferredRecords.push(rec);
      deferredByRoom.set(roomId, perRoomCount + 1);
    } else {
      deferredOverflow = true;
    }
  };

  for (const rec of params.records) {
    let vm: ParsedSpooledMessageShape;
    let parsedKind: Message['kind'];
    try {
      vm = JSON.parse(rec.verifiedJson) as ParsedSpooledMessageShape;
      if (
        !vm ||
        typeof vm.messageId !== 'string' ||
        typeof vm.roomId !== 'string' ||
        typeof vm.authorId !== 'string' ||
        typeof vm.authorName !== 'string' ||
        typeof vm.plaintextBody !== 'string' ||
        typeof vm.ciphertextHex !== 'string' ||
        typeof vm.signatureHex !== 'string' ||
        !vm.hlc ||
        typeof vm.kindJson !== 'string'
      ) {
        throw new Error('Malformed verified spool schema');
      }
      parsedKind = JSON.parse(vm.kindJson) as Message['kind'];
    } catch {
      corruptSpoolIds.push(rec.spoolId);
      nextDiag = recordDrop(nextDiag, 'invalid_signature');
      continue;
    }

    const room = nextRooms[vm.roomId];
    if (!room) {
      // Room does not exist locally yet (or join still completing): defer within TTL & per-room cap.
      tryDefer(rec, vm.roomId);
      continue;
    }
    if (!room.keys[vm.epoch]) {
      // Room exists locally but missing key for this epoch yet: preserve spool entry until key_rotate/catchup arrives.
      tryDefer(rec, vm.roomId);
      continue;
    }

    const replyTo = parseReplyRef(vm.replyToJson);
    const msg: Message = {
      id: vm.messageId,
      roomId: vm.roomId,
      epoch: vm.epoch,
      authorId: vm.authorId,
      authorName: vm.authorName,
      sequence: vm.sequence,
      hlc: vm.hlc,
      kind: parsedKind,
      body: vm.plaintextBody,
      ...(replyTo ? { replyTo } : {}),
      ciphertextHex: vm.ciphertextHex,
      signatureHex: vm.signatureHex,
      verified: true,
      deliveredTo: 1,
    };

    const res = ingestMessage(room, nextDiag, msg, true, false);
    nextDiag = res.diagnostics;

    const commitmentHex =
      typeof vm.commitmentHex === 'string' && vm.commitmentHex.length === 64
        ? vm.commitmentHex
        : computeMessageCommitmentHex({
            roomId: vm.roomId,
            messageId: vm.messageId,
            epoch: vm.epoch,
            sequence: vm.sequence,
            ciphertextHex: vm.ciphertextHex,
            signatureHex: vm.signatureHex,
          });

    if (res.accepted) {
      nextRooms = { ...nextRooms, [vm.roomId]: res.room };
      recoveredCount += 1;
      ackableItems.push({
        spoolId: rec.spoolId,
        roomId: vm.roomId,
        targetId: vm.authorId,
        messageId: vm.messageId,
        epoch: vm.epoch,
        sequence: vm.sequence,
        commitmentHex,
      });
      continue;
    }

    if (res.dropReason === 'stale_epoch' || res.dropReason === 'unknown_author') {
      // Preserve spooled message on disk until missing room key / member log arrives.
      tryDefer(rec, vm.roomId);
      continue;
    }

    if (res.dropReason === 'duplicate') {
      ackableItems.push({
        spoolId: rec.spoolId,
        roomId: vm.roomId,
        targetId: vm.authorId,
        messageId: vm.messageId,
        epoch: vm.epoch,
        sequence: vm.sequence,
        commitmentHex,
      });
    }
  }

  return {
    rooms: nextRooms,
    diagnostics: nextDiag,
    ackableItems,
    deferredRecords,
    deferredOverflow,
    corruptSpoolIds,
    expiredSpoolIds,
    recoveredCount,
  };
}
