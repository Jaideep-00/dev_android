import { ingestMessage, recordDrop } from './sync';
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
}

export const SPOOL_DEFER_MAX_AGE_MS = 72 * 60 * 60 * 1000;
export const MAX_DEFERRED_SPOOL_ITEMS = 128;
export const MAX_DEFERRED_PER_ROOM = 32;

export interface SpoolRecoveryBatchResult {
  rooms: Record<RoomId, RoomData>;
  diagnostics: DiagnosticsCounters;
  ackableItems: PendingPersistAckItem[];
  deferredRecords: SpooledRecordInput[];
  corruptSpoolIds: string[];
  expiredSpoolIds: string[];
  recoveredCount: number;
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
      });
    }
  }

  return {
    rooms: nextRooms,
    diagnostics: nextDiag,
    ackableItems,
    deferredRecords,
    corruptSpoolIds,
    expiredSpoolIds,
    recoveredCount,
  };
}
