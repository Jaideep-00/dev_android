import { compareMessages, tickLocal, tickReceive } from './clock';
import {
  decryptRoomPayload,
  deriveAuthorId,
  encryptRoomPayload,
  signPayload,
  verifyPayload,
} from './crypto';
import { isValidEcP256PublicJwk } from './keyExchange';
import {
  buildCollabEventPacket,
  MAX_ID_LENGTH,
  validateLanWirePacket,
  type LanWireCollabEvent,
  type LanWirePacket,
} from './lanChannel';
import { stableStringify } from './messageAuth';
import {
  computeWants,
  createEmptyLogState,
  highestSeen,
  logContains,
  MAX_OUT_OF_ORDER_PER_AUTHOR,
  MAX_SEQUENCE_GAP,
  MAX_SYNC_BATCH,
  MAX_SYNC_WANT_RANGES,
  recordDrop,
  recordSequence,
} from './sync';
import type {
  AuthorId,
  AuthorLogStateData,
  CollabEventStamp,
  CollaborationSyncEvent,
  DiagnosticsCounters,
  DropReason,
  Epoch,
  HaveSummary,
  LocalIdentity,
  PinnedTaskStatus,
  RoomData,
  RoomId,
  Sequence,
  SharedCollaborationOp,
  SharedPinnedMessageEntry,
  SharedTaskEntry,
  WantRange,
} from './types';

export const COLLAB_EVENT_SIGNATURE_DOMAIN = 'devchat:collab:v1:';
export const COLLAB_AAD_PREFIX = 'devchat:collab-aad:v1:';
export const MAX_COLLAB_OP_BYTES = 2048;

const TEXT_ENCODER = new TextEncoder();
const VALID_TASK_STATUSES = new Set<PinnedTaskStatus>(['To do', 'In progress', 'Done']);

export interface PinnedTaskView {
  roomId: RoomId;
  messageId: string;
  assignedTo: AuthorId;
  status: PinnedTaskStatus;
}

export interface CollabApplyResult {
  accepted: boolean;
  dropReason?: DropReason;
  room: RoomData;
  diagnostics: DiagnosticsCounters;
}

export function collabEventAad(
  roomId: RoomId,
  epoch: Epoch,
  actorId: AuthorId,
  sequence: Sequence,
): string {
  return `${COLLAB_AAD_PREFIX}${roomId}:${epoch}:${actorId}:${sequence}`;
}

export function canonicalCollabEventPayload(fields: {
  id: string;
  roomId: RoomId;
  epoch: Epoch;
  actorId: AuthorId;
  sequence: Sequence;
  hlc: { physicalMs: number; logical: number };
  ciphertextHex: string;
}): string {
  return (
    COLLAB_EVENT_SIGNATURE_DOMAIN +
    stableStringify({
      id: fields.id,
      roomId: fields.roomId,
      epoch: fields.epoch,
      actorId: fields.actorId,
      sequence: fields.sequence,
      hlc: {
        physicalMs: fields.hlc.physicalMs,
        logical: fields.hlc.logical,
      },
      ciphertextHex: fields.ciphertextHex,
    })
  );
}

/** Deterministic strict total order across all peers: (HLC, actorId, sequence). */
export function compareCollabStamps(a: CollabEventStamp, b: CollabEventStamp): number {
  if (a.hlc.physicalMs !== b.hlc.physicalMs) {
    return a.hlc.physicalMs - b.hlc.physicalMs;
  }
  if (a.hlc.logical !== b.hlc.logical) {
    return a.hlc.logical - b.hlc.logical;
  }
  if (a.actorId !== b.actorId) {
    return a.actorId < b.actorId ? -1 : 1;
  }
  return a.sequence - b.sequence;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function isBoundedNonEmptyString(value: unknown, maxLen: number): value is string {
  return typeof value === 'string' && value.length > 0 && value.length <= maxLen;
}

export function isValidCollabOpShape(value: unknown): value is SharedCollaborationOp {
  if (!isPlainObject(value) || typeof value.kind !== 'string') return false;
  if (!isBoundedNonEmptyString(value.messageId, MAX_ID_LENGTH)) return false;

  if (value.kind === 'pin') {
    const keys = Object.keys(value);
    if (keys.some((k) => k !== 'kind' && k !== 'messageId' && k !== 'pinned')) {
      return false;
    }
    return typeof value.pinned === 'boolean';
  }

  if (value.kind === 'task') {
    const keys = Object.keys(value);
    if (
      keys.some(
        (k) =>
          k !== 'kind' &&
          k !== 'messageId' &&
          k !== 'action' &&
          k !== 'assignedTo' &&
          k !== 'status',
      )
    ) {
      return false;
    }
    if (value.action === 'create') {
      return (
        isBoundedNonEmptyString(value.assignedTo, MAX_ID_LENGTH) &&
        typeof value.status === 'string' &&
        VALID_TASK_STATUSES.has(value.status as PinnedTaskStatus)
      );
    }
    if (value.action === 'update') {
      const hasAssignee = value.assignedTo !== undefined;
      const hasStatus = value.status !== undefined;
      if (!hasAssignee && !hasStatus) return false;
      if (hasAssignee && !isBoundedNonEmptyString(value.assignedTo, MAX_ID_LENGTH)) {
        return false;
      }
      if (
        hasStatus &&
        (typeof value.status !== 'string' ||
          !VALID_TASK_STATUSES.has(value.status as PinnedTaskStatus))
      ) {
        return false;
      }
      return true;
    }
    if (value.action === 'remove') {
      return value.assignedTo === undefined && value.status === undefined;
    }
    return false;
  }

  return false;
}

function validateOpMembershipTarget(room: RoomData, op: SharedCollaborationOp): DropReason | null {
  const targetMsg = room.messages[op.messageId];
  if (!targetMsg || targetMsg.roomId !== room.roomId) {
    return 'unknown_message';
  }
  if (op.kind === 'task' && (op.action === 'create' || op.action === 'update')) {
    if (op.assignedTo !== undefined) {
      const assignee = room.members[op.assignedTo];
      if (!assignee || assignee.status !== 'active') {
        return 'unknown_author';
      }
    }
  }
  return null;
}

function applyOpToMaterializedState(
  room: RoomData,
  event: CollaborationSyncEvent,
): {
  pinnedMessages: Record<string, SharedPinnedMessageEntry>;
  pinnedTasks: Record<string, SharedTaskEntry>;
} {
  const stamp: CollabEventStamp = {
    hlc: event.hlc,
    actorId: event.actorId,
    sequence: event.sequence,
  };
  const nextPins: Record<string, SharedPinnedMessageEntry> = { ...(room.pinnedMessages ?? {}) };
  const nextTasks: Record<string, SharedTaskEntry> = { ...(room.pinnedTasks ?? {}) };

  if (event.op.kind === 'pin') {
    const existing = nextPins[event.op.messageId];
    if (!existing || compareCollabStamps(stamp, existing.stamp) > 0) {
      nextPins[event.op.messageId] = {
        messageId: event.op.messageId,
        pinned: event.op.pinned,
        stamp,
      };
    }
    return { pinnedMessages: nextPins, pinnedTasks: nextTasks };
  }

  const targetMsg = room.messages[event.op.messageId];
  const fallbackAssignee =
    targetMsg && room.members[targetMsg.authorId]?.status === 'active'
      ? targetMsg.authorId
      : event.actorId;
  const existingTask = nextTasks[event.op.messageId];

  if (event.op.action === 'create') {
    const nextTask: SharedTaskEntry = existingTask
      ? { ...existingTask }
      : {
          roomId: room.roomId,
          messageId: event.op.messageId,
          exists: false,
          assignedTo: event.op.assignedTo ?? fallbackAssignee,
          status: event.op.status ?? 'To do',
        };
    if (!nextTask.existsStamp || compareCollabStamps(stamp, nextTask.existsStamp) > 0) {
      nextTask.exists = true;
      nextTask.existsStamp = stamp;
    }
    if (!nextTask.assignedToStamp || compareCollabStamps(stamp, nextTask.assignedToStamp) > 0) {
      nextTask.assignedTo = event.op.assignedTo ?? fallbackAssignee;
      nextTask.assignedToStamp = stamp;
    }
    if (!nextTask.statusStamp || compareCollabStamps(stamp, nextTask.statusStamp) > 0) {
      nextTask.status = event.op.status ?? 'To do';
      nextTask.statusStamp = stamp;
    }
    nextTasks[event.op.messageId] = nextTask;
    return { pinnedMessages: nextPins, pinnedTasks: nextTasks };
  }

  if (event.op.action === 'update') {
    const nextTask: SharedTaskEntry = existingTask
      ? { ...existingTask }
      : {
          roomId: room.roomId,
          messageId: event.op.messageId,
          exists: false,
          assignedTo: event.op.assignedTo ?? fallbackAssignee,
          status: event.op.status ?? 'To do',
        };
    if (
      event.op.assignedTo !== undefined &&
      (!nextTask.assignedToStamp || compareCollabStamps(stamp, nextTask.assignedToStamp) > 0)
    ) {
      nextTask.assignedTo = event.op.assignedTo;
      nextTask.assignedToStamp = stamp;
    }
    if (
      event.op.status !== undefined &&
      (!nextTask.statusStamp || compareCollabStamps(stamp, nextTask.statusStamp) > 0)
    ) {
      nextTask.status = event.op.status;
      nextTask.statusStamp = stamp;
    }
    nextTasks[event.op.messageId] = nextTask;
    return { pinnedMessages: nextPins, pinnedTasks: nextTasks };
  }

  // action === 'remove'
  const nextTask: SharedTaskEntry = existingTask
    ? { ...existingTask }
    : {
        roomId: room.roomId,
        messageId: event.op.messageId,
        exists: false,
        assignedTo: fallbackAssignee,
        status: 'To do',
      };
  if (!nextTask.existsStamp || compareCollabStamps(stamp, nextTask.existsStamp) > 0) {
    nextTask.exists = false;
    nextTask.existsStamp = stamp;
  }
  nextTasks[event.op.messageId] = nextTask;
  return { pinnedMessages: nextPins, pinnedTasks: nextTasks };
}

/**
 * Pure verified event application enforcing room ID, epoch isolation, active membership,
 * target message existence, field validity, duplicate/replay prevention, and deterministic
 * LWW / per-field CRDT convergence across peers.
 */
export function applyVerifiedCollabEventToRoom(
  room: RoomData,
  diagnostics: DiagnosticsCounters,
  event: CollaborationSyncEvent,
  signatureValid: boolean,
  nowMs: number = Date.now(),
): CollabApplyResult {
  const drop = (reason: DropReason): CollabApplyResult => ({
    accepted: false,
    dropReason: reason,
    room,
    diagnostics: recordDrop(diagnostics, reason),
  });

  if (event.roomId !== room.roomId) return drop('wrong_room');
  if (!Number.isSafeInteger(event.sequence) || event.sequence <= 0) return drop('invalid_sequence');
  if (event.id !== `${event.actorId}:${event.sequence}`) return drop('invalid_sequence');
  if (!isValidCollabOpShape(event.op)) return drop('invalid_signature');
  if (!signatureValid) return drop('invalid_signature');

  const actor = room.members[event.actorId];
  if (!actor) return drop('unknown_author');
  if (actor.status === 'removed') {
    if (actor.removedEpoch === undefined || event.epoch >= actor.removedEpoch) {
      return drop('removed_author');
    }
  }

  if (!Number.isSafeInteger(event.epoch) || event.epoch <= 0 || event.epoch !== room.currentEpoch) {
    return drop('stale_epoch');
  }

  const targetError = validateOpMembershipTarget(room, event.op);
  if (targetError) return drop(targetError);

  const existingLogs = room.collabLogs ?? {};
  const prevLog = existingLogs[event.actorId] ?? createEmptyLogState();
  if (logContains(prevLog, event.sequence) || Boolean(room.collabEvents?.[event.id])) {
    return drop('duplicate');
  }
  if (event.sequence > prevLog.highestContiguous + MAX_SEQUENCE_GAP) {
    return drop('invalid_sequence');
  }
  if (
    event.sequence !== prevLog.highestContiguous + 1 &&
    prevLog.outOfOrder.length >= MAX_OUT_OF_ORDER_PER_AUTHOR
  ) {
    return drop('invalid_sequence');
  }

  const rec = recordSequence(prevLog, event.sequence);
  if (!rec.recorded) return drop('duplicate');

  const { pinnedMessages, pinnedTasks } = applyOpToMaterializedState(room, event);
  const nextClock = tickReceive(room.clock, event.hlc, nowMs);

  const nextRoom: RoomData = {
    ...room,
    clock: nextClock,
    collabLogs: {
      ...existingLogs,
      [event.actorId]: rec.next,
    },
    collabEvents: {
      ...(room.collabEvents ?? {}),
      [event.id]: event,
    },
    pinnedMessages,
    pinnedTasks,
  };

  return { accepted: true, room: nextRoom, diagnostics };
}

/**
 * Creates, encrypts (AES-256-GCM + AAD), signs (ECDSA P-256), and applies a local
 * pin or task synchronization event without mutating any wire secret.
 */
export async function createSignedCollabEvent(params: {
  room: RoomData;
  senderIdentity: LocalIdentity;
  op: SharedCollaborationOp;
  nowMs?: number;
}): Promise<
  | {
      ok: true;
      event: CollaborationSyncEvent;
      packet: Extract<LanWirePacket, { type: 'collab_event' }>;
      room: RoomData;
    }
  | { ok: false; error: string; dropReason?: DropReason }
> {
  const { room, senderIdentity, op } = params;
  const nowMs = params.nowMs ?? Date.now();

  const selfMember = room.members[senderIdentity.authorId];
  if (!selfMember || selfMember.status !== 'active') {
    return {
      ok: false,
      dropReason: 'removed_author',
      error: 'Only active room members can modify shared pins or tasks.',
    };
  }
  if (!isValidEcP256PublicJwk(senderIdentity.publicKeyJwk)) {
    return {
      ok: false,
      dropReason: 'invalid_signature',
      error: 'Local identity is missing a valid signing public key.',
    };
  }
  const derivedActorId = await deriveAuthorId(senderIdentity.publicKeyJwk);
  if (derivedActorId !== senderIdentity.authorId) {
    return {
      ok: false,
      dropReason: 'invalid_signature',
      error: 'Local identity author ID does not match signing key.',
    };
  }
  const epochKey = room.keys[room.currentEpoch];
  if (!epochKey?.keyBase64) {
    return {
      ok: false,
      dropReason: 'stale_epoch',
      error: 'Missing encryption key for the current room epoch.',
    };
  }
  if (!isValidCollabOpShape(op)) {
    return {
      ok: false,
      dropReason: 'invalid_signature',
      error: 'Malformed pin or task update payload.',
    };
  }
  const targetErr = validateOpMembershipTarget(room, op);
  if (targetErr) {
    return {
      ok: false,
      dropReason: targetErr,
      error:
        targetErr === 'unknown_message'
          ? 'Referenced message does not exist in this room.'
          : 'Referenced assignee is not an active member of this room.',
    };
  }

  const prevLog = (room.collabLogs ?? {})[senderIdentity.authorId] ?? createEmptyLogState();
  const minSeq = highestSeen(prevLog) + 1;
  const sequence = Math.max(room.collabNextSeq ?? 1, minSeq);
  const id = `${senderIdentity.authorId}:${sequence}`;
  const hlc = tickLocal(room.clock, nowMs);

  const innerPlaintext = JSON.stringify({
    roomId: room.roomId,
    epoch: room.currentEpoch,
    actorId: senderIdentity.authorId,
    sequence,
    op,
  });
  if (TEXT_ENCODER.encode(innerPlaintext).length > MAX_COLLAB_OP_BYTES) {
    return {
      ok: false,
      dropReason: 'oversized_body',
      error: 'Pin/task event payload exceeds size limits.',
    };
  }

  const aad = collabEventAad(room.roomId, room.currentEpoch, senderIdentity.authorId, sequence);
  const ciphertextHex = await encryptRoomPayload(epochKey.keyBase64, aad, innerPlaintext);
  const signatureHex = await signPayload(
    senderIdentity.privateKeyJwk,
    canonicalCollabEventPayload({
      id,
      roomId: room.roomId,
      epoch: room.currentEpoch,
      actorId: senderIdentity.authorId,
      sequence,
      hlc,
      ciphertextHex,
    }),
  );

  const event: CollaborationSyncEvent = {
    id,
    roomId: room.roomId,
    epoch: room.currentEpoch,
    actorId: senderIdentity.authorId,
    sequence,
    hlc,
    op,
    ciphertextHex,
    signatureHex,
  };

  const packet = buildCollabEventPacket(senderIdentity.authorId, room.roomId, event);
  if (!validateLanWirePacket(packet)) {
    return {
      ok: false,
      dropReason: 'oversized_body',
      error: 'Encrypted collaboration event failed wire packet validation.',
    };
  }

  const applied = applyVerifiedCollabEventToRoom(
    room,
    {
      droppedDuplicate: 0,
      droppedInvalidSignature: 0,
      droppedUnknownAuthor: 0,
      droppedRemovedAuthor: 0,
      droppedOversized: 0,
      droppedOther: 0,
    },
    event,
    true,
    nowMs,
  );
  if (!applied.accepted) {
    return {
      ok: false,
      dropReason: applied.dropReason,
      error: `Unable to apply collaboration update (${applied.dropReason ?? 'rejected'}).`,
    };
  }

  return {
    ok: true,
    event,
    packet,
    room: {
      ...applied.room,
      clock: hlc,
      collabNextSeq: Math.max(room.collabNextSeq ?? 1, sequence + 1),
    },
  };
}

export type VerifyIncomingCollabResult =
  | { ok: true; event: CollaborationSyncEvent }
  | { ok: false; reason: DropReason | 'future_epoch' };

/**
 * Authenticates sender membership, public-key binding, ECDSA P-256 signature,
 * room epoch isolation, and decrypts the AES-256-GCM operation payload before any
 * state or replay entry is committed.
 */
export async function verifyAndDecryptIncomingCollabEvent(params: {
  room: RoomData;
  senderId: AuthorId;
  wireEvent: LanWireCollabEvent;
}): Promise<VerifyIncomingCollabResult> {
  const { room, senderId, wireEvent } = params;

  if (wireEvent.roomId !== room.roomId) {
    return { ok: false, reason: 'wrong_room' };
  }
  if (
    !Number.isSafeInteger(wireEvent.sequence) ||
    wireEvent.sequence <= 0 ||
    wireEvent.id !== `${wireEvent.actorId}:${wireEvent.sequence}`
  ) {
    return { ok: false, reason: 'invalid_sequence' };
  }

  const relaySender = room.members[senderId];
  if (!relaySender) return { ok: false, reason: 'unknown_author' };
  if (relaySender.status !== 'active') return { ok: false, reason: 'removed_author' };

  const actor = room.members[wireEvent.actorId];
  if (!actor) return { ok: false, reason: 'unknown_author' };
  if (actor.status === 'removed') {
    if (actor.removedEpoch === undefined || wireEvent.epoch >= actor.removedEpoch) {
      return { ok: false, reason: 'removed_author' };
    }
  }

  if (!Number.isSafeInteger(wireEvent.epoch) || wireEvent.epoch <= 0) {
    return { ok: false, reason: 'stale_epoch' };
  }
  if (wireEvent.epoch < room.currentEpoch) {
    return { ok: false, reason: 'stale_epoch' };
  }
  if (wireEvent.epoch > room.currentEpoch) {
    return { ok: false, reason: 'future_epoch' };
  }

  const epochKey = room.keys[wireEvent.epoch];
  if (!epochKey?.keyBase64) {
    return { ok: false, reason: 'stale_epoch' };
  }

  if (!isValidEcP256PublicJwk(actor.publicKeyJwk)) {
    return { ok: false, reason: 'invalid_signature' };
  }
  try {
    const derivedActorId = await deriveAuthorId(actor.publicKeyJwk);
    if (derivedActorId !== wireEvent.actorId) {
      return { ok: false, reason: 'invalid_signature' };
    }
  } catch {
    return { ok: false, reason: 'invalid_signature' };
  }

  const sigValid = await verifyPayload(
    actor.publicKeyJwk,
    canonicalCollabEventPayload(wireEvent),
    wireEvent.signatureHex,
  );
  if (!sigValid) {
    return { ok: false, reason: 'invalid_signature' };
  }

  let decrypted: string;
  try {
    const aad = collabEventAad(
      wireEvent.roomId,
      wireEvent.epoch,
      wireEvent.actorId,
      wireEvent.sequence,
    );
    decrypted = await decryptRoomPayload(epochKey.keyBase64, aad, wireEvent.ciphertextHex);
  } catch {
    return { ok: false, reason: 'invalid_signature' };
  }

  if (TEXT_ENCODER.encode(decrypted).length > MAX_COLLAB_OP_BYTES) {
    return { ok: false, reason: 'oversized_body' };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(decrypted);
  } catch {
    return { ok: false, reason: 'invalid_signature' };
  }
  if (!isPlainObject(parsed)) {
    return { ok: false, reason: 'invalid_signature' };
  }
  if (
    parsed.roomId !== wireEvent.roomId ||
    parsed.epoch !== wireEvent.epoch ||
    parsed.actorId !== wireEvent.actorId ||
    parsed.sequence !== wireEvent.sequence ||
    !isValidCollabOpShape(parsed.op)
  ) {
    return { ok: false, reason: 'invalid_signature' };
  }

  return {
    ok: true,
    event: {
      id: wireEvent.id,
      roomId: wireEvent.roomId,
      epoch: wireEvent.epoch,
      actorId: wireEvent.actorId,
      sequence: wireEvent.sequence,
      hlc: wireEvent.hlc,
      op: parsed.op,
      ciphertextHex: wireEvent.ciphertextHex,
      signatureHex: wireEvent.signatureHex,
    },
  };
}

export function buildCollabHaveAuthors(room: RoomData): Record<AuthorId, Sequence> {
  const collabAuthors: Record<AuthorId, Sequence> = {};
  for (const [actorId, log] of Object.entries(room.collabLogs ?? {})) {
    collabAuthors[actorId] = highestSeen(log);
  }
  return collabAuthors;
}

export function computeCollabWants(
  localCollabLogs: Record<AuthorId, AuthorLogStateData> | undefined,
  remoteHave: HaveSummary,
  maxEventsPerBatch: number = 32,
): WantRange[] {
  if (!remoteHave.collabAuthors || typeof remoteHave.collabAuthors !== 'object') {
    return [];
  }
  return computeWants(
    localCollabLogs ?? {},
    {
      roomId: remoteHave.roomId,
      currentEpoch: remoteHave.currentEpoch,
      authors: remoteHave.collabAuthors,
    },
    maxEventsPerBatch,
  );
}

/**
 * Filters persisted collaboration events for a `want` catch-up request.
 * Enforces requester active membership and post-removal epoch boundaries.
 */
export function filterCollabEventsForSync(
  room: RoomData,
  requesterId: AuthorId,
  wants: WantRange[],
  maxTotal: number = MAX_SYNC_BATCH,
): CollaborationSyncEvent[] {
  const requester = room.members[requesterId];
  if (!requester || requester.status !== 'active') return [];
  const effectiveMax = Math.max(0, Math.min(maxTotal, MAX_SYNC_BATCH));
  if (effectiveMax <= 0 || !Array.isArray(wants)) return [];

  const eventsMap = room.collabEvents ?? {};
  const result: CollaborationSyncEvent[] = [];

  for (const w of wants.slice(0, MAX_SYNC_WANT_RANGES)) {
    if (result.length >= effectiveMax) break;
    if (
      !w ||
      typeof w.authorId !== 'string' ||
      !Number.isSafeInteger(w.start) ||
      !Number.isSafeInteger(w.end) ||
      w.start <= 0 ||
      w.end < w.start ||
      w.end - w.start + 1 > MAX_SYNC_BATCH
    ) {
      continue;
    }
    const cappedEnd = Math.min(w.end, w.start + (effectiveMax - result.length) - 1);
    for (let seq = w.start; seq <= cappedEnd; seq += 1) {
      const ev = eventsMap[`${w.authorId}:${seq}`];
      if (!ev) continue;
      if (ev.epoch !== room.currentEpoch) continue;
      if (requester.removedEpoch !== undefined && ev.epoch >= requester.removedEpoch) {
        continue;
      }
      if (ev.epoch < requester.joinedEpoch) {
        continue;
      }
      const actor = room.members[ev.actorId];
      if (
        actor?.status === 'removed' &&
        (actor.removedEpoch === undefined || ev.epoch >= actor.removedEpoch)
      ) {
        continue;
      }
      if (!room.messages[ev.op.messageId]) continue;
      const wireSenderId = requesterId.length >= ev.actorId.length ? requesterId : ev.actorId;
      if (!validateLanWirePacket(buildCollabEventPacket(wireSenderId, room.roomId, ev))) {
        continue;
      }
      result.push(ev);
      if (result.length >= effectiveMax) break;
    }
  }

  return result;
}

/**
 * Reconciles persisted collaboration logs, next sequence counters, and deterministic
 * materialized pin/task views when restoring a room after restart/crash.
 */
export function reconcileRoomCollaborationOnRestart(
  room: RoomData,
  localAuthorId: AuthorId,
): RoomData {
  const reconciledCollabLogs: Record<AuthorId, AuthorLogStateData> = {
    ...(room.collabLogs ?? {}),
  };
  const validEvents: Record<string, CollaborationSyncEvent> = {};
  const orderedEvents = Object.values(room.collabEvents ?? {}).sort((a, b) =>
    compareCollabStamps(
      { hlc: a.hlc, actorId: a.actorId, sequence: a.sequence },
      { hlc: b.hlc, actorId: b.actorId, sequence: b.sequence },
    ),
  );

  for (const ev of orderedEvents) {
    if (
      !ev ||
      ev.roomId !== room.roomId ||
      !Number.isSafeInteger(ev.sequence) ||
      ev.sequence <= 0 ||
      ev.id !== `${ev.actorId}:${ev.sequence}`
    ) {
      continue;
    }
    const prevLog = reconciledCollabLogs[ev.actorId] ?? createEmptyLogState();
    const rec = recordSequence(prevLog, ev.sequence);
    reconciledCollabLogs[ev.actorId] = rec.next;
    validEvents[ev.id] = ev;
  }

  // Recompute materialized pins/tasks deterministically across persisted events + any existing entries.
  let workingRoom: RoomData = {
    ...room,
    collabLogs: reconciledCollabLogs,
    collabEvents: validEvents,
    pinnedMessages: { ...(room.pinnedMessages ?? {}) },
    pinnedTasks: { ...(room.pinnedTasks ?? {}) },
  };
  for (const ev of orderedEvents) {
    if (!validEvents[ev.id] || !isValidCollabOpShape(ev.op)) continue;
    if (!workingRoom.messages[ev.op.messageId]) continue;
    const reduced = applyOpToMaterializedState(workingRoom, ev);
    workingRoom = {
      ...workingRoom,
      pinnedMessages: reduced.pinnedMessages,
      pinnedTasks: reduced.pinnedTasks,
    };
  }

  const ownCollabLog = reconciledCollabLogs[localAuthorId] ?? createEmptyLogState();
  const minNextCollabSeq = highestSeen(ownCollabLog) + 1;
  const safeCollabNextSeq =
    Number.isSafeInteger(room.collabNextSeq) && (room.collabNextSeq as number) >= minNextCollabSeq
      ? room.collabNextSeq
      : minNextCollabSeq;

  return {
    ...workingRoom,
    collabNextSeq: safeCollabNextSeq,
  };
}

/** Returns pinned message IDs for `room` whose messages exist, in deterministic room order. */
export function getRoomPinnedMessageIds(room: RoomData): string[] {
  const pins = room.pinnedMessages ?? {};
  const entries = Object.values(pins).filter(
    (entry) => entry.pinned && Boolean(room.messages[entry.messageId]),
  );
  entries.sort((a, b) => {
    const msgA = room.messages[a.messageId];
    const msgB = room.messages[b.messageId];
    if (msgA && msgB) return compareMessages(msgA, msgB);
    return compareCollabStamps(a.stamp, b.stamp);
  });
  return entries.map((entry) => entry.messageId);
}

/** Returns active shared tasks for `room` whose target messages exist, in deterministic order. */
export function getRoomPinnedTasks(room: RoomData): PinnedTaskView[] {
  const tasks = room.pinnedTasks ?? {};
  const activeEntries = Object.values(tasks).filter(
    (task) => task.exists && Boolean(room.messages[task.messageId]),
  );
  activeEntries.sort((a, b) => {
    const msgA = room.messages[a.messageId];
    const msgB = room.messages[b.messageId];
    if (msgA && msgB) return compareMessages(msgA, msgB);
    return a.messageId < b.messageId ? -1 : a.messageId > b.messageId ? 1 : 0;
  });
  return activeEntries.map((task) => ({
    roomId: room.roomId,
    messageId: task.messageId,
    assignedTo: task.assignedTo,
    status: task.status,
  }));
}
