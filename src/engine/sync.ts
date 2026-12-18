import { compareMessages, tickReceive } from './clock';
import { recordRejectedReason } from './diagnostics';
import { buildDataPacket, validateLanWirePacket } from './lanChannel';
import { normalizeRoomMemberSlots } from './memberSlot';
import {
  MAX_TEXT_MESSAGE_BYTES,
  type AuthorId,
  type AuthorLogStateData,
  type DiagnosticsCounters,
  type DropReason,
  type HaveSummary,
  type Member,
  type Message,
  type RoomData,
  type Sequence,
  type WantRange,
} from './types';

// Re-export types for external use
export type { AuthorId, AuthorLogStateData, DiagnosticsCounters, DropReason, HaveSummary, Member, Message, RoomData, Sequence, WantRange };

export const MAX_OUT_OF_ORDER_PER_AUTHOR = 256;
export const MAX_SEQUENCE_GAP = 10_000;
export const MAX_SYNC_BATCH = 64;
export const MAX_SYNC_WANT_RANGES = 32;

export function createEmptyLogState(): AuthorLogStateData {
  return { highestContiguous: 0, outOfOrder: [] };
}

export function highestSeen(log: AuthorLogStateData): Sequence {
  if (log.outOfOrder.length === 0) return log.highestContiguous;
  return log.outOfOrder[log.outOfOrder.length - 1];
}

export function logContains(log: AuthorLogStateData, seq: Sequence): boolean {
  if (!Number.isSafeInteger(seq) || seq <= 0) return false;
  return seq <= log.highestContiguous || log.outOfOrder.includes(seq);
}

/** Record a sequence number with contiguous advancement and bounded out-of-order gap tracking. */
export function recordSequence(
  log: AuthorLogStateData,
  seq: Sequence,
): { recorded: boolean; next: AuthorLogStateData } {
  if (!Number.isSafeInteger(seq) || seq <= 0 || logContains(log, seq)) {
    return { recorded: false, next: log };
  }
  if (seq > log.highestContiguous + MAX_SEQUENCE_GAP) {
    return { recorded: false, next: log };
  }

  let highest = log.highestContiguous;
  const ooo = new Set(log.outOfOrder);

  if (seq === highest + 1) {
    highest = seq;
    while (ooo.has(highest + 1)) {
      ooo.delete(highest + 1);
      highest += 1;
    }
  } else {
    if (ooo.size >= MAX_OUT_OF_ORDER_PER_AUTHOR) {
      return { recorded: false, next: log };
    }
    ooo.add(seq);
  }

  return {
    recorded: true,
    next: {
      highestContiguous: highest,
      outOfOrder: Array.from(ooo).sort((a, b) => a - b),
    },
  };
}

export function missingRangesUpTo(
  log: AuthorLogStateData,
  remoteHighest: Sequence,
  batchBudget: number,
): Array<[Sequence, Sequence]> {
  if (
    !Number.isSafeInteger(remoteHighest) ||
    remoteHighest <= log.highestContiguous ||
    !Number.isSafeInteger(batchBudget) ||
    batchBudget <= 0
  ) {
    return [];
  }

  const ooo = new Set(log.outOfOrder);
  const ranges: Array<[Sequence, Sequence]> = [];
  let remaining = Math.min(batchBudget, MAX_SYNC_BATCH);
  let cursor = log.highestContiguous + 1;
  let openStart: Sequence | null = null;
  let iterations = 0;
  const maxScan = remaining + ooo.size + 1;

  while (cursor <= remoteHighest && remaining > 0 && iterations < maxScan) {
    iterations += 1;
    if (ooo.has(cursor)) {
      if (openStart !== null) {
        ranges.push([openStart, cursor - 1]);
        openStart = null;
      }
    } else {
      if (openStart === null) openStart = cursor;
      remaining -= 1;
    }
    cursor += 1;
  }

  if (openStart !== null) {
    ranges.push([openStart, cursor - 1]);
  }
  return ranges;
}

export function computeWants(
  localLogs: Record<AuthorId, AuthorLogStateData>,
  remoteHave: HaveSummary,
  maxMessagesPerBatch: number = 32,
): WantRange[] {
  const wants: WantRange[] = [];
  let budget = Math.max(0, Math.min(maxMessagesPerBatch, MAX_SYNC_BATCH));
  if (budget === 0 || !remoteHave || !remoteHave.authors || typeof remoteHave.authors !== 'object') {
    return wants;
  }

  for (const [authorId, remoteHighest] of Object.entries(remoteHave.authors)) {
    if (budget <= 0 || wants.length >= MAX_SYNC_WANT_RANGES) break;
    if (!Number.isSafeInteger(remoteHighest) || remoteHighest <= 0) continue;
    const state = localLogs[authorId] ?? createEmptyLogState();
    for (const [start, end] of missingRangesUpTo(state, remoteHighest, budget)) {
      if (wants.length >= MAX_SYNC_WANT_RANGES) break;
      budget -= end - start + 1;
      wants.push({ authorId, start, end });
    }
  }
  return wants;
}

export function buildHaveSummary(room: RoomData): HaveSummary {
  const authors: Record<AuthorId, Sequence> = {};
  for (const [authorId, log] of Object.entries(room.logs)) {
    authors[authorId] = highestSeen(log);
  }
  const collabAuthors: Record<AuthorId, Sequence> = {};
  for (const [actorId, log] of Object.entries(room.collabLogs ?? {})) {
    const tip = highestSeen(log);
    if (tip > 0) collabAuthors[actorId] = tip;
  }
  return {
    roomId: room.roomId,
    currentEpoch: room.currentEpoch,
    authors,
    ...(Object.keys(collabAuthors).length > 0 ? { collabAuthors } : {}),
  };
}

/**
 * Filters stored room messages for a `want` sync request.
 *
 * Enforces member removal and epoch boundaries so removed or unknown peers
 * can never pull post-removal history or metadata via synchronization.
 */
export function filterMessagesForSync(
  room: RoomData,
  requesterId: AuthorId,
  wants: WantRange[],
  maxTotal: number = MAX_SYNC_BATCH,
): Message[] {
  const requester = room.members[requesterId];
  if (!requester || requester.status !== 'active') return [];
  const effectiveMax = Math.max(0, Math.min(maxTotal, MAX_SYNC_BATCH));
  if (effectiveMax <= 0 || !Array.isArray(wants)) return [];

  const result: Message[] = [];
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
      const msg = room.messages[`${w.authorId}:${seq}`];
      if (!msg) continue;
      if (requester.removedEpoch !== undefined && msg.epoch >= requester.removedEpoch) {
        continue;
      }
      if (msg.epoch < requester.joinedEpoch) {
        continue;
      }
      const author = room.members[msg.authorId];
      if (
        author?.status === 'removed' &&
        (author.removedEpoch === undefined || msg.epoch >= author.removedEpoch)
      ) {
        continue;
      }
      if (new TextEncoder().encode(msg.body).length > MAX_TEXT_MESSAGE_BYTES) {
        continue;
      }
      const wireSenderId = requesterId.length >= msg.authorId.length ? requesterId : msg.authorId;
      if (!validateLanWirePacket(buildDataPacket(wireSenderId, room.roomId, msg))) {
        continue;
      }
      result.push(msg);
      if (result.length >= effectiveMax) break;
    }
  }
  return result;
}

export function getAuthorsWithGaps(room: RoomData): AuthorId[] {
  return Object.entries(room.logs)
    .filter(([, log]) => log.outOfOrder.length > 0)
    .map(([authorId]) => authorId);
}

export function getOrderedMessages(room: RoomData): Message[] {
  return Object.values(room.messages).sort(compareMessages);
}

export function recordDrop(
  diag: DiagnosticsCounters,
  reason: DropReason,
): DiagnosticsCounters {
  const next = { ...diag };
  switch (reason) {
    case 'duplicate':
      next.droppedDuplicate += 1;
      break;
    case 'invalid_signature':
      next.droppedInvalidSignature += 1;
      break;
    case 'unknown_author':
      next.droppedUnknownAuthor += 1;
      break;
    case 'removed_author':
    case 'stale_epoch':
      next.droppedRemovedAuthor += 1;
      break;
    case 'oversized_body':
      next.droppedOversized += 1;
      break;
    default:
      next.droppedOther += 1;
      break;
  }
  return recordRejectedReason(next, reason);
}

export interface IngestResult {
  accepted: boolean;
  dropReason?: DropReason;
  room: RoomData;
  diagnostics: DiagnosticsCounters;
}

const TEXT_ENCODER = new TextEncoder();

/** Pure message ingestion enforcing room ID, size ceiling, signature, membership, epoch ban, and deduplication. */
export function ingestMessage(
  room: RoomData,
  diagnostics: DiagnosticsCounters,
  msg: Message,
  signatureValid: boolean,
  isViewingRoom: boolean,
  nowMs: number = Date.now(),
): IngestResult {
  const drop = (reason: DropReason): IngestResult => ({
    accepted: false,
    dropReason: reason,
    room,
    diagnostics: recordDrop(diagnostics, reason),
  });

  if (msg.roomId !== room.roomId) return drop('wrong_room');
  if (!Number.isSafeInteger(msg.sequence) || msg.sequence <= 0) return drop('invalid_sequence');
  if (msg.id !== `${msg.authorId}:${msg.sequence}`) return drop('invalid_sequence');
  if (
    TEXT_ENCODER.encode(msg.body).length > MAX_TEXT_MESSAGE_BYTES ||
    msg.ciphertextHex.length > (MAX_TEXT_MESSAGE_BYTES + 12 + 16) * 2
  ) {
    return drop('oversized_body');
  }
  if (!signatureValid) return drop('invalid_signature');

  const member = room.members[msg.authorId];
  if (!member) return drop('unknown_author');

  if (member.status === 'removed') {
    if (member.removedEpoch === undefined || msg.epoch >= member.removedEpoch) {
      return drop('removed_author');
    }
  }

  // Enforce Lab Mode role permissions on incoming messages: only owner or teacher
  // may post lab announcements; removed members and unauthorized participants drop.
  if (msg.kind.type === 'lab_announcement') {
    if (member.role !== 'owner' && member.role !== 'teacher') {
      return drop('invalid_signature');
    }
  }

  // Reject messages with epoch older or newer than the current room epoch to prevent
  // rollback and unauthenticated future-epoch injection.
  if (!Number.isSafeInteger(msg.epoch) || msg.epoch <= 0 || msg.epoch !== room.currentEpoch) {
    return drop('stale_epoch');
  }

  const prevLog = room.logs[msg.authorId] ?? createEmptyLogState();
  if (logContains(prevLog, msg.sequence)) return drop('duplicate');
  if (msg.sequence > prevLog.highestContiguous + MAX_SEQUENCE_GAP) {
    return drop('invalid_sequence');
  }
  if (
    msg.sequence !== prevLog.highestContiguous + 1 &&
    prevLog.outOfOrder.length >= MAX_OUT_OF_ORDER_PER_AUTHOR
  ) {
    return drop('invalid_sequence');
  }
  const { recorded, next: nextLog } = recordSequence(prevLog, msg.sequence);
  if (!recorded) return drop('duplicate');

  const nextClock = tickReceive(room.clock, msg.hlc, nowMs);
  const nextRoom: RoomData = {
    ...room,
    clock: nextClock,
    unreadCount: isViewingRoom ? 0 : room.unreadCount + 1,
    logs: { ...room.logs, [msg.authorId]: nextLog },
    messages: { ...room.messages, [msg.id]: { ...msg, verified: true } },
  };

  return { accepted: true, room: nextRoom, diagnostics };
}

export function getActiveMemberCount(room: RoomData): number {
  return Object.values(room.members).filter((m) => m.status === 'active').length;
}

export function getConnectedPeerCount(room: RoomData, selfId: AuthorId): number {
  return Object.values(room.members).filter(
    (m) => m.id !== selfId && m.status === 'active' && m.presence === 'connected',
  ).length;
}

export const HEARTBEAT_INTERVAL_MS = 4_000;
export const PEER_RECONNECTING_TIMEOUT_MS = 8_000;
export const PEER_OFFLINE_TIMEOUT_MS = 15_000;
export const SYNC_COOLDOWN_MS = 2_000;
export const MAX_TRACKED_SYNC_KEYS = 512;

/**
 * Bounded runtime tracker for peer liveness (offline/reconnect transitions)
 * and sync cooldowns to avoid infinite synchronization loops.
 */
export class PeerSyncCoordinator {
  private readonly lastSeen = new Map<string, number>();
  private readonly cooldowns = new Map<string, number>();

  private setBounded(map: Map<string, number>, key: string, value: number): void {
    if (map.has(key)) {
      map.delete(key);
    } else if (map.size >= MAX_TRACKED_SYNC_KEYS) {
      const oldest = map.keys().next().value;
      if (oldest !== undefined) map.delete(oldest);
    }
    map.set(key, value);
  }

  /**
   * Records observed authenticated activity from `peerId` in `room`.
   * Returns `reconnected: true` when an offline or reconnecting peer comes back online.
   */
  recordPeerActivity(
    room: RoomData,
    peerId: AuthorId,
    nowMs: number = Date.now(),
  ): { reconnected: boolean; room: RoomData } {
    const member = room.members[peerId];
    if (!member || member.status !== 'active') {
      return { reconnected: false, room };
    }
    this.setBounded(this.lastSeen, `${room.roomId}:${peerId}`, nowMs);
    if (member.presence === 'connected') {
      return { reconnected: false, room };
    }
    const wasAway = member.presence === 'offline' || member.presence === 'reconnecting';
    return {
      reconnected: wasAway,
      room: {
        ...room,
        members: {
          ...room.members,
          [peerId]: { ...member, presence: 'connected' },
        },
      },
    };
  }

  private findPeersInElapsedWindow(
    room: RoomData,
    selfId: AuthorId,
    nowMs: number,
    minElapsedMs: number,
    maxElapsedMs: number,
    includeCurrentPresences: Set<Member['presence']>,
  ): AuthorId[] {
    const matched: AuthorId[] = [];
    for (const member of Object.values(room.members)) {
      if (member.id === selfId || member.status !== 'active') continue;
      if (!includeCurrentPresences.has(member.presence)) continue;
      const key = `${room.roomId}:${member.id}`;
      const seen = this.lastSeen.get(key);
      if (seen === undefined) {
        this.setBounded(this.lastSeen, key, nowMs);
        continue;
      }
      const elapsed = nowMs - seen;
      if (elapsed > minElapsedMs && elapsed <= maxElapsedMs) {
        matched.push(member.id);
      }
    }
    return matched;
  }

  /** Returns active peers currently silent beyond `reconnectingMs` but not yet offline. */
  findReconnectingPeers(
    room: RoomData,
    selfId: AuthorId,
    nowMs: number = Date.now(),
    reconnectingMs: number = PEER_RECONNECTING_TIMEOUT_MS,
    offlineMs: number = PEER_OFFLINE_TIMEOUT_MS,
  ): AuthorId[] {
    return this.findPeersInElapsedWindow(
      room,
      selfId,
      nowMs,
      reconnectingMs,
      offlineMs,
      new Set(['connected', 'nearby']),
    );
  }

  /**
   * Returns active peers in `room` that have exceeded `timeoutMs`
   * without authenticated LAN activity. First observation seeds the grace clock.
   */
  findTimedOutPeers(
    room: RoomData,
    selfId: AuthorId,
    nowMs: number = Date.now(),
    timeoutMs: number = PEER_OFFLINE_TIMEOUT_MS,
  ): AuthorId[] {
    return this.findPeersInElapsedWindow(
      room,
      selfId,
      nowMs,
      timeoutMs,
      Number.POSITIVE_INFINITY,
      new Set(['connected', 'nearby', 'reconnecting']),
    );
  }

  /** Transitions a batch of active members in `room` to `presence` without redundant clones. */
  applyPeersPresence(
    room: RoomData,
    peerIds: AuthorId[],
    presence: Member['presence'],
  ): RoomData {
    if (peerIds.length === 0) return room;
    let changed = false;
    const nextMembers = { ...room.members };
    for (const peerId of peerIds) {
      const m = nextMembers[peerId];
      if (m && m.status === 'active' && m.presence !== presence) {
        nextMembers[peerId] = { ...m, presence };
        changed = true;
      }
    }
    return changed ? { ...room, members: nextMembers } : room;
  }

  /** Transitions a batch of active members in `room` to `offline` without redundant clones. */
  applyPeersOffline(room: RoomData, peerIds: AuthorId[]): RoomData {
    return this.applyPeersPresence(room, peerIds, 'offline');
  }

  /**
   * On network change or OS sleep/resume, shifts active connected/nearby peers
   * into `reconnecting` and refreshes their grace clock so peers get a full
   * reconnect cycle instead of flashing straight to `offline`.
   */
  markConnectedPeersForHandoff(
    room: RoomData,
    selfId: AuthorId,
    nowMs: number = Date.now(),
  ): RoomData {
    const toReconnect: AuthorId[] = [];
    for (const member of Object.values(room.members)) {
      if (member.id === selfId || member.status !== 'active') continue;
      if (member.presence === 'connected' || member.presence === 'nearby') {
        toReconnect.push(member.id);
        this.setBounded(this.lastSeen, `${room.roomId}:${member.id}`, nowMs);
      }
    }
    return this.applyPeersPresence(room, toReconnect, 'reconnecting');
  }

  /**
   * Enforces a bounded cooldown per sync operation key to collapse overlapping
   * synchronization bursts and avoid infinite have/want/sync_request loops.
   */
  shouldSendSync(syncKey: string, nowMs: number = Date.now(), cooldownMs: number = SYNC_COOLDOWN_MS): boolean {
    const last = this.cooldowns.get(syncKey);
    if (last !== undefined && nowMs - last < cooldownMs) {
      return false;
    }
    this.setBounded(this.cooldowns, syncKey, nowMs);
    return true;
  }

  clear(): void {
    this.lastSeen.clear();
    this.cooldowns.clear();
  }
}

export interface RestartReconciliationSummary<T> {
  workspace: T;
  recoveredPendingCount: number;
  preservedFailedCount: number;
  warnings: string[];
}

/**
 * Reconciles room logs, sequence counters, epoch key availability, and interrupted
 * delivery states when restoring persisted workspace state after restart/crash.
 */
export function reconcileWorkspaceOnRestart<
  T extends { rooms: Record<string, RoomData> },
>(
  workspace: T,
  localAuthorId: AuthorId,
  nowMs: number = Date.now(),
): RestartReconciliationSummary<T> {
  const warnings: string[] = [];
  let recoveredPendingCount = 0;
  let preservedFailedCount = 0;
  const nextRooms: Record<string, RoomData> = {};

  for (const [roomId, room] of Object.entries(workspace.rooms)) {
    const epochValid = Number.isSafeInteger(room.currentEpoch) && room.currentEpoch > 0;
    const safeEpoch = epochValid ? room.currentEpoch : 1;
    if (!epochValid || !room.keys?.[safeEpoch]?.keyBase64) {
      warnings.push(
        `Room "${room.name || roomId}" is missing key material for Epoch ${safeEpoch}; requests/sync for that epoch are restricted until key catch-up.`,
      );
    }

    const reconciledLogs: RoomData['logs'] = { ...room.logs };
    const reconciledMessages: RoomData['messages'] = {};

    for (const [msgId, msg] of Object.entries(room.messages ?? {})) {
      if (Number.isSafeInteger(msg.sequence) && msg.sequence > 0 && msg.authorId) {
        const prevLog = reconciledLogs[msg.authorId] ?? createEmptyLogState();
        const rec = recordSequence(prevLog, msg.sequence);
        reconciledLogs[msg.authorId] = rec.next;
      }

      if (msg.authorId === localAuthorId) {
        if (msg.deliveryStatus === 'sending' || msg.deliveryStatus === 'pending') {
          const ackedCount = Array.isArray(msg.ackedBy) ? msg.ackedBy.length : 0;
          const recovered: Message = {
            ...msg,
            deliveryStatus: ackedCount > 0 ? 'delivered' : 'pending',
            deliveredTo: ackedCount,
            ...(ackedCount === 0 ? { nextRetryAtMs: nowMs } : {}),
          };
          if (ackedCount > 0) {
            delete recovered.nextRetryAtMs;
            delete recovered.deliveryError;
          }
          reconciledMessages[msgId] = recovered;
          if (recovered.deliveryStatus === 'pending') recoveredPendingCount += 1;
          continue;
        }
        // A `sent` message with no signed ACK was only written to the socket
        // before the app stopped. Queue it again instead of assuming delivery.
        if (msg.deliveryStatus === 'sent' && (msg.ackedBy ?? []).length === 0) {
          reconciledMessages[msgId] = {
            ...msg,
            deliveryStatus: 'pending',
            deliveredTo: 0,
            nextRetryAtMs: nowMs,
          };
          recoveredPendingCount += 1;
          continue;
        }
        if (msg.deliveryStatus === 'failed') {
          preservedFailedCount += 1;
        }
      }

      reconciledMessages[msgId] = msg;
    }

    const ownLog = reconciledLogs[localAuthorId] ?? createEmptyLogState();
    const minNextSeq = highestSeen(ownLog) + 1;
    const safeNextSeq =
      Number.isSafeInteger(room.localNextSeq) && room.localNextSeq >= minNextSeq
        ? room.localNextSeq
        : minNextSeq;

    const reconciledCollabLogs: Record<AuthorId, AuthorLogStateData> = {
      ...(room.collabLogs ?? {}),
    };
    for (const ev of Object.values(room.collabEvents ?? {})) {
      if (
        ev &&
        Number.isSafeInteger(ev.sequence) &&
        ev.sequence > 0 &&
        ev.actorId &&
        ev.id === `${ev.actorId}:${ev.sequence}`
      ) {
        const prevCollab = reconciledCollabLogs[ev.actorId] ?? createEmptyLogState();
        reconciledCollabLogs[ev.actorId] = recordSequence(prevCollab, ev.sequence).next;
      }
    }
    const ownCollabLog = reconciledCollabLogs[localAuthorId] ?? createEmptyLogState();
    const minNextCollabSeq = highestSeen(ownCollabLog) + 1;
    const safeCollabNextSeq =
      Number.isSafeInteger(room.collabNextSeq) && (room.collabNextSeq as number) >= minNextCollabSeq
        ? room.collabNextSeq
        : minNextCollabSeq;

    // Reset remote peers from stale persisted 'connected'/'nearby' state after crash/restart
    // so live heartbeats must confirm active online presence.
    const reconciledMembers: RoomData['members'] = {};
    for (const [mId, member] of Object.entries(room.members ?? {})) {
      if (
        mId !== localAuthorId &&
        member.status === 'active' &&
        (member.presence === 'connected' || member.presence === 'nearby')
      ) {
        reconciledMembers[mId] = { ...member, presence: 'reconnecting' };
      } else {
        reconciledMembers[mId] = member;
      }
    }

    nextRooms[roomId] = normalizeRoomMemberSlots({
      ...room,
      currentEpoch: safeEpoch,
      localNextSeq: safeNextSeq,
      ...(Object.keys(reconciledCollabLogs).length > 0 || room.collabNextSeq !== undefined
        ? { collabLogs: reconciledCollabLogs, collabNextSeq: safeCollabNextSeq }
        : {}),
      members: reconciledMembers,
      logs: reconciledLogs,
      messages: reconciledMessages,
    });
  }

  return {
    workspace: { ...workspace, rooms: nextRooms },
    recoveredPendingCount,
    preservedFailedCount,
    warnings,
  };
}

/**
 * Filters a single room's messages cleanly across message text, author,
 * code language, and file attachment metadata (`name`, `rawName`, `mimeType`, `hash`).
 */
export function filterRoomMessagesByQuery(messages: Message[], rawQuery: string): Message[] {
  const trimmed = rawQuery.trim().toLowerCase();
  if (!trimmed) return messages;
  const terms = trimmed.split(/\s+/).filter(Boolean);
  return messages.filter((m) => {
    const extraHaystack =
      m.kind.type === 'file_offer'
        ? `${m.kind.name} ${m.kind.rawName} ${m.kind.mimeType ?? ''} ${m.kind.hash}`
        : m.kind.type === 'code'
          ? m.kind.language
          : m.kind.type === 'lab_announcement'
            ? `${m.kind.title} ${m.kind.assignmentId}`
            : m.kind.type === 'lab_submission'
              ? `${m.kind.assignmentId} ${m.kind.status}`
              : '';
    const haystack = `${m.body}\n${m.authorName}\n${extraHaystack}`.toLowerCase();
    return terms.every((term) => haystack.includes(term));
  });
}
