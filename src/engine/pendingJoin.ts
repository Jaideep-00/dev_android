import type { JoinRoomP2pHint } from '../components/JoinRoomModal';
import type { AuthorId, RoomId } from './types';

export const PENDING_JOIN_TTL_MS = 15 * 60_000;
export const PENDING_JOIN_MIN_BACKOFF_MS = 3_000;
export const PENDING_JOIN_MAX_BACKOFF_MS = 30_000;
export const MAX_PENDING_JOIN_ATTEMPTS = 24;
export const MAX_PERSISTED_PENDING_JOINS = 16;

export type PendingJoinStatus = 'pending' | 'accepted' | 'rejected' | 'expired';

export interface PersistedPendingJoin {
  requestId: string;
  roomIdHint?: RoomId;
  canonicalCode: string;
  expectedHostId?: AuthorId | null;
  expectedHostFingerprint: string | null;
  manualAddr: string | null;
  p2pHint: JoinRoomP2pHint | null;
  createdAtMs: number;
  expiresAtMs: number;
  attemptCount: number;
  nextRetryAtMs: number;
  status: PendingJoinStatus;
  lastError?: string;
}

export interface KeyValueLike {
  getItem: (key: string) => string | null;
  setItem: (key: string, value: string) => void;
}

function defaultStorage(): KeyValueLike | null {
  try {
    return typeof localStorage !== 'undefined' ? localStorage : null;
  } catch {
    return null;
  }
}

export function pendingJoinStorageKey(authorId: AuthorId): string {
  return `devchat-pending-joins-v1:${authorId}`;
}

export function computeNextJoinBackoffMs(attemptCount: number): number {
  const safeAttempt = Math.max(0, Math.min(attemptCount, 8));
  const raw = PENDING_JOIN_MIN_BACKOFF_MS * Math.pow(2, safeAttempt);
  return Math.min(PENDING_JOIN_MAX_BACKOFF_MS, raw);
}

export function loadPendingJoins(
  authorId: AuthorId,
  nowMs: number = Date.now(),
  storage: KeyValueLike | null = defaultStorage(),
): PersistedPendingJoin[] {
  if (!storage || !authorId) return [];
  try {
    const raw = storage.getItem(pendingJoinStorageKey(authorId));
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    const normalized: PersistedPendingJoin[] = [];
    for (const item of parsed) {
      if (!item || typeof item !== 'object') continue;
      if (
        typeof item.requestId !== 'string' ||
        typeof item.canonicalCode !== 'string' ||
        typeof item.createdAtMs !== 'number' ||
        typeof item.expiresAtMs !== 'number'
      ) {
        continue;
      }
      let status: PendingJoinStatus =
        item.status === 'accepted' ||
        item.status === 'rejected' ||
        item.status === 'expired'
          ? item.status
          : 'pending';
      if (status === 'pending' && (nowMs > item.expiresAtMs || (item.attemptCount ?? 0) >= MAX_PENDING_JOIN_ATTEMPTS)) {
        status = 'expired';
      }
      normalized.push({
        requestId: item.requestId,
        ...(typeof item.roomIdHint === 'string' ? { roomIdHint: item.roomIdHint } : {}),
        canonicalCode: item.canonicalCode,
        ...(typeof item.expectedHostId === 'string' ? { expectedHostId: item.expectedHostId } : {}),
        expectedHostFingerprint:
          typeof item.expectedHostFingerprint === 'string' ? item.expectedHostFingerprint : null,
        manualAddr: typeof item.manualAddr === 'string' ? item.manualAddr : null,
        p2pHint: item.p2pHint && typeof item.p2pHint === 'object' ? item.p2pHint : null,
        createdAtMs: item.createdAtMs,
        expiresAtMs: item.expiresAtMs,
        attemptCount: Number.isSafeInteger(item.attemptCount) ? item.attemptCount : 0,
        nextRetryAtMs:
          typeof item.nextRetryAtMs === 'number' ? item.nextRetryAtMs : nowMs + PENDING_JOIN_MIN_BACKOFF_MS,
        status,
        ...(typeof item.lastError === 'string' ? { lastError: item.lastError } : {}),
      });
    }
    return normalized.slice(-MAX_PERSISTED_PENDING_JOINS);
  } catch {
    return [];
  }
}

export function savePendingJoins(
  authorId: AuthorId,
  items: PersistedPendingJoin[],
  storage: KeyValueLike | null = defaultStorage(),
): void {
  if (!storage || !authorId) return;
  try {
    storage.setItem(
      pendingJoinStorageKey(authorId),
      JSON.stringify(items.slice(-MAX_PERSISTED_PENDING_JOINS)),
    );
  } catch {
    // Best effort persistence
  }
}

export function upsertPendingJoin(
  authorId: AuthorId,
  entry: PersistedPendingJoin,
  nowMs: number = Date.now(),
  storage: KeyValueLike | null = defaultStorage(),
): PersistedPendingJoin[] {
  const existing = loadPendingJoins(authorId, nowMs, storage);
  const filtered = existing.filter((i) => i.requestId !== entry.requestId);
  const next = [...filtered, entry].slice(-MAX_PERSISTED_PENDING_JOINS);
  savePendingJoins(authorId, next, storage);
  return next;
}

export function markPendingJoinOutcome(
  authorId: AuthorId,
  requestId: string,
  status: Exclude<PendingJoinStatus, 'pending'>,
  options: {
    roomId?: RoomId;
    error?: string;
    nowMs?: number;
    storage?: KeyValueLike | null;
  } = {},
): PersistedPendingJoin[] {
  const nowMs = options.nowMs ?? Date.now();
  const storage = options.storage ?? defaultStorage();
  const list = loadPendingJoins(authorId, nowMs, storage);
  const next = list.map((item) => {
    if (item.requestId !== requestId) return item;
    return {
      ...item,
      status,
      ...(options.roomId ? { roomIdHint: options.roomId } : {}),
      ...(options.error ? { lastError: options.error } : {}),
    };
  });
  savePendingJoins(authorId, next, storage);
  return next;
}

export function recordPendingJoinRetryAttempt(
  authorId: AuthorId,
  requestId: string,
  nowMs: number = Date.now(),
  storage: KeyValueLike | null = defaultStorage(),
): PersistedPendingJoin[] {
  const list = loadPendingJoins(authorId, nowMs, storage);
  const next = list.map((item) => {
    if (item.requestId !== requestId || item.status !== 'pending') return item;
    const nextAttempt = item.attemptCount + 1;
    const expired = nowMs > item.expiresAtMs || nextAttempt >= MAX_PENDING_JOIN_ATTEMPTS;
    return {
      ...item,
      attemptCount: nextAttempt,
      nextRetryAtMs: nowMs + computeNextJoinBackoffMs(nextAttempt),
      status: expired ? ('expired' as const) : ('pending' as const),
    };
  });
  savePendingJoins(authorId, next, storage);
  return next;
}

/**
 * Returns persisted pending join entries eligible for retry, filtering out any room
 * the identity has already joined (preventing duplicate acceptance on reconnect).
 */
export function getDuePendingJoins(params: {
  authorId: AuthorId;
  joinedRoomIds: ReadonlySet<RoomId>;
  nowMs?: number;
  storage?: KeyValueLike | null;
}): PersistedPendingJoin[] {
  const nowMs = params.nowMs ?? Date.now();
  const list = loadPendingJoins(params.authorId, nowMs, params.storage ?? defaultStorage());
  return list.filter(
    (item) =>
      item.status === 'pending' &&
      nowMs <= item.expiresAtMs &&
      item.attemptCount < MAX_PENDING_JOIN_ATTEMPTS &&
      (!item.roomIdHint || !params.joinedRoomIds.has(item.roomIdHint)) &&
      item.nextRetryAtMs <= nowMs,
  );
}
