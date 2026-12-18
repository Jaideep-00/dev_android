import { MAX_AUTO_RETRY_ATTEMPTS, computeRetryDelayMs } from './delivery';
import { MAX_LAN_PACKET_BYTES, getPacketSerializedByteLength, type LanWirePacket } from './lanChannel';
import type { AuthorId } from './types';

/** Hard ceiling on retained control packets so an unreachable peer cannot grow memory. */
export const MAX_PENDING_CONTROL_ENTRIES = 48;
/** Control messages older than this are dropped so a stuck outbox stays bounded. */
export const PENDING_CONTROL_TTL_MS = 120_000;
/** Shared with message retry so every outbox uses the same bounded backoff. */
export const PENDING_CONTROL_MAX_ATTEMPTS = MAX_AUTO_RETRY_ATTEMPTS;
/** Maximum entries resumed by one flush pass. */
export const MAX_PENDING_CONTROL_BATCH = 8;

/** State of a pending control entry. */
export type PendingControlState = 
  | 'waiting_for_hint'
  | 'waiting_for_retry'
  | 'sending'
  | 'expired'
  | 'failed';

export interface PendingControlEntry {
  key: string;
  targetId: AuthorId;
  packet: LanWirePacket;
  enqueuedAtMs: number;
  attempts: number;
  nextAttemptAtMs: number;
  /** Current state of this entry. */
  state: PendingControlState;
  /** Last error message for diagnostics. */
  lastError?: string;
  /** Whether we've requested hint discovery for this entry. */
  hintDiscoveryRequested: boolean;
}

/**
 * Stable identity for a (packet, recipient) pair. `frameId`/`messageId`/`requestId`
 * are content-derived, so re-queuing the same control packet merges into one entry
 * instead of fanning out duplicate retries.
 */
export function controlDeliveryKey(packet: LanWirePacket, targetId: AuthorId): string {
  const record = packet as unknown as Record<string, unknown>;
  const discriminator =
    (typeof record.frameId === 'string' && record.frameId) ||
    (typeof record.messageId === 'string' && record.messageId) ||
    (typeof record.requestId === 'string' && record.requestId) ||
    '';
  return `${packet.type}|${packet.senderId}|${targetId}|${discriminator}`;
}

/**
 * Bounded outbox for control packets whose P2P endpoint hint is missing or whose
 * send failed. Entries are retried with the same exponential backoff as messages
 * and are dropped after `PENDING_CONTROL_TTL_MS` or `PENDING_CONTROL_MAX_ATTEMPTS`.
 */
export class PendingControlQueue {
  private entries = new Map<string, PendingControlEntry>();

  enqueue(
    packet: LanWirePacket,
    targetId: AuthorId,
    nowMs: number = Date.now(),
  ): PendingControlEntry | null {
    const serializedBytes = getPacketSerializedByteLength(packet);
    if (serializedBytes === null || serializedBytes > MAX_LAN_PACKET_BYTES) return null;
    this.prune(nowMs);
    const key = controlDeliveryKey(packet, targetId);
    const existing = this.entries.get(key);
    if (existing) {
      // Same logical message (e.g. a refreshed `have` summary): keep the retry
      // budget but carry the newest payload so peers do not receive stale state.
      existing.packet = packet;
      existing.state = 'waiting_for_retry';
      existing.lastError = undefined;
      return existing;
    }

    if (this.entries.size >= MAX_PENDING_CONTROL_ENTRIES) {
      let oldest: PendingControlEntry | null = null;
      for (const entry of this.entries.values()) {
        if (!oldest || entry.enqueuedAtMs < oldest.enqueuedAtMs) oldest = entry;
      }
      if (oldest) this.entries.delete(oldest.key);
    }

    const entry: PendingControlEntry = {
      key,
      targetId,
      packet,
      enqueuedAtMs: nowMs,
      attempts: 0,
      nextAttemptAtMs: nowMs,
      state: 'waiting_for_hint',
      hintDiscoveryRequested: false,
    };
    this.entries.set(key, entry);
    return entry;
  }

  /** Entries eligible for another attempt, oldest first. */
  due(nowMs: number = Date.now(), maxBatch: number = MAX_PENDING_CONTROL_BATCH): PendingControlEntry[] {
    this.prune(nowMs);
    const due: PendingControlEntry[] = [];
    for (const entry of this.entries.values()) {
      if (entry.attempts >= PENDING_CONTROL_MAX_ATTEMPTS) continue;
      if (entry.state === 'expired' || entry.state === 'failed') continue;
      if (entry.nextAttemptAtMs > nowMs) continue;
      due.push(entry);
    }
    return due.sort((a, b) => a.enqueuedAtMs - b.enqueuedAtMs).slice(0, Math.max(0, maxBatch));
  }

  /** Earliest scheduled retry, or `null` when nothing is pending. */
  nextDueAtMs(): number | null {
    let earliest: number | null = null;
    for (const entry of this.entries.values()) {
      if (entry.attempts >= PENDING_CONTROL_MAX_ATTEMPTS) continue;
      if (entry.state === 'expired' || entry.state === 'failed') continue;
      if (earliest === null || entry.nextAttemptAtMs < earliest) earliest = entry.nextAttemptAtMs;
    }
    return earliest;
  }

  /** Counts an attempt and drops the entry once the bounded retry budget is spent. */
  markAttempt(key: string, nowMs: number = Date.now(), error?: string): void {
    const entry = this.entries.get(key);
    if (!entry) return;
    const attempts = entry.attempts + 1;
    if (attempts >= PENDING_CONTROL_MAX_ATTEMPTS) {
      entry.state = 'failed';
      entry.lastError = error;
      return;
    }
    entry.attempts = attempts;
    entry.nextAttemptAtMs = nowMs + computeRetryDelayMs(attempts);
    entry.state = 'waiting_for_retry';
    if (error) entry.lastError = error;
  }

  /**
   * Pushes the next attempt out without spending retry budget. Used while the
   * peer's endpoint hint is still missing: nothing was dialed, so the bounded
   * attempt count should not be consumed.
   */
  defer(key: string, nowMs: number = Date.now(), delayMs = 5_000): void {
    const entry = this.entries.get(key);
    if (!entry) return;
    entry.nextAttemptAtMs = Math.max(entry.nextAttemptAtMs, nowMs + Math.max(0, delayMs));
    entry.state = 'waiting_for_hint';
  }

  /** Marks an entry as waiting for hint discovery. */
  markWaitingForHint(key: string): void {
    const entry = this.entries.get(key);
    if (!entry) return;
    entry.state = 'waiting_for_hint';
    entry.nextAttemptAtMs = Date.now() + 5_000; // Check again soon
  }

  /** Marks an entry as sending. */
  markSending(key: string): void {
    const entry = this.entries.get(key);
    if (!entry) return;
    entry.state = 'sending';
  }

  /** Marks hint discovery as requested for an entry. */
  setHintDiscoveryRequested(key: string): void {
    const entry = this.entries.get(key);
    if (!entry) return;
    entry.hintDiscoveryRequested = true;
  }

  /** Drops entries past their TTL; safe to call when sending is paused. */
  pruneExpired(nowMs: number = Date.now()): void {
    this.prune(nowMs);
  }

  remove(key: string): void {
    this.entries.delete(key);
  }

  /** Drops queued frames for a peer once a fresh hint makes them obsolete. */
  removeForTarget(targetId: AuthorId): number {
    let removed = 0;
    for (const [key, entry] of this.entries.entries()) {
      if (entry.targetId === targetId) {
        this.entries.delete(key);
        removed += 1;
      }
    }
    return removed;
  }

  /** Gets all entries with their current state for diagnostics. */
  getAllEntries(): PendingControlEntry[] {
    return Array.from(this.entries.values());
  }

  /** Gets count of entries by state. */
  getStateCounts(): Record<PendingControlState, number> {
    const counts: Record<PendingControlState, number> = {
      waiting_for_hint: 0,
      waiting_for_retry: 0,
      sending: 0,
      expired: 0,
      failed: 0,
    };
    for (const entry of this.entries.values()) {
      counts[entry.state]++;
    }
    return counts;
  }

  size(): number {
    let count = 0;
    for (const entry of this.entries.values()) {
      if (entry.state !== 'expired' && entry.state !== 'failed') count++;
    }
    return count;
  }

  targets(): AuthorId[] {
    return Array.from(new Set(
      Array.from(this.entries.values())
        .filter(e => e.state !== 'expired' && e.state !== 'failed')
        .map((entry) => entry.targetId)
    ));
  }

  clear(): void {
    this.entries.clear();
  }

  private prune(nowMs: number): void {
    for (const [key, entry] of this.entries.entries()) {
      if (nowMs - entry.enqueuedAtMs >= PENDING_CONTROL_TTL_MS) {
        entry.state = 'expired';
        // Don't delete immediately - keep for diagnostics for a short time
        // but don't retry expired entries
      }
    }
  }
}