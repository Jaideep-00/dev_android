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

export interface PendingControlEntry {
  key: string;
  targetId: AuthorId;
  packet: LanWirePacket;
  enqueuedAtMs: number;
  attempts: number;
  nextAttemptAtMs: number;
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
      if (earliest === null || entry.nextAttemptAtMs < earliest) earliest = entry.nextAttemptAtMs;
    }
    return earliest;
  }

  /** Counts an attempt and drops the entry once the bounded retry budget is spent. */
  markAttempt(key: string, nowMs: number = Date.now()): void {
    const entry = this.entries.get(key);
    if (!entry) return;
    const attempts = entry.attempts + 1;
    if (attempts >= PENDING_CONTROL_MAX_ATTEMPTS) {
      this.entries.delete(key);
      return;
    }
    entry.attempts = attempts;
    entry.nextAttemptAtMs = nowMs + computeRetryDelayMs(attempts);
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

  size(): number {
    return this.entries.size;
  }

  targets(): AuthorId[] {
    return Array.from(new Set(Array.from(this.entries.values()).map((entry) => entry.targetId)));
  }

  clear(): void {
    this.entries.clear();
  }

  private prune(nowMs: number): void {
    for (const [key, entry] of this.entries.entries()) {
      if (nowMs - entry.enqueuedAtMs >= PENDING_CONTROL_TTL_MS) {
        this.entries.delete(key);
      }
    }
  }
}
