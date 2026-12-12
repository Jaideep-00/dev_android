import { describe, expect, it } from 'vitest';
import {
  MAX_PENDING_CONTROL_ENTRIES,
  PENDING_CONTROL_MAX_ATTEMPTS,
  PENDING_CONTROL_TTL_MS,
  PendingControlQueue,
  controlDeliveryKey,
} from './pendingControl';
import type { LanWirePacket } from './lanChannel';

function havePacket(sequence: number, senderId = 'alice'): LanWirePacket {
  return {
    type: 'have',
    senderId,
    summary: { roomId: 'room-1', authors: { [senderId]: sequence } },
  };
}

describe('PendingControlQueue', () => {
  it('deduplicates identical packets for the same recipient', () => {
    const queue = new PendingControlQueue();
    const packet = havePacket(1);

    queue.enqueue(packet, 'bob', 1_000);
    queue.enqueue(packet, 'bob', 2_000);
    queue.enqueue(packet, 'carol', 2_000);

    expect(queue.size()).toBe(2);
    expect(queue.targets().sort()).toEqual(['bob', 'carol']);
    expect(controlDeliveryKey(packet, 'bob')).toBe(controlDeliveryKey(packet, 'bob'));
  });

  it('retries with bounded backoff and drops the entry when the budget is spent', () => {
    const queue = new PendingControlQueue();
    const entry = queue.enqueue(havePacket(2), 'bob', 0);
    expect(entry).not.toBeNull();
    const key = entry!.key;

    expect(queue.due(0)).toHaveLength(1);
    queue.markAttempt(key, 0);
    // Backoff pushes the next attempt into the future.
    expect(queue.due(1)).toHaveLength(0);

    for (let attempt = 1; attempt < PENDING_CONTROL_MAX_ATTEMPTS; attempt += 1) {
      queue.markAttempt(key, attempt * 60_000);
    }
    expect(queue.due(10 * PENDING_CONTROL_TTL_MS)).toHaveLength(0);
    expect(queue.size()).toBe(0);
  });

  it('expires stale entries and reports the next scheduled retry', () => {
    const queue = new PendingControlQueue();
    const entry = queue.enqueue(havePacket(3), 'bob', 0)!;
    queue.markAttempt(entry.key, 0);

    const next = queue.nextDueAtMs();
    expect(next).not.toBeNull();
    expect(next!).toBeGreaterThan(0);

    expect(queue.due(PENDING_CONTROL_TTL_MS)).toHaveLength(0);
    expect(queue.size()).toBe(0);
    expect(queue.nextDueAtMs()).toBeNull();
  });

  it('caps retained entries and drops the oldest first', () => {
    const queue = new PendingControlQueue();
    for (let i = 0; i < MAX_PENDING_CONTROL_ENTRIES + 5; i += 1) {
      queue.enqueue(havePacket(i + 1), `peer-${i}`, i);
    }
    expect(queue.size()).toBe(MAX_PENDING_CONTROL_ENTRIES);
    expect(queue.targets()).not.toContain('peer-0');
  });

  it('removes every queued frame for a peer that became reachable', () => {
    const queue = new PendingControlQueue();
    queue.enqueue(havePacket(4), 'bob', 0);
    queue.enqueue(havePacket(5, 'dave'), 'bob', 0);
    queue.enqueue(havePacket(6), 'carol', 0);

    expect(queue.removeForTarget('bob')).toBe(2);
    expect(queue.size()).toBe(1);
  });
});
