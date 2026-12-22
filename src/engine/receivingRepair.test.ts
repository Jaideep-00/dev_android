import { describe, expect, it } from 'vitest';
import {
  computeAckRetryDelayMs,
  processDueAckIntentsBatch,
  type DurableAckIntentRecord,
} from './delivery';
import { GENESIS_MEMBER_LOG_HASH } from './memberLog';
import { INITIAL_DIAGNOSTICS } from './seed';
import {
  computeMessageCommitmentHex,
  recoverSpooledVerifiedRecords,
  selectEligibleCommitCandidates,
} from './spoolRecovery';
import type { Message, RoomData } from './types';

function makeRoom(roomId: string, messages: Record<string, Message> = {}): RoomData {
  return {
    roomId,
    name: 'Repair Test Room',
    ownerId: 'host-1',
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
    keys: {
      1: {
        epoch: 1,
        keyBase64: 'KioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKio=',
        createdAtMs: 1_700_000_000_000,
      },
    },
    members: {
      'bob-1': {
        id: 'bob-1',
        displayName: 'Bob',
        role: 'member',
        slot: '1',
        status: 'active',
        joinedEpoch: 1,
        presence: 'connected',
      },
    },
    memberLog: [],
    memberLogHeadHash: GENESIS_MEMBER_LOG_HASH,
    messages,
    logs: {},
    localNextSeq: 1,
  };
}

function makeMessage(seq: number, ct = 'aa'.repeat(16), sig = 'bb'.repeat(32)): Message {
  return {
    id: `bob-1:${seq}`,
    roomId: 'room-1',
    epoch: 1,
    authorId: 'bob-1',
    authorName: 'Bob',
    sequence: seq,
    hlc: { physicalMs: 1_735_000_000_000 + seq, logical: 0 },
    kind: { type: 'text' },
    body: `msg-${seq}`,
    ciphertextHex: ct,
    signatureHex: sig,
    verified: true,
    deliveredTo: 1,
  };
}

describe('Receiving repair invariants (Scenarios 1, 4, 8)', () => {
  it('Scenario 1: selects only candidates actually present with matching commitment in snapshot S1, preserving newer M2', () => {
    const m1 = makeMessage(1, '11'.repeat(16), '22'.repeat(32));
    const m2 = makeMessage(2, '33'.repeat(16), '44'.repeat(32));
    const c1 = computeMessageCommitmentHex({
      roomId: 'room-1',
      messageId: m1.id,
      epoch: m1.epoch,
      sequence: m1.sequence,
      ciphertextHex: m1.ciphertextHex,
      signatureHex: m1.signatureHex,
    });
    const c2 = computeMessageCommitmentHex({
      roomId: 'room-1',
      messageId: m2.id,
      epoch: m2.epoch,
      sequence: m2.sequence,
      ciphertextHex: m2.ciphertextHex,
      signatureHex: m2.signatureHex,
    });

    const snapshotS1 = {
      'room-1': makeRoom('room-1', { [m1.id]: m1 }),
    };

    const queued = [
      {
        spoolId: 'sp-1',
        roomId: 'room-1',
        messageId: m1.id,
        authorId: m1.authorId,
        sequence: m1.sequence,
        epoch: m1.epoch,
        commitmentHex: c1,
      },
      {
        spoolId: 'sp-2',
        roomId: 'room-1',
        messageId: m2.id,
        authorId: m2.authorId,
        sequence: m2.sequence,
        epoch: m2.epoch,
        commitmentHex: c2,
      },
      {
        spoolId: 'sp-tampered',
        roomId: 'room-1',
        messageId: m1.id,
        authorId: m1.authorId,
        sequence: m1.sequence,
        epoch: m1.epoch,
        commitmentHex: 'ff'.repeat(32),
      },
    ];

    const eligibleForS1 = selectEligibleCommitCandidates(queued, snapshotS1);
    expect(eligibleForS1).toHaveLength(1);
    expect(eligibleForS1[0].spoolId).toBe('sp-1');
  });

  it('computes identical commitment hex across repeated invocations and spool recovery output', () => {
    const m1 = makeMessage(1, 'aa'.repeat(16), 'bb'.repeat(32));
    const directCommit = computeMessageCommitmentHex({
      roomId: 'room-1',
      messageId: m1.id,
      epoch: 1,
      sequence: 1,
      ciphertextHex: m1.ciphertextHex,
      signatureHex: m1.signatureHex,
    });
    expect(directCommit).toHaveLength(64);

    const rec = recoverSpooledVerifiedRecords({
      records: [
        {
          spoolId: 'sp-rec-1',
          roomId: 'room-1',
          messageId: m1.id,
          authorId: m1.authorId,
          verifiedJson: JSON.stringify({
            spoolId: 'sp-rec-1',
            messageId: m1.id,
            roomId: 'room-1',
            epoch: 1,
            authorId: m1.authorId,
            authorName: 'Bob',
            sequence: 1,
            hlc: m1.hlc,
            kindJson: JSON.stringify({ type: 'text' }),
            plaintextBody: 'hi',
            ciphertextHex: m1.ciphertextHex,
            signatureHex: m1.signatureHex,
          }),
          receivedAtMs: m1.hlc.physicalMs,
        },
      ],
      rooms: { 'room-1': makeRoom('room-1') },
      diagnostics: INITIAL_DIAGNOSTICS,
      nowMs: m1.hlc.physicalMs + 10,
    });

    expect(rec.ackableItems).toHaveLength(1);
    expect(rec.ackableItems[0].commitmentHex).toBe(directCommit);
  });

  it('Scenario 4: retries multi-ACK batches, skips offline without burning budget, and expires boundedly', async () => {
    const baseTime = 1_735_000_000_000;
    const intents = new Map<string, DurableAckIntentRecord>([
      [
        'k1',
        {
          intentKey: 'k1',
          roomId: 'room-1',
          authorId: 'bob-1',
          messageId: 'bob-1:1',
          commitmentHex: 'aa'.repeat(32),
          accountId: 'alice-1',
          accountGeneration: 2,
          attempts: 0,
          nextRetryAtMs: baseTime,
          createdAtMs: baseTime - 1000,
          expiresAtMs: baseTime + 60_000,
        },
      ],
      [
        'k2',
        {
          intentKey: 'k2',
          roomId: 'room-offline',
          authorId: 'bob-1',
          messageId: 'bob-1:2',
          commitmentHex: 'bb'.repeat(32),
          accountId: 'alice-1',
          accountGeneration: 2,
          attempts: 0,
          nextRetryAtMs: baseTime,
          createdAtMs: baseTime - 900,
          expiresAtMs: baseTime + 60_000,
        },
      ],
      [
        'k3',
        {
          intentKey: 'k3',
          roomId: 'room-1',
          authorId: 'bob-1',
          messageId: 'bob-1:3',
          commitmentHex: 'cc'.repeat(32),
          accountId: 'alice-1',
          accountGeneration: 2,
          attempts: 0,
          nextRetryAtMs: baseTime,
          createdAtMs: baseTime - 800,
          expiresAtMs: baseTime + 60_000,
        },
      ],
      [
        'k4-expired',
        {
          intentKey: 'k4-expired',
          roomId: 'room-1',
          authorId: 'bob-1',
          messageId: 'bob-1:4',
          commitmentHex: 'dd'.repeat(32),
          accountId: 'alice-1',
          accountGeneration: 2,
          attempts: 0,
          nextRetryAtMs: baseTime,
          createdAtMs: baseTime - 80_000,
          expiresAtMs: baseTime - 1,
        },
      ],
    ]);

    const updates: Array<{ key: string; delivered: boolean; expired: boolean }> = [];
    const summary = await processDueAckIntentsBatch({
      accountId: 'alice-1',
      accountGeneration: 2,
      nowMs: baseTime,
      isActiveAccount: () => true,
      hasOnlinePeers: (roomId) => roomId === 'room-1',
      loadDue: async (_acct, now) =>
        Array.from(intents.values()).filter((i) => i.nextRetryAtMs <= now),
      sendAck: async (intent) => {
        if (intent.intentKey === 'k3') {
          return { ok: false, error: 'temporary timeout' };
        }
        return { ok: true };
      },
      updateIntent: async (u) => {
        updates.push({ key: u.intentKey, delivered: u.delivered, expired: u.expired });
        if (u.delivered || u.expired) {
          intents.delete(u.intentKey);
        } else {
          const cur = intents.get(u.intentKey);
          if (cur) {
            intents.set(u.intentKey, {
              ...cur,
              attempts: cur.attempts + 1,
              nextRetryAtMs: u.nextRetryAtMs,
              lastError: u.lastError,
            });
          }
        }
        return true;
      },
      randomUnit: () => 0.5,
    });

    expect(summary).toEqual({
      processed: 3,
      delivered: 1,
      rescheduled: 1,
      expired: 1,
      skippedOffline: 1,
      abortedAccountSwitch: false,
    });
    expect(intents.has('k1')).toBe(false);
    expect(intents.has('k4-expired')).toBe(false);
    // Offline room intent did not burn attempts!
    expect(intents.get('k2')?.attempts).toBe(0);
    // Failed ACK incremented attempt and rescheduled with bounded backoff.
    expect(intents.get('k3')?.attempts).toBe(1);
    expect((intents.get('k3')?.nextRetryAtMs ?? 0) - baseTime).toBe(computeAckRetryDelayMs(1, 0.5));
  });

  it('Scenario 8: aborts mid-batch when active account switches during async ACK signing', async () => {
    let activeGen = 1;
    const due: DurableAckIntentRecord[] = [
      {
        intentKey: 'k1',
        roomId: 'room-1',
        authorId: 'bob-1',
        messageId: 'bob-1:1',
        commitmentHex: 'aa'.repeat(32),
        accountId: 'alice-1',
        accountGeneration: 1,
        attempts: 0,
        nextRetryAtMs: 1000,
        createdAtMs: 900,
        expiresAtMs: 90_000,
      },
      {
        intentKey: 'k2',
        roomId: 'room-1',
        authorId: 'bob-1',
        messageId: 'bob-1:2',
        commitmentHex: 'bb'.repeat(32),
        accountId: 'alice-1',
        accountGeneration: 1,
        attempts: 0,
        nextRetryAtMs: 1000,
        createdAtMs: 901,
        expiresAtMs: 90_000,
      },
    ];
    const updatedKeys: string[] = [];
    const summary = await processDueAckIntentsBatch({
      accountId: 'alice-1',
      accountGeneration: 1,
      nowMs: 2000,
      isActiveAccount: () => activeGen === 1,
      hasOnlinePeers: () => true,
      loadDue: async () => due,
      sendAck: async () => {
        activeGen = 2; // Simulate account switch while signing/sending k1!
        return { ok: true };
      },
      updateIntent: async (u) => {
        updatedKeys.push(u.intentKey);
        return true;
      },
    });

    expect(summary.abortedAccountSwitch).toBe(true);
    expect(updatedKeys).toEqual([]);
  });
});
