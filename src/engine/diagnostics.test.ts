import { describe, expect, it } from 'vitest';
import {
  DURABLE_ACK_INTENT_STORAGE_KEY,
  OUTBOX_STORAGE_KEY,
  clearPerAccountOutboxStorage,
  createOutboxMessage,
  removeAckedFromOutbox,
} from './delivery';
import {
  MAX_DIAGNOSTICS_TIMELINE_EVENTS,
  appendDiagnosticTimeline,
  applyDiagnosticDelta,
  deriveStunStatus,
  deriveTurnStatus,
  diagnosticsRef,
  formatTransportHealthStatus,
  incrementDiagnostics,
  normalizeDiagnosticReason,
  recordRejectedReason,
  sanitizeDiagnosticsCounters,
  sanitizeHealthStatus,
  sanitizeTimelineEvent,
  updateDiagnosticFields,
} from './diagnostics';
import { INITIAL_DIAGNOSTICS } from './seed';
import type { DiagnosticsCounters } from './types';

const RAW_SECRET = 'secret https://turn.example.invalid/?token=abc message-body-123';

describe('privacy-safe diagnostics helpers', () => {
  it('normalizes arbitrary reason/error text to the fixed allowlist without leaking raw strings', () => {
    expect(normalizeDiagnosticReason('replay')).toBe('duplicate');
    expect(normalizeDiagnosticReason('duplicate_message')).toBe('duplicate');
    expect(normalizeDiagnosticReason('signature_invalid')).toBe('invalid_signature');
    expect(normalizeDiagnosticReason('invalid_signature')).toBe('invalid_signature');
    expect(normalizeDiagnosticReason('timeout')).toBe('timeout');
    expect(normalizeDiagnosticReason('relay_config_error')).toBe('relay_config_invalid');
    expect(normalizeDiagnosticReason(RAW_SECRET)).toBe('other');
    expect(normalizeDiagnosticReason('')).toBe('other');
    expect(normalizeDiagnosticReason(null)).toBe('other');
    expect(normalizeDiagnosticReason('__proto__')).toBe('other');
  });

  it('records rejectedByReason using normalized aliases and drops unsafe keys when sanitizing', () => {
    let diag: DiagnosticsCounters = { ...INITIAL_DIAGNOSTICS };
    diag = recordRejectedReason(diag, 'replay');
    diag = recordRejectedReason(diag, 'duplicate');
    diag = recordRejectedReason(diag, 'invalid_signature');
    diag = recordRejectedReason(diag, RAW_SECRET);
    expect(diag.rejectedByReason).toEqual({
      duplicate: 2,
      invalid_signature: 1,
      other: 1,
    });

    const loaded = sanitizeDiagnosticsCounters({
      ...diag,
      rejectedByReason: {
        replay: 2,
        duplicate: 3,
        'https://secret.invalid/x': 4,
        negative: -10,
        zero: 0,
      },
      lastTransportErrorCode: RAW_SECRET,
    });
    expect(loaded.rejectedByReason).toEqual({ duplicate: 5, other: 4 });
    expect(loaded.lastTransportErrorCode).toBe('other');
    expect(JSON.stringify(loaded)).not.toContain('secret.invalid');
  });

  it('hashes references and strips raw/unknown timeline fields', () => {
    const clean = sanitizeTimelineEvent({
      stage: 'send_result',
      atMs: 1_700_000_000_000,
      direction: 'out',
      roomRef: 'room-secret-123',
      messageRef: 'message-secret-456',
      peerRef: 'peer-secret-789',
      pathKind: 'https://raw.invalid/path',
      lane: 'not-a-lane',
      reason: RAW_SECRET,
      durationMs: 42.7,
      count: 3,
      // Extra fields must never survive sanitization.
      body: RAW_SECRET,
      rawError: RAW_SECRET,
    } as Parameters<typeof sanitizeTimelineEvent>[0] & Record<string, unknown>);

    expect(clean).not.toBeNull();
    const event = clean!;
    expect(event.stage).toBe('send_result');
    expect(event.pathKind).toBe('unknown');
    expect(event.lane).toBe('unknown');
    expect(event.reason).toBe('other');
    expect(event.durationMs).toBe(43);
    expect(event.count).toBe(3);
    expect(event.roomRef).toMatch(/^h[0-9a-f]{12}$/);
    expect(event.messageRef).toMatch(/^h[0-9a-f]{12}$/);
    expect(event.peerRef).toMatch(/^h[0-9a-f]{12}$/);
    expect(event.roomRef).toBe(diagnosticsRef('room-secret-123'));
    expect(event.roomRef).not.toBe('room-secret-123');
    const serialized = JSON.stringify(event);
    expect(serialized).not.toContain('room-secret-123');
    expect(serialized).not.toContain('message-secret-456');
    expect(serialized).not.toContain('peer-secret-789');
    expect(serialized).not.toContain('secret.invalid');
    expect(serialized).not.toContain('message-body-123');
    expect(serialized).not.toContain('rawError');

    expect(
      sanitizeTimelineEvent({
        stage: 'https://not-allowed',
        atMs: 1,
      } as unknown as Parameters<typeof sanitizeTimelineEvent>[0]),
    ).toBeNull();
  });

  it('hard-bounds the recent pipeline timeline and accounts for evicted events', () => {
    let diag: DiagnosticsCounters = { ...INITIAL_DIAGNOSTICS, messageTimeline: [] };
    const total = MAX_DIAGNOSTICS_TIMELINE_EVENTS + 7;
    for (let i = 0; i < total; i += 1) {
      diag = appendDiagnosticTimeline(diag, {
        stage: 'send_attempt',
        atMs: 1_700_000_000_000 + i,
        direction: 'out',
        messageRef: `msg-${i}`,
      });
    }
    expect(diag.messageTimeline).toHaveLength(MAX_DIAGNOSTICS_TIMELINE_EVENTS);
    expect(diag.timelineDropped).toBe(7);
    expect(diag.messageTimeline?.[0].atMs).toBe(1_700_000_000_000 + 7);
    expect(diag.messageTimeline?.[diag.messageTimeline!.length - 1].atMs).toBe(
      1_700_000_000_000 + total - 1,
    );

    const sanitized = sanitizeDiagnosticsCounters({
      ...diag,
      messageTimeline: [
        ...Array.from({ length: 10 }, (_, i) => ({
          stage: 'send_attempt',
          atMs: 1_700_000_100_000 + i,
          // Bypass TS to simulate persisted raw identifiers.
          messageRef: `persisted-msg-${i}`,
        })),
      ],
    } as unknown as Partial<DiagnosticsCounters>);
    expect(sanitized.messageTimeline).toHaveLength(10);
    expect(sanitized.timelineDropped).toBe(7);
    expect(JSON.stringify(sanitized.messageTimeline)).not.toContain('persisted-msg');
  });

  it('translates pure-ingestion counter deltas without dropping concurrently appended timeline events', () => {
    const before: DiagnosticsCounters = { ...INITIAL_DIAGNOSTICS, messageTimeline: [] };
    const after: DiagnosticsCounters = {
      ...before,
      droppedDuplicate: before.droppedDuplicate + 1,
      droppedInvalidSignature: before.droppedInvalidSignature + 2,
      rejectedByReason: { duplicate: 1, invalid_signature: 2 },
      lastVerifiedMessageAtMs: 1_700_000_000_000,
    };
    let latest = appendDiagnosticTimeline(
      incrementDiagnostics({ ...before }, { sendAttempts: 1, p2pDials: 2 }),
      { stage: 'p2p_dial', direction: 'out', pathKind: 'native_p2p', reason: 'ready' },
    );
    latest = applyDiagnosticDelta(latest, before, after);
    expect(latest.sendAttempts).toBe(1);
    expect(latest.p2pDials).toBe(2);
    expect(latest.droppedDuplicate).toBe(before.droppedDuplicate + 1);
    expect(latest.droppedInvalidSignature).toBe(before.droppedInvalidSignature + 2);
    expect(latest.rejectedByReason).toEqual({ duplicate: 1, invalid_signature: 2 });
    expect(latest.messageTimeline).toHaveLength(1);
    expect(latest.messageTimeline?.[0].stage).toBe('p2p_dial');
  });

  it('keeps transport health fixed to status codes and never stores raw error strings', () => {
    expect(deriveTurnStatus('disabled', [], RAW_SECRET)).toBe('disabled');
    expect(deriveTurnStatus('custom', ['turn:example'], null)).toBe('configured');
    expect(deriveTurnStatus('custom', [], 'timeout')).toBe('failed');
    expect(deriveTurnStatus('never-configured', undefined, null)).toBe('unknown');

    expect(deriveStunStatus(['192.0.2.10:4000'], null)).toBe('ready');
    expect(deriveStunStatus([], 'stun timeout')).toBe('failed');
    expect(deriveStunStatus([], null)).toBe('unknown');

    expect(formatTransportHealthStatus(sanitizeHealthStatus('ready'))).toBe('Ready');
    expect(formatTransportHealthStatus(sanitizeHealthStatus(RAW_SECRET))).toBe('Unknown');
    expect(formatTransportHealthStatus('failed')).toBe('Failed');

    const updated = updateDiagnosticFields({ ...INITIAL_DIAGNOSTICS }, {
      turnStatus: 'configured',
      stunStatus: 'ready',
      lastTransportErrorCode: RAW_SECRET,
      ackLastLatencyMs: 123.6,
      lastNetworkTransitionAtMs: 1_700_000_000_000,
    });
    expect(updated.turnStatus).toBe('configured');
    expect(updated.stunStatus).toBe('ready');
    expect(updated.lastTransportErrorCode).toBe('other');
    expect(updated.ackLastLatencyMs).toBe(124);
    expect(updated.lastNetworkTransitionAtMs).toBe(1_700_000_000_000);
    expect(JSON.stringify(updated)).not.toContain('token=abc');
  });

  it('clears persisted outbox and durable ACK storage for per-account reset', () => {
    const removed: string[] = [];
    clearPerAccountOutboxStorage({
      removeItem: (key: string) => {
        removed.push(key);
      },
    });
    expect(removed).toEqual([OUTBOX_STORAGE_KEY, DURABLE_ACK_INTENT_STORAGE_KEY]);
    expect(removed).toContain('devchat:outbox:v1');
    expect(removed).toContain('devchat:durable_ack_intents');

    const attempted: string[] = [];
    clearPerAccountOutboxStorage({
      removeItem: (key: string) => {
        attempted.push(key);
        if (key === OUTBOX_STORAGE_KEY) throw new Error('storage blocked');
      },
    });
    expect(attempted).toEqual([OUTBOX_STORAGE_KEY, DURABLE_ACK_INTENT_STORAGE_KEY]);

    const outbox = [
      createOutboxMessage(
        'room-1',
        'msg-1',
        'alice',
        1,
        1,
        '{}',
        2,
        ['bob'],
        true,
        1_000,
      ),
    ];
    expect(removeAckedFromOutbox(outbox, 'msg-1')).toHaveLength(0);
    expect(removeAckedFromOutbox(outbox, 'other')).toHaveLength(1);
  });
});
