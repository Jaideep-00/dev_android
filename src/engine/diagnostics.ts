import type {
  DiagnosticsCounters,
  MessageTimelineEvent,
  MessageTimelineStage,
  TransportHealthStatus,
} from './types';

/**
 * Privacy-safe diagnostics helpers.
 *
 * Everything persisted or exported through DiagnosticsCounters goes through
 * these helpers: reasons are collapsed to a fixed allowlist, peer/message/room
 * IDs are reduced to short non-reversible hashes, and the recent event timeline
 * is hard-bounded. Raw error text, message bodies, keys, passwords and URLs
 * never enter the counters or timeline.
 */

export const MAX_DIAGNOSTICS_TIMELINE_EVENTS = 80;

export type NumericDiagnosticsKey = {
  [K in keyof DiagnosticsCounters]-?: DiagnosticsCounters[K] extends number | undefined ? K : never;
}[keyof DiagnosticsCounters];

const NUMERIC_COUNTER_KEYS: ReadonlySet<string> = new Set<NumericDiagnosticsKey>([
  'droppedDuplicate',
  'droppedInvalidSignature',
  'droppedUnknownAuthor',
  'droppedRemovedAuthor',
  'droppedOversized',
  'droppedOther',
  'relayReceiptsForwarded',
  'relayReceiptsQueued',
  'relayReceiptsFailed',
  'ackIntentsPending',
  'ackIntentsFailed',
  'p2pDials',
  'p2pDelivered',
  'p2pFailed',
  'p2pTimeouts',
  'p2pQueued',
  'p2pQueueFull',
  'sendAttempts',
  'sendTransportErrors',
  'ackSent',
  'ackSendFailed',
  'ackReceived',
  'ackValidated',
  'ackRejected',
  'ackLatencyTotalMs',
  'ackLatencySamples',
  'ackLastLatencyMs',
  'spoolDeferred',
  'spoolDeferredOverflow',
  'spoolPageUnreadable',
  'spoolRecovered',
  'spoolAcked',
  'outboxPending',
  'outboxFailed',
  'networkChangeEvents',
  'networkPollDetectedChanges',
  'rendezvousAnnounceAttempts',
  'rendezvousAnnounceSuccesses',
  'rendezvousAnnounceFailures',
  'rendezvousLookupAttempts',
  'rendezvousLookupHits',
  'rendezvousLookupFailures',
  'relayConfigErrors',
  'lastNetworkTransitionAtMs',
  'lastVerifiedMessageAtMs',
  'lastAckSentAtMs',
  'timelineDropped',
]);

const TIMELINE_STAGES: ReadonlySet<string> = new Set<MessageTimelineStage>([
  'send_attempt',
  'send_result',
  'p2p_dial',
  'p2p_queued',
  'control_queue_full',
  'rust_verified',
  'rust_rejected',
  'rust_held',
  'unknown_sender_needs_log_sync',
  'spool_deferred',
  'spool_deferred_overflow',
  'spool_page_unreadable',
  'spool_ack_sent',
  'ingest_accepted',
  'ingest_dropped',
  'ack_sent',
  'ack_send_failed',
  'ack_validated',
  'ack_rejected',
  'outbox_retry',
  'network_change',
  'rendezvous_announce',
  'rendezvous_lookup',
  'relay_config',
  'error',
]);

const REASON_ALIASES: Record<string, string> = {
  // JS ingestion / local rejection reasons
  duplicate: 'duplicate',
  duplicate_message: 'duplicate',
  duplicate_replay: 'duplicate',
  replay: 'duplicate',
  invalid_signature: 'invalid_signature',
  signature_invalid: 'invalid_signature',
  unknown_author: 'unknown_author',
  removed_author: 'removed_author',
  removed_peer: 'removed_author',
  stale_epoch: 'stale_epoch',
  invalid_epoch: 'stale_epoch',
  future_epoch: 'future_epoch',
  oversized_body: 'oversized_packet',
  oversized_packet: 'oversized_packet',
  oversized: 'oversized_packet',
  invalid_sequence: 'invalid_sequence',
  wrong_room: 'invalid_room',
  invalid_room: 'invalid_room',
  unknown_message: 'unknown_message',
  missing_room_key: 'missing_room_key',
  decryption_failed: 'decryption_failed',
  rate_limited: 'rate_limited',
  queue_backpressure: 'backpressure',
  backpressure: 'backpressure',
  persistence_failed: 'persistence_failed',
  expired_timestamp: 'expired_timestamp',
  malformed_structure: 'malformed_packet',
  malformed_packet: 'malformed_packet',
  malformed: 'malformed_packet',
  unsupported_protocol: 'unsupported_protocol',
  invalid_payload_schema: 'invalid_payload_schema',
  // Transport / queue / ACK / spool / config codes
  queue_full: 'queue_full',
  timeout: 'timeout',
  ack_timeout: 'timeout',
  peer_timeout: 'peer_timeout',
  network_error: 'network_error',
  network_unreachable: 'network_error',
  http_error: 'network_error',
  tls_error: 'network_error',
  transport_error: 'transport_error',
  send_failed: 'send_failed',
  ack_failed: 'ack_failed',
  invalid_ack: 'invalid_ack',
  config_invalid: 'config_invalid',
  relay_config_error: 'relay_config_invalid',
  relay_config_invalid: 'relay_config_invalid',
  rendezvous_config_error: 'config_invalid',
  rendezvous_failed: 'rendezvous_failed',
  rendezvous_announce_failed: 'rendezvous_failed',
  rendezvous_lookup_failed: 'rendezvous_failed',
  spool_overflow: 'spool_overflow',
  spool_unreadable: 'spool_unreadable',
  invalid_spool_record: 'spool_unreadable',
  no_hint: 'no_hint',
  no_peer_hint: 'no_hint',
  no_dialable_addrs: 'no_dialable_addrs',
  deferred: 'deferred',
  spool_recovered: 'spool_recovered',
  relay_unavailable: 'relay_unavailable',
  not_configured: 'not_configured',
  ready: 'ready',
  failed: 'failed',
  turn_failed: 'failed',
  stun_failed: 'failed',
  disabled: 'disabled',
  configured: 'configured',
  queued: 'queued',
  held: 'held',
  network_changed: 'network_changed',
  offline: 'offline',
  online: 'online',
  other: 'other',
  unknown: 'other',
  error: 'other',
};

const CANONICAL_REASONS: ReadonlySet<string> = new Set(Object.values(REASON_ALIASES));

const PATH_KINDS: ReadonlySet<string> = new Set([
  'lan_direct',
  'lan',
  'udp',
  'tcp',
  'direct',
  'direct_ipv4',
  'direct_ipv6',
  'native_p2p',
  'p2p',
  'peer_relay',
  'external_relay',
  'turn',
  'stun',
  'relay',
  'lan_ok',
  'p2p_ok',
  'transport_error',
  'unknown',
]);

const LANES: ReadonlySet<string> = new Set([
  'data',
  'control',
  'hello',
  'sync',
  'ack',
  'relay',
  'file',
  'unknown',
]);

function clampInt(value: unknown, max: number = 1_000_000_000): number {
  if (typeof value !== 'number' || !Number.isFinite(value) || value <= 0) return 0;
  return Math.min(max, Math.floor(value));
}

/** Collapse any reason/error string to a fixed, privacy-safe reason code. */
export function normalizeDiagnosticReason(raw: unknown): string {
  if (typeof raw !== 'string') return 'other';
  const key = raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .slice(0, 64);
  if (!key) return 'other';
  if (REASON_ALIASES[key]) return REASON_ALIASES[key];
  return CANONICAL_REASONS.has(key) ? key : 'other';
}

function fnv1a(input: string, seed: number): number {
  let hash = seed >>> 0;
  for (let i = 0; i < input.length; i += 1) {
    hash ^= input.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash >>> 0;
}

/**
 * Non-reversible short reference for a message/room/peer ID. Stable for the
 * lifetime of the diagnostics counters so events can be correlated without
 * exposing identifiers or plaintext.
 */
export function diagnosticsRef(value: unknown): string | undefined {
  if (typeof value !== 'string' && typeof value !== 'number') return undefined;
  const text = String(value);
  if (!text) return undefined;
  const a = fnv1a(text, 0x811c9dc5).toString(16).padStart(8, '0');
  const b = fnv1a(`devchat:${text}:ref`, 0x9e3779b9)
    .toString(16)
    .padStart(8, '0')
    .slice(0, 4);
  return `h${a}${b}`;
}

export function normalizePathKind(raw: unknown): string {
  if (typeof raw !== 'string') return 'unknown';
  const key = raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '');
  return PATH_KINDS.has(key) ? key : 'unknown';
}

export function normalizeLane(raw: unknown): string {
  if (typeof raw !== 'string') return 'unknown';
  const key = raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '');
  return LANES.has(key) ? key : 'unknown';
}

export type DiagnosticTimelineInput = Omit<MessageTimelineEvent, 'atMs'> & {
  atMs?: number;
};

/** Sanitize one timeline input; returns null when the stage is not allowlisted. */
export function sanitizeTimelineEvent(
  input: Partial<MessageTimelineEvent> | DiagnosticTimelineInput,
): MessageTimelineEvent | null {
  if (!input || typeof input !== 'object' || typeof input.stage !== 'string') return null;
  if (!TIMELINE_STAGES.has(input.stage)) return null;
  const atMs =
    typeof input.atMs === 'number' && Number.isFinite(input.atMs) && input.atMs > 0
      ? Math.floor(input.atMs)
      : Date.now();
  const event: MessageTimelineEvent = {
    atMs,
    stage: input.stage as MessageTimelineStage,
  };
  if (input.direction === 'in' || input.direction === 'out' || input.direction === 'local') {
    event.direction = input.direction;
  }
  const messageRef = diagnosticsRef(input.messageRef);
  if (messageRef) event.messageRef = messageRef;
  const roomRef = diagnosticsRef(input.roomRef);
  if (roomRef) event.roomRef = roomRef;
  const peerRef = diagnosticsRef(input.peerRef);
  if (peerRef) event.peerRef = peerRef;
  if (input.pathKind !== undefined) event.pathKind = normalizePathKind(input.pathKind);
  if (input.lane !== undefined) event.lane = normalizeLane(input.lane);
  if (input.reason !== undefined) event.reason = normalizeDiagnosticReason(input.reason);
  if (
    typeof input.durationMs === 'number' &&
    Number.isFinite(input.durationMs) &&
    input.durationMs >= 0
  ) {
    event.durationMs = Math.min(24 * 60 * 60 * 1000, Math.round(input.durationMs));
  }
  if (typeof input.count === 'number' && Number.isFinite(input.count)) {
    event.count = clampInt(input.count, 1_000_000);
  }
  if (typeof input.directAddrCount === 'number' && Number.isFinite(input.directAddrCount)) {
    event.directAddrCount = clampInt(input.directAddrCount, 1024);
  }
  if (typeof input.relayedCandidate === 'boolean') {
    event.relayedCandidate = input.relayedCandidate;
  }
  if (typeof input.relayUrlConfigured === 'boolean') {
    event.relayUrlConfigured = input.relayUrlConfigured;
  }
  return event;
}

/** Append bounded pipeline events to the timeline, counting evicted old rows. */
export function appendDiagnosticTimeline(
  diag: DiagnosticsCounters,
  events: DiagnosticTimelineInput | DiagnosticTimelineInput[],
): DiagnosticsCounters {
  const list = Array.isArray(events) ? events : [events];
  const sanitized: MessageTimelineEvent[] = [];
  for (const item of list) {
    const clean = sanitizeTimelineEvent(item);
    if (clean) sanitized.push(clean);
  }
  if (sanitized.length === 0) return diag;
  const existing = Array.isArray(diag.messageTimeline) ? diag.messageTimeline : [];
  const combined = [...existing, ...sanitized];
  const overflow = Math.max(0, combined.length - MAX_DIAGNOSTICS_TIMELINE_EVENTS);
  const bounded = overflow > 0 ? combined.slice(overflow) : combined;
  return {
    ...diag,
    messageTimeline: bounded,
    timelineDropped: clampInt((diag.timelineDropped ?? 0) + overflow),
  };
}

/** Increment allowlisted numeric counters (ignores unknown/invalid keys). */
export function incrementDiagnostics(
  diag: DiagnosticsCounters,
  increments: Partial<Record<NumericDiagnosticsKey, number>>,
): DiagnosticsCounters {
  let next: DiagnosticsCounters | null = null;
  for (const [key, rawDelta] of Object.entries(increments)) {
    if (!NUMERIC_COUNTER_KEYS.has(key)) continue;
    const delta = typeof rawDelta === 'number' && Number.isFinite(rawDelta) ? Math.floor(rawDelta) : 0;
    if (delta === 0) continue;
    if (!next) next = { ...diag };
    const current = (next[key as NumericDiagnosticsKey] as number | undefined) ?? 0;
    const updated = delta < 0 ? Math.max(0, current + delta) : current + delta;
    (next[key as NumericDiagnosticsKey] as number) = clampInt(updated);
  }
  return next ?? diag;
}

export interface DiagnosticFieldPatch {
  turnStatus?: TransportHealthStatus;
  stunStatus?: TransportHealthStatus;
  lastTransportErrorCode?: string | null;
  lastNetworkTransitionAtMs?: number;
  lastVerifiedMessageAtMs?: number;
  lastAckSentAtMs?: number;
  ackLastLatencyMs?: number;
}

/** Update allowlisted scalar fields (health codes and timestamps) safely. */
export function updateDiagnosticFields(
  diag: DiagnosticsCounters,
  patch: DiagnosticFieldPatch,
): DiagnosticsCounters {
  let next: DiagnosticsCounters | null = null;
  const ensure = (): DiagnosticsCounters => {
    if (!next) next = { ...diag };
    return next;
  };
  if (patch.turnStatus !== undefined) {
    ensure().turnStatus = sanitizeHealthStatus(patch.turnStatus);
  }
  if (patch.stunStatus !== undefined) {
    ensure().stunStatus = sanitizeHealthStatus(patch.stunStatus);
  }
  if (patch.lastTransportErrorCode !== undefined) {
    if (patch.lastTransportErrorCode === null) {
      const n = ensure();
      delete n.lastTransportErrorCode;
    } else {
      ensure().lastTransportErrorCode = normalizeDiagnosticReason(patch.lastTransportErrorCode);
    }
  }
  if (typeof patch.ackLastLatencyMs === 'number' && Number.isFinite(patch.ackLastLatencyMs) && patch.ackLastLatencyMs >= 0) {
    ensure().ackLastLatencyMs = Math.min(24 * 60 * 60 * 1000, Math.round(patch.ackLastLatencyMs));
  }
  for (const key of [
    'lastNetworkTransitionAtMs',
    'lastVerifiedMessageAtMs',
    'lastAckSentAtMs',
  ] as const) {
    const value = patch[key];
    if (typeof value === 'number' && Number.isFinite(value) && value > 0) {
      ensure()[key] = Math.min(9_999_999_999_999, Math.floor(value));
    }
  }
  return next ?? diag;
}

/** Record a normalized rejection reason count without touching drop buckets. */
export function recordRejectedReason(
  diag: DiagnosticsCounters,
  rawReason: unknown,
): DiagnosticsCounters {
  const reason = normalizeDiagnosticReason(rawReason);
  const prev = diag.rejectedByReason ?? {};
  const nextReasons: Record<string, number> = {};
  for (const [key, value] of Object.entries(prev)) {
    if (!CANONICAL_REASONS.has(key)) continue;
    if (typeof value !== 'number' || !Number.isFinite(value) || value <= 0) continue;
    nextReasons[key] = clampInt(value);
  }
  nextReasons[reason] = clampInt((nextReasons[reason] ?? 0) + 1);
  return { ...diag, rejectedByReason: nextReasons };
}

/**
 * Translate counter differences produced by pure ingestion into the latest
 * React diagnostics state, preserving any timeline events appended meanwhile.
 */
export function applyDiagnosticDelta(
  latest: DiagnosticsCounters,
  before: DiagnosticsCounters,
  after: DiagnosticsCounters,
): DiagnosticsCounters {
  let next: DiagnosticsCounters | null = null;
  for (const key of NUMERIC_COUNTER_KEYS) {
    if (key === 'timelineDropped') continue;
    const k = key as NumericDiagnosticsKey;
    const b = (before[k] as number | undefined) ?? 0;
    const a = (after[k] as number | undefined) ?? 0;
    const delta = a - b;
    if (delta === 0) continue;
    if (!next) next = { ...latest };
    const current = (next[k] as number | undefined) ?? 0;
    (next[k] as number) = clampInt(delta < 0 ? Math.max(0, current + delta) : current + delta);
  }
  const beforeReasons = before.rejectedByReason ?? {};
  const afterReasons = after.rejectedByReason ?? {};
  const reasonKeys = new Set([...Object.keys(beforeReasons), ...Object.keys(afterReasons)]);
  for (const key of reasonKeys) {
    const delta = (afterReasons[key] ?? 0) - (beforeReasons[key] ?? 0);
    if (delta === 0) continue;
    if (!next) next = { ...latest };
    const prev = next.rejectedByReason ?? {};
    const updated = Math.max(0, (prev[key] ?? 0) + delta);
    next.rejectedByReason = { ...prev, [key]: clampInt(updated) };
  }
  return next ?? latest;
}

/** Sanitize counters loaded from storage/migration (removes raw/unknown values). */
export function sanitizeDiagnosticsCounters(
  input: Partial<DiagnosticsCounters> | null | undefined,
): DiagnosticsCounters {
  const src = input && typeof input === 'object' ? input : {};
  const out: DiagnosticsCounters = {
    droppedDuplicate: clampInt(src.droppedDuplicate),
    droppedInvalidSignature: clampInt(src.droppedInvalidSignature),
    droppedUnknownAuthor: clampInt(src.droppedUnknownAuthor),
    droppedRemovedAuthor: clampInt(src.droppedRemovedAuthor),
    droppedOversized: clampInt(src.droppedOversized),
    droppedOther: clampInt(src.droppedOther),
  };
  for (const key of NUMERIC_COUNTER_KEYS) {
    if (
      key === 'droppedDuplicate' ||
      key === 'droppedInvalidSignature' ||
      key === 'droppedUnknownAuthor' ||
      key === 'droppedRemovedAuthor' ||
      key === 'droppedOversized' ||
      key === 'droppedOther' ||
      key === 'timelineDropped'
    ) {
      continue;
    }
    const raw = (src as Record<string, unknown>)[key];
    if (typeof raw === 'number' && Number.isFinite(raw)) {
      (out as unknown as Record<string, number>)[key] = clampInt(raw);
    }
  }
  if (src.turnStatus !== undefined) {
    out.turnStatus = sanitizeHealthStatus(src.turnStatus);
  }
  if (src.stunStatus !== undefined) {
    out.stunStatus = sanitizeHealthStatus(src.stunStatus);
  }
  if (src.lastTransportErrorCode !== undefined) {
    out.lastTransportErrorCode = normalizeDiagnosticReason(src.lastTransportErrorCode);
  }
  const reasons: Record<string, number> = {};
  if (src.rejectedByReason && typeof src.rejectedByReason === 'object') {
    for (const [rawKey, rawCount] of Object.entries(src.rejectedByReason)) {
      if (typeof rawCount !== 'number' || !Number.isFinite(rawCount) || rawCount <= 0) continue;
      const key = normalizeDiagnosticReason(rawKey);
      reasons[key] = clampInt((reasons[key] ?? 0) + Math.floor(rawCount));
    }
  }
  out.rejectedByReason = reasons;
  const timeline: MessageTimelineEvent[] = [];
  if (Array.isArray(src.messageTimeline)) {
    for (const item of src.messageTimeline) {
      const clean = sanitizeTimelineEvent(item ?? {});
      if (clean) timeline.push(clean);
    }
  }
  const overflow = Math.max(0, timeline.length - MAX_DIAGNOSTICS_TIMELINE_EVENTS);
  out.messageTimeline = overflow > 0 ? timeline.slice(overflow) : timeline;
  out.timelineDropped = clampInt((src.timelineDropped ?? 0) + overflow);
  return out;
}

export function sanitizeHealthStatus(raw: unknown): TransportHealthStatus {
  return raw === 'unknown' ||
    raw === 'disabled' ||
    raw === 'configured' ||
    raw === 'ready' ||
    raw === 'failed'
    ? raw
    : 'unknown';
}

/** Derive a fixed TURN/relay health code without exposing URLs or errors. */
export function deriveTurnStatus(
  relayMode: string | undefined,
  relayUrls: readonly string[] | undefined,
  p2pError?: string | null,
): TransportHealthStatus {
  if (relayMode === 'disabled') return 'disabled';
  if (p2pError) return 'failed';
  if (relayUrls && relayUrls.length > 0) return 'configured';
  if (relayMode === 'custom' || relayMode === 'default_public') return 'configured';
  return 'unknown';
}

/** Derive a fixed STUN/direct-candidate health code without exposing addresses. */
export function deriveStunStatus(
  directAddrs: readonly string[] | undefined,
  p2pError?: string | null,
): TransportHealthStatus {
  if (p2pError) {
    if (/stun|ice|timeout|unreachable|candidate/i.test(p2pError)) return 'failed';
  }
  if (directAddrs && directAddrs.length > 0) return 'ready';
  return 'unknown';
}

/** Format a fixed health code for diagnostics UI (never raw error text). */
export function formatTransportHealthStatus(status: TransportHealthStatus | undefined): string {
  switch (status) {
    case 'disabled':
      return 'Disabled';
    case 'configured':
      return 'Configured';
    case 'ready':
      return 'Ready';
    case 'failed':
      return 'Failed';
    default:
      return 'Unknown';
  }
}
