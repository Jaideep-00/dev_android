/**
 * Relay-side forwarding queue and receipts for one-hop peer relay.
 *
 * A relay that accepts an encrypted envelope must never be treated as having
 * delivered it. This module owns the relay-side lifecycle:
 *
 *   accepted → forwarded (recipient send succeeded)
 *            → queued    (recipient unreachable; bounded retries with backoff)
 *            → failed    (retries exhausted or TTL expired)
 *
 * The queue is temporary, bounded memory — never a message database. The final
 * recipient's authenticated `message_ack` remains the only delivery proof; a
 * `relay_receipt` only reports what the relay itself observed and must never
 * advance a message to `delivered`.
 */

import {
  signPayload,
  verifyPayload,
} from './crypto';
import { stableStringify } from './messageAuth';
import type { AuthorId, Epoch, RoomId } from './types';

/** What the relay actually observed for a relayed frame. */
export type RelayDisposition = 'forwarded' | 'queued' | 'failed';

export const RELAY_RECEIPT_DOMAIN = 'devchat:relay-receipt:v1:';

/** Canonical bytes signed by the relay in a `relay_receipt`. */
export function canonicalRelayReceiptPayload(fields: {
  roomId: RoomId;
  frameId: string;
  originalSenderId: AuthorId;
  /** Final recipient the frame was addressed to. */
  frameTargetId: AuthorId;
  relayId: AuthorId;
  disposition: RelayDisposition;
  reason?: string;
  timestampMs: number;
}): string {
  return (
    RELAY_RECEIPT_DOMAIN +
    stableStringify({
      roomId: fields.roomId,
      frameId: fields.frameId,
      originalSenderId: fields.originalSenderId,
      frameTargetId: fields.frameTargetId,
      relayId: fields.relayId,
      disposition: fields.disposition,
      ...(fields.reason ? { reason: fields.reason } : {}),
      timestampMs: fields.timestampMs,
    })
  );
}

export interface RelayReceiptPacket {
  type: 'relay_receipt';
  /** The relay issuing this receipt. */
  senderId: AuthorId;
  /** The original sender, who receives this receipt. */
  targetId: AuthorId;
  roomId: RoomId;
  /** Frame id from the relayed envelope. */
  frameId: string;
  originalSenderId: AuthorId;
  /** Final recipient the frame was addressed to (from the envelope). */
  frameTargetId: AuthorId;
  disposition: RelayDisposition;
  reason?: string;
  timestampMs: number;
  /** Relay's ECDSA signature over the canonical receipt payload. */
  signatureHex: string;
}

/**
 * Builds a signed `relay_receipt`. Signed by the relay's identity key so the
 * original sender can authenticate who reported the disposition, and the
 * frame's declared recipient is bound into the signature so a relay that
 * redirected the frame elsewhere is detectable.
 */
export async function buildRelayReceiptPacket(params: {
  relayIdentity: { authorId: AuthorId; privateKeyJwk: JsonWebKey };
  roomId: RoomId;
  frameId: string;
  originalSenderId: AuthorId;
  frameTargetId: AuthorId;
  disposition: RelayDisposition;
  reason?: string;
  nowMs?: number;
}): Promise<RelayReceiptPacket> {
  const timestampMs = params.nowMs ?? Date.now();
  const payload = canonicalRelayReceiptPayload({
    roomId: params.roomId,
    frameId: params.frameId,
    originalSenderId: params.originalSenderId,
    frameTargetId: params.frameTargetId,
    relayId: params.relayIdentity.authorId,
    disposition: params.disposition,
    reason: params.reason,
    timestampMs,
  });
  const signatureHex = await signPayload(params.relayIdentity.privateKeyJwk, payload);
  return {
    type: 'relay_receipt',
    senderId: params.relayIdentity.authorId,
    targetId: params.originalSenderId,
    roomId: params.roomId,
    frameId: params.frameId,
    originalSenderId: params.originalSenderId,
    frameTargetId: params.frameTargetId,
    disposition: params.disposition,
    ...(params.reason ? { reason: params.reason } : {}),
    timestampMs,
    signatureHex,
  };
}

export type RelayReceiptVerifyResult =
  | { ok: true }
  | { ok: false; reason: 'invalid_structure' | 'invalid_signature' | 'stale' };

/**
 * Verifies a `relay_receipt` against the issuing relay's trusted identity JWK.
 * `expectedFrameId`/`expectedOriginalSenderId`, when provided, bind the receipt
 * to a frame this peer actually originated.
 */
export async function verifyRelayReceiptPacket(params: {
  packet: RelayReceiptPacket;
  relayPublicKeyJwk: JsonWebKey;
  expectedRelayId?: AuthorId;
  expectedFrameId?: string;
  expectedOriginalSenderId?: AuthorId;
  nowMs?: number;
  maxSkewMs?: number;
}): Promise<RelayReceiptVerifyResult> {
  const { packet } = params;
  const now = params.nowMs ?? Date.now();
  const maxSkewMs = params.maxSkewMs ?? 2 * 60_000;
  if (
    !packet ||
    packet.type !== 'relay_receipt' ||
    typeof packet.frameId !== 'string' ||
    packet.frameId.length === 0 ||
    packet.frameId.length > 200 ||
    (packet.disposition !== 'forwarded' &&
      packet.disposition !== 'queued' &&
      packet.disposition !== 'failed') ||
    typeof packet.timestampMs !== 'number' ||
    !Number.isSafeInteger(packet.timestampMs)
  ) {
    return { ok: false, reason: 'invalid_structure' };
  }
  if (packet.senderId === packet.targetId) {
    return { ok: false, reason: 'invalid_structure' };
  }
  if (params.expectedRelayId !== undefined && packet.senderId !== params.expectedRelayId) {
    return { ok: false, reason: 'invalid_structure' };
  }
  if (params.expectedFrameId !== undefined && packet.frameId !== params.expectedFrameId) {
    return { ok: false, reason: 'invalid_structure' };
  }
  if (
    params.expectedOriginalSenderId !== undefined &&
    packet.originalSenderId !== params.expectedOriginalSenderId
  ) {
    return { ok: false, reason: 'invalid_structure' };
  }
  if (Math.abs(now - packet.timestampMs) > maxSkewMs) {
    return { ok: false, reason: 'stale' };
  }
  const payload = canonicalRelayReceiptPayload({
    roomId: packet.roomId,
    frameId: packet.frameId,
    originalSenderId: packet.originalSenderId,
    frameTargetId: packet.frameTargetId,
    relayId: packet.senderId,
    disposition: packet.disposition,
    reason: packet.reason,
    timestampMs: packet.timestampMs,
  });
  const signatureOk = await verifyPayload(
    params.relayPublicKeyJwk,
    payload,
    packet.signatureHex,
  );
  if (!signatureOk) {
    return { ok: false, reason: 'invalid_signature' };
  }
  return { ok: true };
}

/** Bounded relay forwarding queue configuration. */
export interface RelayForwarderOptions {
  /** Maximum frames held at once. */
  maxEntries?: number;
  /** Maximum combined serialized payload bytes held at once. */
  maxTotalBytes?: number;
  /** How long a queued frame may live before failing. */
  ttlMs?: number;
  /** Retry delays after each failed recipient send. */
  retryDelaysMs?: number[];
}

export interface RelayQueueEntry {
  frameId: string;
  roomId: RoomId;
  epoch: Epoch;
  /** Opaque, still-encrypted inner packet JSON. The relay never decrypts it. */
  innerPacketJson: string;
  targetId: AuthorId;
  originalSenderId: AuthorId;
  enqueuedAtMs: number;
  expiresAtMs: number;
  attempts: number;
  nextAttemptAtMs: number;
}

export type EnqueueResult = 'accepted' | 'duplicate' | 'rejected';

export type AttemptOutcome =
  | { status: 'forwarded' }
  | { status: 'retry'; nextAttemptAtMs: number; attempts: number }
  | { status: 'failed'; reason: string }
  | { status: 'unknown' };

const DEFAULT_MAX_ENTRIES = 32;
const DEFAULT_MAX_TOTAL_BYTES = 192 * 1024;
const DEFAULT_TTL_MS = 5 * 60_000;
const DEFAULT_RETRY_DELAYS_MS = [5_000, 15_000, 45_000];

/**
 * Bounded, in-memory forwarding queue for one relay peer instance.
 * Frames are encrypted payloads addressed to a recipient; this class never
 * inspects or decrypts them.
 */
export class PeerRelayForwarder {
  private readonly queue = new Map<string, RelayQueueEntry>();
  private readonly maxEntries: number;
  private readonly maxTotalBytes: number;
  private readonly ttlMs: number;
  private readonly retryDelaysMs: number[];
  private totalBytes = 0;

  constructor(options: RelayForwarderOptions = {}) {
    this.maxEntries = options.maxEntries ?? DEFAULT_MAX_ENTRIES;
    this.maxTotalBytes = options.maxTotalBytes ?? DEFAULT_MAX_TOTAL_BYTES;
    this.ttlMs = options.ttlMs ?? DEFAULT_TTL_MS;
    this.retryDelaysMs =
      options.retryDelaysMs && options.retryDelaysMs.length > 0
        ? [...options.retryDelaysMs]
        : [...DEFAULT_RETRY_DELAYS_MS];
  }

  get size(): number {
    return this.queue.size;
  }

  get bytes(): number {
    return this.totalBytes;
  }

  /**
   * Accepts a verified relayed frame for deferred delivery. Duplicate frame ids
   * are rejected (the recipient's dedup would drop them anyway), and admission
   * control keeps memory bounded.
   */
  enqueue(
    entry: Omit<RelayQueueEntry, 'enqueuedAtMs' | 'expiresAtMs' | 'attempts' | 'nextAttemptAtMs'>,
    nowMs: number = Date.now(),
  ): EnqueueResult {
    if (this.queue.has(entry.frameId)) {
      return 'duplicate';
    }
    const payloadBytes = entry.innerPacketJson.length;
    if (payloadBytes > this.maxTotalBytes) {
      return 'rejected';
    }
    // Evict expired frames first to make room before refusing new work.
    this.pruneExpired(nowMs);
    if (this.queue.size >= this.maxEntries || this.totalBytes + payloadBytes > this.maxTotalBytes) {
      return 'rejected';
    }
    this.queue.set(entry.frameId, {
      ...entry,
      enqueuedAtMs: nowMs,
      expiresAtMs: nowMs + this.ttlMs,
      attempts: 0,
      nextAttemptAtMs: nowMs,
    });
    this.totalBytes += payloadBytes;
    return 'accepted';
  }

  /** Frames whose next retry is due, oldest first. */
  dueEntries(nowMs: number = Date.now()): RelayQueueEntry[] {
    return [...this.queue.values()]
      .filter((e) => e.nextAttemptAtMs <= nowMs)
      .sort((a, b) => a.nextAttemptAtMs - b.nextAttemptAtMs);
  }

  /** Frames that outlived their TTL and must fail. */
  expiredEntries(nowMs: number = Date.now()): RelayQueueEntry[] {
    return [...this.queue.values()].filter((e) => e.expiresAtMs <= nowMs);
  }

  /**
   * Records the result of one delivery attempt for a frame.
   * Success removes the frame (the recipient's ACK completes delivery
   * independently); failure schedules the next bounded backoff retry.
   */
  recordAttempt(frameId: string, ok: boolean, nowMs: number = Date.now()): AttemptOutcome {
    const entry = this.queue.get(frameId);
    if (!entry) {
      return { status: 'unknown' };
    }
    if (ok) {
      this.remove(frameId);
      return { status: 'forwarded' };
    }
    const attemptIndex = entry.attempts;
    entry.attempts = attemptIndex + 1;
    if (attemptIndex >= this.retryDelaysMs.length) {
      this.remove(frameId);
      return { status: 'failed', reason: 'recipient unreachable after retries' };
    }
    const delay = this.retryDelaysMs[attemptIndex];
    entry.nextAttemptAtMs = nowMs + delay;
    return { status: 'retry', nextAttemptAtMs: entry.nextAttemptAtMs, attempts: entry.attempts };
  }

  /** Removes an expired frame and reports it for a 'failed' receipt. */
  removeExpired(frameId: string): boolean {
    const entry = this.queue.get(frameId);
    if (!entry) return false;
    this.remove(frameId);
    return true;
  }

  remove(frameId: string): void {
    const entry = this.queue.get(frameId);
    if (entry) {
      this.totalBytes = Math.max(0, this.totalBytes - entry.innerPacketJson.length);
      this.queue.delete(frameId);
    }
  }

  pruneExpired(nowMs: number = Date.now()): string[] {
    const expired = this.expiredEntries(nowMs).map((e) => e.frameId);
    for (const frameId of expired) {
      this.remove(frameId);
    }
    return expired;
  }

  clear(): void {
    this.queue.clear();
    this.totalBytes = 0;
  }
}
