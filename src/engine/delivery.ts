import { deriveAuthorId, signPayload, verifyPayload } from './crypto';
import { isValidEcP256PublicJwk } from './keyExchange';
import {
  buildDataPacket,
  getPacketSerializedByteLength,
  MAX_LAN_PACKET_BYTES,
  validateLanWirePacket,
  type LanSendResult,
  type LanWirePacket,
} from './lanChannel';
import type { AuthorId, Epoch, LocalIdentity, Message, RoomData, RoomId, Sequence } from './types';

export const MAX_AUTO_RETRY_ATTEMPTS = 5;
export const BASE_RETRY_DELAY_MS = 1_500;
export const MAX_RETRY_DELAY_MS = 30_000;
export const MAX_RETRY_BATCH = 16;
export const MAX_ACK_RETRY_ATTEMPTS = 16;
export const BASE_ACK_RETRY_DELAY_MS = 2_000;
export const MAX_ACK_RETRY_DELAY_MS = 5 * 60_000;
/**
 * A message is only `sent` (not delivered) until a signed recipient ACK
 * arrives. If no ACK shows up within this window the durable retry loop picks
 * it up again, so a successful socket write can never silently masquerade as
 * delivery.
 */
export const ACK_TIMEOUT_MS = 20_000;

export type MessageAckPacket = Extract<LanWirePacket, { type: 'message_ack' }>;

export type PreparedOutgoingDataPacket =
  | { ok: true; packet: Extract<LanWirePacket, { type: 'data' }>; serializedBytes: number }
  | { ok: false; error: string; serializedBytes?: number };

export function computeRetryDelayMs(attempt: number): number {
  const safeAttempt = Number.isSafeInteger(attempt) && attempt > 0 ? attempt : 1;
  return Math.min(MAX_RETRY_DELAY_MS, BASE_RETRY_DELAY_MS * 2 ** (safeAttempt - 1));
}

export function canonicalMessageAckPayload(fields: {
  roomId: RoomId;
  targetId: AuthorId;
  senderId: AuthorId;
  messageId: string;
  epoch: Epoch;
  sequence: Sequence;
}): string {
  return [
    'devchat-message-ack-v1',
    fields.roomId,
    fields.targetId,
    fields.senderId,
    fields.messageId,
    String(fields.epoch),
    String(fields.sequence),
  ].join(':');
}

/** Builds an ECDSA-signed recipient delivery acknowledgement for an encrypted message. */
export async function buildMessageAckPacket(params: {
  roomId: RoomId;
  targetId: AuthorId;
  messageId: string;
  epoch: Epoch;
  sequence: Sequence;
  senderIdentity: LocalIdentity;
}): Promise<MessageAckPacket> {
  const { roomId, targetId, messageId, epoch, sequence, senderIdentity } = params;
  if (!senderIdentity || senderIdentity.authorId === targetId) {
    throw new Error('Cannot acknowledge your own message');
  }
  if (messageId !== `${targetId}:${sequence}`) {
    throw new Error('Message ID does not match target author and sequence');
  }
  if (!Number.isSafeInteger(epoch) || epoch <= 0 || !Number.isSafeInteger(sequence) || sequence <= 0) {
    throw new Error('Invalid epoch or sequence for message acknowledgement');
  }
  if (!isValidEcP256PublicJwk(senderIdentity.publicKeyJwk)) {
    throw new Error('Sender identity has no valid EC P-256 public key');
  }
  const derived = await deriveAuthorId(senderIdentity.publicKeyJwk);
  if (derived !== senderIdentity.authorId) {
    throw new Error('Sender author id does not match public key');
  }

  const signatureHex = await signPayload(
    senderIdentity.privateKeyJwk,
    canonicalMessageAckPayload({
      roomId,
      targetId,
      senderId: senderIdentity.authorId,
      messageId,
      epoch,
      sequence,
    }),
  );

  return {
    type: 'message_ack',
    senderId: senderIdentity.authorId,
    targetId,
    roomId,
    messageId,
    epoch,
    sequence,
    signatureHex,
  };
}

/** Verifies recipient membership, key binding, message ownership, epoch, and ECDSA signature. */
export async function verifyMessageAckPacket(params: {
  room: RoomData;
  packet: MessageAckPacket;
}): Promise<boolean> {
  const { room, packet } = params;
  if (packet.roomId !== room.roomId) return false;
  if (packet.senderId === packet.targetId) return false;
  if (!Number.isSafeInteger(packet.epoch) || packet.epoch <= 0) return false;
  if (!Number.isSafeInteger(packet.sequence) || packet.sequence <= 0) return false;
  if (packet.messageId !== `${packet.targetId}:${packet.sequence}`) return false;

  const sender = room.members[packet.senderId];
  if (!sender || sender.status !== 'active' || !isValidEcP256PublicJwk(sender.publicKeyJwk)) {
    return false;
  }
  if (sender.removedEpoch !== undefined && packet.epoch >= sender.removedEpoch) {
    return false;
  }

  const msg = room.messages[packet.messageId];
  if (!msg || msg.authorId !== packet.targetId) return false;
  if (msg.epoch !== packet.epoch || msg.sequence !== packet.sequence) return false;

  try {
    const derived = await deriveAuthorId(sender.publicKeyJwk);
    if (derived !== packet.senderId) return false;
  } catch {
    return false;
  }

  return verifyPayload(
    sender.publicKeyJwk,
    canonicalMessageAckPayload(packet),
    packet.signatureHex,
  );
}

/**
 * Records a verified recipient acknowledgement idempotently.
 * Handles duplicate acknowledgements without double-counting.
 */
export function applyMessageAckToRoom(
  room: RoomData,
  ackSenderId: AuthorId,
  messageId: string,
): RoomData {
  const existing = room.messages[messageId];
  if (!existing || ackSenderId === existing.authorId) return room;

  const member = room.members[ackSenderId];
  if (!member || member.status !== 'active') return room;
  if (member.removedEpoch !== undefined && existing.epoch >= member.removedEpoch) {
    return room;
  }

  const prevAcked = Array.isArray(existing.ackedBy) ? existing.ackedBy : [];
  if (
    prevAcked.includes(ackSenderId) &&
    existing.deliveryStatus === 'delivered' &&
    existing.deliveredTo === prevAcked.length
  ) {
    return room;
  }

  const nextAcked = prevAcked.includes(ackSenderId)
    ? prevAcked
    : [...prevAcked, ackSenderId];

  const updated: Message = {
    ...existing,
    ackedBy: nextAcked,
    deliveryStatus: 'delivered',
    deliveredTo: nextAcked.length,
  };
  delete updated.deliveryError;
  delete updated.nextRetryAtMs;

  return {
    ...room,
    messages: { ...room.messages, [messageId]: updated },
  };
}

/**
 * Validates and builds an outgoing encrypted wire packet from a Message without
 * mutating any sequence numbers, ciphertext, or signatures.
 */
export function prepareDataPacketForSend(
  senderId: AuthorId,
  roomId: RoomId,
  msg: Message,
): PreparedOutgoingDataPacket {
  const packet = buildDataPacket(senderId, roomId, msg);
  const serializedBytes = getPacketSerializedByteLength(packet);
  if (serializedBytes === null || serializedBytes > MAX_LAN_PACKET_BYTES) {
    return {
      ok: false,
      ...(serializedBytes !== null ? { serializedBytes } : {}),
      error: `Encrypted message packet (${serializedBytes !== null ? `${serializedBytes.toLocaleString()} bytes` : 'invalid'}) exceeds the ${MAX_LAN_PACKET_BYTES.toLocaleString()}-byte UDP limit.`,
    };
  }
  if (!validateLanWirePacket(packet)) {
    return {
      ok: false,
      serializedBytes,
      error: 'Encrypted message packet failed wire validation and cannot be transmitted.',
    };
  }
  return { ok: true, packet, serializedBytes };
}

/** Transitions a stored message in `room` to pending before an outbound send or manual retry. */
export function markMessageDeliveryPending(
  room: RoomData,
  msgId: string,
  options: {
    status?: 'pending' | 'sending';
    resetRetries?: boolean;
    bumpRetry?: boolean;
    nowMs?: number;
  } = {},
): RoomData {
  const existing = room.messages[msgId];
  if (!existing) return room;
  const ackedCount = Array.isArray(existing.ackedBy) ? existing.ackedBy.length : 0;
  const nextRetryCount = options.resetRetries
    ? 0
    : options.bumpRetry
      ? (existing.retryCount ?? 0) + 1
      : existing.retryCount;
  const nextMsg: Message = {
    ...existing,
    deliveryStatus: options.status ?? 'pending',
    deliveredTo: ackedCount,
    ...(nextRetryCount !== undefined ? { retryCount: nextRetryCount } : {}),
    ...(options.nowMs !== undefined ? { lastAttemptAtMs: options.nowMs } : {}),
  };
  delete nextMsg.deliveryError;
  delete nextMsg.nextRetryAtMs;
  return {
    ...room,
    messages: { ...room.messages, [msgId]: nextMsg },
  };
}

/**
 * Applies the result of a `BrowserLanMesh.send()` attempt to the stored Message.
 *
 * A successful local broadcast transitions to `'sent'` (awaiting recipient ACKs)
 * or preserves `'delivered'` if verified recipient ACKs have already arrived.
 * Never marks a message `'delivered'` solely from local broadcast success.
 */
export function applySendOutcomeToRoom(
  room: RoomData,
  msgId: string,
  sendRes: LanSendResult,
  _localAuthorId: AuthorId,
  _allPeersOffline: boolean,
  options: {
    nowMs?: number;
    allowAutoRetry?: boolean;
    /** True when the caller already incremented `retryCount` before sending. */
    attemptAlreadyCounted?: boolean;
  } = {},
): RoomData {
  const existing = room.messages[msgId];
  if (!existing) return room;

  const nowMs = options.nowMs ?? Date.now();
  const ackedCount = Array.isArray(existing.ackedBy) ? existing.ackedBy.length : 0;

  if (!sendRes.ok) {
    if (options.allowAutoRetry) {
      const nextAttempt =
        (existing.retryCount ?? 0) + (options.attemptAlreadyCounted ? 0 : 1);
      if (nextAttempt <= MAX_AUTO_RETRY_ATTEMPTS) {
        const queuedMsg: Message = {
          ...existing,
          deliveryStatus: 'pending',
          deliveryError: sendRes.error,
          deliveredTo: ackedCount,
          retryCount: nextAttempt,
          lastAttemptAtMs: nowMs,
          nextRetryAtMs: nowMs + computeRetryDelayMs(nextAttempt),
        };
        return {
          ...room,
          messages: { ...room.messages, [msgId]: queuedMsg },
        };
      }
      const exhaustedMsg: Message = {
        ...existing,
        deliveryStatus: 'failed',
        deliveryError: `${sendRes.error} (stopped after ${MAX_AUTO_RETRY_ATTEMPTS} retries)`,
        deliveredTo: ackedCount,
        retryCount: MAX_AUTO_RETRY_ATTEMPTS,
        lastAttemptAtMs: nowMs,
      };
      delete exhaustedMsg.nextRetryAtMs;
      return {
        ...room,
        messages: { ...room.messages, [msgId]: exhaustedMsg },
      };
    }

    const failedMsg: Message = {
      ...existing,
      deliveryStatus: 'failed',
      deliveryError: sendRes.error,
      deliveredTo: ackedCount,
      lastAttemptAtMs: nowMs,
    };
    delete failedMsg.nextRetryAtMs;
    return {
      ...room,
      messages: { ...room.messages, [msgId]: failedMsg },
    };
  }

  const nextStatus = ackedCount > 0 ? 'delivered' : 'sent';
  const sentMsg: Message = {
    ...existing,
    deliveryStatus: nextStatus,
    deliveredTo: ackedCount,
    lastAttemptAtMs: nowMs,
  };
  delete sentMsg.deliveryError;
  delete sentMsg.nextRetryAtMs;
  return {
    ...room,
    messages: { ...room.messages, [msgId]: sentMsg },
  };
}

/**
 * Returns local-authored messages eligible for bounded automatic retry at `nowMs`,
 * ordered by sequence and capped at `maxBatch`.
 */
export function getMessagesDueForRetry(
  room: RoomData,
  localAuthorId: AuthorId,
  nowMs: number,
  maxBatch: number = MAX_RETRY_BATCH,
): Message[] {
  const selfMember = room.members[localAuthorId];
  if (!selfMember || selfMember.status !== 'active') return [];

  return Object.values(room.messages)
    .filter((msg) => {
      if (msg.authorId !== localAuthorId) return false;
      if (msg.epoch !== room.currentEpoch) return false;
      if ((msg.retryCount ?? 0) > MAX_AUTO_RETRY_ATTEMPTS) return false;

      if (msg.deliveryStatus === 'pending') {
        return msg.nextRetryAtMs === undefined || msg.nextRetryAtMs <= nowMs;
      }
      // A socket write that was never acknowledged must not be treated as
      // delivered: retry it once the ACK window has elapsed.
      if (msg.deliveryStatus === 'sent') {
        const ackedCount = Array.isArray(msg.ackedBy) ? msg.ackedBy.length : 0;
        const attemptedAt = msg.lastAttemptAtMs ?? 0;
        return (
          ackedCount === 0 &&
          attemptedAt > 0 &&
          attemptedAt + ACK_TIMEOUT_MS <= nowMs
        );
      }
      return false;
    })
    .sort((a, b) => a.sequence - b.sequence)
    .slice(0, Math.max(0, Math.min(maxBatch, MAX_RETRY_BATCH)));
}

/**
 * Re-arms unacknowledged local-authored outbox messages when connectivity returns
 * or a peer reconnects, so offline messages queued past the tight retry cap
 * resume delivery automatically without user intervention.
 */
export function requeueUnackedMessagesOnReconnect(
  room: RoomData,
  localAuthorId: AuthorId,
  nowMs: number = Date.now(),
): { room: RoomData; requeuedIds: string[] } {
  const selfMember = room.members[localAuthorId];
  if (!selfMember || selfMember.status !== 'active') {
    return { room, requeuedIds: [] };
  }
  const requeuedIds: string[] = [];
  const nextMessages = { ...room.messages };
  for (const [id, msg] of Object.entries(room.messages)) {
    if (msg.authorId !== localAuthorId || msg.epoch !== room.currentEpoch) continue;
    const ackedCount = Array.isArray(msg.ackedBy) ? msg.ackedBy.length : 0;
    if (ackedCount > 0) continue;
    if (msg.deliveryStatus === 'failed' || (msg.deliveryStatus === 'pending' && (msg.retryCount ?? 0) > MAX_AUTO_RETRY_ATTEMPTS)) {
      const updated: Message = {
        ...msg,
        deliveryStatus: 'pending',
        retryCount: 0,
        nextRetryAtMs: nowMs,
      };
      delete updated.deliveryError;
      nextMessages[id] = updated;
      requeuedIds.push(id);
    }
  }
  if (requeuedIds.length === 0) {
    return { room, requeuedIds: [] };
  }
  return {
    room: { ...room, messages: nextMessages },
    requeuedIds,
  };
}

export interface DurableAckIntentRecord {
  intentKey: string;
  roomId: RoomId;
  authorId: AuthorId;
  messageId: string;
  commitmentHex: string;
  accountId: string;
  accountGeneration: number;
  attempts: number;
  nextRetryAtMs: number;
  createdAtMs: number;
  expiresAtMs: number;
  lastError?: string | null;
}

export interface AckSendAttemptOutcome {
  ok: boolean;
  allPeersOffline?: boolean;
  error?: string;
}

export interface AckWorkerBatchSummary {
  processed: number;
  delivered: number;
  rescheduled: number;
  expired: number;
  skippedOffline: number;
  abortedAccountSwitch: boolean;
  storageError: string | null;
  fatalStorageError: boolean;
  updateFailures: number;
  lastUpdateError: string | null;
}

export type AckStorageResult<T> =
  | { ok: true; value: T }
  | { ok: false; kind: string; error: string };

/** Bounded exponential backoff with +/-20% jitter for durable ACK retries. */
export function computeAckRetryDelayMs(
  attempt: number,
  randomUnit: number = Math.random(),
): number {
  const safeAttempt = Number.isSafeInteger(attempt) && attempt > 0 ? attempt : 1;
  const base = Math.min(MAX_ACK_RETRY_DELAY_MS, BASE_ACK_RETRY_DELAY_MS * 2 ** (safeAttempt - 1));
  const clampedUnit = Math.max(0, Math.min(1, Number.isFinite(randomUnit) ? randomUnit : 0.5));
  const jitterFactor = 0.8 + clampedUnit * 0.4;
  return Math.max(500, Math.min(MAX_ACK_RETRY_DELAY_MS, Math.round(base * jitterFactor)));
}

/**
 * Processes due persisted ACK intents in bounded batches without advancing retry counts
 * while the target author is offline, preserves storage/IPC errors explicitly, and aborts
 * safely if the active account changes mid-flight.
 *
 * Note: `intent.accountGeneration` is a per-process monotonic counter persisted for audit/debug
 * context. Across restarts it resets to 1, so ownership checks MUST compare `intent.accountId`
 * strictly while `isActiveAccount()` guards in-process async transitions.
 */
export async function processDueAckIntentsBatch(params: {
  accountId: string;
  accountGeneration: number;
  nowMs?: number;
  batchLimit?: number;
  maxAttempts?: number;
  isActiveAccount: () => boolean;
  hasOnlinePeers: (roomId: RoomId, authorId: AuthorId) => boolean;
  loadDue: (
    accountId: string,
    nowMs: number,
    limit: number,
  ) => Promise<AckStorageResult<DurableAckIntentRecord[]>>;
  sendAck: (intent: DurableAckIntentRecord) => Promise<AckSendAttemptOutcome>;
  updateIntent: (update: {
    intentKey: string;
    accountId: string;
    delivered: boolean;
    expired: boolean;
    nextRetryAtMs: number;
    lastError?: string | null;
  }) => Promise<AckStorageResult<boolean>>;
  randomUnit?: () => number;
}): Promise<AckWorkerBatchSummary> {
  const summary: AckWorkerBatchSummary = {
    processed: 0,
    delivered: 0,
    rescheduled: 0,
    expired: 0,
    skippedOffline: 0,
    abortedAccountSwitch: false,
    storageError: null,
    fatalStorageError: false,
    updateFailures: 0,
    lastUpdateError: null,
  };
  if (!params.isActiveAccount()) {
    summary.abortedAccountSwitch = true;
    return summary;
  }

  const nowMs = params.nowMs ?? Date.now();
  const maxAttempts = params.maxAttempts ?? MAX_ACK_RETRY_ATTEMPTS;
  let loadRes: AckStorageResult<DurableAckIntentRecord[]>;
  try {
    loadRes = await params.loadDue(params.accountId, nowMs, params.batchLimit ?? 32);
  } catch (err) {
    summary.storageError = err instanceof Error ? err.message : String(err);
    summary.fatalStorageError = true;
    return summary;
  }
  if (!loadRes.ok) {
    summary.storageError = loadRes.error;
    summary.fatalStorageError =
      loadRes.kind === 'account_mismatch' ||
      loadRes.kind === 'db_error' ||
      loadRes.kind === 'unavailable';
    return summary;
  }
  const due = loadRes.value;

  const applyUpdate = async (update: {
    intentKey: string;
    accountId: string;
    delivered: boolean;
    expired: boolean;
    nextRetryAtMs: number;
    lastError?: string | null;
  }): Promise<boolean> => {
    try {
      const res = await params.updateIntent(update);
      if (!res.ok) {
        summary.updateFailures += 1;
        summary.lastUpdateError = res.error;
        if (res.kind === 'account_mismatch') {
          summary.fatalStorageError = true;
        }
        return false;
      }
      return true;
    } catch (err) {
      summary.updateFailures += 1;
      summary.lastUpdateError = err instanceof Error ? err.message : String(err);
      return false;
    }
  };

  for (const intent of due) {
    if (!params.isActiveAccount()) {
      summary.abortedAccountSwitch = true;
      break;
    }
    if (intent.accountId !== params.accountId) {
      continue;
    }

    if (intent.expiresAtMs <= nowMs || intent.attempts >= maxAttempts) {
      const updated = await applyUpdate({
        intentKey: intent.intentKey,
        accountId: params.accountId,
        delivered: false,
        expired: true,
        nextRetryAtMs: nowMs,
        lastError: intent.attempts >= maxAttempts ? 'ack_retry_budget_exhausted' : 'ack_intent_expired',
      });
      if (summary.fatalStorageError) break;
      if (updated) {
        summary.expired += 1;
        summary.processed += 1;
      }
      continue;
    }

    if (!params.hasOnlinePeers(intent.roomId, intent.authorId)) {
      summary.skippedOffline += 1;
      continue;
    }

    let sendRes: AckSendAttemptOutcome;
    try {
      sendRes = await params.sendAck(intent);
    } catch (err) {
      sendRes = {
        ok: false,
        error: err instanceof Error ? err.message : String(err),
      };
    }

    if (!params.isActiveAccount()) {
      summary.abortedAccountSwitch = true;
      break;
    }

    if (sendRes.allPeersOffline) {
      summary.skippedOffline += 1;
      continue;
    }

    summary.processed += 1;
    if (sendRes.ok) {
      const updated = await applyUpdate({
        intentKey: intent.intentKey,
        accountId: params.accountId,
        delivered: true,
        expired: false,
        nextRetryAtMs: nowMs,
        lastError: null,
      });
      if (summary.fatalStorageError) break;
      if (updated) {
        summary.delivered += 1;
      }
    } else {
      const delay = computeAckRetryDelayMs(intent.attempts + 1, params.randomUnit?.() ?? Math.random());
      const updated = await applyUpdate({
        intentKey: intent.intentKey,
        accountId: params.accountId,
        delivered: false,
        expired: false,
        nextRetryAtMs: nowMs + delay,
        lastError: sendRes.error ?? 'ack_send_failed',
      });
      if (summary.fatalStorageError) break;
      if (updated) {
        summary.rescheduled += 1;
      }
    }
  }

  return summary;
}
