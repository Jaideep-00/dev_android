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
import type { 
  AuthorId, 
  Epoch, 
  LocalIdentity, 
  Message, 
  RoomData, 
  RoomId, 
  Sequence, 
  OutboxMessage,
} from './types';
import { 
  OUTBOX_STORAGE_KEY,
  OUTBOX_MAX_ATTEMPTS,
  OUTBOX_BASE_RETRY_MS,
  OUTBOX_MAX_RETRY_MS,
  OUTBOX_DEFAULT_TTL_MS,
} from './types';

export const MAX_AUTO_RETRY_ATTEMPTS = 5;
export const DURABLE_ACK_INTENT_STORAGE_KEY = 'devchat:durable_ack_intents';

export const BASE_RETRY_DELAY_MS = 1_500;
export const MAX_RETRY_DELAY_MS = 30_000;
export const MAX_RETRY_BATCH = 16;
/**
 * A message is only `sent` (not delivered) until a signed recipient ACK
 * arrives. If no ACK shows up within this window the durable retry loop picks
 * it up again, so a successful socket write can never silently masquerade as
 * delivery.
 */
export const ACK_TIMEOUT_MS = 20_000;
export { 
  OUTBOX_STORAGE_KEY,
  OUTBOX_MAX_ATTEMPTS,
  OUTBOX_BASE_RETRY_MS,
  OUTBOX_MAX_RETRY_MS,
  OUTBOX_DEFAULT_TTL_MS,
};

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

/** Creates a persistent outbox entry for a message being sent. */
export function createOutboxMessage(
  roomId: RoomId,
  messageId: string,
  authorId: AuthorId,
  epoch: Epoch,
  sequence: Sequence,
  packetJson: string,
  serializedBytes: number,
  targetIds: AuthorId[],
  hasHint: boolean,
  nowMs: number = Date.now(),
): OutboxMessage {
  const key = `${roomId}:${messageId}`;
  return {
    key,
    roomId,
    messageId,
    authorId,
    epoch,
    sequence,
    packetJson,
    serializedBytes,
    createdAtMs: nowMs,
    attempts: 0,
    maxAttempts: OUTBOX_MAX_ATTEMPTS,
    nextRetryAtMs: nowMs,
    hasHint,
    targetIds,
    ttlMs: OUTBOX_DEFAULT_TTL_MS,
  };
}

/** Computes the next retry delay with exponential backoff and jitter. */
export function computeOutboxRetryDelayMs(attempt: number): number {
  const safeAttempt = Number.isSafeInteger(attempt) && attempt > 0 ? attempt : 1;
  const base = Math.min(OUTBOX_MAX_RETRY_MS, OUTBOX_BASE_RETRY_MS * 2 ** (safeAttempt - 1));
  // Add jitter: ±25%
  const jitter = base * 0.25 * (Math.random() * 2 - 1);
  return Math.max(OUTBOX_BASE_RETRY_MS, Math.floor(base + jitter));
}

/** Gets outbox messages due for retry, considering connectivity hints. */
export function getOutboxDueForRetry(
  outbox: OutboxMessage[],
  nowMs: number,
  maxBatch: number = 16,
): OutboxMessage[] {
  return outbox
    .filter((msg) => {
      if (msg.attempts >= msg.maxAttempts) return false;
      if (nowMs - msg.createdAtMs >= msg.ttlMs) return false;
      return msg.nextRetryAtMs <= nowMs;
    })
    .sort((a, b) => a.nextRetryAtMs - b.nextRetryAtMs)
    .slice(0, maxBatch);
}

/** Updates an outbox message after a send attempt. */
export function updateOutboxAfterSend(
  outbox: OutboxMessage[],
  key: string,
  success: boolean,
  transportResult: 'lan_ok' | 'p2p_ok' | 'p2p_queued' | 'p2p_failed' | 'transport_error',
  error?: string,
  nowMs: number = Date.now(),
): OutboxMessage[] {
  return outbox.map((msg) => {
    if (msg.key !== key) return msg;
    if (success) {
      // Message delivered - remove from outbox (ACK will confirm)
      return { ...msg, attempts: msg.attempts + 1, lastTransportResult: transportResult };
    }
    const nextAttempt = msg.attempts + 1;
    const delay = computeOutboxRetryDelayMs(nextAttempt);
    return {
      ...msg,
      attempts: nextAttempt,
      nextRetryAtMs: nowMs + delay,
      lastError: error,
      lastTransportResult: transportResult,
    };
  });
}

/** Removes acknowledged messages from outbox. */
export function removeAckedFromOutbox(outbox: OutboxMessage[], messageId: string): OutboxMessage[] {
  return outbox.filter((msg) => msg.messageId !== messageId);
}

/** Re-arms outbox messages on connectivity events (network change, peer reconnect, hint received). */
export function rearmOutboxOnConnectivity(
  outbox: OutboxMessage[],
  nowMs: number = Date.now(),
): OutboxMessage[] {
  return outbox.map((msg) => {
    // Only re-arm messages that have been waiting and now have a hint
    if (msg.attempts > 0 && msg.hasHint && msg.nextRetryAtMs > nowMs) {
      return { ...msg, nextRetryAtMs: nowMs };
    }
    return msg;
  });
}

/** Loads outbox from localStorage. */
export function loadOutbox(): OutboxMessage[] {
  try {
    const raw = typeof localStorage !== 'undefined' ? localStorage.getItem(OUTBOX_STORAGE_KEY) : null;
    if (raw) {
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed)) {
        return parsed.filter((v): v is OutboxMessage =>
          v && typeof v.key === 'string' && typeof v.roomId === 'string' && typeof v.messageId === 'string'
        );
      }
    }
  } catch {
    // ignore storage failures
  }
  return [];
}

/** Saves outbox to localStorage. */
export function saveOutbox(outbox: OutboxMessage[]): void {
  try {
    localStorage.setItem(OUTBOX_STORAGE_KEY, JSON.stringify(outbox));
  } catch {
    // ignore storage failures
  }
}

/** Clears persisted outbox and durable ACK intent storage for a per-account reset. */
export function clearPerAccountOutboxStorage(
  storage: Pick<Storage, 'removeItem'> | undefined = typeof localStorage !== 'undefined'
    ? localStorage
    : undefined,
): void {
  if (!storage) return;
  try {
    storage.removeItem(OUTBOX_STORAGE_KEY);
  } catch {
    // ignore storage failures during reset
  }
  try {
    storage.removeItem(DURABLE_ACK_INTENT_STORAGE_KEY);
  } catch {
    // ignore storage failures during reset
  }
}

/** Prunes expired outbox messages. */
export function pruneOutbox(outbox: OutboxMessage[], nowMs: number = Date.now()): OutboxMessage[] {
  return outbox.filter((msg) => nowMs - msg.createdAtMs < msg.ttlMs);
}
