import {
  decryptRoomPayload,
  deriveAuthorId,
  encryptRoomPayload,
  generateRoomKeyBase64,
  isValidEcdsaSignatureHex,
  signPayload,
  verifyPayload,
} from './crypto';
import {
  isValidEcP256PublicJwk,
  keyExchangeContext,
  unwrapRoomKeyFromRecipient,
  validateWrappedSecret,
  wrapRoomKeyForRecipient,
  type WrappedSecret,
} from './keyExchange';
import { stableStringify, verifyMessage } from './messageAuth';
import type {
  AuthorId,
  Epoch,
  HlcTimestamp,
  LocalIdentity,
  Message,
  MessageKind,
  ReplyReference,
  RoomData,
  RoomId,
  Sequence,
} from './types';

export const MAX_HISTORY_SHARE_MESSAGES = 100;
const HISTORY_SHARE_DOMAIN = 'devchat:history_share:v1:';

export interface SharedHistoryItem {
  id: string;
  roomId: RoomId;
  epoch: Epoch;
  authorId: AuthorId;
  authorName: string;
  sequence: Sequence;
  hlc: HlcTimestamp;
  kind: MessageKind;
  body: string;
  replyTo?: ReplyReference;
  ciphertextHex: string;
  signatureHex: string;
}

export interface HistorySharePacket {
  type: 'history_share';
  senderId: AuthorId;
  targetId: AuthorId;
  roomId: RoomId;
  sharedCount: number;
  wrappedKey: WrappedSecret;
  ciphertextHex: string;
  signatureHex: string;
}

export function canonicalHistorySharePayload(fields: {
  senderId: AuthorId;
  targetId: AuthorId;
  roomId: RoomId;
  sharedCount: number;
  wrappedKey: WrappedSecret;
  ciphertextHex: string;
}): string {
  return (
    HISTORY_SHARE_DOMAIN +
    stableStringify({
      senderId: fields.senderId,
      targetId: fields.targetId,
      roomId: fields.roomId,
      sharedCount: fields.sharedCount,
      wrappedKey: fields.wrappedKey,
      ciphertextHex: fields.ciphertextHex,
    })
  );
}

/**
 * Packages pre-existing verified room messages into a one-time ephemeral AES-256-GCM
 * envelope encrypted strictly to `targetMember.publicKeyJwk`.
 *
 * Security invariants:
 * - Never sends any old or historical room epoch keys.
 * - Preserves each message's original `id`, `authorId`, `sequence`, `hlc`, and `signatureHex`.
 * - Rejects creation unless `room.allowHistoryOnJoin === true`.
 */
export async function createHistorySharePacket(params: {
  room: RoomData;
  senderIdentity: LocalIdentity;
  targetId: AuthorId;
  maxMessages?: number;
}): Promise<HistorySharePacket | null> {
  const { room, senderIdentity, targetId } = params;
  if (!room.allowHistoryOnJoin) return null;

  const senderMember = room.members[senderIdentity.authorId];
  const targetMember = room.members[targetId];
  if (!senderMember || senderMember.status !== 'active') return null;
  if (!targetMember || targetMember.status !== 'active' || !isValidEcP256PublicJwk(targetMember.publicKeyJwk)) {
    return null;
  }

  const limit = Math.max(1, Math.min(params.maxMessages ?? MAX_HISTORY_SHARE_MESSAGES, MAX_HISTORY_SHARE_MESSAGES));
  const eligible = Object.values(room.messages)
    .filter((m) => {
      if (m.roomId !== room.roomId || !m.verified) return false;
      const author = room.members[m.authorId];
      if (!author || !isValidEcP256PublicJwk(author.publicKeyJwk)) return false;
      if (author.status === 'removed' && (author.removedEpoch === undefined || m.epoch >= author.removedEpoch)) {
        return false;
      }
      return true;
    })
    .sort((a, b) => {
      if (a.hlc.physicalMs !== b.hlc.physicalMs) return a.hlc.physicalMs - b.hlc.physicalMs;
      if (a.hlc.logical !== b.hlc.logical) return a.hlc.logical - b.hlc.logical;
      return a.id.localeCompare(b.id);
    })
    .slice(-limit);

  if (eligible.length === 0) return null;

  const items: SharedHistoryItem[] = eligible.map((m) => ({
    id: m.id,
    roomId: m.roomId,
    epoch: m.epoch,
    authorId: m.authorId,
    authorName: m.authorName,
    sequence: m.sequence,
    hlc: m.hlc,
    kind: m.kind,
    body: m.body,
    ...(m.replyTo ? { replyTo: m.replyTo } : {}),
    ciphertextHex: m.ciphertextHex,
    signatureHex: m.signatureHex,
  }));

  const ephemeralKey = generateRoomKeyBase64();
  const aad = `${room.roomId}:history_share:${senderIdentity.authorId}:${targetId}`;
  const ciphertextHex = await encryptRoomPayload(ephemeralKey, aad, JSON.stringify(items));
  const context = keyExchangeContext(
    'history_share',
    room.roomId,
    room.currentEpoch,
    targetId,
    senderIdentity.authorId,
  );
  const wrappedKey = await wrapRoomKeyForRecipient(targetMember.publicKeyJwk, ephemeralKey, context);
  const signatureHex = await signPayload(
    senderIdentity.privateKeyJwk,
    canonicalHistorySharePayload({
      senderId: senderIdentity.authorId,
      targetId,
      roomId: room.roomId,
      sharedCount: items.length,
      wrappedKey,
      ciphertextHex,
    }),
  );

  return {
    type: 'history_share',
    senderId: senderIdentity.authorId,
    targetId,
    roomId: room.roomId,
    sharedCount: items.length,
    wrappedKey,
    ciphertextHex,
    signatureHex,
  };
}

/**
 * Verifies a received `history_share` packet, decrypts the one-time transfer
 * envelope, and re-verifies every original author's signature before returning
 * admissible historical messages.
 */
export async function verifyAndDecryptHistorySharePacket(params: {
  room: RoomData;
  packet: HistorySharePacket;
  recipientIdentity: LocalIdentity;
}): Promise<{ verifiedMessages: Message[]; rejectedCount: number }> {
  const { room, packet, recipientIdentity } = params;
  if (packet.roomId !== room.roomId) {
    throw new Error('History share packet is for a different room');
  }
  if (packet.targetId !== recipientIdentity.authorId) {
    throw new Error('History share packet is addressed to another recipient');
  }
  if (!room.allowHistoryOnJoin) {
    throw new Error('Host has not enabled history sharing for this room');
  }

  const sender = room.members[packet.senderId];
  if (!sender || sender.status !== 'active' || !isValidEcP256PublicJwk(sender.publicKeyJwk)) {
    throw new Error('History share sender is not an active room member');
  }
  const derivedSender = await deriveAuthorId(sender.publicKeyJwk);
  if (derivedSender !== packet.senderId) {
    throw new Error('History share sender identity mismatch');
  }
  if (!validateWrappedSecret(packet.wrappedKey) || !isValidEcdsaSignatureHex(packet.signatureHex)) {
    throw new Error('Malformed history share packet');
  }

  const sigOk = await verifyPayload(
    sender.publicKeyJwk,
    canonicalHistorySharePayload({
      senderId: packet.senderId,
      targetId: packet.targetId,
      roomId: packet.roomId,
      sharedCount: packet.sharedCount,
      wrappedKey: packet.wrappedKey,
      ciphertextHex: packet.ciphertextHex,
    }),
    packet.signatureHex,
  );
  if (!sigOk) {
    throw new Error('History share sender signature is invalid');
  }

  const context = keyExchangeContext(
    'history_share',
    room.roomId,
    room.currentEpoch,
    recipientIdentity.authorId,
    packet.senderId,
  );
  const ephemeralKey = await unwrapRoomKeyFromRecipient(
    recipientIdentity.privateKeyJwk,
    packet.wrappedKey,
    context,
  );

  const aad = `${room.roomId}:history_share:${packet.senderId}:${recipientIdentity.authorId}`;
  const rawJson = await decryptRoomPayload(ephemeralKey, aad, packet.ciphertextHex);
  const parsed = JSON.parse(rawJson);
  if (!Array.isArray(parsed) || parsed.length > MAX_HISTORY_SHARE_MESSAGES) {
    throw new Error('Invalid shared history payload array');
  }

  const verifiedMessages: Message[] = [];
  let rejectedCount = 0;

  for (const item of parsed) {
    if (
      !item ||
      typeof item !== 'object' ||
      item.roomId !== room.roomId ||
      item.id !== `${item.authorId}:${item.sequence}` ||
      typeof item.body !== 'string' ||
      typeof item.ciphertextHex !== 'string' ||
      !isValidEcdsaSignatureHex(item.signatureHex)
    ) {
      rejectedCount += 1;
      continue;
    }

    const author = room.members[item.authorId];
    if (!author || !isValidEcP256PublicJwk(author.publicKeyJwk)) {
      rejectedCount += 1;
      continue;
    }
    if (
      author.status === 'removed' &&
      (author.removedEpoch === undefined || item.epoch >= author.removedEpoch)
    ) {
      rejectedCount += 1;
      continue;
    }

    const msgCandidate: Message = {
      id: item.id,
      roomId: item.roomId,
      epoch: item.epoch,
      authorId: item.authorId,
      authorName: author.displayName,
      sequence: item.sequence,
      hlc: item.hlc,
      kind: item.kind,
      body: item.body,
      ...(item.replyTo && typeof item.replyTo === 'object' ? { replyTo: item.replyTo } : {}),
      ciphertextHex: item.ciphertextHex,
      signatureHex: item.signatureHex,
      verified: false,
      deliveredTo: 0,
    };

    const originalSigOk = await verifyMessage(author.publicKeyJwk, msgCandidate, msgCandidate.signatureHex);
    if (!originalSigOk) {
      rejectedCount += 1;
      continue;
    }

    verifiedMessages.push({
      ...msgCandidate,
      verified: true,
    });
  }

  return { verifiedMessages, rejectedCount };
}
