import {
  FILE_CHUNK_RAW_BYTES,
  FILE_CHUNK_WINDOW,
  MAX_FILE_BYTES,
  MAX_FILE_CHUNK_BYTES,
  MAX_FILE_CHUNKS,
  MAX_MEMBERS_PER_ROOM,
  MAX_TEXT_MESSAGE_BYTES,
  MAX_UDP_PACKET_BYTES,
  type AdminDelegation,
  type AuthorId,
  type CollaborationSyncEvent,
  type Epoch,
  type HaveSummary,
  type Member,
  type MemberLogEntry,
  type Message,
  type ReplyReference,
  type RoomId,
  type Sequence,
  type WantRange,
} from './types';
import { isHexString, isValidEcdsaSignatureHex, isValidHmacProofHex } from './crypto';
import { isValidEcP256PublicJwk, validateWrappedSecret, type WrappedSecret } from './keyExchange';
import { isValidMemberLogEntryShape, MAX_MEMBER_LOG_SYNC_ENTRIES } from './memberLog';
import { isValidMemberSlot } from './memberSlot';
import {
  isValidSpake2ConfirmHex,
  isValidSpake2HostNonce,
  isValidSpake2ShareHex,
} from './spake2';
import type { MemberJoinedPacket } from './keyExchangePackets';
import { isValidPunchSessionId, type PunchCoordPacket } from './punchCoordination';
import type { TrafficLane, TransportPathKind } from './transport';
import {
  broadcastNativeLanPacket,
  isTauriRuntime,
  sendNativeBulkTcpPacket,
  sendNativeP2pPacket,
  sendNativeUnicastLanPacket,
  subscribeNativeVerifiedEvents,
  ackNativePendingSyncNotices,
  type VerifiedRustMessage,
} from './tauriBridge';
import { validateSafeEndpointId, validateSafeRelayUrl } from './qrInvite';

export const MAX_LAN_PACKET_BYTES = MAX_UDP_PACKET_BYTES;
export const MAX_BULK_TCP_PACKET_BYTES = 512 * 1024;
export const MAX_ID_LENGTH = 128;
export const MAX_NAME_LENGTH = 128;
export const MAX_REASON_LENGTH = 512;
export const MAX_URL_LENGTH = 512;
export const MAX_HELLO_ROOMS = 64;
export const MAX_HAVE_AUTHORS = MAX_MEMBERS_PER_ROOM * 2;
export const MAX_WANT_RANGES = 32;
export const MAX_SYNC_RANGE_SPAN = 64;
export const MAX_SEQUENCE_NUMBER = 1_000_000_000;
export const MAX_CIPHERTEXT_HEX_CHARS = (MAX_TEXT_MESSAGE_BYTES + 12 + 16) * 2;
export const MAX_COLLAB_CIPHERTEXT_HEX_CHARS = (4096 + 12 + 16) * 2;
export const MAX_SIGNATURE_HEX_CHARS = 256;
export const EMERGENCY_REKEY_SENTINEL_ID = '__emergency_rekey__';

/**
 * Minimal room metadata that is safe to include in a `join_accept` packet.
 *
 * Deliberately excludes `keys`, `joinCode`, `messages`, local counters, logs,
 * unread state, and mute state. The joiner installs the current epoch key from
 * the wrapped key and then pulls encrypted history via `have`/`want`/`data`.
 */
export interface RoomJoinMetadata {
  roomId: RoomId;
  name: string;
  githubRepoUrl?: string;
  ownerId: AuthorId;
  currentEpoch: Epoch;
  nextMemberSlot?: number;
  createdAtMs: number;
  members: Record<AuthorId, Member>;
  adminDelegations?: Record<AuthorId, AdminDelegation>;
  revokedDelegationVersions?: Record<AuthorId, number>;
  memberLog?: MemberLogEntry[];
  allowHistoryOnJoin?: boolean;
}

/**
 * Wire-format message for LAN transmission.
 * Excludes plaintext body - only encrypted ciphertext and metadata travel over the network.
 * This type is intentionally distinct from the full Message type used in local storage.
 */
export interface LanWireMessage {
  id: string;
  roomId: RoomId;
  epoch: Epoch;
  authorId: AuthorId;
  authorName: string;
  sequence: number;
  hlc: { physicalMs: number; logical: number };
  kind: Message['kind'];
  replyTo?: ReplyReference;
  ciphertextHex: string;
  signatureHex: string;
  // No body field - plaintext never transmitted over LAN
}

/**
 * Wire-format encrypted collaboration event (shared pin/task update).
 * Excludes plaintext operation details - only encrypted ciphertext and metadata travel on LAN.
 */
export interface LanWireCollabEvent {
  id: string;
  roomId: RoomId;
  epoch: Epoch;
  actorId: AuthorId;
  sequence: number;
  hlc: { physicalMs: number; logical: number };
  ciphertextHex: string;
  signatureHex: string;
  // No plaintext op field - plaintext never transmitted over LAN
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function isBoundedNonEmptyString(value: unknown, maxLen: number): value is string {
  return typeof value === 'string' && value.length > 0 && value.length <= maxLen;
}

function isValidHaveAuthorsMap(authors: unknown): authors is Record<string, number> {
  if (!isPlainObject(authors)) return false;
  const entries = Object.entries(authors);
  if (entries.length > MAX_HAVE_AUTHORS) return false;
  return entries.every(
    ([authorId, seq]) =>
      isBoundedNonEmptyString(authorId, MAX_ID_LENGTH) &&
      Number.isSafeInteger(seq) &&
      (seq as number) >= 0 &&
      (seq as number) <= MAX_SEQUENCE_NUMBER,
  );
}

function isValidWantRanges(ranges: unknown): ranges is WantRange[] {
  if (!Array.isArray(ranges) || ranges.length > MAX_WANT_RANGES) return false;
  return ranges.every((w) => {
    if (!isPlainObject(w)) return false;
    const start = w.start;
    const end = w.end;
    return (
      isBoundedNonEmptyString(w.authorId, MAX_ID_LENGTH) &&
      Number.isSafeInteger(start) &&
      (start as number) > 0 &&
      Number.isSafeInteger(end) &&
      (end as number) >= (start as number) &&
      (end as number) <= MAX_SEQUENCE_NUMBER &&
      (end as number) - (start as number) + 1 <= MAX_SYNC_RANGE_SPAN
    );
  });
}

function isValidMessageKind(kind: unknown): kind is Message['kind'] {
  if (!isPlainObject(kind) || typeof kind.type !== 'string') return false;
  switch (kind.type) {
    case 'text':
      return true;
    case 'code':
      return isBoundedNonEmptyString(kind.language, 64);
    case 'system_join':
      return isBoundedNonEmptyString(kind.memberName, MAX_NAME_LENGTH);
    case 'system_removal':
      return (
        isBoundedNonEmptyString(kind.removedName, MAX_NAME_LENGTH) &&
        Number.isSafeInteger(kind.newEpoch) &&
        (kind.newEpoch as number) > 0
      );
    case 'system_code_reset':
      return Number.isSafeInteger(kind.epoch) && (kind.epoch as number) > 0;
    case 'file_offer': {
      const baseValid =
        isBoundedNonEmptyString(kind.hash, 128) &&
        isBoundedNonEmptyString(kind.name, 260) &&
        isBoundedNonEmptyString(kind.rawName, 260) &&
        typeof kind.size === 'number' &&
        Number.isSafeInteger(kind.size) &&
        kind.size >= 0 &&
        kind.size <= MAX_FILE_BYTES &&
        (kind.state === 'offered' || kind.state === 'fetching' || kind.state === 'stored');
      if (!baseValid) return false;
      if (kind.fileId !== undefined && !isBoundedNonEmptyString(kind.fileId, 64)) return false;
      if (kind.mimeType !== undefined && !isBoundedNonEmptyString(kind.mimeType, 128)) return false;
      if (kind.isPatch !== undefined && typeof kind.isPatch !== 'boolean') return false;
      if (kind.chunkSize !== undefined) {
        if (
          typeof kind.chunkSize !== 'number' ||
          !Number.isSafeInteger(kind.chunkSize) ||
          kind.chunkSize <= 0 ||
          kind.chunkSize > MAX_FILE_CHUNK_BYTES
        ) {
          return false;
        }
      }
      if (kind.totalChunks !== undefined) {
        if (
          typeof kind.totalChunks !== 'number' ||
          !Number.isSafeInteger(kind.totalChunks) ||
          kind.totalChunks <= 0 ||
          kind.totalChunks > MAX_FILE_CHUNKS
        ) {
          return false;
        }
        const effectiveChunkSize =
          typeof kind.chunkSize === 'number' ? kind.chunkSize : FILE_CHUNK_RAW_BYTES;
        const expectedChunks = Math.max(1, Math.ceil((kind.size as number) / effectiveChunkSize));
        if (kind.totalChunks !== expectedChunks) return false;
      }
      return true;
    }
    case 'lab_announcement':
      return (
        isBoundedNonEmptyString(kind.title, MAX_NAME_LENGTH) &&
        isBoundedNonEmptyString(kind.assignmentId, 64)
      );
    case 'lab_submission':
      return (
        isBoundedNonEmptyString(kind.assignmentId, 64) &&
        (kind.status === 'submitted' || kind.status === 'reviewed') &&
        (kind.attachmentFileId === undefined ||
          isBoundedNonEmptyString(kind.attachmentFileId, 64))
      );
    default:
      return false;
  }
}

export function isValidReplyReference(raw: unknown): raw is ReplyReference {
  if (!isPlainObject(raw)) return false;
  if (!isBoundedNonEmptyString(raw.messageId, 128)) return false;
  if (typeof raw.preview !== 'string' || raw.preview.length > 240) return false;
  if (raw.authorName !== undefined && !isBoundedNonEmptyString(raw.authorName, MAX_NAME_LENGTH)) {
    return false;
  }
  if (
    raw.timestampMs !== undefined &&
    (typeof raw.timestampMs !== 'number' || !Number.isFinite(raw.timestampMs) || raw.timestampMs < 0)
  ) {
    return false;
  }
  return true;
}

export function isValidLanWireMessage(obj: unknown): obj is LanWireMessage {
  if (!isPlainObject(obj)) return false;
  if ('body' in obj) return false;
  const m = obj;
  if (
    !isBoundedNonEmptyString(m.roomId, MAX_ID_LENGTH) ||
    !Number.isSafeInteger(m.epoch) ||
    (m.epoch as number) <= 0 ||
    !isBoundedNonEmptyString(m.authorId, MAX_ID_LENGTH) ||
    !isBoundedNonEmptyString(m.authorName, MAX_NAME_LENGTH) ||
    !Number.isSafeInteger(m.sequence) ||
    (m.sequence as number) <= 0 ||
    (m.sequence as number) > MAX_SEQUENCE_NUMBER ||
    m.id !== `${m.authorId}:${m.sequence}` ||
    !isPlainObject(m.hlc) ||
    typeof m.hlc.physicalMs !== 'number' ||
    !Number.isFinite(m.hlc.physicalMs) ||
    m.hlc.physicalMs < 0 ||
    !Number.isSafeInteger(m.hlc.logical) ||
    (m.hlc.logical as number) < 0 ||
    !isValidMessageKind(m.kind) ||
    typeof m.ciphertextHex !== 'string' ||
    m.ciphertextHex.length === 0 ||
    m.ciphertextHex.length > MAX_CIPHERTEXT_HEX_CHARS ||
    !isHexString(m.ciphertextHex) ||
    typeof m.signatureHex !== 'string' ||
    m.signatureHex.length === 0 ||
    m.signatureHex.length > MAX_SIGNATURE_HEX_CHARS ||
    (m.replyTo !== undefined && !isValidReplyReference(m.replyTo))
  ) {
    return false;
  }
  return true;
}

export function isValidLanWireCollabEvent(obj: unknown): obj is LanWireCollabEvent {
  if (!isPlainObject(obj)) return false;
  if ('op' in obj || 'body' in obj) return false;
  const e = obj;
  if (
    !isBoundedNonEmptyString(e.roomId, MAX_ID_LENGTH) ||
    !Number.isSafeInteger(e.epoch) ||
    (e.epoch as number) <= 0 ||
    !isBoundedNonEmptyString(e.actorId, MAX_ID_LENGTH) ||
    !Number.isSafeInteger(e.sequence) ||
    (e.sequence as number) <= 0 ||
    (e.sequence as number) > MAX_SEQUENCE_NUMBER ||
    e.id !== `${e.actorId}:${e.sequence}` ||
    !isPlainObject(e.hlc) ||
    typeof e.hlc.physicalMs !== 'number' ||
    !Number.isFinite(e.hlc.physicalMs) ||
    e.hlc.physicalMs < 0 ||
    !Number.isSafeInteger(e.hlc.logical) ||
    (e.hlc.logical as number) < 0 ||
    typeof e.ciphertextHex !== 'string' ||
    e.ciphertextHex.length === 0 ||
    e.ciphertextHex.length > MAX_COLLAB_CIPHERTEXT_HEX_CHARS ||
    !isHexString(e.ciphertextHex) ||
    typeof e.signatureHex !== 'string' ||
    e.signatureHex.length === 0 ||
    e.signatureHex.length > MAX_SIGNATURE_HEX_CHARS
  ) {
    return false;
  }
  return true;
}

export type LanWirePacket =
  | {
      type: 'hello';
      senderId: AuthorId;
      displayName: string;
      roomIds: RoomId[];
      publicKeyJwk: JsonWebKey;
      bulkTcpPort?: number;
      endpointId?: string;
      relayUrl?: string;
      directAddrs?: string[];
    }
  | {
      type: 'join_request';
      senderId: AuthorId;
      displayName: string;
      publicKeyJwk: JsonWebKey;
      requestId: string;
      /** Wall-clock time bound into the join-code proof to limit replay. */
      timestampMs: number;
      /**
       * Legacy v1 HMAC proof of knowledge of the room join code. v2 joiners
       * use the SPAKE2 challenge round instead and omit this field, removing
       * the offline brute-force oracle from the wire.
       */
      proofHex?: string;
      /** Join protocol versions the sender supports (subset of [1, 2]). */
      protocolVersions?: number[];
      /** Optional permanent DevChat ID of the target host (filters unrelated hosts safely). */
      targetHostId?: AuthorId;
      /**
       * Optional requester P2P routing hints so a host that received this
       * request over LAN can still reply to a cross-network joiner.
       */
      endpointId?: string;
      relayUrl?: string;
      directAddrs?: string[];
    }
  | {
      type: 'join_challenge';
      senderId: AuthorId;
      /** Host public key so the joiner can verify the challenge signature. */
      senderPublicKeyJwk: JsonWebKey;
      targetId: AuthorId;
      requestId: string;
      roomId: RoomId;
      epoch: Epoch;
      /** Fresh random host nonce bound into the SPAKE2 transcript. */
      hostNonceHex: string;
      /** Host SPAKE2 share (compressed P-256 point, hex). */
      pakeShareBHex: string;
      timestampMs: number;
      /** Signature over the canonical challenge payload by the room owner or delegated Admin. */
      signatureHex: string;
      /** When an Admin answers a join_challenge, attach the Host-signed delegation proof. */
      ownerId?: AuthorId;
      ownerPublicKeyJwk?: JsonWebKey;
      adminDelegation?: AdminDelegation;
    }
  | {
      type: 'join_auth';
      senderId: AuthorId;
      /** Joiner public key (already known to the host from `join_request`). */
      senderPublicKeyJwk: JsonWebKey;
      targetId: AuthorId;
      requestId: string;
      roomId: RoomId;
      epoch: Epoch;
      /** Joiner SPAKE2 share (compressed P-256 point, hex). */
      pakeShareAHex: string;
      /** Confirmation MAC proving knowledge of the join code. */
      keyConfirmAHex: string;
      timestampMs: number;
      /** Signature over the canonical auth payload by the joiner. */
      signatureHex: string;
    }
  | {
      type: 'join_accept';
      senderId: AuthorId;
      /** Host public key, so the joiner can verify the signature and bind `senderId`. */
      senderPublicKeyJwk: JsonWebKey;
      targetId: AuthorId;
      requestId: string;
      roomMeta: RoomJoinMetadata;
      keyEpoch: Epoch;
      wrappedKey: WrappedSecret;
      /** Signature over the canonical accept payload by the room owner. */
      signatureHex: string;
      /** HMAC proof of the join code, authenticating the host to the joiner (v1). */
      codeProofHex: string;
      /**
       * v2 SPAKE2 host confirmation MAC, present when the join was negotiated
       * over the challenge round. The joiner must verify it before unwrapping
       * the room key.
       */
      keyConfirmBHex?: string;
    }
  | {
      type: 'join_reject';
      senderId: AuthorId;
      targetId: AuthorId;
      requestId: string;
      reason: string;
      attemptsRemaining: number;
      /** HMAC proof of the join code, preventing spoofed rejections. */
      codeProofHex: string;
    }
  | {
      type: 'have';
      senderId: AuthorId;
      summary: HaveSummary;
    }
  | {
      type: 'want';
      senderId: AuthorId;
      targetId: AuthorId;
      roomId: RoomId;
      wants: WantRange[];
      collabWants?: WantRange[];
    }
  | {
      type: 'data';
      senderId: AuthorId;
      roomId: RoomId;
      message: LanWireMessage;
    }
  | {
      type: 'collab_event';
      senderId: AuthorId;
      roomId: RoomId;
      event: LanWireCollabEvent;
    }
  | {
      type: 'key_rotate';
      senderId: AuthorId;
      roomId: RoomId;
      removedMemberId: AuthorId;
      rotationKind?: 'member_removal' | 'emergency_rekey';
      newEpoch: Epoch;
      /**
       * Per-recipient wrapped `{ roomKeyBase64, joinCode }` payloads.
       * No plaintext room key or join code is ever placed on the wire.
       * The removed member is deliberately excluded.
       */
      wrappedKeys: Record<AuthorId, WrappedSecret>;
      /** Signature over the canonical rotation payload by the room owner. */
      signatureHex: string;
    }
  | {
      type: 'key_rotate_ack';
      senderId: AuthorId;
      targetId: AuthorId;
      roomId: RoomId;
      epoch: Epoch;
      /** Signature over the canonical ack payload by the recipient member. */
      signatureHex: string;
    }
  | {
      type: 'member_joined';
      senderId: AuthorId;
      roomId: RoomId;
      member: Member;
      /** Signature over the canonical member payload by the room owner. */
      signatureHex: string;
    }
  | {
      type: 'sync_request';
      senderId: AuthorId;
      targetId: AuthorId;
      roomId: RoomId;
      currentEpoch?: Epoch;
      memberLogVersion?: number;
    }
  | {
      type: 'member_log_sync';
      senderId: AuthorId;
      targetId?: AuthorId;
      roomId: RoomId;
      fromVersion: number;
      entries: MemberLogEntry[];
    }
  | {
      type: 'history_share';
      senderId: AuthorId;
      targetId: AuthorId;
      roomId: RoomId;
      sharedCount: number;
      wrappedKey: WrappedSecret;
      ciphertextHex: string;
      signatureHex: string;
    }
  | {
      type: 'message_ack';
      senderId: AuthorId;
      targetId: AuthorId;
      roomId: RoomId;
      messageId: string;
      epoch: Epoch;
      sequence: Sequence;
      /** Signature over the canonical message acknowledgement by the recipient member. */
      signatureHex: string;
    }
  | {
      type: 'file_accept';
      senderId: AuthorId;
      targetId: AuthorId;
      roomId: RoomId;
      fileId: string;
      epoch: Epoch;
      signatureHex: string;
    }
  | {
      type: 'file_chunk_req';
      senderId: AuthorId;
      targetId: AuthorId;
      roomId: RoomId;
      fileId: string;
      epoch: Epoch;
      chunkIndices: number[];
      signatureHex: string;
    }
  | {
      type: 'file_chunk';
      senderId: AuthorId;
      targetId: AuthorId;
      roomId: RoomId;
      fileId: string;
      epoch: Epoch;
      chunkIndex: number;
      totalChunks: number;
      ivBase64: string;
      ciphertextBase64: string;
      signatureHex: string;
    }
  | {
      type: 'file_cancel';
      senderId: AuthorId;
      targetId: AuthorId;
      roomId: RoomId;
      fileId: string;
      epoch: Epoch;
      reason?: string;
      signatureHex: string;
    }
  | {
      type: 'localhost_share_request';
      senderId: AuthorId;
      targetId: AuthorId;
      roomId: RoomId;
      shareId: string;
      port: number;
      durationMinutes: number;
      scope: 'room_members_only' | 'selected_peer';
      label: string;
      epoch: Epoch;
      signatureHex: string;
    }
  | {
      type: 'localhost_share_response';
      senderId: AuthorId;
      targetId: AuthorId;
      roomId: RoomId;
      shareId: string;
      approved: boolean;
      port: number;
      durationMinutes: number;
      scope: 'room_members_only' | 'selected_peer';
      epoch: Epoch;
      signatureHex: string;
    }
  | {
      type: 'localhost_share_revoke';
      senderId: AuthorId;
      targetId: AuthorId;
      roomId: RoomId;
      shareId: string;
      epoch: Epoch;
      reason?: string;
      signatureHex: string;
    }
  | {
      type: 'lab_control';
      senderId: AuthorId;
      roomId: RoomId;
      action: 'toggle_lab' | 'set_role' | 'review_submission';
      enabled?: boolean;
      targetMemberId?: AuthorId;
      targetRole?: 'teacher' | 'member';
      submissionMsgId?: string;
      status?: 'submitted' | 'reviewed';
      epoch: Epoch;
      signatureHex: string;
    }
  | {
      type: 'admin_delegation';
      senderId: AuthorId;
      roomId: RoomId;
      /** Admin's author ID. */
      adminId: AuthorId;
      /** Permissions granted by the Owner (empty array when revoking). */
      permissions: string[];
      /** Grant or revoke lifecycle action (defaults to 'grant'). */
      action?: 'grant' | 'revoke';
      /** Monotonically increasing delegation version for anti-rollback. */
      version?: number;
      /** Unix ms when delegation was issued. */
      issuedAtMs: number;
      /** Unix ms when delegation expires (0 = no expiry). */
      expiresAtMs: number;
      /** Owner's signature over the canonical delegation payload. */
      signatureHex: string;
      /** Owner-wrapped room daily-code secret encrypted strictly to the Admin's public key. */
      wrappedAdminSecret?: WrappedSecret;
      epoch: Epoch;
    }
  | {
      type: 'admin_action';
      senderId: AuthorId;
      roomId: RoomId;
      /** The action being performed. */
      action: 'approve_join' | 'reject_join' | 'promote_member' | 'demote_admin' | 'remove_member' | 'rotate_keys';
      /** Target member for the action. */
      targetMemberId: AuthorId;
      /** Optional join request ID for approve/reject actions. */
      joinRequestId?: string;
      /** For promote_member: the role to promote to (only 'admin'). */
      targetRole?: 'admin';
      /** Epoch of the room when action was taken. */
      epoch: Epoch;
      /** Signature over the canonical action payload by the admin. */
      signatureHex: string;
    }
  | {
      type: 'roster_sync';
      senderId: AuthorId;
      roomId: RoomId;
      /** Current room members with their public keys and roles. */
      members: Record<AuthorId, {
        member: Member;
        announcement?: MemberJoinedPacket;
      }>;
      /** Active owner-signed Admin delegations. */
      delegations?: Record<AuthorId, AdminDelegation>;
      /** Monotonic revoked delegation versions per member. */
      revokedDelegationVersions?: Record<AuthorId, number>;
      /** Current room epoch. */
      epoch: Epoch;
      /** Signature over the canonical roster payload by the sender. */
      signatureHex: string;
    }
  | {
      type: 'peer_relay';
      senderId: AuthorId;
      targetId: AuthorId;
      roomId: RoomId;
      relayPeerId: AuthorId;
      hopCount: number;
      frameId: string;
      /** Opaque serialized encrypted DevChat wire packet (`data`, `collab_event`, `have`, `want`, etc.). */
      opaquePayloadJson: string;
      epoch: Epoch;
      signatureHex: string;
    }
  | {
      type: 'relay_receipt';
      /** The relay issuing this receipt. */
      senderId: AuthorId;
      /** The original sender, who receives the receipt. */
      targetId: AuthorId;
      roomId: RoomId;
      frameId: string;
      originalSenderId: AuthorId;
      /** Final recipient the relayed frame was addressed to. */
      frameTargetId: AuthorId;
      /** What the relay observed. Never a delivery proof — only an ACK is. */
      disposition: 'forwarded' | 'queued' | 'failed';
      reason?: string;
      timestampMs: number;
      /** Relay's ECDSA signature over the canonical receipt payload. */
      signatureHex: string;
    }
  | PunchCoordPacket;

const CHANNEL_NAME = 'devchat-lan-v1';

export interface IncomingPacketMeta {
  sourceAddr?: string;
  transport?: 'udp' | 'tcp' | 'broadcast_channel' | 'p2p_direct' | 'p2p_relay';
  endpointId?: string;
  pathKind?: TransportPathKind;
}

export interface BrowserLanPacketGuard {
  evaluate(
    raw: unknown,
    nowMs?: number,
    meta?: IncomingPacketMeta,
  ): { accepted: true; packet: LanWirePacket } | { accepted: false; reason: string };
}

export interface BrowserLanMeshOptions {
  guard?: BrowserLanPacketGuard;
  onRejected?: (reason: string, meta?: IncomingPacketMeta) => void;
  onVerifiedMessage?: (msg: VerifiedRustMessage) => void;
  onDuplicateCommitted?: (msg: VerifiedRustMessage) => void;
  onDuplicateSpooled?: (msg: VerifiedRustMessage) => void;
  onUnknownSenderNeedsLogSync?: (roomId: string, senderId: string) => void;
  onRustRejected?: (reason: string, roomId?: string | null, senderId?: string | null) => void;
}

export interface LanTransportOutcome {
  broadcastChannel: boolean;
  nativeUdp?: boolean;
  nativeTcp?: boolean;
  nativeP2p?: TransportPathKind;
}

export type LanSendResult =
  | { ok: true; serializedBytes: number; transports: LanTransportOutcome }
  | {
      ok: false;
      reason: 'oversized' | 'malformed' | 'transport_error';
      error: string;
      serializedBytes?: number;
      transports?: LanTransportOutcome;
    };

export function getPacketSerializedByteLength(pkt: unknown): number | null {
  try {
    const serialized = JSON.stringify(pkt);
    if (typeof serialized !== 'string') return null;
    return new TextEncoder().encode(serialized).length;
  } catch {
    return null;
  }
}

export class BrowserLanMesh {
  private channel: BroadcastChannel | null = null;
  private nativeUnlisten: (() => void) | null = null;
  private nativeRetryTimer: ReturnType<typeof setTimeout> | null = null;
  private bulkTcpUnlisten: (() => void) | null = null;
  private p2pUnlisten: (() => void) | null = null;
  private closed = false;
  private guard: BrowserLanPacketGuard | undefined;
  private onRejected: ((reason: string, meta?: IncomingPacketMeta) => void) | undefined;

  constructor(
    private onPacket: (pkt: LanWirePacket, meta?: IncomingPacketMeta) => void,
    options?: BrowserLanMeshOptions,
  ) {
    this.guard = options?.guard;
    this.onRejected = options?.onRejected;

    const handleIncoming = (raw: unknown, meta?: IncomingPacketMeta) => {
      if (this.guard) {
        const verdict = this.guard.evaluate(raw, Date.now(), meta);
        if (verdict.accepted) {
          this.onPacket(verdict.packet, meta);
        } else {
          this.onRejected?.(verdict.reason, meta);
        }
        return;
      }
      if (validateLanWirePacket(raw, { allowBulkTcp: meta?.transport === 'tcp' })) {
        this.onPacket(raw, meta);
      } else {
        this.onRejected?.('malformed', meta);
      }
    };

    if (typeof BroadcastChannel !== 'undefined') {
      this.channel = new BroadcastChannel(CHANNEL_NAME);
      this.channel.onmessage = (event) => {
        handleIncoming(event.data, { transport: 'broadcast_channel' });
      };
    }

    if (isTauriRuntime()) {
      const attachNativeVerifier = (attempt: number) => {
        if (this.closed || this.nativeUnlisten) return;
        void subscribeNativeVerifiedEvents((evt) => {
          if (this.closed) return;
          if (evt.kind === 'message') {
            options?.onVerifiedMessage?.(evt);
            return;
          }
          if (evt.kind === 'duplicate_committed') {
            options?.onDuplicateCommitted?.(evt);
            return;
          }
          if (evt.kind === 'duplicate_spooled') {
            options?.onDuplicateSpooled?.(evt);
            return;
          }
          if (evt.kind === 'unknown_sender_needs_log_sync') {
            const roomId = evt.roomId ?? evt.room_id ?? '';
            const senderId = evt.senderId ?? evt.sender_id ?? '';
            if (roomId && senderId && options?.onUnknownSenderNeedsLogSync) {
              try {
                options.onUnknownSenderNeedsLogSync(roomId, senderId);
                void ackNativePendingSyncNotices([[roomId, senderId]]).then((res) => {
                  if (!res.ok) {
                    console.warn('[devchat] failed to acknowledge pending sync notice:', res.error);
                  }
                });
              } catch (err) {
                console.warn('[devchat] unknown-sender sync handler failed; preserving durable notice:', err);
              }
            }
            return;
          }
          if (evt.kind === 'rejected') {
            const roomId = evt.roomId ?? evt.room_id ?? null;
            const senderId = evt.senderId ?? evt.sender_id ?? null;
            options?.onRustRejected?.(evt.reason, roomId, senderId);
            return;
          }
          if (evt.kind === 'control') {
            try {
              const parsed = JSON.parse(evt.packetJson) as { type?: unknown };
              // Never accept an unverified raw `data` packet over the control branch.
              if (parsed && typeof parsed === 'object' && parsed.type === 'data') {
                return;
              }
              const meta: IncomingPacketMeta = {
                sourceAddr: evt.sourceAddr,
                transport: evt.senderEndpointId
                  ? evt.pathKind === 'external_relay' || evt.pathKind === 'peer_relay'
                    ? 'p2p_relay'
                    : 'p2p_direct'
                  : evt.lane === 'bulk'
                    ? 'tcp'
                    : 'udp',
                ...(evt.senderEndpointId ? { endpointId: evt.senderEndpointId } : {}),
                pathKind: evt.pathKind,
              };
              handleIncoming(parsed, meta);
            } catch {
              this.onRejected?.('malformed');
            }
          }
        }, (_err, kind) => {
          options?.onRustRejected?.(`drain_${kind}`, null, null);
        }).then((unlisten) => {
          if (this.closed) {
            try {
              void Promise.resolve(unlisten?.()).catch(() => {});
            } catch {
              // ignore cleanup errors
            }
            return;
          }
          if (unlisten) {
            this.nativeUnlisten = unlisten;
            return;
          }
          if (attempt < 12) {
            const delayMs = Math.min(30_000, 1_000 * 2 ** attempt);
            this.nativeRetryTimer = setTimeout(() => {
              this.nativeRetryTimer = null;
              attachNativeVerifier(attempt + 1);
            }, delayMs);
          }
        });
      };
      attachNativeVerifier(0);
    }
  }

  send(pkt: LanWirePacket): Promise<LanSendResult> {
    if (this.closed) {
      return Promise.resolve({
        ok: false,
        reason: 'transport_error',
        error: 'LAN mesh transport is closed.',
        transports: {
          broadcastChannel: false,
          ...(isTauriRuntime() ? { nativeUdp: false } : {}),
        },
      });
    }
    const serializedBytes = getPacketSerializedByteLength(pkt);
    if (serializedBytes === null) {
      return Promise.resolve({
        ok: false,
        reason: 'malformed',
        error: 'Packet could not be serialized.',
      });
    }
    if (serializedBytes > MAX_LAN_PACKET_BYTES) {
      return Promise.resolve({
        ok: false,
        reason: 'oversized',
        serializedBytes,
        error: `Packet size (${serializedBytes.toLocaleString()} bytes) exceeds the ${MAX_LAN_PACKET_BYTES.toLocaleString()}-byte LAN/UDP limit.`,
      });
    }
    if (!validateLanWirePacket(pkt)) {
      return Promise.resolve({
        ok: false,
        reason: 'malformed',
        serializedBytes,
        error: 'Outgoing packet failed validation and was not transmitted.',
      });
    }
    const tauriActive = isTauriRuntime();
    let broadcastChannelSent = false;
    let broadcastChannelError: string | null = null;
    if (this.channel) {
      try {
        this.channel.postMessage(pkt);
        broadcastChannelSent = true;
      } catch (err) {
        broadcastChannelError = err instanceof Error ? err.message : String(err);
      }
    }
    if (tauriActive) {
      return broadcastNativeLanPacket(pkt).then((nativeRes) =>
        nativeRes.ok
          ? {
              ok: true,
              serializedBytes,
              transports: { broadcastChannel: broadcastChannelSent, nativeUdp: true },
            }
          : {
              ok: false,
              reason: 'transport_error',
              serializedBytes,
              transports: { broadcastChannel: broadcastChannelSent, nativeUdp: false },
              error: nativeRes.error,
            },
      );
    }
    if (!broadcastChannelSent) {
      return Promise.resolve({
        ok: false,
        reason: 'transport_error',
        serializedBytes,
        transports: { broadcastChannel: false },
        error:
          broadcastChannelError ??
          'No LAN transport accepted the packet (BroadcastChannel is unavailable).',
      });
    }
    return Promise.resolve({
      ok: true,
      serializedBytes,
      transports: { broadcastChannel: true },
    });
  }

  /**
   * Attempts high-throughput unicast TCP delivery for an authenticated file transfer frame
   * when running in Tauri with a known peer bulk TCP endpoint, avoiding UDP Wi-Fi broadcast throttling.
   */
  sendBulkTcp(targetAddr: string, pkt: LanWirePacket): Promise<LanSendResult> {
    if (this.closed || !isTauriRuntime()) {
      return Promise.resolve({
        ok: false,
        reason: 'transport_error',
        error: 'Native bulk TCP transport is unavailable.',
        transports: { broadcastChannel: false, nativeTcp: false },
      });
    }
    const serializedBytes = getPacketSerializedByteLength(pkt);
    if (serializedBytes === null) {
      return Promise.resolve({
        ok: false,
        reason: 'malformed',
        error: 'Packet could not be serialized.',
      });
    }
    if (serializedBytes > MAX_BULK_TCP_PACKET_BYTES) {
      return Promise.resolve({
        ok: false,
        reason: 'oversized',
        serializedBytes,
        error: `Bulk TCP frame (${serializedBytes.toLocaleString()} bytes) exceeds limit.`,
      });
    }
    if (!validateLanWirePacket(pkt, { allowBulkTcp: true })) {
      return Promise.resolve({
        ok: false,
        reason: 'malformed',
        serializedBytes,
        error: 'Outgoing bulk packet failed validation.',
      });
    }
    return sendNativeBulkTcpPacket(targetAddr, pkt).then((res) =>
      res.ok
        ? {
            ok: true,
            serializedBytes,
            transports: { broadcastChannel: false, nativeTcp: true },
          }
        : {
            ok: false,
            reason: 'transport_error',
            serializedBytes,
            transports: { broadcastChannel: false, nativeTcp: false },
            error: res.error,
          },
    );
  }

  /** Sends a unicast UDP packet directly to a known peer IP:port while keeping validation bounds. */
  sendUnicast(targetAddr: string, pkt: LanWirePacket): Promise<LanSendResult> {
    if (this.closed) {
      return Promise.resolve({
        ok: false,
        reason: 'transport_error',
        error: 'LAN mesh transport is closed.',
      });
    }
    const serializedBytes = getPacketSerializedByteLength(pkt);
    if (serializedBytes === null) {
      return Promise.resolve({
        ok: false,
        reason: 'malformed',
        error: 'Packet could not be serialized.',
      });
    }
    if (serializedBytes > MAX_LAN_PACKET_BYTES) {
      return Promise.resolve({
        ok: false,
        reason: 'oversized',
        serializedBytes,
        error: `Packet size (${serializedBytes.toLocaleString()} bytes) exceeds limit.`,
      });
    }
    if (!validateLanWirePacket(pkt)) {
      return Promise.resolve({
        ok: false,
        reason: 'malformed',
        serializedBytes,
        error: 'Outgoing unicast packet failed validation.',
      });
    }
    let broadcastChannelSent = false;
    if (this.channel) {
      try {
        this.channel.postMessage(pkt);
        broadcastChannelSent = true;
      } catch {
        broadcastChannelSent = false;
      }
    }
    if (isTauriRuntime()) {
      return sendNativeUnicastLanPacket(targetAddr, pkt).then((res) =>
        res.ok
          ? {
              ok: true,
              serializedBytes,
              transports: { broadcastChannel: broadcastChannelSent, nativeUdp: true },
            }
          : {
              ok: false,
              reason: 'transport_error',
              serializedBytes,
              transports: { broadcastChannel: broadcastChannelSent, nativeUdp: false },
              error: res.error,
            },
      );
    }
    if (!broadcastChannelSent) {
      return Promise.resolve({
        ok: false,
        reason: 'transport_error',
        error: 'No unicast transport available.',
      });
    }
    return Promise.resolve({
      ok: true,
      serializedBytes,
      transports: { broadcastChannel: true },
    });
  }

  close(): void {
    this.closed = true;
    if (this.nativeRetryTimer) {
      clearTimeout(this.nativeRetryTimer);
      this.nativeRetryTimer = null;
    }
    this.channel?.close();
    this.channel = null;
    this.nativeUnlisten?.();
    this.nativeUnlisten = null;
    this.bulkTcpUnlisten?.();
    this.bulkTcpUnlisten = null;
    this.p2pUnlisten?.();
    this.p2pUnlisten = null;
  }

  /** Sends an authenticated DevChat packet across an encrypted `iroh` QUIC peer link or relay. */
  sendP2p(params: {
    authorId: string;
    endpointId: string;
    directAddrs?: string[];
    relayUrl?: string | null;
    lane: TrafficLane;
    packet: LanWirePacket;
  }): Promise<LanSendResult> {
    if (this.closed || !isTauriRuntime()) {
      return Promise.resolve({
        ok: false,
        reason: 'transport_error',
        error: 'Native P2P transport is unavailable.',
      });
    }
    const serializedBytes = getPacketSerializedByteLength(params.packet);
    if (serializedBytes === null) {
      return Promise.resolve({
        ok: false,
        reason: 'malformed',
        error: 'P2P packet could not be serialized.',
      });
    }
    const allowBulk = params.lane === 'bulk';
    const maxAllowed = allowBulk ? MAX_BULK_TCP_PACKET_BYTES : MAX_LAN_PACKET_BYTES;
    if (serializedBytes > maxAllowed) {
      return Promise.resolve({
        ok: false,
        reason: 'oversized',
        serializedBytes,
        error: `P2P packet (${serializedBytes.toLocaleString()} bytes) exceeds limit.`,
      });
    }
    if (!validateLanWirePacket(params.packet, { allowBulkTcp: allowBulk })) {
      return Promise.resolve({
        ok: false,
        reason: 'malformed',
        serializedBytes,
        error: 'Outgoing P2P packet failed validation.',
      });
    }
    return sendNativeP2pPacket(params).then((res) =>
      res.ok
        ? {
            ok: true,
            serializedBytes,
            transports: { broadcastChannel: false, nativeP2p: res.pathKind },
          }
        : {
            ok: false,
            reason: 'transport_error',
            serializedBytes,
            error: res.error,
          },
    );
  }
}

/** Validates optional P2P routing hints (`endpointId`, `relayUrl`, `directAddrs`). */
function hasValidEndpointHintFields(pkt: {
  endpointId?: unknown;
  relayUrl?: unknown;
  directAddrs?: unknown;
}): boolean {
  const endpointOk =
    pkt.endpointId === undefined ||
    (typeof pkt.endpointId === 'string' &&
      validateSafeEndpointId(pkt.endpointId) !== undefined);
  const relayOk =
    pkt.relayUrl === undefined ||
    (typeof pkt.relayUrl === 'string' && validateSafeRelayUrl(pkt.relayUrl) !== undefined);
  const addrsOk =
    pkt.directAddrs === undefined ||
    (Array.isArray(pkt.directAddrs) &&
      pkt.directAddrs.length <= 8 &&
      pkt.directAddrs.every(
        (a) =>
          typeof a === 'string' &&
          a.length >= 3 &&
          a.length <= 128 &&
          !/[\x00-\x1f\x7f]/.test(a),
      ));
  return endpointOk && relayOk && addrsOk;
}

/**
 * Validates a LAN wire packet structure and enforces size/range bounds to
 * prevent malformed, oversized, or resource-exhausting packets from being processed.
 * Cryptographic verification happens in the receive path.
 */
export function validateLanWirePacket(
  raw: unknown,
  options?: { allowBulkTcp?: boolean },
): raw is LanWirePacket {
  if (!isPlainObject(raw) || typeof raw.type !== 'string') return false;
  const pkt = raw as unknown as LanWirePacket;

  const allowTcpFrame =
    Boolean(options?.allowBulkTcp) &&
    (pkt.type === 'file_chunk' ||
      pkt.type === 'file_chunk_req' ||
      pkt.type === 'file_accept' ||
      pkt.type === 'file_cancel');
  const maxBytes = allowTcpFrame ? MAX_BULK_TCP_PACKET_BYTES : MAX_LAN_PACKET_BYTES;

  const serializedBytes = getPacketSerializedByteLength(pkt);
  if (serializedBytes === null || serializedBytes > maxBytes) {
    return false;
  }

  switch (pkt.type) {
    case 'hello':
      return (
        isBoundedNonEmptyString(pkt.senderId, MAX_ID_LENGTH) &&
        isBoundedNonEmptyString(pkt.displayName, MAX_NAME_LENGTH) &&
        Array.isArray(pkt.roomIds) &&
        pkt.roomIds.length <= MAX_HELLO_ROOMS &&
        pkt.roomIds.every((r) => isBoundedNonEmptyString(r, MAX_ID_LENGTH)) &&
        isValidEcP256PublicJwk(pkt.publicKeyJwk) &&
        (pkt.bulkTcpPort === undefined ||
          (Number.isSafeInteger(pkt.bulkTcpPort) &&
            pkt.bulkTcpPort > 0 &&
            pkt.bulkTcpPort <= 65_535)) &&
        hasValidEndpointHintFields(pkt)
      );
    case 'join_request': {
      const versionsOk =
        pkt.protocolVersions === undefined ||
        (Array.isArray(pkt.protocolVersions) &&
          pkt.protocolVersions.length > 0 &&
          pkt.protocolVersions.length <= 2 &&
          pkt.protocolVersions.every((v, i) => {
            if (v !== 1 && v !== 2) return false;
            // Strictly ascending, so duplicates and unsorted lists are rejected.
            return i === 0 || v > (pkt.protocolVersions as number[])[i - 1];
          }));
      return (
        isBoundedNonEmptyString(pkt.senderId, MAX_ID_LENGTH) &&
        isBoundedNonEmptyString(pkt.displayName, MAX_NAME_LENGTH) &&
        isValidEcP256PublicJwk(pkt.publicKeyJwk) &&
        isBoundedNonEmptyString(pkt.requestId, MAX_ID_LENGTH) &&
        Number.isSafeInteger(pkt.timestampMs) &&
        pkt.timestampMs > 0 &&
        (pkt.proofHex === undefined || isValidHmacProofHex(pkt.proofHex)) &&
        (pkt.targetHostId === undefined || isBoundedNonEmptyString(pkt.targetHostId, MAX_ID_LENGTH)) &&
        versionsOk &&
        hasValidEndpointHintFields(pkt)
      );
    }
    case 'join_challenge': {
      const hasDelegation =
        pkt.ownerId !== undefined ||
        pkt.ownerPublicKeyJwk !== undefined ||
        pkt.adminDelegation !== undefined;
      const delegationFieldsOk = !hasDelegation || (
        isBoundedNonEmptyString(pkt.ownerId, MAX_ID_LENGTH) &&
        isValidEcP256PublicJwk(pkt.ownerPublicKeyJwk) &&
        isValidAdminDelegationEntry(pkt.adminDelegation) &&
        pkt.adminDelegation.adminId === pkt.senderId
      );
      return (
        isBoundedNonEmptyString(pkt.senderId, MAX_ID_LENGTH) &&
        isValidEcP256PublicJwk(pkt.senderPublicKeyJwk) &&
        isBoundedNonEmptyString(pkt.targetId, MAX_ID_LENGTH) &&
        isBoundedNonEmptyString(pkt.requestId, MAX_ID_LENGTH) &&
        isBoundedNonEmptyString(pkt.roomId, MAX_ID_LENGTH) &&
        Number.isSafeInteger(pkt.epoch) &&
        pkt.epoch > 0 &&
        isValidSpake2HostNonce(pkt.hostNonceHex) &&
        isValidSpake2ShareHex(pkt.pakeShareBHex) &&
        Number.isSafeInteger(pkt.timestampMs) &&
        pkt.timestampMs > 0 &&
        isValidEcdsaSignatureHex(pkt.signatureHex) &&
        delegationFieldsOk
      );
    }
    case 'join_auth':
      return (
        isBoundedNonEmptyString(pkt.senderId, MAX_ID_LENGTH) &&
        isValidEcP256PublicJwk(pkt.senderPublicKeyJwk) &&
        isBoundedNonEmptyString(pkt.targetId, MAX_ID_LENGTH) &&
        isBoundedNonEmptyString(pkt.requestId, MAX_ID_LENGTH) &&
        isBoundedNonEmptyString(pkt.roomId, MAX_ID_LENGTH) &&
        Number.isSafeInteger(pkt.epoch) &&
        pkt.epoch > 0 &&
        isValidSpake2ShareHex(pkt.pakeShareAHex) &&
        isValidSpake2ConfirmHex(pkt.keyConfirmAHex) &&
        Number.isSafeInteger(pkt.timestampMs) &&
        pkt.timestampMs > 0 &&
        isValidEcdsaSignatureHex(pkt.signatureHex)
      );
    case 'join_accept':
      return (
        isBoundedNonEmptyString(pkt.senderId, MAX_ID_LENGTH) &&
        isValidEcP256PublicJwk(pkt.senderPublicKeyJwk) &&
        isBoundedNonEmptyString(pkt.targetId, MAX_ID_LENGTH) &&
        isBoundedNonEmptyString(pkt.requestId, MAX_ID_LENGTH) &&
        isValidRoomJoinMetadata(pkt.roomMeta) &&
        Number.isSafeInteger(pkt.keyEpoch) &&
        pkt.keyEpoch > 0 &&
        pkt.keyEpoch === pkt.roomMeta.currentEpoch &&
        validateWrappedSecret(pkt.wrappedKey) &&
        isValidEcdsaSignatureHex(pkt.signatureHex) &&
        isValidHmacProofHex(pkt.codeProofHex) &&
        (pkt.keyConfirmBHex === undefined || isValidSpake2ConfirmHex(pkt.keyConfirmBHex))
      );
    case 'join_reject':
      return (
        isBoundedNonEmptyString(pkt.senderId, MAX_ID_LENGTH) &&
        isBoundedNonEmptyString(pkt.targetId, MAX_ID_LENGTH) &&
        isBoundedNonEmptyString(pkt.requestId, MAX_ID_LENGTH) &&
        typeof pkt.reason === 'string' &&
        pkt.reason.length > 0 &&
        pkt.reason.length <= MAX_REASON_LENGTH &&
        Number.isSafeInteger(pkt.attemptsRemaining) &&
        pkt.attemptsRemaining >= 0 &&
        pkt.attemptsRemaining <= 100 &&
        isValidHmacProofHex(pkt.codeProofHex)
      );
    case 'have': {
      if (!isBoundedNonEmptyString(pkt.senderId, MAX_ID_LENGTH) || !isPlainObject(pkt.summary)) {
        return false;
      }
      const summary = pkt.summary;
      if (
        !isBoundedNonEmptyString(summary.roomId, MAX_ID_LENGTH) ||
        !isValidHaveAuthorsMap(summary.authors)
      ) {
        return false;
      }
      if (
        summary.currentEpoch !== undefined &&
        (!Number.isSafeInteger(summary.currentEpoch) || (summary.currentEpoch as number) <= 0)
      ) {
        return false;
      }
      if (summary.collabAuthors !== undefined && !isValidHaveAuthorsMap(summary.collabAuthors)) {
        return false;
      }
      return true;
    }
    case 'want': {
      const hasMessageWants = Array.isArray(pkt.wants) && pkt.wants.length > 0;
      const hasCollabWants = Array.isArray(pkt.collabWants) && pkt.collabWants.length > 0;
      return (
        isBoundedNonEmptyString(pkt.senderId, MAX_ID_LENGTH) &&
        isBoundedNonEmptyString(pkt.targetId, MAX_ID_LENGTH) &&
        isBoundedNonEmptyString(pkt.roomId, MAX_ID_LENGTH) &&
        isValidWantRanges(pkt.wants) &&
        (pkt.collabWants === undefined || isValidWantRanges(pkt.collabWants)) &&
        (hasMessageWants || hasCollabWants)
      );
    }
    case 'data':
      return (
        isBoundedNonEmptyString(pkt.senderId, MAX_ID_LENGTH) &&
        isBoundedNonEmptyString(pkt.roomId, MAX_ID_LENGTH) &&
        isValidLanWireMessage(pkt.message) &&
        pkt.message.roomId === pkt.roomId
      );
    case 'collab_event':
      return (
        isBoundedNonEmptyString(pkt.senderId, MAX_ID_LENGTH) &&
        isBoundedNonEmptyString(pkt.roomId, MAX_ID_LENGTH) &&
        isValidLanWireCollabEvent(pkt.event) &&
        pkt.event.roomId === pkt.roomId
      );
    case 'key_rotate': {
      if (
        !isBoundedNonEmptyString(pkt.senderId, MAX_ID_LENGTH) ||
        !isBoundedNonEmptyString(pkt.roomId, MAX_ID_LENGTH) ||
        !isBoundedNonEmptyString(pkt.removedMemberId, MAX_ID_LENGTH) ||
        pkt.removedMemberId === pkt.senderId ||
        (pkt.rotationKind !== undefined &&
          pkt.rotationKind !== 'member_removal' &&
          pkt.rotationKind !== 'emergency_rekey') ||
        !Number.isSafeInteger(pkt.newEpoch) ||
        pkt.newEpoch <= 0 ||
        !isPlainObject(pkt.wrappedKeys) ||
        !isValidEcdsaSignatureHex(pkt.signatureHex)
      ) {
        return false;
      }
      const recipients = Object.entries(pkt.wrappedKeys);
      return (
        recipients.length > 0 &&
        recipients.length <= MAX_MEMBERS_PER_ROOM &&
        recipients.every(
          ([recipientId, wrapped]) =>
            isBoundedNonEmptyString(recipientId, MAX_ID_LENGTH) &&
            recipientId !== pkt.removedMemberId &&
            validateWrappedSecret(wrapped),
        )
      );
    }
    case 'key_rotate_ack':
      return (
        isBoundedNonEmptyString(pkt.senderId, MAX_ID_LENGTH) &&
        isBoundedNonEmptyString(pkt.targetId, MAX_ID_LENGTH) &&
        isBoundedNonEmptyString(pkt.roomId, MAX_ID_LENGTH) &&
        Number.isSafeInteger(pkt.epoch) &&
        pkt.epoch > 0 &&
        isValidEcdsaSignatureHex(pkt.signatureHex)
      );
    case 'member_joined':
      return (
        isBoundedNonEmptyString(pkt.senderId, MAX_ID_LENGTH) &&
        isBoundedNonEmptyString(pkt.roomId, MAX_ID_LENGTH) &&
        isValidMember(pkt.member) &&
        isValidEcdsaSignatureHex(pkt.signatureHex)
      );
    case 'sync_request':
      return (
        isBoundedNonEmptyString(pkt.senderId, MAX_ID_LENGTH) &&
        isBoundedNonEmptyString(pkt.targetId, MAX_ID_LENGTH) &&
        isBoundedNonEmptyString(pkt.roomId, MAX_ID_LENGTH) &&
        (pkt.currentEpoch === undefined ||
          (Number.isSafeInteger(pkt.currentEpoch) && pkt.currentEpoch > 0)) &&
        (pkt.memberLogVersion === undefined ||
          (Number.isSafeInteger(pkt.memberLogVersion) && pkt.memberLogVersion >= 0))
      );
    case 'member_log_sync':
      return (
        isBoundedNonEmptyString(pkt.senderId, MAX_ID_LENGTH) &&
        (pkt.targetId === undefined || isBoundedNonEmptyString(pkt.targetId, MAX_ID_LENGTH)) &&
        isBoundedNonEmptyString(pkt.roomId, MAX_ID_LENGTH) &&
        Number.isSafeInteger(pkt.fromVersion) &&
        pkt.fromVersion >= 1 &&
        Array.isArray(pkt.entries) &&
        pkt.entries.length <= MAX_MEMBER_LOG_SYNC_ENTRIES &&
        pkt.entries.every((e) => isValidMemberLogEntryShape(e) && e.roomId === pkt.roomId)
      );
    case 'history_share':
      return (
        isBoundedNonEmptyString(pkt.senderId, MAX_ID_LENGTH) &&
        isBoundedNonEmptyString(pkt.targetId, MAX_ID_LENGTH) &&
        pkt.senderId !== pkt.targetId &&
        isBoundedNonEmptyString(pkt.roomId, MAX_ID_LENGTH) &&
        Number.isSafeInteger(pkt.sharedCount) &&
        pkt.sharedCount >= 1 &&
        pkt.sharedCount <= 100 &&
        validateWrappedSecret(pkt.wrappedKey) &&
        isHexString(pkt.ciphertextHex) &&
        pkt.ciphertextHex.length <= 2 * 1024 * 1024 &&
        isValidEcdsaSignatureHex(pkt.signatureHex)
      );
    case 'message_ack':
      return (
        isBoundedNonEmptyString(pkt.senderId, MAX_ID_LENGTH) &&
        isBoundedNonEmptyString(pkt.targetId, MAX_ID_LENGTH) &&
        pkt.senderId !== pkt.targetId &&
        isBoundedNonEmptyString(pkt.roomId, MAX_ID_LENGTH) &&
        isBoundedNonEmptyString(pkt.messageId, MAX_ID_LENGTH) &&
        Number.isSafeInteger(pkt.epoch) &&
        pkt.epoch > 0 &&
        Number.isSafeInteger(pkt.sequence) &&
        pkt.sequence > 0 &&
        pkt.sequence <= MAX_SEQUENCE_NUMBER &&
        pkt.messageId === `${pkt.targetId}:${pkt.sequence}` &&
        isValidEcdsaSignatureHex(pkt.signatureHex)
      );
    case 'file_accept':
      return (
        isBoundedNonEmptyString(pkt.senderId, MAX_ID_LENGTH) &&
        isBoundedNonEmptyString(pkt.targetId, MAX_ID_LENGTH) &&
        pkt.senderId !== pkt.targetId &&
        isBoundedNonEmptyString(pkt.roomId, MAX_ID_LENGTH) &&
        isBoundedNonEmptyString(pkt.fileId, 64) &&
        Number.isSafeInteger(pkt.epoch) &&
        pkt.epoch > 0 &&
        isValidEcdsaSignatureHex(pkt.signatureHex)
      );
    case 'file_chunk_req':
      return (
        isBoundedNonEmptyString(pkt.senderId, MAX_ID_LENGTH) &&
        isBoundedNonEmptyString(pkt.targetId, MAX_ID_LENGTH) &&
        pkt.senderId !== pkt.targetId &&
        isBoundedNonEmptyString(pkt.roomId, MAX_ID_LENGTH) &&
        isBoundedNonEmptyString(pkt.fileId, 64) &&
        Number.isSafeInteger(pkt.epoch) &&
        pkt.epoch > 0 &&
        Array.isArray(pkt.chunkIndices) &&
        pkt.chunkIndices.length > 0 &&
        pkt.chunkIndices.length <= FILE_CHUNK_WINDOW &&
        pkt.chunkIndices.every(
          (idx) => Number.isSafeInteger(idx) && idx >= 0 && idx < MAX_FILE_CHUNKS,
        ) &&
        new Set(pkt.chunkIndices).size === pkt.chunkIndices.length &&
        isValidEcdsaSignatureHex(pkt.signatureHex)
      );
    case 'file_chunk':
      return (
        !('data' in pkt) &&
        !('body' in pkt) &&
        isBoundedNonEmptyString(pkt.senderId, MAX_ID_LENGTH) &&
        isBoundedNonEmptyString(pkt.targetId, MAX_ID_LENGTH) &&
        pkt.senderId !== pkt.targetId &&
        isBoundedNonEmptyString(pkt.roomId, MAX_ID_LENGTH) &&
        isBoundedNonEmptyString(pkt.fileId, 64) &&
        Number.isSafeInteger(pkt.epoch) &&
        pkt.epoch > 0 &&
        Number.isSafeInteger(pkt.totalChunks) &&
        pkt.totalChunks > 0 &&
        pkt.totalChunks <= MAX_FILE_CHUNKS &&
        Number.isSafeInteger(pkt.chunkIndex) &&
        pkt.chunkIndex >= 0 &&
        pkt.chunkIndex < pkt.totalChunks &&
        isBoundedNonEmptyString(pkt.ivBase64, 32) &&
        isBoundedNonEmptyString(pkt.ciphertextBase64, 360_000) &&
        isValidEcdsaSignatureHex(pkt.signatureHex)
      );
    case 'file_cancel':
      return (
        isBoundedNonEmptyString(pkt.senderId, MAX_ID_LENGTH) &&
        isBoundedNonEmptyString(pkt.targetId, MAX_ID_LENGTH) &&
        pkt.senderId !== pkt.targetId &&
        isBoundedNonEmptyString(pkt.roomId, MAX_ID_LENGTH) &&
        isBoundedNonEmptyString(pkt.fileId, 64) &&
        Number.isSafeInteger(pkt.epoch) &&
        pkt.epoch > 0 &&
        (pkt.reason === undefined || isBoundedNonEmptyString(pkt.reason, MAX_REASON_LENGTH)) &&
        isValidEcdsaSignatureHex(pkt.signatureHex)
      );
    case 'localhost_share_request':
      return (
        isBoundedNonEmptyString(pkt.senderId, MAX_ID_LENGTH) &&
        isBoundedNonEmptyString(pkt.targetId, MAX_ID_LENGTH) &&
        pkt.senderId !== pkt.targetId &&
        isBoundedNonEmptyString(pkt.roomId, MAX_ID_LENGTH) &&
        isBoundedNonEmptyString(pkt.shareId, 64) &&
        Number.isSafeInteger(pkt.port) &&
        pkt.port >= 1024 &&
        pkt.port <= 65535 &&
        Number.isSafeInteger(pkt.durationMinutes) &&
        pkt.durationMinutes >= 1 &&
        pkt.durationMinutes <= 120 &&
        (pkt.scope === 'room_members_only' || pkt.scope === 'selected_peer') &&
        isBoundedNonEmptyString(pkt.label, MAX_NAME_LENGTH) &&
        Number.isSafeInteger(pkt.epoch) &&
        pkt.epoch > 0 &&
        isValidEcdsaSignatureHex(pkt.signatureHex)
      );
    case 'localhost_share_response':
      return (
        isBoundedNonEmptyString(pkt.senderId, MAX_ID_LENGTH) &&
        isBoundedNonEmptyString(pkt.targetId, MAX_ID_LENGTH) &&
        pkt.senderId !== pkt.targetId &&
        isBoundedNonEmptyString(pkt.roomId, MAX_ID_LENGTH) &&
        isBoundedNonEmptyString(pkt.shareId, 64) &&
        typeof pkt.approved === 'boolean' &&
        Number.isSafeInteger(pkt.port) &&
        pkt.port >= 1024 &&
        pkt.port <= 65535 &&
        Number.isSafeInteger(pkt.durationMinutes) &&
        pkt.durationMinutes >= 1 &&
        pkt.durationMinutes <= 120 &&
        (pkt.scope === 'room_members_only' || pkt.scope === 'selected_peer') &&
        Number.isSafeInteger(pkt.epoch) &&
        pkt.epoch > 0 &&
        isValidEcdsaSignatureHex(pkt.signatureHex)
      );
    case 'localhost_share_revoke':
      return (
        isBoundedNonEmptyString(pkt.senderId, MAX_ID_LENGTH) &&
        isBoundedNonEmptyString(pkt.targetId, MAX_ID_LENGTH) &&
        isBoundedNonEmptyString(pkt.roomId, MAX_ID_LENGTH) &&
        isBoundedNonEmptyString(pkt.shareId, 64) &&
        Number.isSafeInteger(pkt.epoch) &&
        pkt.epoch > 0 &&
        (pkt.reason === undefined || isBoundedNonEmptyString(pkt.reason, MAX_REASON_LENGTH)) &&
        isValidEcdsaSignatureHex(pkt.signatureHex)
      );
    case 'lab_control':
      return (
        isBoundedNonEmptyString(pkt.senderId, MAX_ID_LENGTH) &&
        isBoundedNonEmptyString(pkt.roomId, MAX_ID_LENGTH) &&
        (pkt.action === 'toggle_lab' ||
          pkt.action === 'set_role' ||
          pkt.action === 'review_submission') &&
        Number.isSafeInteger(pkt.epoch) &&
        pkt.epoch > 0 &&
        (pkt.enabled === undefined || typeof pkt.enabled === 'boolean') &&
        (pkt.targetMemberId === undefined ||
          isBoundedNonEmptyString(pkt.targetMemberId, MAX_ID_LENGTH)) &&
        (pkt.targetRole === undefined ||
          pkt.targetRole === 'teacher' ||
          pkt.targetRole === 'member') &&
        (pkt.submissionMsgId === undefined ||
          isBoundedNonEmptyString(pkt.submissionMsgId, MAX_ID_LENGTH)) &&
        (pkt.status === undefined ||
          pkt.status === 'submitted' ||
          pkt.status === 'reviewed') &&
        isValidEcdsaSignatureHex(pkt.signatureHex)
      );
    case 'peer_relay':
      return (
        isBoundedNonEmptyString(pkt.senderId, MAX_ID_LENGTH) &&
        isBoundedNonEmptyString(pkt.targetId, MAX_ID_LENGTH) &&
        pkt.senderId !== pkt.targetId &&
        isBoundedNonEmptyString(pkt.roomId, MAX_ID_LENGTH) &&
        isBoundedNonEmptyString(pkt.relayPeerId, MAX_ID_LENGTH) &&
        pkt.relayPeerId !== pkt.senderId &&
        pkt.relayPeerId !== pkt.targetId &&
        Number.isInteger(pkt.hopCount) &&
        pkt.hopCount === 1 &&
        isBoundedNonEmptyString(pkt.frameId, 64) &&
        typeof pkt.opaquePayloadJson === 'string' &&
        pkt.opaquePayloadJson.length > 0 &&
        Number.isSafeInteger(pkt.epoch) &&
        pkt.epoch > 0 &&
        isValidEcdsaSignatureHex(pkt.signatureHex)
      );
    case 'relay_receipt':
      return (
        isBoundedNonEmptyString(pkt.senderId, MAX_ID_LENGTH) &&
        isBoundedNonEmptyString(pkt.targetId, MAX_ID_LENGTH) &&
        pkt.senderId !== pkt.targetId &&
        isBoundedNonEmptyString(pkt.roomId, MAX_ID_LENGTH) &&
        isBoundedNonEmptyString(pkt.frameId, 200) &&
        isBoundedNonEmptyString(pkt.originalSenderId, MAX_ID_LENGTH) &&
        pkt.originalSenderId !== pkt.senderId &&
        isBoundedNonEmptyString(pkt.frameTargetId, MAX_ID_LENGTH) &&
        pkt.frameTargetId !== pkt.senderId &&
        (pkt.disposition === 'forwarded' ||
          pkt.disposition === 'queued' ||
          pkt.disposition === 'failed') &&
        (pkt.reason === undefined ||
          (typeof pkt.reason === 'string' &&
            pkt.reason.length > 0 &&
            pkt.reason.length <= MAX_REASON_LENGTH)) &&
        Number.isSafeInteger(pkt.timestampMs) &&
        pkt.timestampMs > 0 &&
        isValidEcdsaSignatureHex(pkt.signatureHex)
      );
    case 'admin_delegation':
      return (
        isBoundedNonEmptyString(pkt.senderId, MAX_ID_LENGTH) &&
        isBoundedNonEmptyString(pkt.roomId, MAX_ID_LENGTH) &&
        isBoundedNonEmptyString(pkt.adminId, MAX_ID_LENGTH) &&
        pkt.senderId !== pkt.adminId &&
        Array.isArray(pkt.permissions) &&
        pkt.permissions.length <= 16 &&
        pkt.permissions.every(isValidAdminPermissionName) &&
        (pkt.action === undefined || pkt.action === 'grant' || pkt.action === 'revoke') &&
        (pkt.version === undefined ||
          (Number.isSafeInteger(pkt.version) && pkt.version >= 1)) &&
        Number.isSafeInteger(pkt.issuedAtMs) &&
        pkt.issuedAtMs > 0 &&
        Number.isSafeInteger(pkt.expiresAtMs) &&
        pkt.expiresAtMs >= 0 &&
        Number.isSafeInteger(pkt.epoch) &&
        pkt.epoch > 0 &&
        isValidEcdsaSignatureHex(pkt.signatureHex) &&
        (pkt.wrappedAdminSecret === undefined || validateWrappedSecret(pkt.wrappedAdminSecret))
      );
    case 'admin_action':
      return (
        isBoundedNonEmptyString(pkt.senderId, MAX_ID_LENGTH) &&
        isBoundedNonEmptyString(pkt.roomId, MAX_ID_LENGTH) &&
        (pkt.action === 'approve_join' ||
          pkt.action === 'reject_join' ||
          pkt.action === 'promote_member' ||
          pkt.action === 'demote_admin' ||
          pkt.action === 'remove_member' ||
          pkt.action === 'rotate_keys') &&
        isBoundedNonEmptyString(pkt.targetMemberId, MAX_ID_LENGTH) &&
        (pkt.joinRequestId === undefined ||
          isBoundedNonEmptyString(pkt.joinRequestId, MAX_ID_LENGTH)) &&
        (pkt.targetRole === undefined || pkt.targetRole === 'admin') &&
        Number.isSafeInteger(pkt.epoch) &&
        pkt.epoch > 0 &&
        isValidEcdsaSignatureHex(pkt.signatureHex)
      );
    case 'roster_sync': {
      if (
        !isBoundedNonEmptyString(pkt.senderId, MAX_ID_LENGTH) ||
        !isBoundedNonEmptyString(pkt.roomId, MAX_ID_LENGTH) ||
        !isPlainObject(pkt.members) ||
        !Number.isSafeInteger(pkt.epoch) ||
        pkt.epoch <= 0 ||
        !isValidEcdsaSignatureHex(pkt.signatureHex)
      ) {
        return false;
      }
      const memberEntries = Object.entries(pkt.members);
      if (memberEntries.length === 0 || memberEntries.length > MAX_MEMBERS_PER_ROOM) {
        return false;
      }
      for (const [id, entry] of memberEntries) {
        if (!isPlainObject(entry) || !isValidMember(entry.member) || entry.member.id !== id) {
          return false;
        }
        if (entry.announcement !== undefined) {
          const ann = entry.announcement as unknown;
          if (
            !isPlainObject(ann) ||
            ann.type !== 'member_joined' ||
            !isBoundedNonEmptyString(ann.senderId, MAX_ID_LENGTH) ||
            ann.roomId !== pkt.roomId ||
            !isValidMember(ann.member) ||
            ann.member.id !== id ||
            !isValidEcdsaSignatureHex(ann.signatureHex)
          ) {
            return false;
          }
        }
      }
      if (
        pkt.delegations !== undefined &&
        !isValidAdminDelegationsMap(pkt.delegations)
      ) {
        return false;
      }
      if (
        pkt.revokedDelegationVersions !== undefined &&
        !isValidRevokedDelegationsMap(pkt.revokedDelegationVersions)
      ) {
        return false;
      }
      return true;
    }
    case 'punch_coord':
      return (
        isBoundedNonEmptyString(pkt.senderId, MAX_ID_LENGTH) &&
        isValidEcP256PublicJwk(pkt.senderPublicKeyJwk) &&
        isBoundedNonEmptyString(pkt.targetId, MAX_ID_LENGTH) &&
        pkt.senderId !== pkt.targetId &&
        (pkt.roomId === undefined || isBoundedNonEmptyString(pkt.roomId, MAX_ID_LENGTH)) &&
        isValidPunchSessionId(pkt.sessionId) &&
        (pkt.phase === 'offer' || pkt.phase === 'ready') &&
        validateSafeEndpointId(pkt.endpointId) === pkt.endpointId &&
        (pkt.relayUrl === undefined || validateSafeRelayUrl(pkt.relayUrl) === pkt.relayUrl) &&
        Array.isArray(pkt.directAddrs) &&
        pkt.directAddrs.length > 0 &&
        pkt.directAddrs.length <= 8 &&
        pkt.directAddrs.every(
          (a) => typeof a === 'string' && a.length >= 3 && a.length <= 128 && !/[\x00-\x1f\x7f]/.test(a),
        ) &&
        Number.isSafeInteger(pkt.startDelayMs) &&
        pkt.startDelayMs >= 0 &&
        pkt.startDelayMs <= 2_000 &&
        Number.isSafeInteger(pkt.durationMs) &&
        pkt.durationMs >= 100 &&
        pkt.durationMs <= 5_000 &&
        Number.isSafeInteger(pkt.timestampMs) &&
        pkt.timestampMs > 0 &&
        isValidEcdsaSignatureHex(pkt.signatureHex)
      );
    default:
      return false;
  }
}

const VALID_ADMIN_PERMISSION_NAMES = new Set([
  'generate_invites',
  'manage_join_requests',
  'promote_member',
  'demote_admin',
  'remove_member',
  'rotate_keys',
]);

function isValidAdminPermissionName(value: unknown): boolean {
  return typeof value === 'string' && VALID_ADMIN_PERMISSION_NAMES.has(value);
}

function isValidAdminDelegationEntry(d: unknown): d is AdminDelegation {
  if (!isPlainObject(d)) return false;
  return (
    isBoundedNonEmptyString(d.adminId, MAX_ID_LENGTH) &&
    Array.isArray(d.permissions) &&
    d.permissions.length <= 16 &&
    d.permissions.every(isValidAdminPermissionName) &&
    (d.version === undefined || (Number.isSafeInteger(d.version) && (d.version as number) >= 1)) &&
    Number.isSafeInteger(d.issuedAtMs) &&
    (d.issuedAtMs as number) > 0 &&
    Number.isSafeInteger(d.expiresAtMs) &&
    (d.expiresAtMs as number) >= 0 &&
    isValidEcdsaSignatureHex(d.ownerSignatureHex) &&
    typeof d.ownerFingerprint === 'string' &&
    /^[0-9a-f]{64}$/i.test(d.ownerFingerprint) &&
    (d.status === undefined || d.status === 'active' || d.status === 'revoked')
  );
}

function isValidAdminDelegationsMap(value: unknown): boolean {
  if (!isPlainObject(value)) return false;
  const entries = Object.entries(value);
  if (entries.length > MAX_MEMBERS_PER_ROOM) return false;
  return entries.every(([id, d]) => isValidAdminDelegationEntry(d) && d.adminId === id);
}

function isValidRevokedDelegationsMap(value: unknown): boolean {
  if (!isPlainObject(value)) return false;
  const entries = Object.entries(value);
  if (entries.length > MAX_MEMBERS_PER_ROOM) return false;
  return entries.every(
    ([id, ver]) =>
      isBoundedNonEmptyString(id, MAX_ID_LENGTH) &&
      Number.isSafeInteger(ver) &&
      (ver as number) >= 0,
  );
}

function isValidMember(value: unknown): value is Member {
  if (!isPlainObject(value)) return false;
  const member = value;
  return (
    isBoundedNonEmptyString(member.id, MAX_ID_LENGTH) &&
    isBoundedNonEmptyString(member.displayName, MAX_NAME_LENGTH) &&
    (member.role === 'owner' ||
      member.role === 'admin' ||
      member.role === 'teacher' ||
      member.role === 'member') &&
    (member.status === 'active' || member.status === 'removed') &&
    Number.isSafeInteger(member.joinedEpoch) &&
    (member.joinedEpoch as number) > 0 &&
    (member.removedEpoch === undefined ||
      (Number.isSafeInteger(member.removedEpoch) && (member.removedEpoch as number) > 0)) &&
    (member.presence === 'connected' ||
      member.presence === 'nearby' ||
      member.presence === 'offline' ||
      member.presence === 'reconnecting') &&
    (member.lanIp === undefined ||
      (typeof member.lanIp === 'string' && member.lanIp.length <= 128)) &&
    (member.slot === undefined || isValidMemberSlot(member.slot)) &&
    (member.publicKeyJwk === undefined || isValidEcP256PublicJwk(member.publicKeyJwk))
  );
}

/**
 * Validates that a URL is strictly an HTTPS GitHub repository URL (`https://github.com/<owner>/<repo>`),
 * rejecting HTTP, `javascript:`, `file:`, credentials, custom ports, lookalike domains, dots, and query/hash smuggling.
 */
export function isValidGitHubRepoUrl(rawUrl: unknown): boolean {
  if (typeof rawUrl !== 'string' || rawUrl.length === 0 || rawUrl.length > MAX_URL_LENGTH) {
    return false;
  }
  if (rawUrl !== rawUrl.trim()) {
    return false;
  }
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== 'https:') return false;
    if (parsed.username !== '' || parsed.password !== '') return false;
    if (parsed.port !== '') return false;
    if (parsed.hostname.toLowerCase() !== 'github.com') return false;
    if (parsed.search !== '' || parsed.hash !== '') return false;
    const match = /^\/([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)\/?$/.exec(parsed.pathname);
    if (!match) return false;
    const [, owner, repo] = match;
    if (owner === '.' || owner === '..' || repo === '.' || repo === '..') return false;
    return true;
  } catch {
    return false;
  }
}

export function isSafeExternalHttpsUrl(rawUrl: unknown): boolean {
  return isValidGitHubRepoUrl(rawUrl);
}

function isValidRoomJoinMetadata(value: unknown): value is RoomJoinMetadata {
  if (!isPlainObject(value)) return false;
  const meta = value;
  if (
    !isBoundedNonEmptyString(meta.roomId, MAX_ID_LENGTH) ||
    !isBoundedNonEmptyString(meta.name, MAX_NAME_LENGTH) ||
    !isBoundedNonEmptyString(meta.ownerId, MAX_ID_LENGTH) ||
    !Number.isSafeInteger(meta.currentEpoch) ||
    (meta.currentEpoch as number) <= 0 ||
    (meta.nextMemberSlot !== undefined &&
      (!Number.isSafeInteger(meta.nextMemberSlot) || (meta.nextMemberSlot as number) <= 0)) ||
    typeof meta.createdAtMs !== 'number' ||
    !Number.isFinite(meta.createdAtMs) ||
    meta.createdAtMs < 0 ||
    (meta.githubRepoUrl !== undefined && !isValidGitHubRepoUrl(meta.githubRepoUrl))
  ) {
    return false;
  }
  if (!isPlainObject(meta.members)) {
    return false;
  }
  const members = meta.members;
  const entries = Object.entries(members);
  if (entries.length === 0 || entries.length > MAX_MEMBERS_PER_ROOM) return false;
  for (const [id, member] of entries) {
    if (!isValidMember(member) || member.id !== id) return false;
  }
  if (
    meta.adminDelegations !== undefined &&
    !isValidAdminDelegationsMap(meta.adminDelegations)
  ) {
    return false;
  }
  if (
    meta.revokedDelegationVersions !== undefined &&
    !isValidRevokedDelegationsMap(meta.revokedDelegationVersions)
  ) {
    return false;
  }
  if (
    meta.memberLog !== undefined &&
    (!Array.isArray(meta.memberLog) ||
      meta.memberLog.length > MAX_MEMBER_LOG_SYNC_ENTRIES * 8 ||
      !meta.memberLog.every((e) => isValidMemberLogEntryShape(e) && e.roomId === meta.roomId))
  ) {
    return false;
  }
  if (meta.allowHistoryOnJoin !== undefined && typeof meta.allowHistoryOnJoin !== 'boolean') {
    return false;
  }
  const owner = members[meta.ownerId] as Member | undefined;
  return (
    !!owner &&
    owner.role === 'owner' &&
    owner.status === 'active' &&
    isValidEcP256PublicJwk(owner.publicKeyJwk)
  );
}

/**
 * Converts a full local Message to a wire-format LanWireMessage (strips plaintext body).
 */
export function messageToWireMessage(msg: Message): LanWireMessage {
  return {
    id: msg.id,
    roomId: msg.roomId,
    epoch: msg.epoch,
    authorId: msg.authorId,
    authorName: msg.authorName,
    sequence: msg.sequence,
    hlc: msg.hlc,
    kind: msg.kind,
    ...(msg.replyTo ? { replyTo: msg.replyTo } : {}),
    ciphertextHex: msg.ciphertextHex,
    signatureHex: msg.signatureHex,
  };
}

/**
 * Reconstructs a full Message from a wire-format LanWireMessage with decrypted plaintext body.
 */
export function wireMessageToMessage(wireMsg: LanWireMessage, decryptedBody: string): Message {
  return {
    id: wireMsg.id,
    roomId: wireMsg.roomId,
    epoch: wireMsg.epoch,
    authorId: wireMsg.authorId,
    authorName: wireMsg.authorName,
    sequence: wireMsg.sequence,
    hlc: wireMsg.hlc,
    kind: wireMsg.kind,
    body: decryptedBody,
    ...(wireMsg.replyTo ? { replyTo: wireMsg.replyTo } : {}),
    ciphertextHex: wireMsg.ciphertextHex,
    signatureHex: wireMsg.signatureHex,
    verified: true,
    deliveredTo: 0, // Will be updated by caller
  };
}

/**
 * Builds an outgoing `data` LAN packet from a locally stored Message.
 * Used by both the normal send path and the synchronization/retransmission path
 * so that every outgoing message is guaranteed to use the plaintext-free wire format.
 */
export function buildDataPacket(
  senderId: AuthorId,
  roomId: RoomId,
  msg: Message,
): Extract<LanWirePacket, { type: 'data' }> {
  return {
    type: 'data',
    senderId,
    roomId,
    message: messageToWireMessage(msg),
  };
}

/** Strips inner plaintext `op` from a persisted CollaborationSyncEvent for encrypted wire transport. */
export function collabEventToWireEvent(ev: CollaborationSyncEvent): LanWireCollabEvent {
  return {
    id: ev.id,
    roomId: ev.roomId,
    epoch: ev.epoch,
    actorId: ev.actorId,
    sequence: ev.sequence,
    hlc: ev.hlc,
    ciphertextHex: ev.ciphertextHex,
    signatureHex: ev.signatureHex,
  };
}

/** Builds an outgoing `collab_event` LAN packet without exposing plaintext operation fields. */
export function buildCollabEventPacket(
  senderId: AuthorId,
  roomId: RoomId,
  ev: CollaborationSyncEvent,
): Extract<LanWirePacket, { type: 'collab_event' }> {
  return {
    type: 'collab_event',
    senderId,
    roomId,
    event: collabEventToWireEvent(ev),
  };
}
