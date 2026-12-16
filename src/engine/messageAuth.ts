import { signPayload, verifyPayload } from './crypto';
import type { AuthorId, Epoch, HlcTimestamp, MessageKind, ReplyReference, RoomId, Sequence } from './types';

/**
 * The set of message fields that are authenticated by the message signature.
 *
 * Every one of these fields is covered by the canonical serialization so that a
 * peer cannot alter room/epoch/author/sequence/HLC/kind/ciphertext metadata
 * without invalidating the signature.
 */
export interface SignableMessageFields {
  roomId: RoomId;
  epoch: Epoch;
  authorId: AuthorId;
  authorName: string;
  sequence: Sequence;
  hlc: HlcTimestamp;
  kind: MessageKind;
  replyTo?: ReplyReference;
  ciphertextHex: string;
}

/**
 * Deterministic JSON serialization with recursively sorted object keys.
 *
 * The sender and receiver must produce byte-identical payloads even if their
 * in-memory objects were built in a different property order (e.g. after
 * structured-clone or JSON transport). Sorting keys recursively guarantees that.
 *
 * Semantics match `JSON.stringify` for primitives and arrays, and object keys
 * whose value is `undefined` are omitted (matching JSON.stringify behaviour).
 */
export function stableStringify(value: unknown): string {
  if (value === undefined) return 'null';
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value) ?? 'null';
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => stableStringify(item)).join(',')}]`;
  }
  const record = value as Record<string, unknown>;
  const keys = Object.keys(record)
    .filter((key) => record[key] !== undefined)
    .sort();
  const body = keys
    .map((key) => `${JSON.stringify(key)}:${stableStringify(record[key])}`)
    .join(',');
  return `{${body}}`;
}

/**
 * Domain-separation prefix for message signatures.
 *
 * Binding the signed bytes to this protocol version prevents a signature
 * produced for some other purpose with the same identity key from being
 * replayed as a valid message signature.
 */
export const MESSAGE_SIGNATURE_DOMAIN = 'devchat:message:v1:';

/**
 * Canonical serialization of the authenticated message metadata.
 * This is the exact byte payload that is signed and verified.
 */
export function canonicalMessagePayload(fields: SignableMessageFields): string {
  return MESSAGE_SIGNATURE_DOMAIN + stableStringify({
    roomId: fields.roomId,
    epoch: fields.epoch,
    authorId: fields.authorId,
    authorName: fields.authorName,
    sequence: fields.sequence,
    hlc: {
      physicalMs: fields.hlc.physicalMs,
      logical: fields.hlc.logical,
    },
    kind: fields.kind,
    ...(fields.replyTo
      ? {
          replyTo: {
            messageId: fields.replyTo.messageId,
            preview: fields.replyTo.preview,
            ...(fields.replyTo.authorName !== undefined
              ? { authorName: fields.replyTo.authorName }
              : {}),
            ...(fields.replyTo.timestampMs !== undefined
              ? { timestampMs: fields.replyTo.timestampMs }
              : {}),
          },
        }
      : {}),
    ciphertextHex: fields.ciphertextHex,
  });
}

/** Sign all authenticated message metadata with the author's ECDSA private key. */
export async function signMessage(
  privateKeyJwk: JsonWebKey,
  fields: SignableMessageFields,
): Promise<string> {
  return signPayload(privateKeyJwk, canonicalMessagePayload(fields));
}

/** Verify a message signature against the canonical metadata payload. */
export async function verifyMessage(
  publicKeyJwk: JsonWebKey,
  fields: SignableMessageFields,
  signatureHex: string,
): Promise<boolean> {
  return verifyPayload(publicKeyJwk, canonicalMessagePayload(fields), signatureHex);
}

export const ADMIN_DELEGATION_DOMAIN = 'devchat:admin-delegation:v1:';

/**
 * Deterministic canonical payload signed by the room owner when granting or
 * revoking an Admin's delegated authority. Shared across offline action checks
 * and Admin-signed QR invitations so both platforms verify identically.
 */
export function canonicalAdminDelegationPayload(params: {
  roomId: RoomId;
  senderId: AuthorId;
  adminId: AuthorId;
  permissions: readonly string[];
  issuedAtMs: number;
  expiresAtMs: number;
  version?: number;
}): string {
  const sortedPerms = Array.from(new Set(params.permissions)).sort();
  return (
    ADMIN_DELEGATION_DOMAIN +
    stableStringify({
      roomId: params.roomId,
      senderId: params.senderId,
      adminId: params.adminId,
      permissions: sortedPerms,
      issuedAtMs: params.issuedAtMs,
      expiresAtMs: params.expiresAtMs,
      version: params.version ?? 1,
    })
  );
}
