import {
  bytesToHex,
  deriveAuthorId,
  fastBase64ToBytes,
  fastBytesToBase64,
  getCachedAesGcmKey,
  isHexString,
  randomRoomId,
  signPayload,
  verifyPayload,
} from './crypto';
import { isValidEcP256PublicJwk } from './keyExchange';
import type { LanWirePacket } from './lanChannel';
import { sanitizeWindowsFilename } from './safety';
import {
  isAndroidTauriRuntime,
  quarantineExportNativeFileSaf,
  quarantineStoreNativeFile,
  saveNativeFileSaf,
} from './tauriBridge';
import {
  FILE_CHUNK_CONCURRENCY,
  FILE_CHUNK_PIPELINE_LOW_WATER,
  FILE_CHUNK_RAW_BYTES,
  FILE_CHUNK_WINDOW,
  MAX_FILE_BYTES,
  MAX_FILE_CHUNK_BYTES,
  MAX_FILE_CHUNKS,
  type AuthorId,
  type Epoch,
  type LocalIdentity,
  type MessageKind,
  type RoomData,
  type RoomId,
} from './types';

export const MAX_CONCURRENT_OUTBOUND_TRANSFERS = 3;
export const MAX_CONCURRENT_INBOUND_TRANSFERS = 3;
export const MAX_TOTAL_TRANSFER_RAM_BYTES = 256 * 1024 * 1024;
export const TRANSFER_IDLE_TIMEOUT_MS = 5 * 60_000;
export const CHUNK_RETRY_TIMEOUT_MS = 450;
export const MAX_MIME_LENGTH = 128;

const SHARED_TEXT_ENCODER = new TextEncoder();
const DISK_WRITE_SLICE_BYTES = 4 * 1024 * 1024;

const MIME_REGEX =
  /^[a-zA-Z0-9][a-zA-Z0-9!#$&^_.+-]{0,63}\/[a-zA-Z0-9][a-zA-Z0-9!#$&^_.+-]{0,63}$/;

const DANGEROUS_EXTENSIONS = new Set([
  'exe',
  'bat',
  'cmd',
  'com',
  'msi',
  'msp',
  'ps1',
  'psm1',
  'vbs',
  'vbe',
  'js',
  'jse',
  'wsf',
  'wsh',
  'scr',
  'hta',
  'cpl',
  'reg',
  'lnk',
  'dll',
  'sys',
  'apk',
  'dex',
  'so',
  'jar',
  'sh',
  'bash',
  'zsh',
  'appimage',
  'deb',
  'rpm',
  'dmg',
  'pkg',
]);

/**
 * Inspects file header magic bytes to block executable binaries/APKs/scripts
 * even when an attacker renames them to `.txt` or `.png`.
 */
export function inspectExecutableMagicBytes(bytes: Uint8Array): string | null {
  if (bytes.byteLength >= 2 && bytes[0] === 0x4d && bytes[1] === 0x5a) {
    return 'pe-executable';
  }
  if (
    bytes.byteLength >= 4 &&
    bytes[0] === 0x7f &&
    bytes[1] === 0x45 &&
    bytes[2] === 0x4c &&
    bytes[3] === 0x46
  ) {
    return 'elf-binary';
  }
  if (bytes.byteLength >= 2 && bytes[0] === 0x23 && bytes[1] === 0x21) {
    return 'shell-script';
  }
  if (bytes.byteLength >= 4) {
    const b0 = bytes[0];
    const b1 = bytes[1];
    const b2 = bytes[2];
    const b3 = bytes[3];
    if (
      (b0 === 0xfe && b1 === 0xed && b2 === 0xfa && (b3 === 0xce || b3 === 0xcf)) ||
      ((b0 === 0xce || b0 === 0xcf) && b1 === 0xfa && b2 === 0xed && b3 === 0xfe) ||
      (b0 === 0xca && b1 === 0xfe && b2 === 0xba && b3 === 0xbe)
    ) {
      return 'macho-or-java-binary';
    }
  }
  if (
    bytes.byteLength >= 4 &&
    bytes[0] === 0x50 &&
    bytes[1] === 0x4b &&
    bytes[2] === 0x03 &&
    bytes[3] === 0x04
  ) {
    const scanLimit = Math.min(bytes.byteLength, 65_536);
    const headerAscii = new TextDecoder('latin1').decode(bytes.subarray(0, scanLimit));
    if (headerAscii.includes('AndroidManifest.xml') || headerAscii.includes('classes.dex')) {
      return 'android-apk';
    }
  }
  return null;
}

export type FileAcceptPacket = Extract<LanWirePacket, { type: 'file_accept' }>;
export type FileChunkReqPacket = Extract<LanWirePacket, { type: 'file_chunk_req' }>;
export type FileChunkPacket = Extract<LanWirePacket, { type: 'file_chunk' }>;
export type FileCancelPacket = Extract<LanWirePacket, { type: 'file_cancel' }>;

export interface ValidatedOutgoingFile {
  fileId: string;
  rawName: string;
  sanitizedName: string;
  size: number;
  mimeType: string;
  hashHex: string;
  chunkSize: number;
  totalChunks: number;
  bytes: Uint8Array;
  warning: string | null;
}

export interface ValidatedIncomingOffer {
  fileId: string;
  rawName: string;
  sanitizedName: string;
  size: number;
  mimeType: string;
  hashHex: string;
  chunkSize: number;
  totalChunks: number;
}

export type TransferLifecycleStatus =
  | 'offered'
  | 'transferring'
  | 'paused'
  | 'verifying'
  | 'completed'
  | 'cancelled'
  | 'failed';

export interface TransferProgressView {
  direction: 'outbound' | 'inbound';
  fileId: string;
  roomId: RoomId;
  peerId: AuthorId;
  sanitizedName: string;
  size: number;
  mimeType: string;
  hashHex: string;
  chunksCompleted: number;
  totalChunks: number;
  bytesTransferred: number;
  bytesPerSec?: number;
  etaSeconds?: number | null;
  transportMode?: 'tcp' | 'lan_mesh';
  status: TransferLifecycleStatus;
  error?: string;
}

/** Runs async work across items with a bounded worker pool to keep concurrency controlled. */
export async function runWithConcurrency<T>(
  items: readonly T[],
  concurrency: number,
  worker: (item: T, index: number) => Promise<void>,
): Promise<void> {
  if (items.length === 0) return;
  const workerCount = Math.max(1, Math.min(concurrency, items.length));
  let cursor = 0;
  await Promise.all(
    Array.from({ length: workerCount }, async () => {
      while (true) {
        const idx = cursor;
        cursor += 1;
        if (idx >= items.length) break;
        await worker(items[idx], idx);
      }
    }),
  );
}

export function normalizeMimeType(rawType?: string): string {
  if (typeof rawType !== 'string') return 'application/octet-stream';
  const trimmed = rawType.trim().toLowerCase();
  if (trimmed.length === 0 || trimmed.length > MAX_MIME_LENGTH) {
    return 'application/octet-stream';
  }
  return MIME_REGEX.test(trimmed) ? trimmed : 'application/octet-stream';
}

export function isPotentiallyExecutableFilename(filename: string): boolean {
  const clean = sanitizeWindowsFilename(filename);
  const dot = clean.lastIndexOf('.');
  if (dot <= 0 || dot === clean.length - 1) return false;
  const ext = clean.slice(dot + 1).toLowerCase();
  return DANGEROUS_EXTENSIONS.has(ext);
}

/** Computes SHA-256 hex digest without duplicating full-buffer backing arrays when possible. */
export async function computeBytesSha256Hex(bytes: Uint8Array): Promise<string> {
  let source: BufferSource;
  if (
    bytes.buffer instanceof ArrayBuffer &&
    bytes.byteOffset === 0 &&
    bytes.byteLength === bytes.buffer.byteLength
  ) {
    source = bytes.buffer;
  } else if (bytes.buffer instanceof ArrayBuffer) {
    source = bytes as BufferSource;
  } else {
    const copy = new Uint8Array(bytes.byteLength);
    copy.set(bytes);
    source = copy.buffer;
  }
  const digest = await crypto.subtle.digest('SHA-256', source);
  return bytesToHex(new Uint8Array(digest));
}

/** Validates file name, size, chunk size, and MIME metadata before preparing a file offer. */
export async function validateOutgoingFileCandidate(params: {
  rawName: string;
  size: number;
  mimeType?: string;
  bytes: Uint8Array;
  chunkSize?: number;
}): Promise<ValidatedOutgoingFile> {
  const { rawName, size, bytes } = params;
  const chunkSize = params.chunkSize ?? FILE_CHUNK_RAW_BYTES;
  if (typeof rawName !== 'string' || rawName.trim().length === 0 || rawName.length > 260) {
    throw new Error('File name must be between 1 and 260 characters.');
  }
  if (rawName.includes('\0')) {
    throw new Error('File name contains forbidden NUL byte.');
  }
  if (!Number.isSafeInteger(size) || size <= 0 || size > MAX_FILE_BYTES) {
    throw new Error(
      `File size must be between 1 byte and ${(MAX_FILE_BYTES / (1024 * 1024)).toFixed(0)} MB.`,
    );
  }
  if (bytes.byteLength !== size) {
    throw new Error('File byte length does not match reported file size.');
  }
  if (!Number.isSafeInteger(chunkSize) || chunkSize <= 0 || chunkSize > MAX_FILE_CHUNK_BYTES) {
    throw new Error(`Invalid chunk size (must be between 1 and ${MAX_FILE_CHUNK_BYTES} bytes).`);
  }

  const sanitizedName = sanitizeWindowsFilename(rawName);
  if (isPotentiallyExecutableFilename(sanitizedName)) {
    throw new Error(`Blocked executable/script file type ("${sanitizedName}").`);
  }
  const magicExec = inspectExecutableMagicBytes(bytes);
  if (magicExec) {
    throw new Error(`Blocked executable payload (${magicExec}) despite filename "${sanitizedName}".`);
  }
  const mimeType = normalizeMimeType(params.mimeType);
  const hashHex = await computeBytesSha256Hex(bytes);
  const totalChunks = Math.ceil(size / chunkSize);
  if (totalChunks <= 0 || totalChunks > MAX_FILE_CHUNKS) {
    throw new Error('File chunk count exceeds allowed transfer ceiling.');
  }

  const warnings: string[] = [];
  if (sanitizedName !== rawName) {
    warnings.push(`Unsafe filename characters stripped; peers will receive "${sanitizedName}".`);
  }

  return {
    fileId: randomRoomId(),
    rawName,
    sanitizedName,
    size,
    mimeType,
    hashHex,
    chunkSize,
    totalChunks,
    bytes,
    warning: warnings.length > 0 ? warnings.join(' ') : null,
  };
}

/** Validates and normalizes untrusted incoming `file_offer` metadata before acceptance. */
export function validateIncomingFileOfferMetadata(
  kind: Extract<MessageKind, { type: 'file_offer' }>,
): ValidatedIncomingOffer {
  if (!kind.fileId || kind.fileId.length > 64) {
    throw new Error('Missing or invalid fileId in file offer metadata.');
  }
  if (!isHexString(kind.hash) || kind.hash.length !== 64) {
    throw new Error('Invalid SHA-256 hash in file offer metadata.');
  }
  if (!Number.isSafeInteger(kind.size) || kind.size <= 0 || kind.size > MAX_FILE_BYTES) {
    throw new Error('File size in file offer is out of bounds.');
  }
  const rawCandidate = kind.rawName || kind.name;
  if (!rawCandidate || rawCandidate.length > 260 || rawCandidate.includes('\0')) {
    throw new Error('Invalid filename in file offer metadata.');
  }
  const chunkSize = kind.chunkSize ?? FILE_CHUNK_RAW_BYTES;
  if (!Number.isSafeInteger(chunkSize) || chunkSize <= 0 || chunkSize > MAX_FILE_CHUNK_BYTES) {
    throw new Error('Invalid chunk size in file offer metadata.');
  }
  const expectedTotalChunks = Math.ceil(kind.size / chunkSize);
  const totalChunks = kind.totalChunks ?? expectedTotalChunks;
  if (
    !Number.isSafeInteger(totalChunks) ||
    totalChunks <= 0 ||
    totalChunks > MAX_FILE_CHUNKS ||
    totalChunks !== expectedTotalChunks
  ) {
    throw new Error('Inconsistent totalChunks in file offer metadata.');
  }

  const sanitizedName = sanitizeWindowsFilename(rawCandidate);
  if (isPotentiallyExecutableFilename(sanitizedName)) {
    throw new Error(`Blocked incoming executable/script file offer ("${sanitizedName}").`);
  }

  return {
    fileId: kind.fileId,
    rawName: rawCandidate,
    sanitizedName,
    size: kind.size,
    mimeType: normalizeMimeType(kind.mimeType),
    hashHex: kind.hash.toLowerCase(),
    chunkSize,
    totalChunks,
  };
}

export function fileChunkAad(fields: {
  roomId: RoomId;
  epoch: Epoch;
  fileId: string;
  fileHashHex: string;
  fileSize: number;
  totalChunks: number;
  senderId: AuthorId;
  recipientId: AuthorId;
  chunkIndex: number;
}): string {
  return [
    'devchat-file-chunk-v1',
    fields.roomId,
    String(fields.epoch),
    fields.fileId,
    fields.fileHashHex,
    String(fields.fileSize),
    String(fields.totalChunks),
    fields.senderId,
    fields.recipientId,
    String(fields.chunkIndex),
  ].join(':');
}

function canonicalFileControlPayload(
  type: 'file_accept' | 'file_chunk_req' | 'file_cancel',
  fields: {
    roomId: RoomId;
    senderId: AuthorId;
    targetId: AuthorId;
    fileId: string;
    epoch: Epoch;
    extra: string;
  },
): string {
  return [
    `devchat-${type}-v1`,
    fields.roomId,
    fields.senderId,
    fields.targetId,
    fields.fileId,
    String(fields.epoch),
    fields.extra,
  ].join(':');
}

function canonicalFileChunkSignaturePayload(fields: {
  roomId: RoomId;
  senderId: AuthorId;
  targetId: AuthorId;
  fileId: string;
  epoch: Epoch;
  chunkIndex: number;
  totalChunks: number;
  ivBase64: string;
  ciphertextBase64: string;
}): string {
  return [
    'devchat-file-chunk-sig-v1',
    fields.roomId,
    String(fields.epoch),
    fields.senderId,
    fields.targetId,
    fields.fileId,
    String(fields.chunkIndex),
    String(fields.totalChunks),
    fields.ivBase64,
    fields.ciphertextBase64,
  ].join(':');
}

function validateRoomParticipant(
  room: RoomData,
  memberId: AuthorId,
  epoch: Epoch,
): boolean {
  const member = room.members[memberId];
  if (!member || member.status !== 'active') return false;
  if (!isValidEcP256PublicJwk(member.publicKeyJwk)) return false;
  if (member.removedEpoch !== undefined && epoch >= member.removedEpoch) return false;
  return true;
}

async function assertLocalSigningIdentity(senderIdentity: LocalIdentity): Promise<void> {
  if (!isValidEcP256PublicJwk(senderIdentity.publicKeyJwk)) {
    throw new Error('Sender identity has no valid EC P-256 public key.');
  }
  const derived = await deriveAuthorId(senderIdentity.publicKeyJwk);
  if (derived !== senderIdentity.authorId) {
    throw new Error('Sender author id does not match public key.');
  }
}

export async function buildFileAcceptPacket(params: {
  roomId: RoomId;
  targetId: AuthorId;
  fileId: string;
  epoch: Epoch;
  senderIdentity: LocalIdentity;
}): Promise<FileAcceptPacket> {
  const { roomId, targetId, fileId, epoch, senderIdentity } = params;
  if (senderIdentity.authorId === targetId) {
    throw new Error('Cannot send file_accept to yourself.');
  }
  await assertLocalSigningIdentity(senderIdentity);
  const signatureHex = await signPayload(
    senderIdentity.privateKeyJwk,
    canonicalFileControlPayload('file_accept', {
      roomId,
      senderId: senderIdentity.authorId,
      targetId,
      fileId,
      epoch,
      extra: '',
    }),
  );
  return {
    type: 'file_accept',
    senderId: senderIdentity.authorId,
    targetId,
    roomId,
    fileId,
    epoch,
    signatureHex,
  };
}

export async function buildFileChunkReqPacket(params: {
  roomId: RoomId;
  targetId: AuthorId;
  fileId: string;
  epoch: Epoch;
  chunkIndices: number[];
  senderIdentity: LocalIdentity;
}): Promise<FileChunkReqPacket> {
  const { roomId, targetId, fileId, epoch, chunkIndices, senderIdentity } = params;
  if (senderIdentity.authorId === targetId) {
    throw new Error('Cannot request file chunks from yourself.');
  }
  if (
    chunkIndices.length === 0 ||
    chunkIndices.length > FILE_CHUNK_WINDOW ||
    new Set(chunkIndices).size !== chunkIndices.length
  ) {
    throw new Error('Invalid chunk request batch size.');
  }
  await assertLocalSigningIdentity(senderIdentity);
  const signatureHex = await signPayload(
    senderIdentity.privateKeyJwk,
    canonicalFileControlPayload('file_chunk_req', {
      roomId,
      senderId: senderIdentity.authorId,
      targetId,
      fileId,
      epoch,
      extra: chunkIndices.join(','),
    }),
  );
  return {
    type: 'file_chunk_req',
    senderId: senderIdentity.authorId,
    targetId,
    roomId,
    fileId,
    epoch,
    chunkIndices,
    signatureHex,
  };
}

export async function buildFileCancelPacket(params: {
  roomId: RoomId;
  targetId: AuthorId;
  fileId: string;
  epoch: Epoch;
  reason?: string;
  senderIdentity: LocalIdentity;
}): Promise<FileCancelPacket> {
  const { roomId, targetId, fileId, epoch, reason, senderIdentity } = params;
  if (senderIdentity.authorId === targetId) {
    throw new Error('Cannot send file_cancel to yourself.');
  }
  await assertLocalSigningIdentity(senderIdentity);
  const signatureHex = await signPayload(
    senderIdentity.privateKeyJwk,
    canonicalFileControlPayload('file_cancel', {
      roomId,
      senderId: senderIdentity.authorId,
      targetId,
      fileId,
      epoch,
      extra: reason ?? '',
    }),
  );
  return {
    type: 'file_cancel',
    senderId: senderIdentity.authorId,
    targetId,
    roomId,
    fileId,
    epoch,
    ...(reason ? { reason } : {}),
    signatureHex,
  };
}

export async function verifyFileControlPacket(params: {
  room: RoomData;
  localAuthorId: AuthorId;
  packet: FileAcceptPacket | FileChunkReqPacket | FileCancelPacket;
}): Promise<boolean> {
  const { room, localAuthorId, packet } = params;
  if (packet.roomId !== room.roomId) return false;
  if (packet.targetId !== localAuthorId) return false;
  if (packet.senderId === packet.targetId) return false;
  if (packet.epoch !== room.currentEpoch) return false;
  if (!validateRoomParticipant(room, packet.senderId, packet.epoch)) return false;

  const sender = room.members[packet.senderId];
  if (!sender?.publicKeyJwk) return false;
  try {
    if ((await deriveAuthorId(sender.publicKeyJwk)) !== packet.senderId) {
      return false;
    }
  } catch {
    return false;
  }

  let extra = '';
  if (packet.type === 'file_chunk_req') extra = packet.chunkIndices.join(',');
  else if (packet.type === 'file_cancel') extra = packet.reason ?? '';

  return verifyPayload(
    sender.publicKeyJwk,
    canonicalFileControlPayload(packet.type, {
      roomId: packet.roomId,
      senderId: packet.senderId,
      targetId: packet.targetId,
      fileId: packet.fileId,
      epoch: packet.epoch,
      extra,
    }),
    packet.signatureHex,
  );
}

/** Encrypts a single bounded file chunk with AES-256-GCM (unique 12B IV + metadata AAD) and signs it. */
export async function encryptAndSignFileChunk(params: {
  room: RoomData;
  senderIdentity: LocalIdentity;
  recipientId: AuthorId;
  fileId: string;
  fileHashHex: string;
  fileSize: number;
  totalChunks: number;
  chunkIndex: number;
  plaintextChunk: Uint8Array;
}): Promise<FileChunkPacket> {
  const {
    room,
    senderIdentity,
    recipientId,
    fileId,
    fileHashHex,
    fileSize,
    totalChunks,
    chunkIndex,
    plaintextChunk,
  } = params;
  const epoch = room.currentEpoch;
  if (senderIdentity.authorId === recipientId) {
    throw new Error('Cannot transmit file chunk to yourself.');
  }
  await assertLocalSigningIdentity(senderIdentity);
  if (!validateRoomParticipant(room, senderIdentity.authorId, epoch)) {
    throw new Error('Sender is not an active authorized member in this epoch.');
  }
  if (!validateRoomParticipant(room, recipientId, epoch)) {
    throw new Error('Recipient is not an active authorized member in this epoch.');
  }
  const epochKey = room.keys[epoch];
  if (!epochKey) {
    throw new Error('Missing encryption key for active room epoch.');
  }
  if (
    plaintextChunk.byteLength <= 0 ||
    plaintextChunk.byteLength > MAX_FILE_CHUNK_BYTES
  ) {
    throw new Error('Plaintext file chunk byte length is out of bounds.');
  }
  if (chunkIndex < 0 || chunkIndex >= totalChunks) {
    throw new Error('Chunk index out of bounds.');
  }

  const aesKey = await getCachedAesGcmKey(epochKey.keyBase64, 'encrypt');
  const iv = new Uint8Array(12);
  crypto.getRandomValues(iv);

  const aad = fileChunkAad({
    roomId: room.roomId,
    epoch,
    fileId,
    fileHashHex,
    fileSize,
    totalChunks,
    senderId: senderIdentity.authorId,
    recipientId,
    chunkIndex,
  });

  const plainSource: BufferSource =
    plaintextChunk.buffer instanceof ArrayBuffer
      ? (plaintextChunk as BufferSource)
      : (() => {
          const copy = new Uint8Array(plaintextChunk.byteLength);
          copy.set(plaintextChunk);
          return copy.buffer;
        })();

  const ctBuf = await crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv,
      additionalData: SHARED_TEXT_ENCODER.encode(aad),
    },
    aesKey,
    plainSource,
  );

  const ivBase64 = fastBytesToBase64(iv);
  const ciphertextBase64 = fastBytesToBase64(new Uint8Array(ctBuf));

  const signatureHex = await signPayload(
    senderIdentity.privateKeyJwk,
    canonicalFileChunkSignaturePayload({
      roomId: room.roomId,
      senderId: senderIdentity.authorId,
      targetId: recipientId,
      fileId,
      epoch,
      chunkIndex,
      totalChunks,
      ivBase64,
      ciphertextBase64,
    }),
  );

  return {
    type: 'file_chunk',
    senderId: senderIdentity.authorId,
    targetId: recipientId,
    roomId: room.roomId,
    fileId,
    epoch,
    chunkIndex,
    totalChunks,
    ivBase64,
    ciphertextBase64,
    signatureHex,
  };
}

/** Verifies signature, membership, epoch, AAD metadata binding, decryption, and expected chunk length. */
export async function verifyAndDecryptFileChunk(params: {
  room: RoomData;
  localIdentity: LocalIdentity;
  expectedFileHashHex: string;
  expectedFileSize: number;
  expectedTotalChunks: number;
  expectedChunkSize: number;
  expectedSenderId: AuthorId;
  packet: FileChunkPacket;
}): Promise<Uint8Array> {
  const {
    room,
    localIdentity,
    expectedFileHashHex,
    expectedFileSize,
    expectedTotalChunks,
    expectedChunkSize,
    expectedSenderId,
    packet,
  } = params;

  if (packet.roomId !== room.roomId) {
    throw new Error('File chunk belongs to a different room.');
  }
  if (packet.targetId !== localIdentity.authorId) {
    throw new Error('File chunk is addressed to a different recipient.');
  }
  if (packet.senderId !== expectedSenderId) {
    throw new Error('File chunk sender does not match offer author.');
  }
  if (packet.epoch !== room.currentEpoch) {
    throw new Error('File chunk epoch does not match active room epoch.');
  }
  if (!validateRoomParticipant(room, packet.senderId, packet.epoch)) {
    throw new Error('File chunk sender is not an active member.');
  }
  if (!validateRoomParticipant(room, localIdentity.authorId, packet.epoch)) {
    throw new Error('Local recipient is no longer active in this room.');
  }
  if (
    packet.totalChunks !== expectedTotalChunks ||
    packet.chunkIndex < 0 ||
    packet.chunkIndex >= expectedTotalChunks
  ) {
    throw new Error('File chunk index or totalChunks mismatch.');
  }

  const sender = room.members[packet.senderId];
  if (!sender?.publicKeyJwk) {
    throw new Error('Missing sender public key.');
  }
  if ((await deriveAuthorId(sender.publicKeyJwk)) !== packet.senderId) {
    throw new Error('Sender author id does not match public key.');
  }

  const sigValid = await verifyPayload(
    sender.publicKeyJwk,
    canonicalFileChunkSignaturePayload(packet),
    packet.signatureHex,
  );
  if (!sigValid) {
    throw new Error('Invalid file chunk ECDSA signature.');
  }

  const epochKey = room.keys[packet.epoch];
  if (!epochKey) {
    throw new Error('Missing room encryption key for chunk epoch.');
  }

  const iv = fastBase64ToBytes(packet.ivBase64);
  if (iv.length !== 12) {
    throw new Error('Invalid AES-GCM nonce length for file chunk.');
  }
  const ct = fastBase64ToBytes(packet.ciphertextBase64);
  if (ct.length <= 16) {
    throw new Error('Corrupted or truncated file chunk ciphertext.');
  }

  const aesKey = await getCachedAesGcmKey(epochKey.keyBase64, 'decrypt');

  const aad = fileChunkAad({
    roomId: room.roomId,
    epoch: packet.epoch,
    fileId: packet.fileId,
    fileHashHex: expectedFileHashHex,
    fileSize: expectedFileSize,
    totalChunks: expectedTotalChunks,
    senderId: packet.senderId,
    recipientId: localIdentity.authorId,
    chunkIndex: packet.chunkIndex,
  });

  const plainBuf = await crypto.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv,
      additionalData: SHARED_TEXT_ENCODER.encode(aad),
    },
    aesKey,
    ct,
  );
  const plainBytes = new Uint8Array(plainBuf);

  const expectedLen =
    packet.chunkIndex < expectedTotalChunks - 1
      ? expectedChunkSize
      : expectedFileSize - (expectedTotalChunks - 1) * expectedChunkSize;
  if (plainBytes.byteLength !== expectedLen) {
    throw new Error(
      `Decrypted chunk ${packet.chunkIndex} length (${plainBytes.byteLength}) does not match expected ${expectedLen} bytes.`,
    );
  }

  return plainBytes;
}

/** Reassembles verified chunks in index order and enforces exact full-file SHA-256 verification. */
export async function verifyAndAssembleChunks(params: {
  chunks: Map<number, Uint8Array>;
  expectedTotalChunks: number;
  expectedFileSize: number;
  expectedHashHex: string;
}): Promise<{ bytes: Uint8Array; sha256Hex: string }> {
  const { chunks, expectedTotalChunks, expectedFileSize, expectedHashHex } = params;
  if (chunks.size !== expectedTotalChunks) {
    throw new Error(
      `Incomplete file: received ${chunks.size} of ${expectedTotalChunks} chunks.`,
    );
  }

  const assembled = new Uint8Array(expectedFileSize);
  let offset = 0;
  for (let i = 0; i < expectedTotalChunks; i++) {
    const part = chunks.get(i);
    if (!part) {
      throw new Error(`Missing file chunk at index ${i}.`);
    }
    if (offset + part.byteLength > expectedFileSize) {
      throw new Error('Reconstructed file size exceeds offered file size.');
    }
    assembled.set(part, offset);
    offset += part.byteLength;
  }

  if (offset !== expectedFileSize) {
    throw new Error(`Reconstructed file size (${offset}) does not match expected ${expectedFileSize} bytes.`);
  }

  const sha256Hex = await computeBytesSha256Hex(assembled);
  if (sha256Hex !== expectedHashHex.toLowerCase()) {
    throw new Error(
      `SHA-256 integrity verification failed (expected ${expectedHashHex.slice(0, 12)}, got ${sha256Hex.slice(0, 12)}).`,
    );
  }

  return { bytes: assembled, sha256Hex };
}

interface OutboundTransferEntry {
  fileId: string;
  roomId: RoomId;
  senderId: AuthorId;
  sanitizedName: string;
  size: number;
  mimeType: string;
  hashHex: string;
  chunkSize: number;
  totalChunks: number;
  bytes: Uint8Array;
  authorizedPeers: Set<AuthorId>;
  cancelledPeers: Set<AuthorId>;
  status: TransferLifecycleStatus;
  transportMode?: 'tcp' | 'lan_mesh';
  createdAtMs: number;
  startedAtMs: number;
  lastActivityMs: number;
  lastRateSampleMs: number;
  lastRateSampleBytes: number;
  bytesPerSec: number;
  bytesServed: number;
  chunksServed: number;
}

interface InboundTransferEntry {
  fileId: string;
  roomId: RoomId;
  senderId: AuthorId;
  sanitizedName: string;
  size: number;
  mimeType: string;
  hashHex: string;
  chunkSize: number;
  totalChunks: number;
  /** Single contiguous pre-allocated buffer for zero-copy in-place chunk assembly and SHA-256 verification. */
  assembledBuffer: Uint8Array | null;
  receivedBitset: Uint8Array;
  receivedCount: number;
  inFlight: Map<number, number>;
  bytesReceived: number;
  verifiedBytes: Uint8Array | null;
  status: TransferLifecycleStatus;
  transportMode?: 'tcp' | 'lan_mesh';
  error?: string;
  createdAtMs: number;
  startedAtMs: number;
  lastActivityMs: number;
  lastRateSampleMs: number;
  lastRateSampleBytes: number;
  bytesPerSec: number;
}

function updateEntryRate(
  entry: {
    startedAtMs: number;
    lastRateSampleMs: number;
    lastRateSampleBytes: number;
    bytesPerSec: number;
  },
  currentBytes: number,
  nowMs: number,
  forceFinal: boolean = false,
): void {
  const sampleElapsed = nowMs - entry.lastRateSampleMs;
  if (sampleElapsed >= 150) {
    const deltaBytes = Math.max(0, currentBytes - entry.lastRateSampleBytes);
    const instantBps = (deltaBytes * 1000) / sampleElapsed;
    entry.bytesPerSec =
      entry.bytesPerSec > 0 ? entry.bytesPerSec * 0.55 + instantBps * 0.45 : instantBps;
    entry.lastRateSampleMs = nowMs;
    entry.lastRateSampleBytes = currentBytes;
  } else if (forceFinal || entry.bytesPerSec === 0) {
    const totalElapsed = Math.max(1, nowMs - entry.startedAtMs);
    entry.bytesPerSec = (currentBytes * 1000) / totalElapsed;
  }
}

/**
 * Coordinates encrypted file offers, bounded concurrency & RAM budgets, contiguous in-place chunk
 * reassembly, sliding-window pipelining, SHA-256 verification, cancellation, resume, and idle expiry.
 */
export class FileTransferManager {
  private readonly outbound = new Map<string, OutboundTransferEntry>();
  private readonly inbound = new Map<string, InboundTransferEntry>();

  private activeOutboundCount(): number {
    let n = 0;
    for (const item of this.outbound.values()) {
      if (item.status === 'offered' || item.status === 'transferring') n += 1;
    }
    return n;
  }

  private activeInboundCount(): number {
    let n = 0;
    for (const item of this.inbound.values()) {
      if (item.status === 'transferring' || item.status === 'paused' || item.status === 'verifying') {
        n += 1;
      }
    }
    return n;
  }

  private totalBufferedBytes(): number {
    let total = 0;
    for (const item of this.outbound.values()) {
      if (item.status !== 'cancelled' && item.status !== 'failed') {
        total += item.bytes.byteLength;
      }
    }
    for (const item of this.inbound.values()) {
      if (item.verifiedBytes) {
        total += item.verifiedBytes.byteLength;
      } else if (item.assembledBuffer) {
        total += item.assembledBuffer.byteLength;
      }
    }
    return total;
  }

  private hasReceivedChunk(entry: InboundTransferEntry, idx: number): boolean {
    const byteIdx = idx >> 3;
    if (byteIdx < 0 || byteIdx >= entry.receivedBitset.length) return false;
    return ((entry.receivedBitset[byteIdx] >> (idx & 7)) & 1) === 1;
  }

  private markReceivedChunk(entry: InboundTransferEntry, idx: number): void {
    const byteIdx = idx >> 3;
    if (byteIdx >= 0 && byteIdx < entry.receivedBitset.length) {
      entry.receivedBitset[byteIdx] |= 1 << (idx & 7);
    }
  }

  setTransportMode(fileId: string, mode: 'tcp' | 'lan_mesh'): void {
    const inEntry = this.inbound.get(fileId);
    if (inEntry) inEntry.transportMode = mode;
    const outEntry = this.outbound.get(fileId);
    if (outEntry) outEntry.transportMode = mode;
  }

  registerOutgoingOffer(
    roomId: RoomId,
    senderId: AuthorId,
    validated: ValidatedOutgoingFile,
    nowMs: number = Date.now(),
  ): void {
    this.expireAbandonedTransfers(nowMs);
    if (this.outbound.has(validated.fileId)) return;
    if (this.activeOutboundCount() >= MAX_CONCURRENT_OUTBOUND_TRANSFERS) {
      throw new Error(
        `Maximum concurrent outbound transfers (${MAX_CONCURRENT_OUTBOUND_TRANSFERS}) reached. Cancel or wait for existing offers to complete or expire.`,
      );
    }
    if (this.totalBufferedBytes() + validated.bytes.byteLength > MAX_TOTAL_TRANSFER_RAM_BYTES) {
      throw new Error(
        'Transfer buffer memory limit reached. Save/clear completed downloads or cancel active transfers first.',
      );
    }
    this.outbound.set(validated.fileId, {
      fileId: validated.fileId,
      roomId,
      senderId,
      sanitizedName: validated.sanitizedName,
      size: validated.size,
      mimeType: validated.mimeType,
      hashHex: validated.hashHex,
      chunkSize: validated.chunkSize,
      totalChunks: validated.totalChunks,
      bytes: validated.bytes,
      authorizedPeers: new Set(),
      cancelledPeers: new Set(),
      status: 'offered',
      createdAtMs: nowMs,
      startedAtMs: nowMs,
      lastActivityMs: nowMs,
      lastRateSampleMs: nowMs,
      lastRateSampleBytes: 0,
      bytesPerSec: 0,
      bytesServed: 0,
      chunksServed: 0,
    });
  }

  handleIncomingAccept(
    fileId: string,
    roomId: RoomId,
    peerId: AuthorId,
    nowMs: number = Date.now(),
  ): boolean {
    const entry = this.outbound.get(fileId);
    if (!entry || entry.roomId !== roomId) return false;
    if (entry.status === 'cancelled' || entry.status === 'failed') return false;
    if (entry.cancelledPeers.has(peerId)) return false;
    entry.authorizedPeers.add(peerId);
    if (entry.status === 'offered') {
      entry.startedAtMs = nowMs;
      entry.lastRateSampleMs = nowMs;
      entry.lastRateSampleBytes = entry.bytesServed;
    }
    entry.status = 'transferring';
    entry.lastActivityMs = nowMs;
    return true;
  }

  getOutgoingChunkSlices(params: {
    fileId: string;
    roomId: RoomId;
    requesterId: AuthorId;
    chunkIndices: number[];
    nowMs?: number;
  }): {
    entry: {
      fileId: string;
      roomId: RoomId;
      hashHex: string;
      size: number;
      totalChunks: number;
      chunkSize: number;
    };
    slices: Array<{ chunkIndex: number; bytes: Uint8Array }>;
  } | null {
    const nowMs = params.nowMs ?? Date.now();
    const entry = this.outbound.get(params.fileId);
    if (!entry || entry.roomId !== params.roomId) return null;
    if (entry.status === 'cancelled' || entry.status === 'failed') return null;
    if (!entry.authorizedPeers.has(params.requesterId) || entry.cancelledPeers.has(params.requesterId)) {
      return null;
    }

    entry.lastActivityMs = nowMs;
    entry.status = 'transferring';

    const slices: Array<{ chunkIndex: number; bytes: Uint8Array }> = [];
    for (const idx of params.chunkIndices.slice(0, FILE_CHUNK_WINDOW)) {
      if (!Number.isSafeInteger(idx) || idx < 0 || idx >= entry.totalChunks) continue;
      const start = idx * entry.chunkSize;
      const end = Math.min(start + entry.chunkSize, entry.size);
      slices.push({ chunkIndex: idx, bytes: entry.bytes.subarray(start, end) });
      entry.bytesServed += end - start;
      entry.chunksServed += 1;
    }
    updateEntryRate(entry, entry.bytesServed, nowMs, entry.chunksServed >= entry.totalChunks);

    return {
      entry: {
        fileId: entry.fileId,
        roomId: entry.roomId,
        hashHex: entry.hashHex,
        size: entry.size,
        totalChunks: entry.totalChunks,
        chunkSize: entry.chunkSize,
      },
      slices,
    };
  }

  startIncomingTransfer(
    roomId: RoomId,
    senderId: AuthorId,
    offer: ValidatedIncomingOffer,
    nowMs: number = Date.now(),
  ): void {
    this.expireAbandonedTransfers(nowMs);
    const existing = this.inbound.get(offer.fileId);
    if (existing) {
      if (existing.status === 'paused' || existing.status === 'transferring') {
        existing.status = 'transferring';
        existing.lastActivityMs = nowMs;
        delete existing.error;
        return;
      }
      if (existing.status === 'completed' && existing.verifiedBytes) {
        return;
      }
    }

    if (this.activeInboundCount() >= MAX_CONCURRENT_INBOUND_TRANSFERS) {
      throw new Error(
        `Maximum concurrent incoming downloads (${MAX_CONCURRENT_INBOUND_TRANSFERS}) reached.`,
      );
    }
    if (this.totalBufferedBytes() + offer.size > MAX_TOTAL_TRANSFER_RAM_BYTES) {
      throw new Error('Download memory limit reached. Save or cancel existing transfers first.');
    }

    this.inbound.set(offer.fileId, {
      fileId: offer.fileId,
      roomId,
      senderId,
      sanitizedName: offer.sanitizedName,
      size: offer.size,
      mimeType: offer.mimeType,
      hashHex: offer.hashHex,
      chunkSize: offer.chunkSize,
      totalChunks: offer.totalChunks,
      assembledBuffer: new Uint8Array(offer.size),
      receivedBitset: new Uint8Array(Math.ceil(offer.totalChunks / 8)),
      receivedCount: 0,
      inFlight: new Map(),
      bytesReceived: 0,
      verifiedBytes: null,
      status: 'transferring',
      createdAtMs: nowMs,
      startedAtMs: nowMs,
      lastActivityMs: nowMs,
      lastRateSampleMs: nowMs,
      lastRateSampleBytes: 0,
      bytesPerSec: 0,
    });
  }

  getMissingChunkWindow(
    fileId: string,
    windowSize: number = FILE_CHUNK_WINDOW,
  ): number[] {
    const entry = this.inbound.get(fileId);
    if (!entry) return [];
    if (entry.status !== 'transferring' && entry.status !== 'paused') return [];
    const cap = Math.max(1, Math.min(windowSize, FILE_CHUNK_WINDOW));
    const missing: number[] = [];
    for (let i = 0; i < entry.totalChunks && missing.length < cap; i++) {
      if (!this.hasReceivedChunk(entry, i)) {
        missing.push(i);
      }
    }
    return missing;
  }

  /**
   * Returns the next pipelined batch of unrequested missing chunks whenever active
   * in-flight chunks drop at or below `lowWaterMark`, preventing idle RTT bubbles.
   */
  getNextPipelineBatch(
    fileId: string,
    maxWindow: number = FILE_CHUNK_WINDOW,
    lowWaterMark: number = FILE_CHUNK_PIPELINE_LOW_WATER,
    nowMs: number = Date.now(),
  ): number[] {
    const entry = this.inbound.get(fileId);
    if (!entry || (entry.status !== 'transferring' && entry.status !== 'paused')) return [];
    for (const idx of entry.inFlight.keys()) {
      if (this.hasReceivedChunk(entry, idx)) {
        entry.inFlight.delete(idx);
      }
    }
    const effectiveWindow = Math.max(1, Math.min(maxWindow, FILE_CHUNK_WINDOW));
    if (entry.inFlight.size > lowWaterMark) {
      return [];
    }
    const slots = effectiveWindow - entry.inFlight.size;
    if (slots <= 0) return [];
    const batch: number[] = [];
    for (let i = 0; i < entry.totalChunks && batch.length < slots; i++) {
      if (!this.hasReceivedChunk(entry, i) && !entry.inFlight.has(i)) {
        batch.push(i);
        entry.inFlight.set(i, nowMs);
      }
    }
    return batch;
  }

  markChunksInFlight(fileId: string, chunkIndices: number[], nowMs: number = Date.now()): void {
    const entry = this.inbound.get(fileId);
    if (!entry) return;
    for (const idx of chunkIndices) {
      if (!this.hasReceivedChunk(entry, idx)) {
        entry.inFlight.set(idx, nowMs);
      }
    }
  }

  /** Returns stale in-flight chunks that timed out waiting for peer delivery, refreshing their timers. */
  getTimedOutInFlightChunks(
    fileId: string,
    nowMs: number = Date.now(),
    timeoutMs: number = CHUNK_RETRY_TIMEOUT_MS,
    maxBatch: number = FILE_CHUNK_WINDOW,
  ): number[] {
    const entry = this.inbound.get(fileId);
    if (!entry || entry.status !== 'transferring') return [];
    const timedOut: number[] = [];
    const cap = Math.max(1, Math.min(maxBatch, FILE_CHUNK_WINDOW));
    for (const [idx, requestedAt] of entry.inFlight.entries()) {
      if (this.hasReceivedChunk(entry, idx)) {
        entry.inFlight.delete(idx);
        continue;
      }
      if (nowMs - requestedAt >= timeoutMs) {
        timedOut.push(idx);
        entry.inFlight.set(idx, nowMs);
        if (timedOut.length >= cap) break;
      }
    }
    return timedOut;
  }

  clearInFlightChunks(fileId: string): void {
    const entry = this.inbound.get(fileId);
    if (entry) entry.inFlight.clear();
  }

  getInboundMetadata(fileId: string): {
    roomId: RoomId;
    senderId: AuthorId;
    sanitizedName: string;
    mimeType: string;
    hashHex: string;
    size: number;
    chunkSize: number;
    totalChunks: number;
    status: TransferLifecycleStatus;
  } | null {
    const entry = this.inbound.get(fileId);
    if (!entry) return null;
    return {
      roomId: entry.roomId,
      senderId: entry.senderId,
      sanitizedName: entry.sanitizedName,
      mimeType: entry.mimeType,
      hashHex: entry.hashHex,
      size: entry.size,
      chunkSize: entry.chunkSize,
      totalChunks: entry.totalChunks,
      status: entry.status,
    };
  }

  async receiveVerifiedChunk(params: {
    fileId: string;
    chunkIndex: number;
    chunkBytes: Uint8Array;
    nowMs?: number;
  }): Promise<
    | { status: 'duplicate' }
    | {
        status: 'progress';
        chunksCompleted: number;
        totalChunks: number;
        inFlightCount: number;
        nextWindow: number[];
      }
    | { status: 'completed'; bytes: Uint8Array; sha256Hex: string; sanitizedName: string; mimeType: string }
    | { status: 'failed'; error: string }
  > {
    const nowMs = params.nowMs ?? Date.now();
    const entry = this.inbound.get(params.fileId);
    if (
      !entry ||
      !entry.assembledBuffer ||
      entry.status === 'cancelled' ||
      entry.status === 'failed' ||
      entry.status === 'completed'
    ) {
      return { status: 'duplicate' };
    }
    if (params.chunkIndex < 0 || params.chunkIndex >= entry.totalChunks) {
      return { status: 'duplicate' };
    }
    if (this.hasReceivedChunk(entry, params.chunkIndex)) {
      entry.inFlight.delete(params.chunkIndex);
      return { status: 'duplicate' };
    }

    const offset = params.chunkIndex * entry.chunkSize;
    const expectedLen =
      params.chunkIndex < entry.totalChunks - 1
        ? entry.chunkSize
        : entry.size - (entry.totalChunks - 1) * entry.chunkSize;
    if (params.chunkBytes.byteLength !== expectedLen || offset + expectedLen > entry.size) {
      entry.assembledBuffer = null;
      entry.receivedBitset = new Uint8Array(0);
      entry.inFlight.clear();
      entry.status = 'failed';
      entry.error = 'Chunk size mismatch during contiguous assembly.';
      return { status: 'failed', error: entry.error };
    }

    entry.assembledBuffer.set(params.chunkBytes, offset);
    this.markReceivedChunk(entry, params.chunkIndex);
    entry.receivedCount += 1;
    entry.inFlight.delete(params.chunkIndex);
    entry.bytesReceived += params.chunkBytes.byteLength;
    entry.lastActivityMs = nowMs;
    entry.status = 'transferring';
    updateEntryRate(entry, entry.bytesReceived, nowMs, entry.receivedCount === entry.totalChunks);

    if (entry.receivedCount < entry.totalChunks) {
      return {
        status: 'progress',
        chunksCompleted: entry.receivedCount,
        totalChunks: entry.totalChunks,
        inFlightCount: entry.inFlight.size,
        nextWindow: this.getMissingChunkWindow(params.fileId, FILE_CHUNK_WINDOW),
      };
    }

    entry.status = 'verifying';
    try {
      if (entry.bytesReceived !== entry.size) {
        throw new Error(
          `Reconstructed file size (${entry.bytesReceived}) does not match expected ${entry.size} bytes.`,
        );
      }
      const assembled = entry.assembledBuffer;
      const sha256Hex = await computeBytesSha256Hex(assembled);
      if (sha256Hex !== entry.hashHex.toLowerCase()) {
        throw new Error(
          `SHA-256 integrity verification failed (expected ${entry.hashHex.slice(0, 12)}, got ${sha256Hex.slice(0, 12)}).`,
        );
      }
      const magicExec = inspectExecutableMagicBytes(assembled);
      if (magicExec) {
        throw new Error(
          `Blocked executable content (${magicExec}) disguised as "${entry.sanitizedName}".`,
        );
      }
      if (isPotentiallyExecutableFilename(entry.sanitizedName)) {
        throw new Error(`Blocked executable filename "${entry.sanitizedName}".`);
      }
      entry.verifiedBytes = assembled;
      entry.assembledBuffer = null;
      entry.receivedBitset = new Uint8Array(0);
      entry.inFlight.clear();
      entry.status = 'completed';
      entry.lastActivityMs = nowMs;
      updateEntryRate(entry, entry.size, nowMs, true);
      return {
        status: 'completed',
        bytes: assembled,
        sha256Hex,
        sanitizedName: entry.sanitizedName,
        mimeType: entry.mimeType,
      };
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'File integrity check failed.';
      entry.assembledBuffer = null;
      entry.receivedBitset = new Uint8Array(0);
      entry.inFlight.clear();
      entry.verifiedBytes = null;
      entry.status = 'failed';
      entry.error = msg;
      return { status: 'failed', error: msg };
    }
  }

  pauseInboundTransfer(fileId: string, reason?: string): void {
    const entry = this.inbound.get(fileId);
    if (!entry) return;
    if (entry.status === 'transferring') {
      entry.status = 'paused';
      entry.inFlight.clear();
      if (reason) entry.error = reason;
    }
  }

  resumeInboundTransfer(fileId: string, nowMs: number = Date.now()): number[] {
    const entry = this.inbound.get(fileId);
    if (!entry) return [];
    if (entry.status !== 'paused' && entry.status !== 'transferring') return [];
    entry.status = 'transferring';
    entry.startedAtMs = nowMs;
    entry.lastRateSampleMs = nowMs;
    entry.lastRateSampleBytes = entry.bytesReceived;
    entry.lastActivityMs = nowMs;
    entry.inFlight.clear();
    delete entry.error;
    return this.getMissingChunkWindow(fileId, FILE_CHUNK_WINDOW);
  }

  cancelTransfer(fileId: string, peerId?: AuthorId, reason?: string): {
    roomId: RoomId;
    targetId: AuthorId;
  } | null {
    const inEntry = this.inbound.get(fileId);
    if (inEntry && inEntry.status !== 'completed' && inEntry.status !== 'cancelled') {
      inEntry.assembledBuffer = null;
      inEntry.receivedBitset = new Uint8Array(0);
      inEntry.inFlight.clear();
      inEntry.verifiedBytes = null;
      inEntry.status = 'cancelled';
      inEntry.error = reason ?? 'Cancelled';
      return { roomId: inEntry.roomId, targetId: inEntry.senderId };
    }

    const outEntry = this.outbound.get(fileId);
    if (outEntry) {
      if (peerId) {
        outEntry.cancelledPeers.add(peerId);
        outEntry.authorizedPeers.delete(peerId);
        return { roomId: outEntry.roomId, targetId: peerId };
      }
      outEntry.status = 'cancelled';
      outEntry.authorizedPeers.clear();
      outEntry.bytes = new Uint8Array(0);
      return null;
    }
    return null;
  }

  getVerifiedFile(fileId: string): {
    bytes: Uint8Array;
    sanitizedName: string;
    mimeType: string;
    hashHex: string;
  } | null {
    const entry = this.inbound.get(fileId);
    if (!entry || entry.status !== 'completed' || !entry.verifiedBytes) return null;
    return {
      bytes: entry.verifiedBytes,
      sanitizedName: entry.sanitizedName,
      mimeType: entry.mimeType,
      hashHex: entry.hashHex,
    };
  }

  /**
   * Returns locally available verified/sent file bytes (read-only) so the UI
   * can render Git diff previews and on-device secret checks without bypassing
   * transfer verification or saving to disk automatically.
   */
  getInspectableFileBytes(fileId: string): { bytes: Uint8Array; hashVerified: boolean } | null {
    const inbound = this.inbound.get(fileId);
    if (inbound && inbound.status === 'completed' && inbound.verifiedBytes) {
      return { bytes: inbound.verifiedBytes, hashVerified: true };
    }
    const outbound = this.outbound.get(fileId);
    if (outbound && outbound.status !== 'cancelled' && outbound.bytes.byteLength > 0) {
      return { bytes: outbound.bytes, hashVerified: true };
    }
    return null;
  }

  /** Expires idle incomplete transfers after `idleTimeoutMs` to reclaim memory cleanly. */
  expireAbandonedTransfers(
    nowMs: number = Date.now(),
    idleTimeoutMs: number = TRANSFER_IDLE_TIMEOUT_MS,
  ): string[] {
    const expiredIds: string[] = [];

    for (const [fileId, entry] of this.inbound) {
      const isActive =
        entry.status === 'transferring' || entry.status === 'paused' || entry.status === 'verifying';
      if (isActive && nowMs - entry.lastActivityMs > idleTimeoutMs) {
        entry.assembledBuffer = null;
        entry.receivedBitset = new Uint8Array(0);
        entry.inFlight.clear();
        entry.verifiedBytes = null;
        entry.status = 'failed';
        entry.error = 'Transfer expired due to inactivity.';
        expiredIds.push(fileId);
      }
    }

    for (const [fileId, entry] of this.outbound) {
      const isOpen = entry.status === 'offered' || entry.status === 'transferring';
      if (isOpen && nowMs - entry.lastActivityMs > idleTimeoutMs) {
        entry.status = 'cancelled';
        entry.authorizedPeers.clear();
        entry.bytes = new Uint8Array(0);
        expiredIds.push(fileId);
      }
    }

    return expiredIds;
  }

  getProgress(fileId: string): TransferProgressView | null {
    const inEntry = this.inbound.get(fileId);
    if (inEntry) {
      const completedChunks =
        inEntry.status === 'completed' ? inEntry.totalChunks : inEntry.receivedCount;
      const bytesCount = Math.min(
        inEntry.status === 'completed' ? inEntry.size : inEntry.bytesReceived,
        inEntry.size,
      );
      const bps = inEntry.bytesPerSec > 0 ? Math.round(inEntry.bytesPerSec) : undefined;
      const remainingBytes = Math.max(0, inEntry.size - bytesCount);
      const etaSeconds =
        inEntry.status === 'transferring' && inEntry.bytesPerSec > 0
          ? Math.max(0, Math.ceil(remainingBytes / inEntry.bytesPerSec))
          : null;
      return {
        direction: 'inbound',
        fileId: inEntry.fileId,
        roomId: inEntry.roomId,
        peerId: inEntry.senderId,
        sanitizedName: inEntry.sanitizedName,
        size: inEntry.size,
        mimeType: inEntry.mimeType,
        hashHex: inEntry.hashHex,
        chunksCompleted: completedChunks,
        totalChunks: inEntry.totalChunks,
        bytesTransferred: bytesCount,
        ...(bps !== undefined ? { bytesPerSec: bps } : {}),
        etaSeconds,
        ...(inEntry.transportMode ? { transportMode: inEntry.transportMode } : {}),
        status: inEntry.status,
        ...(inEntry.error ? { error: inEntry.error } : {}),
      };
    }

    const outEntry = this.outbound.get(fileId);
    if (outEntry) {
      const bytesCount = Math.min(outEntry.bytesServed, outEntry.size);
      const bps = outEntry.bytesPerSec > 0 ? Math.round(outEntry.bytesPerSec) : undefined;
      const remainingBytes = Math.max(0, outEntry.size - bytesCount);
      const etaSeconds =
        outEntry.status === 'transferring' && outEntry.bytesPerSec > 0
          ? Math.max(0, Math.ceil(remainingBytes / outEntry.bytesPerSec))
          : null;
      return {
        direction: 'outbound',
        fileId: outEntry.fileId,
        roomId: outEntry.roomId,
        peerId: outEntry.senderId,
        sanitizedName: outEntry.sanitizedName,
        size: outEntry.size,
        mimeType: outEntry.mimeType,
        hashHex: outEntry.hashHex,
        chunksCompleted: Math.min(outEntry.chunksServed, outEntry.totalChunks),
        totalChunks: outEntry.totalChunks,
        bytesTransferred: bytesCount,
        ...(bps !== undefined ? { bytesPerSec: bps } : {}),
        etaSeconds,
        ...(outEntry.transportMode ? { transportMode: outEntry.transportMode } : {}),
        status: outEntry.status,
      };
    }

    return null;
  }

  listInboundResumableForSender(roomId: RoomId, senderId: AuthorId): string[] {
    const ids: string[] = [];
    for (const entry of this.inbound.values()) {
      if (
        entry.roomId === roomId &&
        entry.senderId === senderId &&
        (entry.status === 'paused' || entry.status === 'transferring')
      ) {
        ids.push(entry.fileId);
      }
    }
    return ids;
  }

  listInboundTransferIds(): string[] {
    return Array.from(this.inbound.keys());
  }
}

interface SaveFilePickerWindow {
  showSaveFilePicker?: (options?: {
    suggestedName?: string;
    excludeAcceptAllOption?: boolean;
  }) => Promise<{
    createWritable: () => Promise<{
      write: (data: BlobPart) => Promise<void>;
      close: () => Promise<void>;
    }>;
  }>;
}

/**
 * Saves already SHA-256-verified file bytes strictly via user destination selection
 * (`showSaveFilePicker` streamed in bounded slices when supported, else zero-copy `<a download>`).
 * Never automatically opens or executes received files.
 */
/** Headroom kept free above the incoming file size. */
const DISK_FREE_HEADROOM_BYTES = 64 * 1024 * 1024;

/**
 * True when the device reports enough free storage for `sizeBytes` plus
 * headroom. Fails open (returns true) when the storage-estimate API is
 * unavailable, so capability differences between webviews never block a save.
 */
export async function hasEnoughStorageFor(sizeBytes: number): Promise<boolean> {
  if (typeof navigator === 'undefined' || !navigator.storage?.estimate) {
    return true;
  }
  try {
    const estimate = await navigator.storage.estimate();
    if (estimate.quota === undefined) return true;
    const usage = estimate.usage ?? 0;
    const free = estimate.quota - usage;
    return free >= sizeBytes + DISK_FREE_HEADROOM_BYTES;
  } catch {
    return true;
  }
}

export async function quarantineVerifiedFileNative(params: {
  fileId: string;
  sha256Hex: string;
  sanitizedFileName: string;
  bytes: Uint8Array;
}): Promise<string | null> {
  if (isPotentiallyExecutableFilename(params.sanitizedFileName)) {
    throw new Error(`Blocked executable file type ("${params.sanitizedFileName}").`);
  }
  const magicExec = inspectExecutableMagicBytes(params.bytes);
  if (magicExec) {
    throw new Error(`Blocked executable magic bytes (${magicExec}).`);
  }
  const base64 = fastBytesToBase64(params.bytes);
  return quarantineStoreNativeFile({
    fileId: params.fileId,
    expectedSha256Hex: params.sha256Hex,
    sanitizedFilename: sanitizeWindowsFilename(params.sanitizedFileName),
    bytesBase64: base64,
  });
}

export async function saveVerifiedFileWithPicker(params: {
  fileId?: string;
  bytes: Uint8Array;
  sanitizedFileName: string;
  mimeType?: string;
}): Promise<{ saved: boolean; cancelled?: boolean; fileName: string; error?: string }> {
  const safeName = sanitizeWindowsFilename(params.sanitizedFileName);
  const safeMime = normalizeMimeType(params.mimeType);

  if (isPotentiallyExecutableFilename(safeName)) {
    return {
      saved: false,
      fileName: safeName,
      error: `Blocked executable/script file type ("${safeName}").`,
    };
  }
  const magicExec = inspectExecutableMagicBytes(params.bytes);
  if (magicExec) {
    return {
      saved: false,
      fileName: safeName,
      error: `Blocked executable content (${magicExec}).`,
    };
  }

  // Refuse writes that would exceed the device's free space (with a small
  // headroom margin). Fail open when the API is unavailable so constrained
  // webviews without the storage estimate never block legitimate saves.
  if (!(await hasEnoughStorageFor(params.bytes.byteLength))) {
    return {
      saved: false,
      fileName: safeName,
      error: 'Not enough free disk space for this file.',
    };
  }

  if (isAndroidTauriRuntime()) {
    try {
      if (params.fileId) {
        const exported = await quarantineExportNativeFileSaf({
          fileId: params.fileId,
          sanitizedFilename: safeName,
          mimeType: safeMime,
        });
        if (exported) {
          return { saved: true, fileName: safeName };
        }
      }
      const fallbackSaved = await saveNativeFileSaf({
        filename: safeName,
        mimeType: safeMime,
        bytesBase64: fastBytesToBase64(params.bytes),
      });
      if (fallbackSaved) {
        return { saved: true, fileName: safeName };
      }
      return { saved: false, cancelled: true, fileName: safeName };
    } catch (err) {
      return {
        saved: false,
        fileName: safeName,
        error: err instanceof Error ? err.message : String(err),
      };
    }
  }

  const pickerWin = typeof window !== 'undefined' ? (window as unknown as SaveFilePickerWindow) : null;
  if (pickerWin && typeof pickerWin.showSaveFilePicker === 'function') {
    try {
      const handle = await pickerWin.showSaveFilePicker({
        suggestedName: safeName,
        excludeAcceptAllOption: false,
      });
      const writable = await handle.createWritable();
      for (let offset = 0; offset < params.bytes.byteLength; offset += DISK_WRITE_SLICE_BYTES) {
        const end = Math.min(offset + DISK_WRITE_SLICE_BYTES, params.bytes.byteLength);
        const sliceView = params.bytes.subarray(offset, end);
        const copy = new Uint8Array(sliceView.byteLength);
        copy.set(sliceView);
        await writable.write(copy.buffer);
      }
      await writable.close();
      return { saved: true, fileName: safeName };
    } catch (err) {
      if (err instanceof DOMException && err.name === 'AbortError') {
        return { saved: false, cancelled: true, fileName: safeName };
      }
      throw err;
    }
  }

  let blobSource: BlobPart;
  if (
    params.bytes.buffer instanceof ArrayBuffer &&
    params.bytes.byteOffset === 0 &&
    params.bytes.byteLength === params.bytes.buffer.byteLength
  ) {
    blobSource = params.bytes.buffer;
  } else {
    const bufferCopy = new Uint8Array(params.bytes.byteLength);
    bufferCopy.set(params.bytes);
    blobSource = bufferCopy.buffer;
  }
  const blob = new Blob([blobSource], { type: safeMime });
  const url = URL.createObjectURL(blob);
  try {
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = safeName;
    anchor.rel = 'noopener noreferrer';
    anchor.style.display = 'none';
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    return { saved: true, fileName: safeName };
  } finally {
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
}
