import { hmac } from '@noble/hashes/hmac.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { fastBase64ToBytes } from './crypto';
import { canMemberManageInvites } from './qrInvite';
import type { AuthorId, RoomData } from './types';

const CODE_ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
const DAY_MS = 24 * 60 * 60 * 1000;
const ENCODER = new TextEncoder();

export interface UtcDayWindow {
  utcDate: string; // YYYY-MM-DD (UTC)
  dayStartMs: number;
  expiresAtMs: number;
  msRemaining: number;
}

export interface DailyRoomCodes {
  utcDate: string;
  expiresAtMs: number;
  msRemaining: number;
  dailyJoinCode: string; // XXXX-XXXX
  dailySecurityCode: string; // DDD-DDD
}

/**
 * Returns the active UTC calendar day (`YYYY-MM-DD`) and its exact UTC midnight
 * expiration timestamp so all peers observe consistent daily rollover regardless
 * of local device time zones.
 */
export function getUtcDateBucket(nowMs: number = Date.now()): UtcDayWindow {
  const safeNow = Number.isFinite(nowMs) && nowMs >= 0 ? Math.floor(nowMs) : 0;
  const dayIndex = Math.floor(safeNow / DAY_MS);
  const dayStartMs = dayIndex * DAY_MS;
  const expiresAtMs = (dayIndex + 1) * DAY_MS;
  const iso = new Date(dayStartMs).toISOString().slice(0, 10);
  return {
    utcDate: iso,
    dayStartMs,
    expiresAtMs,
    msRemaining: Math.max(0, expiresAtMs - safeNow),
  };
}

function encodeBase32Prefix(digest: Uint8Array, charCount: number): string {
  let out = '';
  let bitBuf = 0;
  let bitsLeft = 0;
  let idx = 0;
  while (out.length < charCount) {
    if (bitsLeft < 5) {
      bitBuf = (bitBuf << 8) | (digest[idx++] ?? 0);
      bitsLeft += 8;
    }
    bitsLeft -= 5;
    out += CODE_ALPHABET[(bitBuf >>> bitsLeft) & 0x1f];
  }
  return out;
}

function encodeSixDigits(digest: Uint8Array): string {
  const n =
    (((digest[0] << 24) | (digest[1] << 16) | (digest[2] << 8) | digest[3]) >>> 0) %
    1_000_000;
  const padded = String(n).padStart(6, '0');
  return `${padded.slice(0, 3)}-${padded.slice(3, 6)}`;
}

/**
 * Derives today's UTC daily join code and daily security code using the room's
 * Host/Admin-only secret (`room.adminSecretBase64`).
 *
 * Returns `null` if the viewer is not the Host or an active delegated Admin,
 * or if the room lacks `adminSecretBase64`. Ordinary members cannot compute or
 * view daily codes even via roster sync.
 */
export function deriveDailyCodesForAuthorizedViewer(params: {
  room: RoomData;
  selfId: AuthorId;
  nowMs?: number;
}): DailyRoomCodes | null {
  const { room, selfId } = params;
  const nowMs = params.nowMs ?? Date.now();
  if (!room.adminSecretBase64) return null;

  const isHost = room.ownerId === selfId;
  if (!isHost && !canMemberManageInvites(room, selfId, nowMs)) {
    return null;
  }

  let secretBytes: Uint8Array;
  try {
    secretBytes = fastBase64ToBytes(room.adminSecretBase64);
  } catch {
    return null;
  }
  if (secretBytes.length !== 32) return null;

  const bucket = getUtcDateBucket(nowMs);
  const joinMac = hmac(
    sha256,
    secretBytes,
    ENCODER.encode(`devchat:daily-join:v1:${room.roomId}:${room.ownerId}:${bucket.utcDate}`),
  );
  const secMac = hmac(
    sha256,
    secretBytes,
    ENCODER.encode(`devchat:daily-security:v1:${room.roomId}:${room.ownerId}:${bucket.utcDate}`),
  );

  const rawJoin = encodeBase32Prefix(joinMac, 8);
  return {
    utcDate: bucket.utcDate,
    expiresAtMs: bucket.expiresAtMs,
    msRemaining: bucket.msRemaining,
    dailyJoinCode: `${rawJoin.slice(0, 4)}-${rawJoin.slice(4, 8)}`,
    dailySecurityCode: encodeSixDigits(secMac),
  };
}
