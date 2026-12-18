import { JOIN_REQUEST_MAX_SKEW_MS } from './keyExchangePackets';
import {
  MAX_BULK_TCP_PACKET_BYTES,
  MAX_LAN_PACKET_BYTES,
  validateLanWirePacket,
  type IncomingPacketMeta,
  type LanWirePacket,
} from './lanChannel';
import { stableStringify } from './messageAuth';

export type PacketRejectReason =
  | 'malformed'
  | 'oversized'
  | 'stale_timestamp'
  | 'replay'
  | 'rate_limited';

export type PacketGuardVerdict =
  | { accepted: true; packet: LanWirePacket }
  | { accepted: false; reason: PacketRejectReason };

export interface PacketGuardOptions {
  maxPacketBytes?: number;
  globalWindowMs?: number;
  globalMaxPackets?: number;
  senderWindowMs?: number;
  senderMaxPackets?: number;
  joinMaxPerWindow?: number;
  joinWindowMs?: number;
  syncMaxPerWindow?: number;
  syncWindowMs?: number;
  controlMaxPerWindow?: number;
  controlWindowMs?: number;
  fileMaxPerWindow?: number;
  fileWindowMs?: number;
  maxReplayCacheEntries?: number;
  maxTrackedSenders?: number;
  /**
   * When true, `evaluate()` only checks existing replay entries read-only and
   * does not commit entries until the caller explicitly invokes `commitReplay()`
   * after cryptographic authentication succeeds. Prevents unauthenticated replay
   * cache poisoning.
   */
  deferReplayCommit?: boolean;
}

/** Normalizes source IP for rate-limiting keys. Handles IPv4, IPv6, and IPv4-mapped IPv6. */
export function normalizeSourceIp(sourceIp: string | null): string {
  if (!sourceIp) return 'unknown';
  try {
    // Try parsing as IP address
    if (sourceIp.includes(':')) {
      // IPv6 or IPv4-mapped IPv6
      const ip = sourceIp.startsWith('[') ? sourceIp.slice(1, -1) : sourceIp;
      if (ip.includes('.')) {
        // IPv4-mapped IPv6 like ::ffff:192.168.1.1
        const parts = ip.split(':');
        const lastPart = parts[parts.length - 1];
        if (lastPart.includes('.') && lastPart.split('.').length === 4) {
          return lastPart; // Return IPv4 portion
        }
      }
      return ip; // Return IPv6 as-is
    } else if (sourceIp.includes('.')) {
      // IPv4
      return sourceIp;
    }
  } catch {}
  // Fallback: sanitize
  return sourceIp.replace(/[\[\]:]/g, '_');
}

export function extractSourceIp(sourceAddr?: string): string | null {
  if (typeof sourceAddr !== 'string') return null;
  const trimmed = sourceAddr.trim();
  if (!trimmed) return null;
  // IPv6 bracketed `[::1]:port`
  const v6 = /^\[([^\]]+)\]:\d+$/.exec(trimmed);
  if (v6) return v6[1];
  // IPv4 `192.168.1.42:41739`
  const lastColon = trimmed.lastIndexOf(':');
  if (lastColon > 0 && trimmed.indexOf(':') === lastColon) {
    return trimmed.slice(0, lastColon);
  }
  return trimmed;
}

/**
 * Bounded, expiry-aware replay cache intended strictly for post-authentication
 * replay prevention. Keys should bind peer, room, epoch, message type, and nonce/seq.
 */
export class AuthenticatedReplayCache {
  private readonly entries = new Map<string, ReplayEntry>();

  constructor(private readonly maxEntries: number = 4096) {}

  get size(): number {
    return this.entries.size;
  }

  has(key: string, nowMs: number = Date.now()): boolean {
    const existing = this.entries.get(key);
    if (!existing) return false;
    if (existing.expiresAtMs <= nowMs) {
      this.entries.delete(key);
      return false;
    }
    return true;
  }

  /**
   * Atomically checks and records an authenticated replay key.
   * Returns `false` if an unexpired entry already exists (replay), or `true` if committed.
   */
  commit(key: string, ttlMs: number, nowMs: number = Date.now()): boolean {
    if (this.has(key, nowMs)) {
      return false;
    }
    this.purgeAndEvictIfNeeded(nowMs);
    this.entries.set(key, { expiresAtMs: nowMs + Math.max(0, ttlMs) });
    return true;
  }

  purgeExpired(nowMs: number = Date.now()): void {
    for (const [k, entry] of this.entries) {
      if (entry.expiresAtMs <= nowMs) {
        this.entries.delete(k);
      }
    }
  }

  private purgeAndEvictIfNeeded(nowMs: number): void {
    if (this.entries.size < this.maxEntries) return;
    this.purgeExpired(nowMs);
    while (this.entries.size >= this.maxEntries) {
      const oldestKey = this.entries.keys().next().value;
      if (oldestKey === undefined) break;
      this.entries.delete(oldestKey);
    }
  }
}

interface CounterWindow {
  windowStartMs: number;
  count: number;
}

interface SenderState {
  lastSeenMs: number;
  general: CounterWindow;
  join: CounterWindow;
  sync: CounterWindow;
  control: CounterWindow;
  file: CounterWindow;
}

interface ReplayEntry {
  expiresAtMs: number;
}

const DEFAULT_OPTIONS: Required<PacketGuardOptions> = {
  maxPacketBytes: MAX_LAN_PACKET_BYTES,
  globalWindowMs: 5_000,
  globalMaxPackets: 6_000,
  senderWindowMs: 5_000,
  senderMaxPackets: 200,
  joinMaxPerWindow: 6,
  joinWindowMs: 30_000,
  syncMaxPerWindow: 20,
  syncWindowMs: 10_000,
  controlMaxPerWindow: 12,
  controlWindowMs: 10_000,
  fileMaxPerWindow: 4_000,
  fileWindowMs: 2_000,
  maxReplayCacheEntries: 4096,
  maxTrackedSenders: 512,
  deferReplayCommit: false,
};

function bumpWindow(win: CounterWindow, nowMs: number, windowMs: number, limit: number): boolean {
  if (nowMs - win.windowStartMs >= windowMs) {
    win.windowStartMs = nowMs;
    win.count = 0;
  }
  if (win.count >= limit) {
    return false;
  }
  win.count += 1;
  return true;
}

/**
 * Stateful network boundary guard enforcing packet size caps, structural
 * validation, global & per-sender rate limits, timestamp skew bounds, and
 * bounded-memory replay protection.
 */
export class NetworkPacketGuard {
  private readonly opts: Required<PacketGuardOptions>;
  private globalWindow: CounterWindow;
  private readonly senders = new Map<string, SenderState>();
  private readonly replayCache = new Map<string, ReplayEntry>();

  constructor(options: PacketGuardOptions = {}, nowMs: number = Date.now()) {
    this.opts = { ...DEFAULT_OPTIONS, ...options };
    this.globalWindow = { windowStartMs: nowMs, count: 0 };
  }

  evaluate(
    raw: unknown,
    nowMs: number = Date.now(),
    meta?: IncomingPacketMeta,
  ): PacketGuardVerdict {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw) || !('type' in raw)) {
      return { accepted: false, reason: 'malformed' };
    }

    let serializedByteLen: number;
    try {
      const json = JSON.stringify(raw);
      if (typeof json !== 'string') {
        return { accepted: false, reason: 'malformed' };
      }
      serializedByteLen = new TextEncoder().encode(json).length;
    } catch {
      return { accepted: false, reason: 'malformed' };
    }

    const isBulkTcpPacket =
      (meta?.transport === 'tcp' ||
        meta?.transport === 'p2p_direct' ||
        meta?.transport === 'p2p_relay') &&
      (raw.type === 'file_chunk' ||
        raw.type === 'file_chunk_req' ||
        raw.type === 'file_accept' ||
        raw.type === 'file_cancel');
    const maxBytesAllowed = isBulkTcpPacket
      ? Math.max(this.opts.maxPacketBytes, MAX_BULK_TCP_PACKET_BYTES)
      : this.opts.maxPacketBytes;

    if (serializedByteLen > maxBytesAllowed) {
      return { accepted: false, reason: 'oversized' };
    }

    const pkt = raw as LanWirePacket;
    if (!validateLanWirePacket(pkt, { allowBulkTcp: isBulkTcpPacket })) {
      return { accepted: false, reason: 'malformed' };
    }

    if (
      !bumpWindow(
        this.globalWindow,
        nowMs,
        this.opts.globalWindowMs,
        this.opts.globalMaxPackets,
      )
    ) {
      return { accepted: false, reason: 'rate_limited' };
    }

    if (!this.checkSenderRateLimit(pkt, nowMs, meta?.sourceAddr)) {
      return { accepted: false, reason: 'rate_limited' };
    }

    if (pkt.type === 'join_request') {
      if (Math.abs(nowMs - pkt.timestampMs) > JOIN_REQUEST_MAX_SKEW_MS) {
        return { accepted: false, reason: 'stale_timestamp' };
      }
    }

    const replayOk = this.opts.deferReplayCommit
      ? !this.hasRecordedReplay(pkt, nowMs)
      : this.checkAndRecordReplay(pkt, nowMs);
    if (!replayOk) {
      return { accepted: false, reason: 'replay' };
    }

    return { accepted: true, packet: pkt };
  }

  /**
   * Commits a verified packet to the guard's replay cache when `deferReplayCommit`
   * is enabled. Returns `false` if an unexpired replay entry already exists.
   */
  commitReplay(pkt: LanWirePacket, nowMs: number = Date.now()): boolean {
    return this.checkAndRecordReplay(pkt, nowMs);
  }

  private getOrCreateSender(senderId: string, nowMs: number): SenderState {
    const existing = this.senders.get(senderId);
    if (existing) {
      existing.lastSeenMs = nowMs;
      return existing;
    }

    if (this.senders.size >= this.opts.maxTrackedSenders) {
      let oldestKey: string | null = null;
      let oldestTs = Infinity;
      for (const [k, v] of this.senders) {
        if (v.lastSeenMs < oldestTs) {
          oldestTs = v.lastSeenMs;
          oldestKey = k;
        }
      }
      if (oldestKey !== null) {
        this.senders.delete(oldestKey);
      }
    }

    const fresh: SenderState = {
      lastSeenMs: nowMs,
      general: { windowStartMs: nowMs, count: 0 },
      join: { windowStartMs: nowMs, count: 0 },
      sync: { windowStartMs: nowMs, count: 0 },
      control: { windowStartMs: nowMs, count: 0 },
      file: { windowStartMs: nowMs, count: 0 },
    };
    this.senders.set(senderId, fresh);
    return fresh;
  }

  private checkSenderRateLimit(
    pkt: LanWirePacket,
    nowMs: number,
    sourceAddr?: string,
  ): boolean {
    const sourceIp = extractSourceIp(sourceAddr);
    // When OS source IP is available on UDP transport, track join requests by source IP
    // too so spoofing arbitrary senderId fields cannot bypass limits or starve other peers.
    // Normalize the source IP to handle IPv4, IPv6, and IPv4-mapped IPv6 consistently.
    const normalizedIp = sourceIp ? normalizeSourceIp(sourceIp) : null;
    const bucketKey =
      (pkt.type === 'join_request' || pkt.type === 'punch_coord') && normalizedIp
        ? `ip:${normalizedIp}`
        : pkt.senderId;
    const state = this.getOrCreateSender(bucketKey, nowMs);

    const isFileBulkPacket =
      pkt.type === 'file_accept' ||
      pkt.type === 'file_chunk_req' ||
      pkt.type === 'file_chunk' ||
      pkt.type === 'file_cancel';

    // Keep bulk file transfer bursts isolated from general chat/sync rate limits
    // so messaging traffic is never starved during large transfers.
    if (
      !isFileBulkPacket &&
      !bumpWindow(state.general, nowMs, this.opts.senderWindowMs, this.opts.senderMaxPackets)
    ) {
      return false;
    }

    switch (pkt.type) {
      case 'join_request':
        return bumpWindow(
          state.join,
          nowMs,
          this.opts.joinWindowMs,
          this.opts.joinMaxPerWindow,
        );
      case 'join_challenge':
      case 'join_auth':
      case 'punch_coord':
        // Pre-membership handshake traffic: bounded by the join budget so a
        // flood of challenges/auths/punch offers cannot exhaust control bandwidth.
        return bumpWindow(
          state.join,
          nowMs,
          this.opts.joinWindowMs,
          this.opts.joinMaxPerWindow,
        );
      case 'have':
      case 'want':
      case 'sync_request':
      case 'hello':
        return bumpWindow(
          state.sync,
          nowMs,
          this.opts.syncWindowMs,
          this.opts.syncMaxPerWindow,
        );
      case 'key_rotate':
      case 'key_rotate_ack':
      case 'member_joined':
      case 'join_accept':
      case 'join_reject':
      case 'localhost_share_request':
      case 'localhost_share_response':
      case 'localhost_share_revoke':
      case 'lab_control':
      case 'peer_relay':
      case 'relay_receipt':
      case 'admin_delegation':
      case 'admin_action':
      case 'roster_sync':
      case 'member_log_sync':
      case 'history_share':
        return bumpWindow(
          state.control,
          nowMs,
          this.opts.controlWindowMs,
          this.opts.controlMaxPerWindow,
        );
      case 'data':
      case 'message_ack':
      case 'collab_event':
        return true;
      case 'file_accept':
      case 'file_chunk_req':
      case 'file_chunk':
      case 'file_cancel':
        return bumpWindow(
          state.file,
          nowMs,
          this.opts.fileWindowMs,
          this.opts.fileMaxPerWindow,
        );
    }
  }

  private replayDescriptor(pkt: LanWirePacket): { key: string | null; ttlMs: number } {
    switch (pkt.type) {
      case 'join_request':
        return {
          key: pkt.proofHex
            ? `jr:${pkt.senderId}:${pkt.requestId}:${pkt.proofHex.slice(0, 16)}`
            : `jrv2:${pkt.senderId}:${pkt.requestId}`,
          ttlMs: 5 * 60_000,
        };
      case 'join_challenge':
        return {
          key: `jc:${pkt.senderId}:${pkt.requestId}:${pkt.roomId}:${pkt.hostNonceHex.slice(0, 16)}`,
          ttlMs: 90_000,
        };
      case 'join_auth':
        return {
          key: `jauth:${pkt.senderId}:${pkt.requestId}:${pkt.roomId}`,
          ttlMs: 90_000,
        };
      case 'data':
        return {
          key: `data:${pkt.roomId}:${pkt.message.epoch}:${pkt.message.authorId}:${pkt.message.sequence}:${pkt.message.signatureHex.slice(0, 16)}`,
          ttlMs: 2_000,
        };
      case 'key_rotate':
        return {
          key: `kr:${pkt.roomId}:${pkt.newEpoch}:${pkt.senderId}:${pkt.signatureHex.slice(0, 16)}`,
          ttlMs: 1_000,
        };
      case 'key_rotate_ack':
        return {
          key: `kra:${pkt.roomId}:${pkt.epoch}:${pkt.senderId}:${pkt.targetId}`,
          ttlMs: 2_000,
        };
      case 'member_joined':
        return {
          key: `mj:${pkt.roomId}:${pkt.senderId}:${pkt.member.id}:${pkt.signatureHex.slice(0, 16)}`,
          ttlMs: 10_000,
        };
      case 'want':
        return {
          key: `want:${pkt.senderId}:${pkt.targetId}:${pkt.roomId}:${stableStringify({
            wants: pkt.wants,
            collabWants: pkt.collabWants ?? [],
          })}`,
          ttlMs: 1_000,
        };
      case 'sync_request':
        return {
          key: `sr:${pkt.senderId}:${pkt.targetId}:${pkt.roomId}:${pkt.currentEpoch ?? 0}`,
          ttlMs: 1_000,
        };
      case 'have':
        return {
          key: `have:${pkt.senderId}:${pkt.summary.roomId}:${pkt.summary.currentEpoch ?? 0}:${stableStringify({
            authors: pkt.summary.authors,
            collabAuthors: pkt.summary.collabAuthors ?? {},
          })}`,
          ttlMs: 1_000,
        };
      case 'collab_event':
        return {
          key: `ce:${pkt.roomId}:${pkt.event.epoch}:${pkt.event.actorId}:${pkt.event.sequence}:${pkt.event.signatureHex.slice(0, 16)}`,
          ttlMs: 2_000,
        };
      case 'join_accept':
        return {
          key: `ja:${pkt.roomMeta.roomId}:${pkt.keyEpoch}:${pkt.senderId}:${pkt.targetId}:${pkt.requestId}`,
          ttlMs: 60_000,
        };
      case 'join_reject':
        return {
          key: `jrj:${pkt.senderId}:${pkt.targetId}:${pkt.requestId}:${pkt.codeProofHex.slice(0, 16)}`,
          ttlMs: 60_000,
        };
      case 'peer_relay':
        // Use frameId to deduplicate relayed frames
        return {
          key: `pr:${pkt.roomId}:${pkt.senderId}:${pkt.targetId}:${pkt.frameId}`,
          ttlMs: 2_000,
        };
      case 'relay_receipt':
        // Receipts are idempotent status reports; a short dedup window stops
        // floods while still allowing distinct dispositions for one frame.
        return {
          key: `rr:${pkt.senderId}:${pkt.frameId}:${pkt.disposition}`,
          ttlMs: 2_000,
        };
      case 'hello':
        return { key: null, ttlMs: 0 };
      case 'message_ack':
        return {
          key: `ma:${pkt.roomId}:${pkt.epoch}:${pkt.senderId}:${pkt.messageId}`,
          ttlMs: 2_000,
        };
      case 'file_accept':
        return {
          key: `fa:${pkt.roomId}:${pkt.epoch}:${pkt.senderId}:${pkt.fileId}`,
          ttlMs: 15_000,
        };
      case 'file_cancel':
        return {
          key: `fc:${pkt.roomId}:${pkt.epoch}:${pkt.senderId}:${pkt.fileId}`,
          ttlMs: 10_000,
        };
      case 'file_chunk_req':
        return {
          key: `fcr:${pkt.roomId}:${pkt.epoch}:${pkt.senderId}:${pkt.fileId}:${pkt.chunkIndices.join(',')}`,
          ttlMs: 1_500,
        };
      case 'file_chunk':
        return {
          key: `fch:${pkt.roomId}:${pkt.epoch}:${pkt.senderId}:${pkt.fileId}:${pkt.chunkIndex}:${pkt.ivBase64}`,
          ttlMs: 3_000,
        };
      case 'localhost_share_request':
        return {
          key: `lsr:${pkt.roomId}:${pkt.epoch}:${pkt.senderId}:${pkt.shareId}`,
          ttlMs: 30_000,
        };
      case 'localhost_share_response':
        return {
          key: `lsp:${pkt.roomId}:${pkt.epoch}:${pkt.senderId}:${pkt.shareId}:${pkt.approved}`,
          ttlMs: 15_000,
        };
      case 'localhost_share_revoke':
        return {
          key: `lsv:${pkt.roomId}:${pkt.epoch}:${pkt.senderId}:${pkt.shareId}`,
          ttlMs: 15_000,
        };
      case 'lab_control':
        return {
          key: `lc:${pkt.roomId}:${pkt.epoch}:${pkt.senderId}:${pkt.action}:${pkt.signatureHex.slice(0, 16)}`,
          ttlMs: 2_000,
        };
      case 'admin_delegation':
        return {
          key: `ad:${pkt.roomId}:${pkt.senderId}:${pkt.adminId}:${pkt.signatureHex.slice(0, 16)}`,
          ttlMs: 10_000,
        };
      case 'admin_action':
        return {
          key: `aa:${pkt.roomId}:${pkt.senderId}:${pkt.action}:${pkt.targetMemberId}:${pkt.signatureHex.slice(0, 16)}`,
          ttlMs: 10_000,
        };
      case 'roster_sync':
        return {
          key: `rs:${pkt.roomId}:${pkt.senderId}:${pkt.epoch}:${pkt.signatureHex.slice(0, 16)}`,
          ttlMs: 2_000,
        };
      case 'member_log_sync':
        return {
          key: `mls:${pkt.roomId}:${pkt.senderId}:${pkt.fromVersion}:${pkt.entries.length}`,
          ttlMs: 2_000,
        };
      case 'history_share':
        return {
          key: `hs:${pkt.roomId}:${pkt.senderId}:${pkt.targetId}:${pkt.signatureHex.slice(0, 16)}`,
          ttlMs: 10_000,
        };
      case 'punch_coord':
        return {
          key: `pc:${pkt.senderId}:${pkt.sessionId}:${pkt.phase}`,
          ttlMs: 120_000,
        };
    }
  }

  private hasRecordedReplay(pkt: LanWirePacket, nowMs: number): boolean {
    const { key } = this.replayDescriptor(pkt);
    if (!key) return false;
    const existing = this.replayCache.get(key);
    if (!existing) return false;
    if (existing.expiresAtMs <= nowMs) {
      this.replayCache.delete(key);
      return false;
    }
    return true;
  }

  private checkAndRecordReplay(pkt: LanWirePacket, nowMs: number): boolean {
    const { key, ttlMs } = this.replayDescriptor(pkt);
    if (!key) return true;

    const existing = this.replayCache.get(key);
    if (existing && existing.expiresAtMs > nowMs) {
      return false;
    }

    if (this.replayCache.size >= this.opts.maxReplayCacheEntries) {
      for (const [k, entry] of this.replayCache) {
        if (entry.expiresAtMs <= nowMs) {
          this.replayCache.delete(k);
        }
      }
      while (this.replayCache.size >= this.opts.maxReplayCacheEntries) {
        const firstKey = this.replayCache.keys().next().value;
        if (firstKey === undefined) break;
        this.replayCache.delete(firstKey);
      }
    }

    this.replayCache.set(key, { expiresAtMs: nowMs + ttlMs });
    return true;
  }
}
