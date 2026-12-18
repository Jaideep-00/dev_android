import { deriveBlindedJoinCodeTag, parseJoinCode } from './joinCode';
import { validateSafeEndpointId, validateSafeRelayUrl } from './qrInvite';
import type { SignedPeerAnnouncement } from './tauriBridge';

export const MAX_DIRECT_ADDRS = 8;
export const MAX_RENDEZVOUS_ROOM_TAGS = 16;
export const RENDEZVOUS_REFRESH_LEAD_MS = 45_000;
export const RENDEZVOUS_DEFAULT_TTL_MS = 180_000;
export const MAX_CUSTOM_CA_PEM_BYTES = 64 * 1024;

/**
 * Validates an optional custom Root CA PEM bundle for self-hosted TLS rendezvous
 * deployments without weakening X.509 chain or SAN hostname verification.
 */
export function validateCustomCaPemInput(
  raw: string,
): { ok: true; pem: string } | { ok: false; error: string } {
  const trimmed = raw.trim();
  if (!trimmed) return { ok: true, pem: '' };
  if (new TextEncoder().encode(trimmed).byteLength > MAX_CUSTOM_CA_PEM_BYTES) {
    return { ok: false, error: 'Custom root CA PEM exceeds 64 KiB limit.' };
  }
  const hasBegin = trimmed.includes('-----BEGIN CERTIFICATE-----');
  const hasEnd = trimmed.includes('-----END CERTIFICATE-----');
  if (!hasBegin || !hasEnd) {
    return {
      ok: false,
      error: 'Custom root CA must contain PEM-encoded X.509 certificate(s).',
    };
  }
  return { ok: true, pem: trimmed };
}

/**
 * Selects a bounded discovery batch per tick, always prioritizing the active
 * room first and round-robin rotating through any additional active rooms so
 * rooms beyond index 4 never starve.
 */
export function selectRoomsForRendezvousDiscovery<T extends { roomId: string }>(
  activeRooms: ReadonlyArray<T>,
  activeRoomId: string | null,
  cursor: number,
  maxRooms: number = 6,
): { batch: T[]; nextCursor: number } {
  if (activeRooms.length === 0 || maxRooms <= 0) {
    return { batch: [], nextCursor: 0 };
  }
  if (activeRooms.length <= maxRooms) {
    const activeIdx = activeRoomId
      ? activeRooms.findIndex((r) => r.roomId === activeRoomId)
      : -1;
    if (activeIdx <= 0) {
      return { batch: [...activeRooms], nextCursor: 0 };
    }
    const active = activeRooms[activeIdx];
    const rest = activeRooms.filter((_, idx) => idx !== activeIdx);
    return { batch: [active, ...rest], nextCursor: 0 };
  }

  const batch: T[] = [];
  const included = new Set<string>();
  const active = activeRoomId ? activeRooms.find((r) => r.roomId === activeRoomId) : undefined;
  if (active) {
    batch.push(active);
    included.add(active.roomId);
  }
  const remaining = activeRooms.filter((r) => !included.has(r.roomId));
  const safeCursor = remaining.length > 0 ? Math.abs(cursor) % remaining.length : 0;
  const slotsLeft = maxRooms - batch.length;
  for (let i = 0; i < Math.min(slotsLeft, remaining.length); i += 1) {
    batch.push(remaining[(safeCursor + i) % remaining.length]);
  }
  const nextCursor = remaining.length > 0 ? (safeCursor + slotsLeft) % remaining.length : 0;
  return { batch, nextCursor };
}

export interface RendezvousRoomSummary {
  roomId: string;
  ownerId: string;
  joinCode: string;
  inviteActive?: boolean;
  inviteExpiresAtMs?: number | null;
}

/**
 * Builds the bounded list of blinded tags a host announces: a join-code tag for
 * every owned room with an open invite (so a joiner holding the typed code can
 * locate the host), followed by the ordinary per-room tags. The server accepts
 * at most `MAX_RENDEZVOUS_ROOM_TAGS` tags, so code tags are prioritized.
 */
export async function buildRendezvousRoomTags(params: {
  rooms: ReadonlyArray<RendezvousRoomSummary>;
  selfAuthorId: string;
  nowMs?: number;
  maxTags?: number;
}): Promise<string[]> {
  const nowMs = params.nowMs ?? Date.now();
  const maxTags = Math.max(1, params.maxTags ?? MAX_RENDEZVOUS_ROOM_TAGS);
  const codeTags: string[] = [];
  for (const room of params.rooms) {
    if (room.ownerId !== params.selfAuthorId) continue;
    if (!room.inviteActive) continue;
    if (room.inviteExpiresAtMs != null && room.inviteExpiresAtMs <= nowMs) continue;
    const parsed = parseJoinCode(room.joinCode);
    if (!parsed.ok) continue;
    codeTags.push(await deriveBlindedJoinCodeTag(parsed.canonical));
  }
  const roomTags = await Promise.all(params.rooms.map((room) => deriveBlindedRoomTag(room.roomId)));
  return Array.from(new Set([...codeTags, ...roomTags])).slice(0, maxTags);
}

/**
 * Delivery policy for a host's `join_accept`. A request that originated over
 * P2P (cross-network) must be answered over P2P; a LAN request may be answered
 * over either transport. A LAN broadcast "success" is never treated as proof
 * that a different-network joiner received the reply.
 */
export function isJoinAcceptDelivered(params: {
  isRemote: boolean;
  lanOk: boolean;
  p2pDelivered: number;
}): boolean {
  if (params.p2pDelivered > 0) return true;
  return !params.isRemote && params.lanOk;
}

/**
 * Picks the freshest valid host announcement returned by a join-code tag lookup.
 * The native client already verifies each Ed25519 announcement signature; this
 * additionally rejects expired, self, and malformed endpoint entries.
 */
export function selectHostAnnouncement(params: {
  announcements: ReadonlyArray<SignedPeerAnnouncement>;
  selfAuthorId: string;
  nowMs?: number;
}): SignedPeerAnnouncement | null {
  const nowMs = params.nowMs ?? Date.now();
  const candidates = params.announcements
    .filter((ann) => {
      if (!ann || typeof ann !== 'object') return false;
      if (!ann.authorId || ann.authorId === params.selfAuthorId) return false;
      if (
        typeof ann.endpointId !== 'string' ||
        validateSafeEndpointId(ann.endpointId) !== ann.endpointId
      ) {
        return false;
      }
      if (!Number.isSafeInteger(ann.expiresAtMs) || ann.expiresAtMs <= nowMs) return false;
      return true;
    })
    .sort((a, b) => (b.issuedAtMs ?? 0) - (a.issuedAtMs ?? 0));
  return candidates[0] ?? null;
}

export interface PeerP2pCandidate {
  authorId: string;
  endpointId: string;
  relayUrl?: string;
  /** Separate TURN relayed transport address (never mixed into directAddrs). */
  relayedAddr?: string;
  directAddrs: string[];
  roomIds: string[];
  source: 'hello' | 'invite' | 'rendezvous';
  updatedAtMs: number;
  lastIssuedAtMs?: number;
  lastNonce?: string;
  expiresAtMs?: number;
}

/**
 * Derives a blinded 32-hex-char rendezvous room tag from a local `roomId` using
 * SHA-256 so raw internal room identifiers are not exposed to signaling servers.
 */
export async function deriveBlindedRoomTag(roomId: string): Promise<string> {
  const bytes = new TextEncoder().encode(`devchat-room-tag:v1:${roomId}`);
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest))
    .slice(0, 16)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function isDisallowedIpv4(octets: number[]): boolean {
  const [a, b, c, d] = octets;
  if (a === 0 || a === 127) return true; // unspecified / loopback
  if (a === 169 && b === 254) return true; // APIPA link-local
  if (a >= 224 && a <= 239) return true; // multicast
  if (a >= 240) return true; // reserved / broadcast
  if (a === 255 && b === 255 && c === 255 && d === 255) return true;
  return false;
}

function isPrivateIpv4(octets: number[]): boolean {
  const [a, b] = octets;
  if (a === 10) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
  return false;
}

function classifyIpAndNormalize(raw: string): { normalized: string; isPublic: boolean } | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (trimmed.length < 7 || trimmed.length > 96 || /[\s\x00-\x1f\x7f]/.test(trimmed)) {
    return null;
  }

  let host = '';
  let portStr = '';
  if (trimmed.startsWith('[')) {
    const closeIdx = trimmed.indexOf(']:');
    if (closeIdx <= 1) return null;
    host = trimmed.slice(1, closeIdx);
    portStr = trimmed.slice(closeIdx + 2);
  } else {
    const colonIdx = trimmed.lastIndexOf(':');
    if (colonIdx <= 0 || trimmed.indexOf(':') !== colonIdx) return null;
    host = trimmed.slice(0, colonIdx);
    portStr = trimmed.slice(colonIdx + 1);
  }

  if (!/^\d{1,5}$/.test(portStr)) return null;
  const port = Number(portStr);
  if (!Number.isSafeInteger(port) || port < 1024 || port > 65_535) return null;

  if (trimmed.startsWith('[')) {
    if (host.includes('%')) return null;
    const lower = host.toLowerCase();
    if (!/^[0-9a-f:]+$/.test(lower) || !lower.includes(':')) return null;
    if (lower === '::' || lower === '::1' || /^0+:0+:0+:0+:0+:0+:0+:[01]$/.test(lower)) {
      return null;
    }
    if (/^fe[89ab][0-9a-f]:/i.test(lower)) return null; // link-local fe80::/10
    if (/^ff[0-9a-f]{2}:/i.test(lower)) return null; // multicast
    if (/^::ffff:/i.test(lower)) {
      const mapped = lower.slice(7);
      const v4 = mapped.split('.');
      if (v4.length === 4 && v4.every((s) => /^\d{1,3}$/.test(s))) {
        const octets = v4.map(Number);
        if (octets.some((n) => n < 0 || n > 255) || isDisallowedIpv4(octets)) return null;
        return { normalized: `[${lower}]:${port}`, isPublic: !isPrivateIpv4(octets) };
      }
      return null;
    }
    const isUla = /^f[cd][0-9a-f]{2}:/i.test(lower);
    return { normalized: `[${lower}]:${port}`, isPublic: !isUla };
  }

  const parts = host.split('.');
  if (parts.length !== 4) return null;
  const octets: number[] = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part) || (part.length > 1 && part.startsWith('0'))) return null;
    const n = Number(part);
    if (!Number.isSafeInteger(n) || n < 0 || n > 255) return null;
    octets.push(n);
  }
  if (isDisallowedIpv4(octets)) return null;
  return { normalized: `${octets.join('.')}:${port}`, isPublic: !isPrivateIpv4(octets) };
}

/** Validates a direct IPv4/IPv6 `ip:port` candidate, rejecting loopback, link-local, and low ports. */
export function validateDirectSocketAddr(raw: string): string | null {
  return classifyIpAndNormalize(raw)?.normalized ?? null;
}

/**
 * Validates a TURN relayed transport address. Relayed candidates must be
 * publicly routable (TURN allocations are public), and are kept in a separate
 * `relayedAddr` field so direct-address prioritization never treats a relay as
 * a LAN candidate.
 */
export function validateRelayedSocketAddr(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  const classified = classifyIpAndNormalize(raw);
  if (!classified || !classified.isPublic) return null;
  return classified.normalized;
}

/**
 * Deduplicates and prioritizes external/public socket addresses ahead of RFC1918 LAN
 * addresses, rejecting invalid/unusable candidates and bounding to `maxCount`.
 */
export function sanitizeDirectSocketAddrs(
  rawList: unknown,
  maxCount: number = MAX_DIRECT_ADDRS,
): string[] {
  if (!Array.isArray(rawList) || maxCount <= 0) return [];
  const publicAddrs: string[] = [];
  const privateAddrs: string[] = [];
  const seen = new Set<string>();

  for (const item of rawList) {
    if (typeof item !== 'string') continue;
    const classified = classifyIpAndNormalize(item);
    if (!classified || seen.has(classified.normalized)) continue;
    seen.add(classified.normalized);
    if (classified.isPublic) {
      publicAddrs.push(classified.normalized);
    } else {
      privateAddrs.push(classified.normalized);
    }
  }

  return [...publicAddrs, ...privateAddrs].slice(0, maxCount);
}

/**
 * Validates an explicit TLS rendezvous endpoint (`https://host[:port]` defaulting to 443,
 * or `host:port` / `[ipv6]:port`), rejecting `http://`, paths, query strings, credentials,
 * unspecified/multicast IPs, and invalid ports.
 */
export function validateRendezvousServerHostPort(raw: string): string | null {
  let trimmed = raw.trim();
  if (!trimmed || trimmed.length > 255) return null;
  if (/[\s\x00-\x1f\x7f\\?#@]/.test(trimmed)) {
    return null;
  }

  let hadHttps = false;
  if (trimmed.startsWith('https://')) {
    hadHttps = true;
    trimmed = trimmed.slice('https://'.length).replace(/\/+$/, '');
  } else if (trimmed.includes('://')) {
    return null;
  }

  if (!trimmed || trimmed.includes('/')) return null;

  let host = '';
  let portStr = '';
  if (trimmed.startsWith('[')) {
    const closeIdx = trimmed.indexOf(']');
    if (closeIdx <= 1) return null;
    host = trimmed.slice(1, closeIdx);
    const rest = trimmed.slice(closeIdx + 1);
    if (!rest) {
      if (!hadHttps) return null;
      portStr = '443';
    } else if (rest.startsWith(':')) {
      portStr = rest.slice(1);
    } else {
      return null;
    }
    if (!host || host.includes('%')) return null;
    const lower = host.toLowerCase();
    if (lower === '::' || /^0+:0+:0+:0+:0+:0+:0+:0+$/.test(lower) || /^ff[0-9a-f]{2}:/i.test(lower)) {
      return null;
    }
  } else {
    const colonIdx = trimmed.lastIndexOf(':');
    if (colonIdx === -1) {
      if (!hadHttps) return null;
      host = trimmed;
      portStr = '443';
    } else {
      if (colonIdx === 0 || colonIdx === trimmed.length - 1 || trimmed.indexOf(':') !== colonIdx) {
        return null;
      }
      host = trimmed.slice(0, colonIdx);
      portStr = trimmed.slice(colonIdx + 1);
    }
    if (host === '0.0.0.0' || host.startsWith('224.') || host.startsWith('239.')) {
      return null;
    }
  }

  if (!host || !/^\d{1,5}$/.test(portStr)) return null;
  const port = Number(portStr);
  if (!Number.isSafeInteger(port) || port <= 0 || port > 65_535) return null;
  return host.includes(':') ? `[${host}]:${port}` : `${host}:${port}`;
}

/** Reads an explicit build-time rendezvous endpoint if supplied (never invents localhost/default). */
export function getConfiguredDefaultRendezvousEndpoint(): string {
  const raw =
    typeof import.meta !== 'undefined' && import.meta.env
      ? (import.meta.env.VITE_DEVCHAT_RENDEZVOUS_SERVER as string | undefined)
      : undefined;
  if (!raw) return '';
  return validateRendezvousServerHostPort(raw) ?? '';
}

/**
 * In-memory directory merging peer P2P endpoint metadata from verified LAN `hello`,
 * signed room invites / `join_accept`, and signed rendezvous announcements without letting
 * empty address lists clobber valid direct candidates or mismatched endpoints spoof peers.
 */
export class PeerEndpointDirectory {
  private readonly peers = new Map<string, PeerP2pCandidate>();
  private readonly seenNonces = new Map<string, { issuedAtMs: number; expiresAtMs: number }>();

  private pruneNonces(nowMs: number): void {
    for (const [key, meta] of this.seenNonces.entries()) {
      if (meta.expiresAtMs <= nowMs) {
        this.seenNonces.delete(key);
      }
    }
  }

  upsertDirectPeer(input: {
    authorId: string;
    endpointId?: string | null;
    relayUrl?: string | null;
    directAddrs?: unknown;
    roomIds?: string[];
    source: 'hello' | 'invite';
    nowMs?: number;
  }): PeerP2pCandidate | null {
    const endpointId = validateSafeEndpointId(input.endpointId);
    if (!endpointId || !input.authorId) return null;
    const nowMs = input.nowMs ?? Date.now();
    const relayUrl = validateSafeRelayUrl(input.relayUrl);
    const directAddrs = sanitizeDirectSocketAddrs(input.directAddrs);
    const existing = this.peers.get(input.authorId);

    const sameEndpoint = existing?.endpointId === endpointId;
    const mergedAddrs =
      directAddrs.length > 0
        ? directAddrs
        : sameEndpoint
          ? existing.directAddrs
          : [];
    const mergedRooms = Array.from(
      new Set([...(sameEndpoint ? existing.roomIds : []), ...(input.roomIds ?? [])]),
    );

    const next: PeerP2pCandidate = {
      authorId: input.authorId,
      endpointId,
      relayUrl: relayUrl ?? (sameEndpoint ? existing?.relayUrl : undefined),
      directAddrs: mergedAddrs,
      roomIds: mergedRooms,
      source: input.source,
      updatedAtMs: nowMs,
      expiresAtMs: sameEndpoint && input.source === 'hello' ? existing?.expiresAtMs : undefined,
    };
    this.peers.set(input.authorId, next);
    return next;
  }

  upsertRendezvousAnnouncement(params: {
    announcement: SignedPeerAnnouncement;
    authorizedAuthors?: ReadonlySet<string>;
    expectedEndpointByAuthor?: ReadonlyMap<string, string>;
    roomTagToRoomId?: ReadonlyMap<string, string>;
    nowMs?: number;
  }): { accepted: boolean; candidate?: PeerP2pCandidate; changed?: boolean; reason?: string } {
    const nowMs = params.nowMs ?? Date.now();
    const ann = params.announcement;

    if (!ann || typeof ann !== 'object' || !ann.authorId) {
      return { accepted: false, reason: 'missing_author' };
    }
    const endpointId = validateSafeEndpointId(ann.endpointId);
    if (!endpointId) {
      return { accepted: false, reason: 'invalid_endpoint_id' };
    }
    if (!Number.isSafeInteger(ann.expiresAtMs) || ann.expiresAtMs <= nowMs) {
      return { accepted: false, reason: 'expired' };
    }
    if (!Number.isSafeInteger(ann.issuedAtMs) || !ann.nonce || ann.nonce.length > 64) {
      return { accepted: false, reason: 'invalid_metadata' };
    }
    if (params.authorizedAuthors && !params.authorizedAuthors.has(ann.authorId)) {
      return { accepted: false, reason: 'unauthorized_member' };
    }
    const expectedEndpoint = params.expectedEndpointByAuthor?.get(ann.authorId);
    if (expectedEndpoint && expectedEndpoint !== endpointId) {
      return { accepted: false, reason: 'endpoint_mismatch' };
    }

    const relayUrl = validateSafeRelayUrl(ann.relayUrl);
    if (ann.relayUrl && !relayUrl) {
      return { accepted: false, reason: 'invalid_relay_url' };
    }
    const relayedAddr = ann.relayedAddr ? validateRelayedSocketAddr(ann.relayedAddr) : undefined;
    if (ann.relayedAddr && !relayedAddr) {
      return { accepted: false, reason: 'invalid_relayed_addr' };
    }

    this.pruneNonces(nowMs);
    const existing = this.peers.get(ann.authorId);
    if (
      existing &&
      existing.lastIssuedAtMs !== undefined &&
      existing.endpointId === endpointId &&
      ann.issuedAtMs < existing.lastIssuedAtMs
    ) {
      return { accepted: false, reason: 'stale_announcement' };
    }

    const nonceKey = `${endpointId}:${ann.nonce}`;
    const priorNonce = this.seenNonces.get(nonceKey);
    const isExactCachedLookup =
      existing &&
      existing.endpointId === endpointId &&
      existing.lastIssuedAtMs === ann.issuedAtMs &&
      existing.lastNonce === ann.nonce;
    if (priorNonce && !isExactCachedLookup) {
      return { accepted: false, reason: 'replayed_nonce' };
    }

    const directAddrs = sanitizeDirectSocketAddrs(
      Array.isArray(ann.directAddrs) ? ann.directAddrs : [],
    );
    const resolvedRoomIds: string[] = [];
    if (params.roomTagToRoomId && Array.isArray(ann.roomTags)) {
      for (const tag of ann.roomTags) {
        const mapped = params.roomTagToRoomId.get(tag);
        if (mapped) resolvedRoomIds.push(mapped);
      }
    }

    const sameEndpoint = existing?.endpointId === endpointId;
    const mergedAddrs = directAddrs;
    const nextRelayUrl = relayUrl ?? (sameEndpoint ? existing?.relayUrl : undefined);
    const nextRelayedAddr = relayedAddr;
    const changed =
      !existing ||
      !sameEndpoint ||
      existing.relayUrl !== nextRelayUrl ||
      existing.relayedAddr !== nextRelayedAddr ||
      existing.directAddrs.length !== mergedAddrs.length ||
      existing.directAddrs.some((addr, idx) => addr !== mergedAddrs[idx]);

    this.seenNonces.set(nonceKey, {
      issuedAtMs: ann.issuedAtMs,
      expiresAtMs: ann.expiresAtMs,
    });

    const candidate: PeerP2pCandidate = {
      authorId: ann.authorId,
      endpointId,
      relayUrl: nextRelayUrl,
      ...(nextRelayedAddr ? { relayedAddr: nextRelayedAddr } : {}),
      directAddrs: mergedAddrs,
      roomIds: Array.from(
        new Set([...(sameEndpoint ? existing?.roomIds ?? [] : []), ...resolvedRoomIds]),
      ),
      source: 'rendezvous',
      updatedAtMs: Math.max(nowMs, ann.issuedAtMs),
      lastIssuedAtMs: ann.issuedAtMs,
      lastNonce: ann.nonce,
      expiresAtMs: ann.expiresAtMs,
    };
    this.peers.set(ann.authorId, candidate);
    return { accepted: true, candidate, changed };
  }

  getCandidate(authorId: string, nowMs: number = Date.now()): PeerP2pCandidate | undefined {
    const entry = this.peers.get(authorId);
    if (!entry) return undefined;
    if (entry.expiresAtMs !== undefined && entry.expiresAtMs <= nowMs) {
      return undefined;
    }
    return entry;
  }

  needsRefresh(
    authorId: string,
    nowMs: number = Date.now(),
    leadMs: number = RENDEZVOUS_REFRESH_LEAD_MS,
  ): boolean {
    const entry = this.peers.get(authorId);
    if (!entry) return true;
    if (entry.expiresAtMs !== undefined && entry.expiresAtMs - leadMs <= nowMs) {
      return true;
    }
    return false;
  }

  pruneExpiredAuthors(nowMs: number = Date.now()): string[] {
    const removed: string[] = [];
    for (const [authorId, entry] of this.peers.entries()) {
      if (entry.expiresAtMs !== undefined && entry.expiresAtMs <= nowMs) {
        this.peers.delete(authorId);
        removed.push(authorId);
      }
    }
    return removed;
  }

  pruneExpired(nowMs: number = Date.now()): number {
    return this.pruneExpiredAuthors(nowMs).length;
  }

  delete(authorId: string): void {
    this.peers.delete(authorId);
  }

  values(nowMs: number = Date.now()): PeerP2pCandidate[] {
    const out: PeerP2pCandidate[] = [];
    for (const candidate of this.peers.values()) {
      if (candidate.expiresAtMs === undefined || candidate.expiresAtMs > nowMs) {
        out.push(candidate);
      }
    }
    return out;
  }
}
