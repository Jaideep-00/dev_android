import { validateSafeEndpointId, validateSafeRelayUrl } from './qrInvite';
import type { SignedPeerAnnouncement } from './tauriBridge';

export const MAX_DIRECT_ADDRS = 8;
export const RENDEZVOUS_REFRESH_LEAD_MS = 45_000;
export const RENDEZVOUS_DEFAULT_TTL_MS = 180_000;

export interface PeerP2pCandidate {
  authorId: string;
  endpointId: string;
  relayUrl?: string;
  directAddrs: string[];
  roomIds: string[];
  source: 'hello' | 'invite' | 'rendezvous';
  updatedAtMs: number;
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
    // Strip optional zone index not expected on peer-routable direct candidates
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

/** Validates an explicit rendezvous TLS endpoint (`https://host[:port]` or `host:port`) matching Rust SSRF/TLS bounds. */
export function validateRendezvousServerHostPort(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 255) return null;
  if (/[\s\x00-\x1f\x7f\\?#@]/.test(trimmed)) {
    return null;
  }

  let authority = trimmed;
  const isHttpsUrl = trimmed.startsWith('https://');
  if (isHttpsUrl) {
    authority = trimmed.slice('https://'.length);
    if (!authority || authority.includes('/') || authority.includes('://')) return null;
  } else if (trimmed.includes('://') || trimmed.includes('/')) {
    return null;
  }

  if (authority.startsWith('[')) {
    const closeIdx = authority.indexOf(']');
    if (closeIdx <= 1) return null;
    const host = authority.slice(1, closeIdx);
    const rest = authority.slice(closeIdx + 1);
    if (!host) return null;
    if (!rest) return isHttpsUrl ? trimmed : null;
    if (!rest.startsWith(':')) return null;
    const portStr = rest.slice(1);
    if (!/^\d{1,5}$/.test(portStr)) return null;
    const port = Number(portStr);
    if (!Number.isSafeInteger(port) || port <= 0 || port > 65_535) return null;
    return trimmed;
  }

  const colonIdx = authority.lastIndexOf(':');
  if (colonIdx === -1) {
    return isHttpsUrl && authority.length > 0 ? trimmed : null;
  }
  if (colonIdx === 0 || colonIdx === authority.length - 1) return null;
  const host = authority.slice(0, colonIdx);
  const portStr = authority.slice(colonIdx + 1);
  if (!host || host.includes(':') || !/^\d{1,5}$/.test(portStr)) return null;
  const port = Number(portStr);
  if (!Number.isSafeInteger(port) || port <= 0 || port > 65_535) return null;
  return trimmed;
}

/** Validates an optional custom Root CA X.509 PEM bundle for self-hosted TLS rendezvous servers. */
export function validateCustomCaPem(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (trimmed.length > 32 * 1024) return null;
  if (
    !trimmed.includes('-----BEGIN CERTIFICATE-----') ||
    !trimmed.includes('-----END CERTIFICATE-----')
  ) {
    return null;
  }
  return trimmed;
}

const MAX_TRACKED_NONCES = 2048;

/**
 * In-memory directory merging peer P2P endpoint metadata from verified LAN `hello`,
 * signed room invites / `join_accept`, and signed rendezvous announcements while rejecting
 * replayed nonces, stale/expired entries, and mismatched endpoint identities.
 */
export class PeerEndpointDirectory {
  private readonly peers = new Map<string, PeerP2pCandidate>();
  private readonly seenNonces = new Set<string>();
  private readonly nonceQueue: string[] = [];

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
  }): { accepted: boolean; candidate?: PeerP2pCandidate; reason?: string } {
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

    const directAddrs = sanitizeDirectSocketAddrs(ann.directAddrs);
    const resolvedRoomIds: string[] = [];
    if (params.roomTagToRoomId && Array.isArray(ann.roomTags)) {
      for (const tag of ann.roomTags) {
        const mapped = params.roomTagToRoomId.get(tag);
        if (mapped) resolvedRoomIds.push(mapped);
      }
    }

    const existing = this.peers.get(ann.authorId);
    // Reject stale announcements older than what we already verified from rendezvous.
    if (
      existing &&
      existing.source === 'rendezvous' &&
      ann.issuedAtMs < existing.updatedAtMs &&
      existing.endpointId === endpointId
    ) {
      return { accepted: false, reason: 'stale_announcement' };
    }

    const nonceKey = `${endpointId}:${ann.nonce}`;
    if (ann.nonce && this.seenNonces.has(nonceKey)) {
      return { accepted: false, reason: 'replayed_nonce' };
    }
    if (ann.nonce) {
      if (this.seenNonces.size >= MAX_TRACKED_NONCES) {
        const dropCount = Math.floor(MAX_TRACKED_NONCES / 2);
        const removed = this.nonceQueue.splice(0, dropCount);
        for (const k of removed) {
          this.seenNonces.delete(k);
        }
      }
      this.seenNonces.add(nonceKey);
      this.nonceQueue.push(nonceKey);
    }

    const sameEndpoint = existing?.endpointId === endpointId;
    const isNewerRendezvous =
      existing?.source === 'rendezvous' && ann.issuedAtMs > existing.updatedAtMs;
    const mergedAddrs =
      directAddrs.length > 0
        ? directAddrs
        : isNewerRendezvous
          ? []
          : sameEndpoint && (!existing.expiresAtMs || existing.expiresAtMs > nowMs)
            ? existing.directAddrs
            : [];

    const candidate: PeerP2pCandidate = {
      authorId: ann.authorId,
      endpointId,
      relayUrl: relayUrl ?? (!isNewerRendezvous && sameEndpoint ? existing?.relayUrl : undefined),
      directAddrs: mergedAddrs,
      roomIds: Array.from(
        new Set([...(sameEndpoint ? existing?.roomIds ?? [] : []), ...resolvedRoomIds]),
      ),
      source: 'rendezvous',
      updatedAtMs: Math.max(nowMs, ann.issuedAtMs),
      expiresAtMs: ann.expiresAtMs,
    };
    this.peers.set(ann.authorId, candidate);
    return { accepted: true, candidate };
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

  pruneExpired(nowMs: number = Date.now()): number {
    let removed = 0;
    for (const [authorId, entry] of this.peers.entries()) {
      if (entry.expiresAtMs !== undefined && entry.expiresAtMs <= nowMs) {
        this.peers.delete(authorId);
        removed += 1;
      }
    }
    return removed;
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
