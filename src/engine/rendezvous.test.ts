import { describe, expect, it } from 'vitest';
import {
  PeerEndpointDirectory,
  deriveBlindedRoomTag,
  sanitizeDirectSocketAddrs,
  validateCustomCaPem,
  validateDirectSocketAddr,
  validateRendezvousServerHostPort,
} from './rendezvous';

const EP_ALICE = 'a'.repeat(64);
const EP_BOB = 'b'.repeat(64);
const EP_MALLORY = 'c'.repeat(64);

describe('rendezvous - address sanitization, blinded tags, and PeerEndpointDirectory', () => {
  it('derives deterministic 32-hex blinded room tags without exposing raw room IDs', async () => {
    const t1 = await deriveBlindedRoomTag('secret-room-uuid-123');
    const t2 = await deriveBlindedRoomTag('secret-room-uuid-123');
    const t3 = await deriveBlindedRoomTag('secret-room-uuid-456');

    expect(t1).toMatch(/^[0-9a-f]{32}$/);
    expect(t1).toBe(t2);
    expect(t1).not.toBe(t3);
    expect(t1).not.toContain('secret-room');
  });

  it('rejects loopback, unspecified, link-local, multicast, and low-port candidates and orders public ahead of LAN', () => {
    expect(validateDirectSocketAddr('127.0.0.1:41739')).toBeNull();
    expect(validateDirectSocketAddr('[::1]:41739')).toBeNull();
    expect(validateDirectSocketAddr('0.0.0.0:41739')).toBeNull();
    expect(validateDirectSocketAddr('169.254.1.9:41739')).toBeNull();
    expect(validateDirectSocketAddr('[fe80::1]:41739')).toBeNull();
    expect(validateDirectSocketAddr('224.0.0.1:41739')).toBeNull();
    expect(validateDirectSocketAddr('198.51.100.10:80')).toBeNull();

    const sanitized = sanitizeDirectSocketAddrs([
      '127.0.0.1:41739',
      '192.168.1.50:41739',
      '203.0.113.20:41739',
      '[2001:db8::9]:41739',
      '203.0.113.20:41739',
      '169.254.0.1:41739',
    ]);

    expect(sanitized).toEqual([
      '203.0.113.20:41739',
      '[2001:db8::9]:41739',
      '192.168.1.50:41739',
    ]);
  });

  it('validates explicit TLS rendezvous endpoints and rejects plaintext http:// or path inputs', () => {
    expect(validateRendezvousServerHostPort('203.0.113.10:8787')).toBe('203.0.113.10:8787');
    expect(validateRendezvousServerHostPort('rendezvous.example.com:8787')).toBe('rendezvous.example.com:8787');
    expect(validateRendezvousServerHostPort('https://rendezvous.example.com')).toBe('https://rendezvous.example.com');
    expect(validateRendezvousServerHostPort('https://rendezvous.example.com:8443')).toBe('https://rendezvous.example.com:8443');
    expect(validateRendezvousServerHostPort('http://rendezvous.example.com:8787')).toBeNull();
    expect(validateRendezvousServerHostPort('https://rendezvous.example.com/path')).toBeNull();
    expect(validateRendezvousServerHostPort('rendezvous.example.com:0')).toBeNull();
    expect(validateRendezvousServerHostPort('rendezvous.example.com/path:8787')).toBeNull();

    expect(
      validateCustomCaPem('-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----'),
    ).not.toBeNull();
    expect(validateCustomCaPem('not a pem')).toBeNull();
  });

  it('preserves non-empty directAddrs across merges, rejects expired/unauthorized/spoofed announcements, and prunes stale entries', () => {
    const dir = new PeerEndpointDirectory();
    const now = 1_750_000_000_000;

    // 1. Authorized peer registered via rendezvous with public direct address + HTTPS relay
    const accepted = dir.upsertRendezvousAnnouncement({
      announcement: {
        version: 1,
        authorId: 'alice',
        endpointId: EP_ALICE,
        relayUrl: 'https://relay.devchat.example',
        directAddrs: ['127.0.0.1:41739', '198.51.100.44:41739'],
        roomTags: ['0123456789abcdef0123456789abcdef'],
        issuedAtMs: now - 1_000,
        expiresAtMs: now + 120_000,
        nonce: 'n-1',
        signatureHex: 'f'.repeat(128),
      },
      authorizedAuthors: new Set(['alice', 'bob']),
      expectedEndpointByAuthor: new Map([['alice', EP_ALICE]]),
      roomTagToRoomId: new Map([['0123456789abcdef0123456789abcdef', 'room-1']]),
      nowMs: now,
    });
    expect(accepted.accepted).toBe(true);
    expect(accepted.candidate?.directAddrs).toEqual(['198.51.100.44:41739']);
    expect(accepted.candidate?.relayUrl).toBe('https://relay.devchat.example');
    expect(accepted.candidate?.roomIds).toEqual(['room-1']);

    // 2. Subsequent hello without directAddrs preserves existing directAddrs for same endpointId
    const helloMerged = dir.upsertDirectPeer({
      authorId: 'alice',
      endpointId: EP_ALICE,
      relayUrl: 'https://relay.devchat.example',
      directAddrs: [],
      roomIds: ['room-1'],
      source: 'hello',
      nowMs: now + 500,
    });
    expect(helloMerged?.directAddrs).toEqual(['198.51.100.44:41739']);

    // 3. Rejects endpoint mismatch impersonation for an already bound peer
    const spoofed = dir.upsertRendezvousAnnouncement({
      announcement: {
        version: 1,
        authorId: 'alice',
        endpointId: EP_MALLORY,
        relayUrl: 'https://evil.example',
        directAddrs: ['203.0.113.66:41739'],
        roomTags: ['0123456789abcdef0123456789abcdef'],
        issuedAtMs: now,
        expiresAtMs: now + 120_000,
        nonce: 'n-spoof',
        signatureHex: 'e'.repeat(128),
      },
      authorizedAuthors: new Set(['alice', 'bob']),
      expectedEndpointByAuthor: new Map([['alice', EP_ALICE]]),
      nowMs: now + 1_000,
    });
    expect(spoofed.accepted).toBe(false);
    expect(spoofed.reason).toBe('endpoint_mismatch');

    // 4. Rejects non-member announcement
    const nonMember = dir.upsertRendezvousAnnouncement({
      announcement: {
        version: 1,
        authorId: 'eve',
        endpointId: EP_BOB,
        relayUrl: 'https://relay.devchat.example',
        directAddrs: ['203.0.113.55:41739'],
        roomTags: ['0123456789abcdef0123456789abcdef'],
        issuedAtMs: now,
        expiresAtMs: now + 120_000,
        nonce: 'n-eve',
        signatureHex: 'd'.repeat(128),
      },
      authorizedAuthors: new Set(['alice', 'bob']),
      nowMs: now + 1_000,
    });
    expect(nonMember.accepted).toBe(false);
    expect(nonMember.reason).toBe('unauthorized_member');

    // 5. Rejects expired entry and prunes past TTL
    const expired = dir.upsertRendezvousAnnouncement({
      announcement: {
        version: 1,
        authorId: 'bob',
        endpointId: EP_BOB,
        relayUrl: 'https://relay.devchat.example',
        directAddrs: [],
        roomTags: [],
        issuedAtMs: now - 200_000,
        expiresAtMs: now - 1,
        nonce: 'n-old',
        signatureHex: 'c'.repeat(128),
      },
      authorizedAuthors: new Set(['alice', 'bob']),
      nowMs: now,
    });
    expect(expired.accepted).toBe(false);
    expect(expired.reason).toBe('expired');

    expect(dir.needsRefresh('alice', now + 90_000, 45_000)).toBe(true);
    expect(dir.getCandidate('alice', now + 125_000)).toBeUndefined();
    expect(dir.pruneExpired(now + 125_000)).toBe(1);

    // 6. Rejects nonce replay and clears old stale directAddrs on newer network-change announcement
    const replay = dir.upsertRendezvousAnnouncement({
      announcement: {
        version: 1,
        authorId: 'alice',
        endpointId: EP_ALICE,
        relayUrl: 'https://relay.devchat.example',
        directAddrs: ['198.51.100.44:41739'],
        roomTags: ['0123456789abcdef0123456789abcdef'],
        issuedAtMs: now,
        expiresAtMs: now + 180_000,
        nonce: 'n-1',
        signatureHex: 'f'.repeat(128),
      },
      authorizedAuthors: new Set(['alice', 'bob']),
      expectedEndpointByAuthor: new Map([['alice', EP_ALICE]]),
      nowMs: now + 1_000,
    });
    expect(replay.accepted).toBe(false);
    expect(replay.reason).toBe('replayed_nonce');

    const freshCellular = dir.upsertRendezvousAnnouncement({
      announcement: {
        version: 1,
        authorId: 'alice',
        endpointId: EP_ALICE,
        relayUrl: 'https://relay2.devchat.example',
        directAddrs: [],
        roomTags: ['0123456789abcdef0123456789abcdef'],
        issuedAtMs: now + 5_000,
        expiresAtMs: now + 240_000,
        nonce: 'n-cellular-2',
        signatureHex: 'a'.repeat(128),
      },
      authorizedAuthors: new Set(['alice', 'bob']),
      expectedEndpointByAuthor: new Map([['alice', EP_ALICE]]),
      nowMs: now + 130_000,
    });
    expect(freshCellular.accepted).toBe(true);
    expect(freshCellular.candidate?.directAddrs).toEqual([]);
    expect(freshCellular.candidate?.relayUrl).toBe('https://relay2.devchat.example');
  });
});
