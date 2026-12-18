import { describe, expect, it } from 'vitest';
import { deriveBlindedJoinCodeTag } from './joinCode';
import {
  PeerEndpointDirectory,
  buildRendezvousRoomTags,
  deriveBlindedRoomTag,
  isJoinAcceptDelivered,
  sanitizeDirectSocketAddrs,
  selectHostAnnouncement,
  selectRoomsForRendezvousDiscovery,
  validateCustomCaPemInput,
  validateDirectSocketAddr,
  validateRelayedSocketAddr,
  validateRendezvousServerHostPort,
} from './rendezvous';
import type { SignedPeerAnnouncement } from './tauriBridge';

const EID_A = 'a'.repeat(64);
const EID_B = 'b'.repeat(64);

function makeAnnouncement(overrides: Partial<SignedPeerAnnouncement> = {}): SignedPeerAnnouncement {
  const now = 1_700_000_000_000;
  return {
    version: 1,
    authorId: 'peer-a',
    endpointId: EID_A,
    relayUrl: 'https://relay.devchat.example',
    directAddrs: ['203.0.113.10:41739', '192.168.1.50:41739'],
    roomTags: ['0123456789abcdef0123456789abcdef'],
    issuedAtMs: now,
    expiresAtMs: now + 180_000,
    nonce: 'nonce-1',
    signatureHex: '0'.repeat(128),
    ...overrides,
  };
}

describe('rendezvous - blinded tags, address sanitization, and peer directory security', () => {
  it('derives deterministic blinded 32-hex tags without exposing raw room IDs', async () => {
    const tag1 = await deriveBlindedRoomTag('room-secret-alpha');
    const tag2 = await deriveBlindedRoomTag('room-secret-alpha');
    const tagOther = await deriveBlindedRoomTag('room-secret-beta');

    expect(tag1).toMatch(/^[0-9a-f]{32}$/);
    expect(tag1).toBe(tag2);
    expect(tag1).not.toBe(tagOther);
    expect(tag1).not.toContain('room-secret');
  });

  it('sanitizes direct socket candidates, prioritizes external IPs, and rejects unsafe targets', () => {
    expect(validateDirectSocketAddr('127.0.0.1:41739')).toBeNull();
    expect(validateDirectSocketAddr('0.0.0.0:41739')).toBeNull();
    expect(validateDirectSocketAddr('169.254.1.2:41739')).toBeNull();
    expect(validateDirectSocketAddr('[fe80::1]:41739')).toBeNull();
    expect(validateDirectSocketAddr('[::1]:41739')).toBeNull();
    expect(validateDirectSocketAddr('203.0.113.5:80')).toBeNull(); // low privileged port rejected
    expect(validateDirectSocketAddr('192.168.1.42:41739')).toBe('192.168.1.42:41739');
    expect(validateDirectSocketAddr('[2001:db8::1]:41739')).toBe('[2001:db8::1]:41739');

    const sanitized = sanitizeDirectSocketAddrs([
      '127.0.0.1:41739',
      '192.168.1.10:41739',
      '169.254.10.1:41739',
      '203.0.113.9:51820',
      '192.168.1.10:41739', // duplicate
      '[2001:db8::2]:41739',
    ]);
    expect(sanitized).toEqual([
      '203.0.113.9:51820',
      '[2001:db8::2]:41739',
      '192.168.1.10:41739',
    ]);
  });

  it('validates explicit rendezvous host:port strings and blocks URLs/paths', () => {
    expect(validateRendezvousServerHostPort('198.51.100.2:8443')).toBe('198.51.100.2:8443');
    expect(validateRendezvousServerHostPort('rendezvous.example.com:8443')).toBe(
      'rendezvous.example.com:8443',
    );
    expect(validateRendezvousServerHostPort('[2001:db8::1]:8443')).toBe('[2001:db8::1]:8443');
    expect(validateRendezvousServerHostPort('https://rendezvous.example.com')).toBe(
      'rendezvous.example.com:443',
    );
    expect(validateRendezvousServerHostPort('https://rendezvous.example.com:8443/')).toBe(
      'rendezvous.example.com:8443',
    );
    expect(validateRendezvousServerHostPort('http://rendezvous.example.com:8443')).toBeNull();
    expect(validateRendezvousServerHostPort('rendezvous.example.com/v1')).toBeNull();
    expect(validateRendezvousServerHostPort('user@rendezvous.example.com:8443')).toBeNull();
    expect(validateRendezvousServerHostPort('rendezvous.example.com:0')).toBeNull();
    expect(validateRendezvousServerHostPort('0.0.0.0:8443')).toBeNull();
  });

  it('accepts authorized announcements, rejects spoofed/expired/stale records, and expires stale entries', () => {
    const dir = new PeerEndpointDirectory();
    const now = 1_700_000_000_000;
    const tag = '0123456789abcdef0123456789abcdef';
    const roomTagToRoomId = new Map([[tag, 'room-1']]);
    const authorizedAuthors = new Set(['peer-a']);
    const expectedEndpointByAuthor = new Map([['peer-a', EID_A]]);

    // Rejects unauthorized author
    expect(
      dir.upsertRendezvousAnnouncement({
        announcement: makeAnnouncement({ authorId: 'stranger', endpointId: EID_B }),
        authorizedAuthors,
        roomTagToRoomId,
        nowMs: now,
      }),
    ).toEqual({ accepted: false, reason: 'unauthorized_member' });

    // Rejects mismatched endpoint ID (spoof attempt against known member)
    expect(
      dir.upsertRendezvousAnnouncement({
        announcement: makeAnnouncement({ authorId: 'peer-a', endpointId: EID_B }),
        authorizedAuthors,
        expectedEndpointByAuthor,
        roomTagToRoomId,
        nowMs: now,
      }),
    ).toEqual({ accepted: false, reason: 'endpoint_mismatch' });

    // Rejects expired announcement
    expect(
      dir.upsertRendezvousAnnouncement({
        announcement: makeAnnouncement({ expiresAtMs: now - 1 }),
        authorizedAuthors,
        expectedEndpointByAuthor,
        roomTagToRoomId,
        nowMs: now,
      }),
    ).toEqual({ accepted: false, reason: 'expired' });

    // Accepts valid announcement and sanitizes directAddrs
    const ok = dir.upsertRendezvousAnnouncement({
      announcement: makeAnnouncement({
        directAddrs: ['127.0.0.1:41739', '192.168.1.50:41739', '203.0.113.10:41739'],
      }),
      authorizedAuthors,
      expectedEndpointByAuthor,
      roomTagToRoomId,
      nowMs: now,
    });
    expect(ok.accepted).toBe(true);
    expect(ok.candidate?.directAddrs).toEqual(['203.0.113.10:41739', '192.168.1.50:41739']);
    expect(ok.candidate?.roomIds).toEqual(['room-1']);

    // Rejects stale out-of-order announcement
    expect(
      dir.upsertRendezvousAnnouncement({
        announcement: makeAnnouncement({ issuedAtMs: now - 5_000, expiresAtMs: now + 180_000 }),
        authorizedAuthors,
        expectedEndpointByAuthor,
        roomTagToRoomId,
        nowMs: now,
      }),
    ).toEqual({ accepted: false, reason: 'stale_announcement' });

    // Rejects replayed nonce with altered timestamp within TTL
    expect(
      dir.upsertRendezvousAnnouncement({
        announcement: makeAnnouncement({
          issuedAtMs: now + 1_000,
          expiresAtMs: now + 180_000,
          nonce: 'nonce-1',
        }),
        authorizedAuthors,
        expectedEndpointByAuthor,
        roomTagToRoomId,
        nowMs: now + 1_000,
      }),
    ).toEqual({ accepted: false, reason: 'replayed_nonce' });

    // Newer announcement removes obsolete direct addresses cleanly
    const refreshed = dir.upsertRendezvousAnnouncement({
      announcement: makeAnnouncement({
        issuedAtMs: now + 10_000,
        expiresAtMs: now + 180_000,
        nonce: 'nonce-2',
        directAddrs: ['198.51.100.77:41739'],
      }),
      authorizedAuthors,
      expectedEndpointByAuthor,
      roomTagToRoomId,
      nowMs: now + 10_000,
    });
    expect(refreshed.accepted).toBe(true);
    expect(refreshed.candidate?.directAddrs).toEqual(['198.51.100.77:41739']);

    // Needs refresh before expiry lead window, and disappears once expired
    expect(dir.needsRefresh('peer-a', now + 10_000)).toBe(false);
    expect(dir.needsRefresh('peer-a', now + 140_000)).toBe(true);
    expect(dir.getCandidate('peer-a', now + 180_001)).toBeUndefined();
    expect(dir.pruneExpired(now + 180_001)).toBe(1);
  });

  it('keeps relayedAddr separate from directAddrs and rejects invalid relayed addresses', () => {
    const dir = new PeerEndpointDirectory();
    const now = 1_700_000_000_000;
    expect(validateRelayedSocketAddr('198.51.100.20:49152')).toBe('198.51.100.20:49152');
    expect(validateRelayedSocketAddr('192.168.1.20:49152')).toBeNull();
    expect(validateRelayedSocketAddr('127.0.0.1:49152')).toBeNull();

    const invalid = dir.upsertRendezvousAnnouncement({
      announcement: makeAnnouncement({ relayedAddr: '192.168.1.20:49152' }),
      nowMs: now,
    });
    expect(invalid).toEqual({ accepted: false, reason: 'invalid_relayed_addr' });

    const ok = dir.upsertRendezvousAnnouncement({
      announcement: makeAnnouncement({
        directAddrs: ['192.168.1.50:41739'],
        relayedAddr: '198.51.100.20:49152',
      }),
      nowMs: now,
    });
    expect(ok.accepted).toBe(true);
    expect(ok.candidate?.directAddrs).toEqual(['192.168.1.50:41739']);
    expect(ok.candidate?.relayedAddr).toBe('198.51.100.20:49152');

    const cleared = dir.upsertRendezvousAnnouncement({
      announcement: makeAnnouncement({
        issuedAtMs: now + 10_000,
        expiresAtMs: now + 180_000,
        nonce: 'nonce-relay-cleared',
        directAddrs: ['192.168.1.50:41739'],
        relayedAddr: null,
      }),
      nowMs: now + 10_000,
    });
    expect(cleared.accepted).toBe(true);
    expect(cleared.candidate?.relayedAddr).toBeUndefined();
  });

  it('merges hello directAddrs without clobbering existing candidates on empty updates', () => {
    const dir = new PeerEndpointDirectory();
    const now = 1_700_000_000_000;

    const first = dir.upsertDirectPeer({
      authorId: 'peer-a',
      endpointId: EID_A,
      relayUrl: 'https://relay.devchat.example',
      directAddrs: ['192.168.1.40:41739', '127.0.0.1:41739'],
      roomIds: ['room-1'],
      source: 'hello',
      nowMs: now,
    });
    expect(first?.directAddrs).toEqual(['192.168.1.40:41739']);

    const second = dir.upsertDirectPeer({
      authorId: 'peer-a',
      endpointId: EID_A,
      directAddrs: [],
      roomIds: ['room-2'],
      source: 'hello',
      nowMs: now + 5_000,
    });
    expect(second?.directAddrs).toEqual(['192.168.1.40:41739']);
    expect(second?.roomIds).toEqual(['room-1', 'room-2']);
  });

  it('prioritizes blinded join-code tags for owned rooms with an open invite', async () => {
    const now = 1_700_000_000_000;
    const rooms = [
      {
        roomId: 'room-open',
        ownerId: 'host',
        joinCode: 'ABCD-EFGH-JKLM',
        inviteActive: true,
        inviteExpiresAtMs: now + 60_000,
      },
      {
        roomId: 'room-closed',
        ownerId: 'host',
        joinCode: '2345-6789-LMNP',
        inviteActive: false,
        inviteExpiresAtMs: null,
      },
      {
        roomId: 'room-expired',
        ownerId: 'host',
        joinCode: 'QRST-UVWX-YZ23',
        inviteActive: true,
        inviteExpiresAtMs: now - 1,
      },
      {
        roomId: 'room-other-owner',
        ownerId: 'someone-else',
        joinCode: '2345-6789-LMNP',
        inviteActive: true,
        inviteExpiresAtMs: now + 60_000,
      },
    ];

    const tags = await buildRendezvousRoomTags({ rooms, selfAuthorId: 'host', nowMs: now });
    const openCodeTag = await deriveBlindedJoinCodeTag('ABCDEFGHJKLM');
    expect(tags[0]).toBe(openCodeTag);
    expect(tags).toHaveLength(rooms.length + 1);
    expect(new Set(tags).size).toBe(tags.length);
    expect(tags).toContain(await deriveBlindedRoomTag('room-open'));
    expect(tags).not.toContain(await deriveBlindedJoinCodeTag('23456789LMNP'));
    expect(tags).not.toContain(await deriveBlindedJoinCodeTag('QRSTUVWXYZ23'));
  });

  it('caps announced tags at the signaling server limit', async () => {
    const now = 1_700_000_000_000;
    const rooms = Array.from({ length: 24 }, (_, index) => ({
      roomId: `room-${index}`,
      ownerId: 'host',
      joinCode: 'ABCD-EFGH-JKLM',
      inviteActive: true,
      inviteExpiresAtMs: now + 60_000,
    }));
    const tags = await buildRendezvousRoomTags({
      rooms,
      selfAuthorId: 'host',
      nowMs: now,
      maxTags: 16,
    });
    expect(tags).toHaveLength(16);
  });

  it('requires P2P delivery for remote joins but accepts either path for LAN joins', () => {
    expect(isJoinAcceptDelivered({ isRemote: true, lanOk: true, p2pDelivered: 0 })).toBe(false);
    expect(isJoinAcceptDelivered({ isRemote: true, lanOk: false, p2pDelivered: 1 })).toBe(true);
    expect(isJoinAcceptDelivered({ isRemote: false, lanOk: true, p2pDelivered: 0 })).toBe(true);
    expect(isJoinAcceptDelivered({ isRemote: false, lanOk: false, p2pDelivered: 1 })).toBe(true);
    expect(isJoinAcceptDelivered({ isRemote: false, lanOk: false, p2pDelivered: 0 })).toBe(false);
  });

  it('selects only a fresh, non-self, well-formed host announcement', () => {
    const now = 1_700_000_000_000;
    const stale = makeAnnouncement({
      authorId: 'host',
      endpointId: EID_A,
      issuedAtMs: now - 10_000,
      expiresAtMs: now + 60_000,
    });
    const fresh = makeAnnouncement({
      authorId: 'host',
      endpointId: EID_B,
      issuedAtMs: now,
      expiresAtMs: now + 120_000,
    });

    expect(
      selectHostAnnouncement({ announcements: [stale, fresh], selfAuthorId: 'joiner', nowMs: now }),
    ).toBe(fresh);
    expect(
      selectHostAnnouncement({
        announcements: [makeAnnouncement({ authorId: 'joiner' })],
        selfAuthorId: 'joiner',
        nowMs: now,
      }),
    ).toBeNull();
    expect(
      selectHostAnnouncement({
        announcements: [makeAnnouncement({ expiresAtMs: now - 1 })],
        selfAuthorId: 'joiner',
        nowMs: now,
      }),
    ).toBeNull();
    expect(
      selectHostAnnouncement({
        announcements: [makeAnnouncement({ endpointId: 'not-hex' })],
        selfAuthorId: 'joiner',
        nowMs: now,
      }),
    ).toBeNull();
  });

  it('validates custom root CA PEM bundles safely without allowing arbitrary text', () => {
    expect(validateCustomCaPemInput('')).toEqual({ ok: true, pem: '' });
    const sample = '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----';
    expect(validateCustomCaPemInput(`  ${sample}  `)).toEqual({ ok: true, pem: sample });
    expect(validateCustomCaPemInput('not-a-cert').ok).toBe(false);
    expect(
      validateCustomCaPemInput(
        `-----BEGIN CERTIFICATE-----\n${'A'.repeat(65 * 1024)}\n-----END CERTIFICATE-----`,
      ).ok,
    ).toBe(false);
  });

  it('rotates discovery across many rooms while always prioritizing activeRoomId', () => {
    const rooms = Array.from({ length: 8 }, (_, idx) => ({ roomId: `r-${idx}` }));
    const first = selectRoomsForRendezvousDiscovery(rooms, 'r-6', 0, 4);
    expect(first.batch.map((r) => r.roomId)).toEqual(['r-6', 'r-0', 'r-1', 'r-2']);

    const second = selectRoomsForRendezvousDiscovery(rooms, 'r-6', first.nextCursor, 4);
    expect(second.batch.map((r) => r.roomId)).toEqual(['r-6', 'r-3', 'r-4', 'r-5']);

    const dir = new PeerEndpointDirectory();
    const now = 1_700_000_000_000;
    dir.upsertRendezvousAnnouncement({
      announcement: makeAnnouncement({ issuedAtMs: now, expiresAtMs: now + 10_000 }),
      nowMs: now,
    });
    expect(dir.pruneExpiredAuthors(now + 10_001)).toEqual(['peer-a']);
  });
});
