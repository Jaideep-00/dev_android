import { describe, expect, it } from 'vitest';
import {
  NETWORK_HANDOFF_GRACE_MS,
  budgetForResourceProfile,
  computeEffectivePresenceTimeouts,
  computeRetryDelayWithJitter,
  formatConnectionStateLabel,
  formatShortConnectionStatus,
} from './transport';
import { NetworkPacketGuard } from './packetSecurity';
import { MAX_BULK_TCP_PACKET_BYTES } from './lanChannel';
import { PeerSyncCoordinator } from './sync';
import type { RoomData } from './types';

describe('transport - adaptive resource budgets, retry backoff, and P2P guard compatibility', () => {
  it('enforces conservative adaptive profiles and forbids mobile peer relaying', () => {
    const goodDesktop = budgetForResourceProfile('good_network', false);
    expect(goodDesktop.maxConcurrentTransfers).toBe(4);
    expect(goodDesktop.fileChunkWindow).toBe(32);
    expect(goodDesktop.peerRelayEligible).toBe(true);

    const goodMobile = budgetForResourceProfile('good_network', true);
    expect(goodMobile.peerRelayEligible).toBe(false);
    expect(goodMobile.allowBackgroundLanMulticast).toBe(false);

    const weak = budgetForResourceProfile('weak_or_metered', false);
    expect(weak.maxConcurrentTransfers).toBe(1);
    expect(weak.fileChunkWindow).toBe(8);
    expect(weak.heartbeatIntervalMs).toBe(20_000);

    const battery = budgetForResourceProfile('mobile_battery', true);
    expect(battery.heartbeatIntervalMs).toBe(35_000);
    expect(battery.offlineTimeoutMs).toBe(90_000);
  });

  it('computes bounded exponential retry delays and human connection labels', () => {
    expect(computeRetryDelayWithJitter(1_500, 0, 60_000, 0)).toBe(1_500);
    expect(computeRetryDelayWithJitter(1_500, 3, 60_000, 0.5)).toBe(13_200);
    expect(computeRetryDelayWithJitter(1_500, 12, 60_000, 1)).toBe(60_000);

    expect(
      formatConnectionStateLabel({
        authorId: 'a',
        state: 'direct_connection',
        activePath: 'direct_ipv6',
        updatedAtMs: 10,
        reconnectAttempts: 0,
      }),
    ).toBe('Direct P2P (IPv6)');
    expect(
      formatConnectionStateLabel({
        authorId: 'a',
        state: 'external_relay',
        activePath: 'external_relay',
        updatedAtMs: 10,
        reconnectAttempts: 0,
      }),
    ).toBe('External Relay (E2EE)');
    expect(
      formatConnectionStateLabel({
        authorId: 'a',
        state: 'offline',
        lastError: 'Relay unreachable',
        updatedAtMs: 10,
        reconnectAttempts: 2,
      }),
    ).toBe('Offline (Relay unreachable)');

    expect(formatShortConnectionStatus(null, undefined, false).label).toBe('Offline');
    expect(
      formatShortConnectionStatus(
        {
          authorId: 'a',
          state: 'direct_connection',
          activePath: 'lan_direct',
          updatedAtMs: 10,
          reconnectAttempts: 0,
        },
        'connected',
        false,
      ).label,
    ).toBe('LAN direct');
    expect(
      formatShortConnectionStatus(
        {
          authorId: 'a',
          state: 'direct_connection',
          activePath: 'direct_ipv4',
          updatedAtMs: 10,
          reconnectAttempts: 0,
        },
        'connected',
        false,
      ).label,
    ).toBe('Direct P2P');
    expect(
      formatShortConnectionStatus(
        {
          authorId: 'a',
          state: 'external_relay',
          activePath: 'external_relay',
          updatedAtMs: 10,
          reconnectAttempts: 0,
        },
        'connected',
        false,
      ).label,
    ).toBe('TURN relay');
    expect(
      formatShortConnectionStatus(
        {
          authorId: 'a',
          state: 'unreachable',
          updatedAtMs: 10,
          reconnectAttempts: 1,
        },
        'offline',
        false,
      ).label,
    ).toBe('Unreachable');
  });

  it('permits 128 KiB bulk file chunks over encrypted P2P direct/relay links while rejecting oversized frames', () => {
    const guard = new NetworkPacketGuard();
    const validChunk = {
      type: 'file_chunk',
      senderId: 'alice',
      targetId: 'bob',
      roomId: 'r1',
      fileId: 'f1',
      epoch: 1,
      totalChunks: 4,
      chunkIndex: 0,
      ivBase64: 'AAAAAAAAAAAAAAAA',
      ciphertextBase64: 'A'.repeat(175_000),
      signatureHex: 'a'.repeat(128),
    };

    const p2pDirectVerdict = guard.evaluate(validChunk, 1_000, {
      transport: 'p2p_direct',
      sourceAddr: 'iroh:peer1',
    });
    expect(p2pDirectVerdict.accepted).toBe(true);

    const p2pRelayVerdict = guard.evaluate(
      { ...validChunk, chunkIndex: 1 },
      1_001,
      { transport: 'p2p_relay', sourceAddr: 'https://relay.devchat.example' },
    );
    expect(p2pRelayVerdict.accepted).toBe(true);

    const udpOversized = guard.evaluate(
      { ...validChunk, chunkIndex: 2 },
      1_002,
      { transport: 'udp', sourceAddr: '192.168.1.5:41739' },
    );
    expect(udpOversized.accepted).toBe(false);

    const p2pTooBig = guard.evaluate(
      { ...validChunk, chunkIndex: 3, ciphertextBase64: 'A'.repeat(MAX_BULK_TCP_PACKET_BYTES + 100) },
      1_003,
      { transport: 'p2p_direct', sourceAddr: 'iroh:peer1' },
    );
    expect(p2pTooBig.accepted).toBe(false);
  });

  it('aligns adaptive presence timeouts with heartbeat budgets and sleep/network handoff grace', () => {
    const t0 = 1_700_000_000_000;
    for (const profile of ['good_network', 'weak_or_metered', 'mobile_battery'] as const) {
      const budget = budgetForResourceProfile(profile, false);
      const steady = computeEffectivePresenceTimeouts(budget, { nowMs: t0 });
      // Must allow at least 2 full adaptive heartbeats before offline to eliminate flickering
      expect(steady.inGraceWindow).toBe(false);
      expect(steady.reconnectingTimeoutMs).toBeGreaterThanOrEqual(
        Math.round(budget.heartbeatIntervalMs * 1.7),
      );
      expect(steady.offlineTimeoutMs).toBeGreaterThanOrEqual(
        steady.reconnectingTimeoutMs + budget.heartbeatIntervalMs,
      );

      const handoff = computeEffectivePresenceTimeouts(budget, {
        nowMs: t0 + 5_000,
        lastNetworkTransitionAtMs: t0,
      });
      expect(handoff.inGraceWindow).toBe(true);
      expect(handoff.offlineTimeoutMs).toBe(steady.offlineTimeoutMs + NETWORK_HANDOFF_GRACE_MS);
    }

    // Weak network peer stays online between 20s heartbeats and only flips offline after full budget
    const coord = new PeerSyncCoordinator();
    let room: RoomData = {
      roomId: 'r1',
      name: 'Room',
      ownerId: 'me',
      currentEpoch: 1,
      joinCode: 'AAAA-BBBB-CCCC',
      inviteActive: true,
      inviteExpiresAtMs: t0 + 300_000,
      muted: false,
      createdAtMs: t0,
      joinedAtMs: t0,
      lastReadHlc: { physicalMs: t0, logical: 0 },
      unreadCount: 0,
      keys: { 1: { epoch: 1, keyBase64: 'k', createdAtMs: t0 } },
      members: {
        me: {
          id: 'me',
          displayName: 'Me',
          role: 'owner',
          status: 'active',
          joinedEpoch: 1,
          presence: 'connected',
        },
        peer: {
          id: 'peer',
          displayName: 'Peer',
          role: 'member',
          status: 'active',
          joinedEpoch: 1,
          presence: 'connected',
        },
      },
      logs: {},
      messages: {},
      clock: { physicalMs: t0, logical: 0 },
      localNextSeq: 1,
    };

    coord.recordPeerActivity(room, 'peer', t0);
    const weakBudget = budgetForResourceProfile('weak_or_metered', false);
    const weakTimeouts = computeEffectivePresenceTimeouts(weakBudget, { nowMs: t0 + 25_000 });
    expect(
      coord.findReconnectingPeers(
        room,
        'me',
        t0 + 25_000,
        weakTimeouts.reconnectingTimeoutMs,
        weakTimeouts.offlineTimeoutMs,
      ),
    ).toEqual([]);
    expect(coord.findTimedOutPeers(room, 'me', t0 + 25_000, weakTimeouts.offlineTimeoutMs)).toEqual([]);

    // Sleep/resume or network switch marks connected peer as reconnecting with refreshed grace
    room = coord.markConnectedPeersForHandoff(room, 'me', t0 + 30_000);
    expect(room.members.peer.presence).toBe('reconnecting');
    const resumeTimeouts = computeEffectivePresenceTimeouts(weakBudget, {
      nowMs: t0 + 35_000,
      lastResumeAtMs: t0 + 30_000,
    });
    expect(
      coord.findTimedOutPeers(room, 'me', t0 + 35_000, resumeTimeouts.offlineTimeoutMs),
    ).toEqual([]);

    // Genuinely disconnected peer eventually becomes offline once active profile timeout elapses
    const expiredTimeouts = computeEffectivePresenceTimeouts(weakBudget, {
      nowMs: t0 + 30_000 + weakTimeouts.offlineTimeoutMs + 1_000,
      lastResumeAtMs: t0 + 30_000,
    });
    expect(
      coord.findTimedOutPeers(
        room,
        'me',
        t0 + 30_000 + weakTimeouts.offlineTimeoutMs + 1_000,
        expiredTimeouts.offlineTimeoutMs,
      ),
    ).toEqual(['peer']);
  });
});
