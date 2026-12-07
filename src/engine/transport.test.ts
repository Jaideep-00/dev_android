import { describe, expect, it } from 'vitest';
import {
  NETWORK_HANDOFF_GRACE_MS,
  budgetForResourceProfile,
  computeEffectivePresenceTimeouts,
  computeRetryDelayWithJitter,
  formatConnectionStateLabel,
} from './transport';
import { NetworkPacketGuard } from './packetSecurity';
import { PeerSyncCoordinator } from './sync';
import { MAX_BULK_TCP_PACKET_BYTES } from './lanChannel';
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

  it('keeps presence timeouts strictly above adaptive heartbeat intervals without flicker and honors resume/network grace', () => {
    for (const profile of ['good_network', 'weak_or_metered', 'mobile_battery'] as const) {
      const budget = budgetForResourceProfile(profile, true);
      const steady = computeEffectivePresenceTimeouts(budget, { nowMs: 100_000 });
      expect(steady.inGraceWindow).toBe(false);
      expect(steady.reconnectingTimeoutMs).toBeGreaterThan(budget.heartbeatIntervalMs * 1.5);
      expect(steady.offlineTimeoutMs).toBeGreaterThan(steady.reconnectingTimeoutMs);

      const duringHandoff = computeEffectivePresenceTimeouts(budget, {
        nowMs: 105_000,
        lastNetworkTransitionAtMs: 100_000,
      });
      expect(duringHandoff.inGraceWindow).toBe(true);
      expect(duringHandoff.offlineTimeoutMs).toBe(
        steady.offlineTimeoutMs + NETWORK_HANDOFF_GRACE_MS,
      );
    }

    const batteryBudget = budgetForResourceProfile('mobile_battery', true);
    const baseTimeouts = computeEffectivePresenceTimeouts(batteryBudget, { nowMs: 100_000 });
    const coord = new PeerSyncCoordinator();
    let room: RoomData = {
      roomId: 'room-1',
      name: 'Room',
      ownerId: 'me',
      currentEpoch: 1,
      createdAtMs: 1_000,
      joinedAtMs: 1_000,
      inviteActive: false,
      inviteExpiresAtMs: null,
      muted: false,
      joinCode: 'DEV-1234',
      localNextSeq: 1,
      keys: { 1: { epoch: 1, keyBase64: 'AAAA', createdAtMs: 1_000 } },
      logs: {},
      clock: { physicalMs: 1_000, logical: 0 },
      messages: {},
      unreadCount: 0,
      lastReadHlc: { physicalMs: 1_000, logical: 0 },
      members: {
        me: {
          id: 'me',
          displayName: 'Me',
          role: 'owner',
          status: 'active',
          joinedEpoch: 1,
          presence: 'connected',
          publicKeyJwk: { kty: 'EC', crv: 'P-256', x: 'a', y: 'b' },
        },
        peer: {
          id: 'peer',
          displayName: 'Peer',
          role: 'member',
          status: 'active',
          joinedEpoch: 1,
          presence: 'connected',
          publicKeyJwk: { kty: 'EC', crv: 'P-256', x: 'c', y: 'd' },
        },
      },
    };

    room = coord.recordPeerActivity(room, 'peer', 10_000).room;

    // 35s adaptive mobile_battery heartbeat interval must NOT flicker into reconnecting/offline at 15s or 34s
    expect(
      coord.findReconnectingPeers(
        room,
        'me',
        44_000,
        baseTimeouts.reconnectingTimeoutMs,
        baseTimeouts.offlineTimeoutMs,
      ),
    ).toEqual([]);
    expect(
      coord.findTimedOutPeers(room, 'me', 44_000, baseTimeouts.offlineTimeoutMs),
    ).toEqual([]);

    // On mobile wake/network switch after long sleep, handoff shifts peer to reconnecting and gives full reconnect grace
    const wakeAt = 300_000;
    room = coord.markConnectedPeersForHandoff(room, 'me', wakeAt);
    expect(room.members.peer.presence).toBe('reconnecting');
    const wakeGrace = computeEffectivePresenceTimeouts(batteryBudget, {
      nowMs: wakeAt + 5_000,
      lastResumeAtMs: wakeAt,
    });
    expect(coord.findTimedOutPeers(room, 'me', wakeAt + 5_000, wakeGrace.offlineTimeoutMs)).toEqual([]);

    // If peer stays silent beyond full offline timeout after grace expires, mark offline reliably
    const lateAt = wakeAt + batteryBudget.offlineTimeoutMs + NETWORK_HANDOFF_GRACE_MS + 10_000;
    const expiredGrace = computeEffectivePresenceTimeouts(batteryBudget, {
      nowMs: lateAt,
      lastResumeAtMs: wakeAt,
    });
    expect(expiredGrace.inGraceWindow).toBe(false);
    expect(coord.findTimedOutPeers(room, 'me', lateAt, expiredGrace.offlineTimeoutMs)).toEqual(['peer']);
  });
});
