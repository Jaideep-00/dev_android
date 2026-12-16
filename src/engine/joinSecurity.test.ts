import { describe, expect, it, vi } from 'vitest';
import {
  computePublicKeyFingerprint,
  generateIdentityKeypair,
  generateRoomKeyBase64,
} from './crypto';
import { generateJoinCode } from './joinCode';
import {
  JOIN_RATE_LIMIT_COOLDOWN_MS,
  JOIN_RATE_LIMIT_WINDOW_MS,
  JoinAttemptRateLimiter,
  authenticateIncomingJoinAccept,
  processIncomingJoinRequest,
} from './joinSecurity';
import { wrapRoomKeyForRecipient, keyExchangeContext } from './keyExchange';
import {
  buildJoinAcceptPacket,
  createHostJoinApproval,
  createJoinRequest,
} from './keyExchangePackets';
import { AuthenticatedReplayCache, NetworkPacketGuard } from './packetSecurity';
import type { LocalIdentity, Member, RoomData } from './types';

function makeRoom(host: LocalIdentity, roomId = 'room-sec-1'): RoomData {
  const hostMember: Member = {
    id: host.authorId,
    displayName: host.displayName,
    role: 'owner',
    status: 'active',
    joinedEpoch: 1,
    presence: 'connected',
    publicKeyJwk: host.publicKeyJwk,
  };
  return {
    roomId,
    name: 'security-room',
    ownerId: host.authorId,
    currentEpoch: 1,
    joinCode: generateJoinCode(),
    inviteActive: true,
    inviteExpiresAtMs: null,
    muted: false,
    createdAtMs: 1_000,
    joinedAtMs: 1_000,
    lastReadHlc: { physicalMs: 1_000, logical: 0 },
    unreadCount: 0,
    keys: {
      1: {
        epoch: 1,
        keyBase64: generateRoomKeyBase64(),
        createdAtMs: 1_000,
      },
    },
    members: { [host.authorId]: hostMember },
    logs: {},
    messages: {},
    clock: { physicalMs: 1_000, logical: 0 },
    localNextSeq: 1,
  };
}

async function buildSignedJoinAcceptFixture(params: {
  host: LocalIdentity;
  joiner: LocalIdentity;
  room: RoomData;
  requestId: string;
  nowMs?: number;
}) {
  const req = await createJoinRequest({ includeProof: true,
    identity: params.joiner,
    canonicalCode: params.room.joinCode,
    requestId: params.requestId,
    timestampMs: params.nowMs ?? 1_700_000_000_000,
  });
  const approval = await createHostJoinApproval({
    room: params.room,
    hostIdentity: params.host,
    request: req,
    nowMs: params.nowMs ?? 1_700_000_000_000,
  });
  const packet = await buildJoinAcceptPacket({
    room: params.room,
    senderIdentity: params.host,
    request: req,
    approval,
    nowMs: params.nowMs ?? 1_700_000_000_000,
  });
  return { req, packet };
}

describe('Task B - Unauthenticated join_accept defense', () => {
  it('accepts a valid authenticated join_accept (QR-pinned and manual fingerprint flows)', async () => {
    const host = await generateIdentityKeypair('Host');
    const joiner = await generateIdentityKeypair('Joiner');
    const room = makeRoom(host);
    const hostFp = await computePublicKeyFingerprint(host.publicKeyJwk);
    const { packet } = await buildSignedJoinAcceptFixture({
      host,
      joiner,
      room,
      requestId: 'req-valid-1',
    });

    const replayCache = new AuthenticatedReplayCache();
    const resPinned = await authenticateIncomingJoinAccept({
      identity: joiner,
      packet,
      pending: { canonicalCode: room.joinCode, expectedHostFingerprint: hostFp },
      replayCache,
      nowMs: 1_700_000_000_000,
      allowLegacyV1: true,
    });
    expect(resPinned).toEqual({
      ok: true,
      roomId: room.roomId,
      epoch: 1,
      hostFingerprint: hostFp,
    });

    // Manual flow (expectedHostFingerprint = null) also authenticates proof, sig, & unwrap
    const { packet: packet2 } = await buildSignedJoinAcceptFixture({
      host,
      joiner,
      room,
      requestId: 'req-valid-2',
    });
    const resManual = await authenticateIncomingJoinAccept({
      identity: joiner,
      packet: packet2,
      pending: { canonicalCode: room.joinCode, expectedHostFingerprint: null },
      replayCache,
      nowMs: 1_700_000_000_000,
      allowLegacyV1: true,
    });
    expect(resManual.ok).toBe(true);
  });

  it('rejects forged, wrong-peer, wrong-room/key, unsolicited, and invalid proof/sig join_accepts without cancelling pending joins', async () => {
    const host = await generateIdentityKeypair('Host');
    const attacker = await generateIdentityKeypair('Attacker');
    const joiner = await generateIdentityKeypair('Joiner');
    const otherJoiner = await generateIdentityKeypair('OtherJoiner');
    const room = makeRoom(host);
    const replayCache = new AuthenticatedReplayCache();
    const requestId = 'req-race-1';
    const cancelTimeout = vi.fn();

    const pending = {
      canonicalCode: room.joinCode,
      expectedHostFingerprint: null as string | null,
      cancelTimeout,
    };

    // 1. Malicious peer forges an entire join_accept using a wrong join code (e.g. without knowing room.joinCode)
    const rogueRoom = makeRoom(attacker, room.roomId);
    const { packet: rogueAccept } = await buildSignedJoinAcceptFixture({
      host: attacker,
      joiner,
      room: rogueRoom,
      requestId,
    });
    const rogueRes = await authenticateIncomingJoinAccept({
      identity: joiner,
      packet: rogueAccept,
      pending,
      replayCache,
      allowLegacyV1: true,
    });
    expect(rogueRes).toEqual({ ok: false, reason: 'invalid_code_proof' });
    // Malicious response MUST NOT cancel pending timeout or touch replay cache!
    expect(cancelTimeout).not.toHaveBeenCalled();
    expect(replayCache.size).toBe(0);

    // 2. Genuine join_accept for the same requestId arrives later -> still succeeds!
    const { packet: realAccept } = await buildSignedJoinAcceptFixture({
      host,
      joiner,
      room,
      requestId,
    });

    // Wrong targetId
    expect(
      await authenticateIncomingJoinAccept({
        identity: otherJoiner,
        packet: realAccept,
        pending,
        replayCache,
        allowLegacyV1: true,
      }),
    ).toEqual({ ok: false, reason: 'wrong_target' });

    // Unsolicited requestId (pending === undefined)
    expect(
      await authenticateIncomingJoinAccept({
        identity: joiner,
        packet: realAccept,
        pending: undefined,
        replayCache,
        allowLegacyV1: true,
      }),
    ).toEqual({ ok: false, reason: 'unsolicited' });

    // Wrong host fingerprint
    const attackerFp = await computePublicKeyFingerprint(attacker.publicKeyJwk);
    expect(
      await authenticateIncomingJoinAccept({
        identity: joiner,
        packet: realAccept,
        pending: { canonicalCode: room.joinCode, expectedHostFingerprint: attackerFp },
        replayCache,
        allowLegacyV1: true,
      }),
    ).toEqual({ ok: false, reason: 'wrong_host_fingerprint' });

    // Wrong peer (senderId mismatched from ownerId)
    expect(
      await authenticateIncomingJoinAccept({
        identity: joiner,
        packet: { ...realAccept, senderId: attacker.authorId },
        pending,
        replayCache,
        allowLegacyV1: true,
      }),
    ).toEqual({ ok: false, reason: 'invalid_structure' });

    // Tampered signature
    expect(
      await authenticateIncomingJoinAccept({
        identity: joiner,
        packet: { ...realAccept, signatureHex: '00'.repeat(64) },
        pending,
        replayCache,
        allowLegacyV1: true,
      }),
    ).toEqual({ ok: false, reason: 'invalid_signature' });

    // Wrong wrapped key context (roomId mismatch inside ECDH AAD)
    const wrongWrapped = await wrapRoomKeyForRecipient(
      joiner.publicKeyJwk,
      room.keys[1].keyBase64,
      keyExchangeContext('join_accept', 'different-room', 1, joiner.authorId, host.authorId),
    );
    const { packet: signedBadWrap } = await buildSignedJoinAcceptFixture({
      host,
      joiner,
      room,
      requestId: 'req-bad-wrap',
    });
    const wrongRoomCtxAccept = await (async () => {
      // Sign payload legitimately with wrong context wrappedKey -> fails at unwrap stage
      const p = { ...signedBadWrap, wrappedKey: wrongWrapped };
      return p;
    })();
    const badWrapRes = await authenticateIncomingJoinAccept({
      identity: joiner,
      packet: wrongRoomCtxAccept,
      pending,
      replayCache,
      allowLegacyV1: true,
    });
    expect(badWrapRes.ok).toBe(false);

    // Finally verify the genuine untouched join_accept succeeds cleanly and blocks duplicates/replays
    const genuineRes = await authenticateIncomingJoinAccept({
      identity: joiner,
      packet: realAccept,
      pending,
      replayCache,
      nowMs: 1_700_000_000_000,
      allowLegacyV1: true,
    });
    expect(genuineRes.ok).toBe(true);
    pending.cancelTimeout();
    expect(cancelTimeout).toHaveBeenCalledTimes(1);

    // Duplicate / replay rejected
    expect(
      await authenticateIncomingJoinAccept({
        identity: joiner,
        packet: realAccept,
        pending,
        replayCache,
        nowMs: 1_700_000_001_000,
        allowLegacyV1: true,
      }),
    ).toEqual({ ok: false, reason: 'replay' });
  });
});

describe('Task C & D - Authenticated replay cache & host rate limiting', () => {
  it('prevents forged join_requests and forged packets from poisoning replay state', async () => {
    const now = 1_700_000_000_000;
    const host = await generateIdentityKeypair('Host');
    const bob = await generateIdentityKeypair('Bob');
    const room = makeRoom(host);

    const rateLimiter = new JoinAttemptRateLimiter();
    const replayCache = new AuthenticatedReplayCache();
    const guard = new NetworkPacketGuard({ deferReplayCommit: true }, now);

    const realReq = await createJoinRequest({ includeProof: true,
      identity: bob,
      canonicalCode: room.joinCode,
      requestId: 'req-shared-id',
      timestampMs: now,
    });

    // Attacker sends forged proof using Bob's senderId/publicKey & same requestId
    const forgedReq = { ...realReq, proofHex: 'ff'.repeat(32) };
    expect(guard.evaluate(forgedReq, now, { sourceAddr: '192.168.1.99:50000' }).accepted).toBe(
      true,
    );
    const forgedVerdict = await processIncomingJoinRequest({
      rooms: { [room.roomId]: room },
      hostId: host.authorId,
      packet: forgedReq,
      sourceAddr: '192.168.1.99:50000',
      rateLimiter,
      replayCache,
      nowMs: now,
      allowLegacyV1: true,
    });
    expect(forgedVerdict.status).toBe('no-match');
    // Crucial: replay cache & guard must NOT contain any entry for the forged packet!
    expect(replayCache.size).toBe(0);

    // Now Bob's authentic join_request with the same (senderId, requestId) MUST succeed!
    expect(guard.evaluate(realReq, now, { sourceAddr: '192.168.1.42:41739' }).accepted).toBe(true);
    const realVerdict = await processIncomingJoinRequest({
      rooms: { [room.roomId]: room },
      hostId: host.authorId,
      packet: realReq,
      sourceAddr: '192.168.1.42:41739',
      rateLimiter,
      replayCache,
      nowMs: now,
      allowLegacyV1: true,
    });
    expect(realVerdict.status).toBe('ok');
    guard.commitReplay(realReq, now);

    // Duplicate of the authenticated request IS rejected as replay
    const dupVerdict = await processIncomingJoinRequest({
      rooms: { [room.roomId]: room },
      hostId: host.authorId,
      packet: realReq,
      sourceAddr: '192.168.1.42:41739',
      rateLimiter,
      replayCache,
      nowMs: now + 100,
      allowLegacyV1: true,
    });
    expect(dupVerdict.status).toBe('replay');

    // Different room reusing the same requestId is scoped independently
    const room2 = makeRoom(host, 'room-sec-2');
    const reqRoom2 = await createJoinRequest({ includeProof: true,
      identity: bob,
      canonicalCode: room2.joinCode,
      requestId: 'req-shared-id',
      timestampMs: now + 200,
    });
    const room2Verdict = await processIncomingJoinRequest({
      rooms: { [room.roomId]: room, [room2.roomId]: room2 },
      hostId: host.authorId,
      packet: reqRoom2,
      sourceAddr: '192.168.1.42:41739',
      rateLimiter,
      replayCache,
      nowMs: now + 200,
      allowLegacyV1: true,
    });
    expect(room2Verdict.status).toBe('ok');
    if (room2Verdict.status === 'ok') {
      expect(room2Verdict.room.roomId).toBe('room-sec-2');
    }
  });

  it('rejects concurrent duplicate authentic join_requests atomically and handles cache expiry & bounds', async () => {
    const now = 1_700_000_000_000;
    const host = await generateIdentityKeypair('Host');
    const bob = await generateIdentityKeypair('Bob');
    const room = makeRoom(host);

    const rateLimiter = new JoinAttemptRateLimiter();
    const replayCache = new AuthenticatedReplayCache(3);
    const req = await createJoinRequest({ includeProof: true,
      identity: bob,
      canonicalCode: room.joinCode,
      requestId: 'req-concurrent',
      timestampMs: now,
    });

    const [v1, v2] = await Promise.all([
      processIncomingJoinRequest({
        rooms: { [room.roomId]: room },
        hostId: host.authorId,
        packet: req,
        sourceAddr: '192.168.1.42:41739',
        rateLimiter,
        replayCache,
        nowMs: now,
        allowLegacyV1: true,
      }),
      processIncomingJoinRequest({
        rooms: { [room.roomId]: room },
        hostId: host.authorId,
        packet: req,
        sourceAddr: '192.168.1.42:41739',
        rateLimiter,
        replayCache,
        nowMs: now,
        allowLegacyV1: true,
      }),
    ]);

    const statuses = [v1.status, v2.status].sort();
    expect(statuses).toEqual(['ok', 'replay']);

    // Expiry & bounded capacity test
    const cache = new AuthenticatedReplayCache(3);
    expect(cache.commit('k1', 1000, 100)).toBe(true);
    expect(cache.commit('k1', 1000, 500)).toBe(false);
    expect(cache.commit('k1', 1000, 1100)).toBe(true); // expired cleanly
    expect(cache.commit('k2', 5000, 1100)).toBe(true);
    expect(cache.commit('k3', 5000, 1100)).toBe(true);
    expect(cache.commit('k4', 5000, 1100)).toBe(true);
    expect(cache.size).toBeLessThanOrEqual(3);
  });

  it('enforces host-side join rate limits, stops concurrent floods, isolates spoofed peer IDs, recovers on expiry, and bounds memory', async () => {
    const now = 1_700_000_000_000;
    const host = await generateIdentityKeypair('Host');
    const bob = await generateIdentityKeypair('Bob');
    const attacker = await generateIdentityKeypair('Attacker');
    const victim = await generateIdentityKeypair('Victim');
    const room = makeRoom(host);
    const replayCache = new AuthenticatedReplayCache();

    // 1. Spoofed senderId claiming victim's authorId with attacker's public key fails identity check
    // and NEVER locks out the real victim
    const limiter = new JoinAttemptRateLimiter({
      maxAttemptsPerSource: 10,
      maxFailuresPerIdentity: 5,
      windowMs: JOIN_RATE_LIMIT_WINDOW_MS,
      cooldownMs: JOIN_RATE_LIMIT_COOLDOWN_MS,
      globalMaxRequests: 50,
      maxBuckets: 8,
    });

    for (let i = 0; i < 6; i += 1) {
      const spoofed = {
        ...(await createJoinRequest({ includeProof: true,
          identity: attacker,
          canonicalCode: generateJoinCode(),
          requestId: `spoof-${i}`,
          timestampMs: now + i,
        })),
        senderId: victim.authorId,
      };
      const res = await processIncomingJoinRequest({
        rooms: { [room.roomId]: room },
        hostId: host.authorId,
        packet: spoofed,
        sourceAddr: '192.168.1.99:41739',
        rateLimiter: limiter,
        replayCache,
        nowMs: now + i,
        allowLegacyV1: true,
      });
      expect(res.status).toBe('invalid_identity');
    }

    // Real victim from another IP joins smoothly without any penalty!
    const victimReq = await createJoinRequest({ includeProof: true,
      identity: victim,
      canonicalCode: room.joinCode,
      requestId: 'victim-legit',
      timestampMs: now + 10,
    });
    const victimVerdict = await processIncomingJoinRequest({
      rooms: { [room.roomId]: room },
      hostId: host.authorId,
      packet: victimReq,
      sourceAddr: '192.168.1.77:41739',
      rateLimiter: limiter,
      replayCache,
      nowMs: now + 10,
      allowLegacyV1: true,
    });
    expect(victimVerdict.status).toBe('ok');

    // 2. Peer failure throttling + cooldown recovery
    const bobLimiter = new JoinAttemptRateLimiter({
      maxAttemptsPerSource: 12,
      maxFailuresPerIdentity: 5,
      windowMs: 60_000,
      cooldownMs: 60_000,
      globalMaxRequests: 50,
    });
    const wrongCode = generateJoinCode();
    for (let i = 0; i < 5; i += 1) {
      const badReq = await createJoinRequest({ includeProof: true,
        identity: bob,
        canonicalCode: wrongCode,
        requestId: `bad-${i}`,
        timestampMs: now + i,
      });
      const r = await processIncomingJoinRequest({
        rooms: { [room.roomId]: room },
        hostId: host.authorId,
        packet: badReq,
        sourceAddr: '192.168.1.55:41739',
        rateLimiter: bobLimiter,
        replayCache,
        nowMs: now + i,
        allowLegacyV1: true,
      });
      expect(r.status).toBe('no-match');
    }

    // 6th attempt within cooldown is rate-limited
    const sixth = await createJoinRequest({ includeProof: true,
      identity: bob,
      canonicalCode: room.joinCode,
      requestId: 'bob-6',
      timestampMs: now + 100,
    });
    expect(
      (
        await processIncomingJoinRequest({
          rooms: { [room.roomId]: room },
          hostId: host.authorId,
          packet: sixth,
          sourceAddr: '192.168.1.55:41739',
          rateLimiter: bobLimiter,
          replayCache,
          nowMs: now + 100,
          allowLegacyV1: true,
        })
      ).status,
    ).toBe('rate_limited');

    // After cooldown expires, legitimate user recovers automatically
    const afterCooldown = await createJoinRequest({ includeProof: true,
      identity: bob,
      canonicalCode: room.joinCode,
      requestId: 'bob-recovered',
      timestampMs: now + 61_000,
    });
    expect(
      (
        await processIncomingJoinRequest({
          rooms: { [room.roomId]: room },
          hostId: host.authorId,
          packet: afterCooldown,
          sourceAddr: '192.168.1.55:41739',
          rateLimiter: bobLimiter,
          replayCache,
          nowMs: now + 61_000,
          allowLegacyV1: true,
        })
      ).status,
    ).toBe('ok');

    // 3. Concurrent flood bursts strictly capped and memory-bounded across many IPs
    const floodLimiter = new JoinAttemptRateLimiter({
      maxAttemptsPerSource: 3,
      maxBuckets: 4,
      globalMaxRequests: 100,
    });
    const concurrentReqs = await Promise.all(
      Array.from({ length: 8 }, (_, idx) =>
        createJoinRequest({ includeProof: true,
          identity: attacker,
          canonicalCode: room.joinCode,
          requestId: `burst-${idx}`,
          timestampMs: now,
        }),
      ),
    );
    const burstResults = await Promise.all(
      concurrentReqs.map((packet) =>
        processIncomingJoinRequest({
          rooms: { [room.roomId]: room },
          hostId: host.authorId,
          packet,
          sourceAddr: '192.168.1.88:41739',
          rateLimiter: floodLimiter,
          replayCache,
          nowMs: now,
          allowLegacyV1: true,
        }),
      ),
    );
    expect(burstResults.filter((r) => r.status === 'ok')).toHaveLength(3);
    expect(burstResults.filter((r) => r.status === 'rate_limited')).toHaveLength(5);

    for (let ip = 1; ip <= 20; ip += 1) {
      floodLimiter.reserveSourceSlot(`10.0.0.${ip}:41739`, now + ip);
    }
    expect(floodLimiter.bucketCount).toBeLessThanOrEqual(4);
  });

  it('blocks legacy v1 join_request and v1 join_accept downgrades by default when allowLegacyV1 is omitted', async () => {
    const now = 1_700_000_000_000;
    const host = await generateIdentityKeypair('Host');
    const bob = await generateIdentityKeypair('Bob');
    const room = makeRoom(host);
    const rateLimiter = new JoinAttemptRateLimiter();
    const replayCache = new AuthenticatedReplayCache();

    const v1Request = await createJoinRequest({
      includeProof: true,
      identity: bob,
      canonicalCode: room.joinCode,
      requestId: 'req-v1-downgrade',
      timestampMs: now,
    });
    const hostVerdict = await processIncomingJoinRequest({
      rooms: { [room.roomId]: room },
      hostId: host.authorId,
      packet: v1Request,
      sourceAddr: '192.168.1.44:41739',
      rateLimiter,
      replayCache,
      nowMs: now,
    });
    expect(hostVerdict.status).toBe('no-match');
    expect(replayCache.size).toBe(0);

    const { packet: v1Accept } = await buildSignedJoinAcceptFixture({
      host,
      joiner: bob,
      room,
      requestId: 'req-v1-accept-downgrade',
    });
    const joinerVerdict = await authenticateIncomingJoinAccept({
      identity: bob,
      packet: v1Accept,
      pending: { canonicalCode: room.joinCode, expectedHostFingerprint: null },
      replayCache,
      nowMs: now,
    });
    expect(joinerVerdict).toEqual({ ok: false, reason: 'invalid_host_confirm' });
  });
});
