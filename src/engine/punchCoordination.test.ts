import { describe, expect, it } from 'vitest';
import {
  computePublicKeyFingerprint,
  generateIdentityKeypair,
  generateRoomKeyBase64,
} from './crypto';
import { generateJoinCode } from './joinCode';
import {
  JoinAttemptRateLimiter,
  authenticateIncomingJoinAccept,
  processIncomingJoinAuth,
  processIncomingJoinRequestV2,
} from './joinSecurity';
import {
  JOIN_CHALLENGE_TTL_MS,
  buildJoinAcceptPacket,
  buildJoinAuthPacket,
  buildJoinChallengePacket,
  createHostJoinApproval,
  createJoinRequest,
  verifyAndUnwrapJoinAccept,
  verifyJoinChallengePacket,
} from './keyExchangePackets';
import { validateLanWirePacket } from './lanChannel';
import { AuthenticatedReplayCache, NetworkPacketGuard } from './packetSecurity';
import {
  buildSignedPunchCoordPacket,
  createPunchSessionId,
  handleInboundPunchCoord,
  verifyPunchCoordPacket,
  type PunchCoordPacket,
} from './punchCoordination';
import type { LocalIdentity, Member, RoomData } from './types';

function memberOf(identity: LocalIdentity, role: 'owner' | 'member'): Member {
  return {
    id: identity.authorId,
    displayName: identity.displayName,
    role,
    status: 'active',
    joinedEpoch: 1,
    presence: 'connected',
    publicKeyJwk: identity.publicKeyJwk,
  };
}

const VALID_HOST_EP = 'b'.repeat(64);
const VALID_JOINER_EP = 'a'.repeat(64);

describe('coordinated hole-punch signaling (Fix 10)', () => {
  it('coordinates both host and joiner on matching sessionId after join_request', async () => {
    const host = await generateIdentityKeypair('Host', '198.51.100.10');
    const joiner = await generateIdentityKeypair('Joiner', '203.0.113.20');
    const now = Date.now();

    const joinReq = await createJoinRequest({
      identity: joiner,
      canonicalCode: 'ABCD-EFGH-2345',
      requestId: 'req_punch_1',
      timestampMs: now,
      endpointId: VALID_JOINER_EP,
      directAddrs: ['203.0.113.20:41001'],
    });
    expect(validateLanWirePacket(joinReq)).toBe(true);

    const hostPunchStarts: Array<{
      sessionId: string;
      directAddrs: string[];
      startDelayMs: number;
      durationMs: number;
    }> = [];
    const joinerPunchStarts: typeof hostPunchStarts = [];
    const wireToHost: PunchCoordPacket[] = [];

    const sessionId = createPunchSessionId('join');
    hostPunchStarts.push({
      sessionId,
      directAddrs: joinReq.directAddrs ?? [],
      startDelayMs: 250,
      durationMs: 2_500,
    });

    const offer = await buildSignedPunchCoordPacket({
      identity: host,
      targetId: joinReq.senderId,
      roomId: 'room_1',
      sessionId,
      phase: 'offer',
      endpointId: VALID_HOST_EP,
      directAddrs: ['198.51.100.10:42001'],
      startDelayMs: 250,
      durationMs: 2_500,
      nowMs: now,
    });
    expect(validateLanWirePacket(offer)).toBe(true);

    const joinerReplay = new AuthenticatedReplayCache();
    const joinerUpserts: Array<{ authorId: string; directAddrs: string[] }> = [];
    const joinerVerdict = await handleInboundPunchCoord({
      packet: offer,
      identity: joiner,
      replayCache: joinerReplay,
      nowMs: now,
      localEndpointId: VALID_JOINER_EP,
      localDirectAddrs: ['203.0.113.20:41001'],
      onUpsertEndpoint: (info) =>
        joinerUpserts.push({ authorId: info.authorId, directAddrs: info.directAddrs }),
      onStartPunch: (opts) => {
        joinerPunchStarts.push(opts);
        return opts.directAddrs.length;
      },
      onSendReady: (ready) => {
        wireToHost.push(ready);
      },
    });
    expect(joinerVerdict.ok).toBe(true);
    expect(joinerUpserts).toEqual([
      { authorId: host.authorId, directAddrs: ['198.51.100.10:42001'] },
    ]);
    expect(joinerPunchStarts).toHaveLength(1);
    expect(joinerPunchStarts[0].sessionId).toBe(hostPunchStarts[0].sessionId);
    expect(joinerPunchStarts[0].startDelayMs).toBe(200);
    expect(wireToHost).toHaveLength(1);
    expect(wireToHost[0].phase).toBe('ready');

    const hostReplay = new AuthenticatedReplayCache();
    const hostReadyStarts: typeof hostPunchStarts = [];
    const readyVerdict = await handleInboundPunchCoord({
      packet: wireToHost[0],
      identity: host,
      replayCache: hostReplay,
      nowMs: now,
      localEndpointId: VALID_HOST_EP,
      localDirectAddrs: ['198.51.100.10:42001'],
      onUpsertEndpoint: () => {},
      onStartPunch: (opts) => {
        hostReadyStarts.push(opts);
        return opts.directAddrs.length;
      },
      onSendReady: () => {
        throw new Error('ready must not trigger another ready reply');
      },
    });
    expect(readyVerdict.ok).toBe(true);
    expect(hostReadyStarts[0].sessionId).toBe(sessionId);
    expect(hostReadyStarts[0].startDelayMs).toBe(0);
  });

  it('rejects forged signatures, wrong targets, bad member keys, expiry, and replays', async () => {
    const sender = await generateIdentityKeypair('Sender', '198.51.100.5');
    const receiver = await generateIdentityKeypair('Receiver', '203.0.113.5');
    const attacker = await generateIdentityKeypair('Attacker', '192.0.2.9');
    const now = Date.now();

    const validOffer = await buildSignedPunchCoordPacket({
      identity: sender,
      targetId: receiver.authorId,
      roomId: 'room_sec',
      sessionId: 'sess_sec_1',
      phase: 'offer',
      endpointId: VALID_HOST_EP,
      directAddrs: ['198.51.100.5:41111'],
      nowMs: now,
    });

    const guard = new NetworkPacketGuard({ deferReplayCommit: true });
    expect(guard.evaluate(validOffer, now, { sourceAddr: '198.51.100.5:41111' }).accepted).toBe(
      true,
    );

    // Tampered target address fails signature verification.
    const tamperedAddrs: PunchCoordPacket = {
      ...validOffer,
      directAddrs: ['192.0.2.99:49999'],
    };
    const tamperedVerdict = await verifyPunchCoordPacket({
      packet: tamperedAddrs,
      expectedTargetId: receiver.authorId,
      nowMs: now,
    });
    expect(tamperedVerdict).toEqual({ ok: false, reason: 'invalid_signature' });

    // Forged sender identity claiming sender.authorId with attacker's key fails identity binding.
    const spoofedKey: PunchCoordPacket = {
      ...validOffer,
      senderPublicKeyJwk: attacker.publicKeyJwk,
    };
    const spoofVerdict = await verifyPunchCoordPacket({
      packet: spoofedKey,
      expectedTargetId: receiver.authorId,
      nowMs: now,
    });
    expect(spoofVerdict).toEqual({ ok: false, reason: 'identity_mismatch' });

    // Known member key pinning rejects key substitution.
    const pinnedVerdict = await verifyPunchCoordPacket({
      packet: validOffer,
      expectedTargetId: receiver.authorId,
      knownMemberKeyJwk: attacker.publicKeyJwk,
      nowMs: now,
    });
    expect(pinnedVerdict).toEqual({ ok: false, reason: 'identity_mismatch' });

    // Wrong target is rejected.
    const wrongTarget = await verifyPunchCoordPacket({
      packet: validOffer,
      expectedTargetId: attacker.authorId,
      nowMs: now,
    });
    expect(wrongTarget).toEqual({ ok: false, reason: 'wrong_target' });

    // Stale timestamp beyond +/-120s is rejected.
    const stale = await verifyPunchCoordPacket({
      packet: validOffer,
      expectedTargetId: receiver.authorId,
      nowMs: now + 180_000,
    });
    expect(stale).toEqual({ ok: false, reason: 'stale_timestamp' });

    // SSRF / loopback / invalid addresses or bad sessionId fail wire validation.
    expect(
      validateLanWirePacket({
        ...validOffer,
        sessionId: '../escape',
      }),
    ).toBe(false);
    const loopbackCheck = await verifyPunchCoordPacket({
      packet: {
        ...validOffer,
        directAddrs: ['127.0.0.1:41111'],
      },
      expectedTargetId: receiver.authorId,
      nowMs: now,
    });
    expect(loopbackCheck).toEqual({ ok: false, reason: 'malformed' });

    // Replay protection accepts once and rejects second identical offer.
    const replayCache = new AuthenticatedReplayCache();
    expect(
      (
        await verifyPunchCoordPacket({
          packet: validOffer,
          expectedTargetId: receiver.authorId,
          replayCache,
          nowMs: now,
        })
      ).ok,
    ).toBe(true);
    expect(
      await verifyPunchCoordPacket({
        packet: validOffer,
        expectedTargetId: receiver.authorId,
        replayCache,
        nowMs: now + 1_000,
      }),
    ).toEqual({ ok: false, reason: 'replay' });
  });

  it('completes full v2 join workflow with isolated concurrent hole-punch sessions and no leaked keys', async () => {
    const now = Date.now();
    const host = await generateIdentityKeypair('Host', '198.51.100.1');
    const joiner1 = await generateIdentityKeypair('Joiner1', '203.0.113.11');
    const joiner2 = await generateIdentityKeypair('Joiner2', '203.0.113.22');
    const joinCode = generateJoinCode();
    const roomSecretBase64 = generateRoomKeyBase64();
    const room: RoomData = {
      roomId: 'room-e2e-punch',
      name: 'Cross-Network Room',
      ownerId: host.authorId,
      currentEpoch: 1,
      joinCode,
      inviteActive: true,
      inviteExpiresAtMs: null,
      muted: false,
      createdAtMs: now - 30_000,
      joinedAtMs: now - 30_000,
      lastReadHlc: { physicalMs: now, logical: 0 },
      unreadCount: 0,
      keys: { 1: { epoch: 1, keyBase64: roomSecretBase64, createdAtMs: now } },
      members: { [host.authorId]: memberOf(host, 'owner') },
      logs: {},
      messages: {},
      clock: { physicalMs: now, logical: 0 },
      localNextSeq: 1,
    };

    const rateLimiter = new JoinAttemptRateLimiter();
    const hostReplay = new AuthenticatedReplayCache();
    const pendingChallenges = new Map<
      string,
      {
        roomId: string;
        epoch: number;
        joinerId: string;
        hostNonceHex: string;
        hostSecretScalarHex: string;
        hostShareHex: string;
        expiresAtMs: number;
      }
    >();

    // Both joiners send real join_request frames with their reflexive candidates.
    const req1 = await createJoinRequest({
      identity: joiner1,
      canonicalCode: joinCode,
      requestId: 'req-e2e-1',
      timestampMs: now,
      endpointId: VALID_JOINER_EP,
      directAddrs: ['203.0.113.11:41011'],
    });
    const req2 = await createJoinRequest({
      identity: joiner2,
      canonicalCode: joinCode,
      requestId: 'req-e2e-2',
      timestampMs: now,
      endpointId: 'c'.repeat(64),
      directAddrs: ['203.0.113.22:41022'],
    });

    const hostSessions = new Map<string, string[]>();
    const runHostJoinStep = async (
      req: Awaited<ReturnType<typeof createJoinRequest>>,
      sourceAddr: string,
    ) => {
      const verdict = await processIncomingJoinRequestV2({
        rooms: { [room.roomId]: room },
        hostId: host.authorId,
        packet: req,
        sourceAddr,
        rateLimiter,
        nowMs: now,
        sourceSlotReserved: true,
      });
      expect(verdict.status).toBe('ok');
      if (verdict.status !== 'ok') throw new Error('expected ok');
      const sessionId = createPunchSessionId('join');
      hostSessions.set(req.senderId, req.directAddrs ?? []);
      const offer = await buildSignedPunchCoordPacket({
        identity: host,
        targetId: req.senderId,
        roomId: verdict.rooms[0].roomId,
        sessionId,
        phase: 'offer',
        endpointId: VALID_HOST_EP,
        directAddrs: ['198.51.100.1:42001'],
        startDelayMs: 250,
        durationMs: 2_500,
        nowMs: now,
      });
      const { packet: challenge, hostSecretScalarHex } = await buildJoinChallengePacket({
        room: verdict.rooms[0],
        hostIdentity: host,
        request: req,
        nowMs: now,
      });
      pendingChallenges.set(`${req.senderId}:${req.requestId}`, {
        roomId: verdict.rooms[0].roomId,
        epoch: verdict.rooms[0].currentEpoch,
        joinerId: req.senderId,
        hostNonceHex: challenge.hostNonceHex,
        hostSecretScalarHex,
        hostShareHex: challenge.pakeShareBHex,
        expiresAtMs: now + JOIN_CHALLENGE_TTL_MS,
      });
      // Signaling packets must never leak plaintext room keys.
      expect(JSON.stringify(offer)).not.toContain(roomSecretBase64);
      expect(JSON.stringify(challenge)).not.toContain(roomSecretBase64);
      return { sessionId, offer, challenge };
    };

    const h1 = await runHostJoinStep(req1, '203.0.113.11:41011');
    const h2 = await runHostJoinStep(req2, '203.0.113.22:41022');
    expect(h1.sessionId).not.toBe(h2.sessionId);
    expect(hostSessions.get(joiner1.authorId)).toEqual(['203.0.113.11:41011']);
    expect(hostSessions.get(joiner2.authorId)).toEqual(['203.0.113.22:41022']);

    // Joiner 1 processes host's punch_coord offer & SPAKE2 challenge -> replies with ready + join_auth.
    const j1Replay = new AuthenticatedReplayCache();
    const j1Started: string[] = [];
    let j1Ready: PunchCoordPacket | null = null;
    const j1PunchRes = await handleInboundPunchCoord({
      packet: h1.offer,
      identity: joiner1,
      replayCache: j1Replay,
      nowMs: now,
      localEndpointId: VALID_JOINER_EP,
      localDirectAddrs: ['203.0.113.11:41011'],
      onUpsertEndpoint: () => {},
      onStartPunch: (opts) => {
        j1Started.push(opts.sessionId);
        return opts.directAddrs.length;
      },
      onSendReady: (ready) => {
        j1Ready = ready;
      },
    });
    expect(j1PunchRes.ok).toBe(true);
    expect(j1Started).toEqual([h1.sessionId]);
    expect(j1Ready).not.toBeNull();

    // Host verifies joiner1's ready signal, verifies SPAKE2 join_auth, and issues wrapped room key in join_accept.
    const hostReadyVerdict = await handleInboundPunchCoord({
      packet: j1Ready!,
      identity: host,
      replayCache: hostReplay,
      nowMs: now,
      localEndpointId: VALID_HOST_EP,
      localDirectAddrs: ['198.51.100.1:42001'],
      onUpsertEndpoint: () => {},
      onStartPunch: (opts) => {
        expect(opts.sessionId).toBe(h1.sessionId);
        return opts.directAddrs.length;
      },
    });
    expect(hostReadyVerdict.ok).toBe(true);

    const chVerdict = await verifyJoinChallengePacket({
      packet: h1.challenge,
      expectedJoinerId: joiner1.authorId,
      nowMs: now,
    });
    expect(chVerdict.ok).toBe(true);
    if (!chVerdict.ok) throw new Error('challenge verify failed');
    expect(chVerdict.hostFingerprint).toBe(await computePublicKeyFingerprint(host.publicKeyJwk));

    const auth1 = await buildJoinAuthPacket({
      identity: joiner1,
      canonicalCode: joinCode,
      challenge: h1.challenge,
      nowMs: now,
    });
    const authVerdict = await processIncomingJoinAuth({
      packet: auth1.packet,
      rooms: { [room.roomId]: room },
      hostId: host.authorId,
      sourceAddr: '203.0.113.11:41011',
      rateLimiter,
      replayCache: hostReplay,
      pendingChallenges,
      nowMs: now,
    });
    expect(authVerdict.status).toBe('ok');
    if (authVerdict.status !== 'ok') throw new Error('auth failed');

    const approval = await createHostJoinApproval({
      room,
      hostIdentity: host,
      request: req1,
      nowMs: now,
    });
    const accept = await buildJoinAcceptPacket({
      room,
      senderIdentity: host,
      request: req1,
      approval,
      nowMs: now,
      consumedRequestIds: new Set(),
      keyConfirmBHex: authVerdict.keyConfirmBHex,
    });
    expect(JSON.stringify(accept)).not.toContain(roomSecretBase64);

    const acceptAuth = await authenticateIncomingJoinAccept({
      identity: joiner1,
      packet: accept,
      pending: {
        canonicalCode: joinCode,
        expectedHostFingerprint: chVerdict.hostFingerprint,
        pake: {
          roomId: room.roomId,
          epoch: room.currentEpoch,
          hostNonceHex: h1.challenge.hostNonceHex,
          joinerShareHex: auth1.packet.pakeShareAHex,
          hostShareHex: h1.challenge.pakeShareBHex,
          joinerSharedPointHex: auth1.sharedPointHex,
        },
      },
      replayCache: j1Replay,
      nowMs: now,
    });
    expect(acceptAuth.ok).toBe(true);
    if (!acceptAuth.ok) throw new Error('accept auth failed');
    expect(acceptAuth.roomId).toBe(room.roomId);
    const joinedRoom = await verifyAndUnwrapJoinAccept({
      identity: joiner1,
      packet: accept,
      localJoinCode: joinCode,
      expectedHostFingerprint: acceptAuth.hostFingerprint,
      expectedRequestId: req1.requestId,
      nowMs: now,
    });
    expect(joinedRoom.keys[1].keyBase64).toBe(roomSecretBase64);
    expect(joinedRoom.members[joiner1.authorId]?.id).toBe(joiner1.authorId);
    expect(joinedRoom.members[host.authorId]?.id).toBe(host.authorId);
  });
});
