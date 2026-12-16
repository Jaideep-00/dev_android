import { describe, expect, it } from 'vitest';
import { generateIdentityKeypair } from './crypto';
import { createJoinRequest } from './keyExchangePackets';
import { validateLanWirePacket } from './lanChannel';
import { AuthenticatedReplayCache, NetworkPacketGuard } from './packetSecurity';
import {
  buildSignedPunchCoordPacket,
  createPunchSessionId,
  handleInboundPunchCoord,
  verifyPunchCoordPacket,
  type PunchCoordPacket,
} from './punchCoordination';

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
});
