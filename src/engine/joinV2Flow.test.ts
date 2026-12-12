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
  verifyJoinChallengePacket,
} from './keyExchangePackets';
import { AuthenticatedReplayCache } from './packetSecurity';
import { validateLanWirePacket } from './lanChannel';
import type { LocalIdentity, Member, RoomData } from './types';

const NOW = 1_700_000_000_000;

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

function makeRoom(owner: LocalIdentity, joinCode: string, roomId: string): RoomData {
  return {
    roomId,
    name: 'v2 room',
    ownerId: owner.authorId,
    currentEpoch: 1,
    joinCode,
    inviteActive: true,
    inviteExpiresAtMs: null,
    muted: false,
    createdAtMs: NOW - 60_000,
    joinedAtMs: NOW - 60_000,
    lastReadHlc: { physicalMs: NOW, logical: 0 },
    unreadCount: 0,
    keys: { 1: { epoch: 1, keyBase64: generateRoomKeyBase64(), createdAtMs: NOW } },
    members: { [owner.authorId]: memberOf(owner, 'owner') },
    logs: {},
    messages: {},
    clock: { physicalMs: NOW, logical: 0 },
    localNextSeq: 1,
  };
}

describe('v2 SPAKE2 join flow (challenge round)', () => {
  it('completes the full request -> challenge -> auth -> accept handshake', async () => {
    const host = await generateIdentityKeypair('Host');
    const joiner = await generateIdentityKeypair('Joiner');
    const joinCode = generateJoinCode();
    const room = makeRoom(host, joinCode, 'room-v2-full');
    const replayCache = new AuthenticatedReplayCache();
    const rateLimiter = new JoinAttemptRateLimiter();

    // Step 1: v2 join request (no proof, no password material on the wire).
    const request = await createJoinRequest({
      identity: joiner,
      canonicalCode: joinCode,
      requestId: 'req-v2-full',
      timestampMs: NOW,
    });
    expect(request.proofHex).toBeUndefined();
    expect(request.protocolVersions).toEqual([2]);
    expect(validateLanWirePacket(request)).toBe(true);

    // Step 2: host validates the request and issues one challenge per room.
    const requestVerdict = await processIncomingJoinRequestV2({
      rooms: { [room.roomId]: room },
      hostId: host.authorId,
      packet: request,
      sourceAddr: '192.168.1.55:51000',
      rateLimiter,
      nowMs: NOW,
      sourceSlotReserved: true,
    });
    expect(requestVerdict.status).toBe('ok');
    if (requestVerdict.status !== 'ok') throw new Error('unreachable');
    expect(requestVerdict.rooms.map((r) => r.roomId)).toEqual([room.roomId]);

    const { packet: challenge, hostSecretScalarHex } = await buildJoinChallengePacket({
      room,
      hostIdentity: host,
      request,
      nowMs: NOW,
    });
    expect(validateLanWirePacket(challenge)).toBe(true);

    // Joiner authenticates the challenge and derives its SPAKE2 share.
    const challengeVerdict = await verifyJoinChallengePacket({
      packet: challenge,
      expectedJoinerId: joiner.authorId,
      nowMs: NOW,
    });
    expect(challengeVerdict.ok).toBe(true);
    if (!challengeVerdict.ok) throw new Error('unreachable');
    expect(challengeVerdict.hostFingerprint).toBe(await computePublicKeyFingerprint(host.publicKeyJwk));

    // Step 3: joiner answers with a signed join_auth.
    const auth = await buildJoinAuthPacket({
      identity: joiner,
      canonicalCode: joinCode,
      challenge,
      nowMs: NOW,
    });
    expect(validateLanWirePacket(auth.packet)).toBe(true);

    const authVerdict = await processIncomingJoinAuth({
      packet: auth.packet,
      rooms: { [room.roomId]: room },
      hostId: host.authorId,
      sourceAddr: '192.168.1.55:51000',
      rateLimiter,
      replayCache,
      pendingChallenges: new Map([
        [
          `${joiner.authorId}:${request.requestId}`,
          {
            roomId: room.roomId,
            epoch: room.currentEpoch,
            joinerId: joiner.authorId,
            hostNonceHex: challenge.hostNonceHex,
            hostSecretScalarHex,
            hostShareHex: challenge.pakeShareBHex,
            expiresAtMs: NOW + JOIN_CHALLENGE_TTL_MS,
          },
        ],
      ]),
      nowMs: NOW,
    });
    expect(authVerdict.status).toBe('ok');
    if (authVerdict.status !== 'ok') throw new Error('unreachable');

    // Step 4: host approval embeds the SPAKE2 host confirmation.
    const approval = await createHostJoinApproval({
      room,
      hostIdentity: host,
      request,
      nowMs: NOW,
    });
    const accept = await buildJoinAcceptPacket({
      room,
      senderIdentity: host,
      request,
      approval,
      nowMs: NOW,
      consumedRequestIds: new Set(),
      keyConfirmBHex: authVerdict.keyConfirmBHex,
    });
    expect(validateLanWirePacket(accept)).toBe(true);
    expect(accept.keyConfirmBHex).toBeDefined();

    // Joiner verifies the accept with the retained SPAKE2 session state.
    const pending = {
      canonicalCode: joinCode,
      expectedHostFingerprint: null,
      pake: {
        roomId: room.roomId,
        epoch: room.currentEpoch,
        hostNonceHex: challenge.hostNonceHex,
        joinerShareHex: auth.packet.pakeShareAHex,
        hostShareHex: challenge.pakeShareBHex,
        joinerSharedPointHex: auth.sharedPointHex,
      },
    };
    const acceptAuth = await authenticateIncomingJoinAccept({
      identity: joiner,
      packet: accept,
      pending,
      replayCache,
      nowMs: NOW,
    });
    expect(acceptAuth.ok).toBe(true);
  });

  it('rejects a join_auth produced with the wrong join code', async () => {
    const host = await generateIdentityKeypair('Host');
    const joiner = await generateIdentityKeypair('Joiner');
    const realCode = generateJoinCode();
    const wrongCode = generateJoinCode();
    const wrongRoom = makeRoom(host, realCode, 'room-v2-wrong');
    const challenge = await buildJoinChallengePacket({
      room: wrongRoom,
      hostIdentity: host,
      request: {
        
        senderId: joiner.authorId,
        displayName: joiner.displayName,
        publicKeyJwk: joiner.publicKeyJwk,
        requestId: 'req-v2-wrong',
        timestampMs: NOW,
        protocolVersions: [2],
      },
      nowMs: NOW,
    });
    const auth = await buildJoinAuthPacket({
      identity: joiner,
      canonicalCode: wrongCode,
      challenge: challenge.packet,
      nowMs: NOW,
    });
    const verdict = await processIncomingJoinAuth({
      packet: auth.packet,
      rooms: { [wrongRoom.roomId]: wrongRoom },
      hostId: host.authorId,
      rateLimiter: new JoinAttemptRateLimiter(),
      replayCache: new AuthenticatedReplayCache(),
      pendingChallenges: new Map([
        [
          `${joiner.authorId}:req-v2-wrong`,
          {
            roomId: wrongRoom.roomId,
            epoch: wrongRoom.currentEpoch,
            joinerId: joiner.authorId,
            hostNonceHex: challenge.packet.hostNonceHex,
            hostSecretScalarHex: challenge.hostSecretScalarHex,
            hostShareHex: challenge.packet.pakeShareBHex,
            expiresAtMs: NOW + JOIN_CHALLENGE_TTL_MS,
          },
        ],
      ]),
      nowMs: NOW,
    });
    expect(verdict.status).toBe('no-match');
  });

  it('rejects a join_auth replayed into a fresh challenge session', async () => {
    const host = await generateIdentityKeypair('Host');
    const joiner = await generateIdentityKeypair('Joiner');
    const joinCode = generateJoinCode();
    const room = makeRoom(host, joinCode, 'room-v2-replay');
    const rateLimiter = new JoinAttemptRateLimiter();
    const replayCache = new AuthenticatedReplayCache();

    const request = await createJoinRequest({
      identity: joiner,
      canonicalCode: joinCode,
      requestId: 'req-v2-replay',
      timestampMs: NOW,
    });
    const first = await buildJoinChallengePacket({
      room,
      hostIdentity: host,
      request,
      nowMs: NOW,
    });
    const auth = await buildJoinAuthPacket({
      identity: joiner,
      canonicalCode: joinCode,
      challenge: first.packet,
      nowMs: NOW,
    });

    const pendingChallenge = {
      roomId: room.roomId,
      epoch: room.currentEpoch,
      joinerId: joiner.authorId,
      hostNonceHex: first.packet.hostNonceHex,
      hostSecretScalarHex: first.hostSecretScalarHex,
      hostShareHex: first.packet.pakeShareBHex,
      expiresAtMs: NOW + JOIN_CHALLENGE_TTL_MS,
    };

    const firstVerdict = await processIncomingJoinAuth({
      packet: auth.packet,
      rooms: { [room.roomId]: room },
      hostId: host.authorId,
      rateLimiter,
      replayCache,
      pendingChallenges: new Map([[`${joiner.authorId}:req-v2-replay`, pendingChallenge]]),
      nowMs: NOW,
    });
    expect(firstVerdict.status).toBe('ok');

    // Fresh session: new nonce + new host share, same request id.
    const second = await buildJoinChallengePacket({
      room,
      hostIdentity: host,
      request,
      nowMs: NOW,
    });
    const replayVerdict = await processIncomingJoinAuth({
      packet: auth.packet,
      rooms: { [room.roomId]: room },
      hostId: host.authorId,
      rateLimiter,
      replayCache,
      pendingChallenges: new Map([
        [
          `${joiner.authorId}:req-v2-replay`,
          {
            ...pendingChallenge,
            hostNonceHex: second.packet.hostNonceHex,
            hostSecretScalarHex: second.hostSecretScalarHex,
            hostShareHex: second.packet.pakeShareBHex,
          },
        ],
      ]),
      nowMs: NOW,
    });
    expect(replayVerdict.status).toBe('no-match');
  });

  it('rejects a tampered challenge signature', async () => {
    const host = await generateIdentityKeypair('Host');
    const joiner = await generateIdentityKeypair('Joiner');
    const room = makeRoom(host, generateJoinCode(), 'room-v2-tamper');
    const challenge = await buildJoinChallengePacket({
      room,
      hostIdentity: host,
      request: {
        
        senderId: joiner.authorId,
        displayName: joiner.displayName,
        publicKeyJwk: joiner.publicKeyJwk,
        requestId: 'req-v2-tamper',
        timestampMs: NOW,
        protocolVersions: [2],
      },
      nowMs: NOW,
    });
    const flipped: typeof challenge.packet = {
      ...challenge.packet,
      pakeShareBHex:
        challenge.packet.pakeShareBHex.slice(0, 10) +
        (challenge.packet.pakeShareBHex[10] === 'a' ? 'b' : 'a') +
        challenge.packet.pakeShareBHex.slice(11),
    };
    const verdict = await verifyJoinChallengePacket({
      packet: flipped,
      expectedJoinerId: joiner.authorId,
      nowMs: NOW,
    });
    expect(verdict.ok).toBe(false);
    if (!verdict.ok) expect(verdict.reason).toBe('invalid_signature');
  });

  it('rejects a stale challenge timestamp', async () => {
    const host = await generateIdentityKeypair('Host');
    const joiner = await generateIdentityKeypair('Joiner');
    const room = makeRoom(host, generateJoinCode(), 'room-v2-stale');
    const challenge = await buildJoinChallengePacket({
      room,
      hostIdentity: host,
      request: {
        
        senderId: joiner.authorId,
        displayName: joiner.displayName,
        publicKeyJwk: joiner.publicKeyJwk,
        requestId: 'req-v2-stale',
        timestampMs: NOW,
        protocolVersions: [2],
      },
      nowMs: NOW,
    });
    const verdict = await verifyJoinChallengePacket({
      packet: challenge.packet,
      expectedJoinerId: joiner.authorId,
      nowMs: NOW + 10 * 60_000,
    });
    expect(verdict.ok).toBe(false);
    if (!verdict.ok) expect(verdict.reason).toBe('stale');
  });

  it('skips rooms with closed invites when fanning out challenges', async () => {
    const host = await generateIdentityKeypair('Host');
    const joiner = await generateIdentityKeypair('Joiner');
    const rateLimiter = new JoinAttemptRateLimiter();
    const openRoom = makeRoom(host, generateJoinCode(), 'room-open');
    const closedRoom = { ...makeRoom(host, generateJoinCode(), 'room-closed'), inviteActive: false };

    const request = await createJoinRequest({
      identity: joiner,
      canonicalCode: generateJoinCode(),
      requestId: 'req-v2-closed',
      timestampMs: NOW,
    });
    const verdict = await processIncomingJoinRequestV2({
      rooms: { [openRoom.roomId]: openRoom, [closedRoom.roomId]: closedRoom },
      hostId: host.authorId,
      packet: request,
      rateLimiter,
      nowMs: NOW,
      sourceSlotReserved: true,
    });
    expect(verdict.status).toBe('ok');
    if (verdict.status !== 'ok') throw new Error('unreachable');
    expect(verdict.rooms.map((r) => r.roomId)).toEqual([openRoom.roomId]);
  });
});
