import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { JoinRoomModal } from '../components/JoinRoomModal';
import {
  computePublicKeyFingerprint,
  generateIdentityKeypair,
  generateRoomKeyBase64,
  parseHostDevChatId,
} from './crypto';
import { generateJoinCode } from './joinCode';
import {
  JoinAttemptRateLimiter,
  authenticateIncomingJoinAccept,
  processIncomingJoinAuth,
  processIncomingJoinRequestV2,
} from './joinSecurity';
import {
  buildJoinAcceptPacket,
  buildJoinAuthPacket,
  buildJoinChallengePacket,
  buildJoinRejectPacket,
  createHostJoinApproval,
  createJoinRequest,
  verifyJoinChallengePacket,
  verifyJoinRejectPacket,
} from './keyExchangePackets';
import { computeMemberLogEntryHash, createSignedMemberLogEntry, GENESIS_MEMBER_LOG_HASH } from './memberLog';
import { AuthenticatedReplayCache } from './packetSecurity';
import { PeerEndpointDirectory, selectHostAnnouncement } from './rendezvous';
import { createSignedRoomInviteUri, verifyAndParseRoomInviteInput } from './qrInvite';
import type { LocalIdentity, RoomData } from './types';

function makeOwnedRoom(host: LocalIdentity): RoomData {
  const now = Date.now();
  const roomKey = generateRoomKeyBase64();
  return {
    roomId: '0123456789abcdef0123456789abcdef',
    name: 'Host ID Room',
    ownerId: host.authorId,
    currentEpoch: 1,
    nextMemberSlot: 1,
    joinCode: generateJoinCode(),
    adminSecretBase64: generateRoomKeyBase64(),
    allowHistoryOnJoin: false,
    inviteActive: true,
    inviteExpiresAtMs: now + 300_000,
    muted: false,
    createdAtMs: now,
    joinedAtMs: now,
    lastReadHlc: { physicalMs: now, logical: 0 },
    unreadCount: 0,
    keys: { 1: { epoch: 1, keyBase64: roomKey, createdAtMs: now } },
    members: {
      [host.authorId]: {
        id: host.authorId,
        displayName: host.displayName,
        role: 'owner',
        slot: 'host',
        status: 'active',
        joinedEpoch: 1,
        presence: 'connected',
        publicKeyJwk: host.publicKeyJwk,
      },
    },
    memberLog: [],
    memberLogHeadHash: GENESIS_MEMBER_LOG_HASH,
    logs: {},
    messages: {},
    clock: { physicalMs: now, logical: 0 },
    localNextSeq: 1,
  };
}

describe('Host DevChat ID Join & Identity Verification', () => {
  it('renders Host DevChat ID field in JoinRoomModal and hides manual socket override behind advanced diagnostics', () => {
    const html = renderToStaticMarkup(
      React.createElement(JoinRoomModal, {
        existingRoomIds: [],
        onJoin: async () => ({ ok: true as const, roomId: 'r1' }),
        onCancel: () => {},
      }),
    );
    expect(html).toContain('Import or scan invite QR');
    expect(html).toContain('Join code');
    expect(html).toContain('Host DevChat ID');
    expect(html).toContain("Enter the host&#x27;s permanent DevChat ID");
    expect(html).toContain('Expected host public-key fingerprint');
    expect(html).toContain('Advanced developer diagnostics');
    expect(html).not.toContain('placeholder="192.168.1.58:41739"');
  });

  it('rejects room slots (:host, :1), IP:port strings, and malformed strings as Host DevChat IDs', () => {
    for (const slot of [':host', 'host', ':1', '1', ':2', '99']) {
      const res = parseHostDevChatId(slot);
      expect(res.ok).toBe(false);
      if (!res.ok) expect(res.error.toLowerCase()).toContain('slot');
    }
    for (const addr of ['192.168.1.58:41739', '[::1]:41739', '10.0.0.1']) {
      const res = parseHostDevChatId(addr);
      expect(res.ok).toBe(false);
      if (!res.ok) expect(res.error.toLowerCase()).toContain('ip');
    }
    expect(parseHostDevChatId('')).toEqual({ ok: false, error: 'Host DevChat ID is required.' });
    expect(parseHostDevChatId('not-a-valid-id').ok).toBe(false);

    const upper = 'A'.repeat(32);
    expect(parseHostDevChatId(upper)).toEqual({ ok: true, authorId: 'a'.repeat(32) });
  });

  it('binds hid to host fingerprint in signed QR invitations and rejects forged or expired invites', async () => {
    const host = await generateIdentityKeypair('HostAlice');
    const fp = await computePublicKeyFingerprint(host.publicKeyJwk);
    const now = Date.now();
    const signed = await createSignedRoomInviteUri({
      joinCode: '7K2P-9QXM-4TDA',
      roomId: '0123456789abcdef0123456789abcdef',
      hostId: host.authorId,
      hostFingerprint: fp,
      hostPublicKeyJwk: host.publicKeyJwk,
      hostPrivateKeyJwk: host.privateKeyJwk,
      inviterName: 'HostAlice',
      roomName: 'CrossWiFi',
      hostEndpointId: 'b'.repeat(64),
      rendezvousServer: 'rv.devchat.example:8443',
      expiresAtMs: now + 120_000,
    });

    const parsed = await verifyAndParseRoomInviteInput(signed.uri, now + 1_000);
    expect(parsed.ok).toBe(true);
    if (parsed.ok) {
      expect(parsed.invite.hostId).toBe(host.authorId);
      expect(parsed.invite.hostFingerprint).toBe(fp);
    }

    const forgedHidUri = signed.uri.replace(`hid=${host.authorId}`, `hid=${'f'.repeat(32)}`);
    const forgedRes = await verifyAndParseRoomInviteInput(forgedHidUri, now + 1_000);
    expect(forgedRes.ok).toBe(false);

    const expiredRes = await verifyAndParseRoomInviteInput(signed.uri, now + 125_000);
    expect(expiredRes.ok).toBe(false);
  });

  it('completes Host ID join for multiple peers, assigns permanent :host, :1, :2 slots, and never reuses removed slots', async () => {
    const host = await generateIdentityKeypair('HostWin');
    const peer1 = await generateIdentityKeypair('PeerAndroid1');
    const peer2 = await generateIdentityKeypair('PeerAndroid2');
    const peer3 = await generateIdentityKeypair('PeerWin3');
    const room = makeOwnedRoom(host);

    const limiter = new JoinAttemptRateLimiter();
    const replay = new AuthenticatedReplayCache();
    const pendingChallenges = new Map();

    async function runFullJoin(joiner: LocalIdentity, expectedSlot: string) {
      const requestId = `req-${joiner.authorId.slice(0, 6)}`;
      const t0 = Date.now();
      const req = await createJoinRequest({
        identity: joiner,
        canonicalCode: room.joinCode,
        requestId,
        timestampMs: t0,
        targetHostId: host.authorId,
      });
      expect(req.targetHostId).toBe(host.authorId);

      const wrongHostVerdict = await processIncomingJoinRequestV2({
        rooms: { [room.roomId]: room },
        hostId: host.authorId,
        packet: { ...req, targetHostId: '0'.repeat(32) },
        rateLimiter: limiter,
      });
      expect(wrongHostVerdict.status).toBe('ok');
      if (wrongHostVerdict.status === 'ok') {
        expect(wrongHostVerdict.rooms).toHaveLength(0);
      }

      const v2 = await processIncomingJoinRequestV2({
        rooms: { [room.roomId]: room },
        hostId: host.authorId,
        packet: req,
        rateLimiter: limiter,
      });
      expect(v2.status).toBe('ok');
      if (v2.status !== 'ok') throw new Error('expected ok');
      expect(v2.rooms.map((r) => r.roomId)).toEqual([room.roomId]);

      const ch = await buildJoinChallengePacket({
        room,
        hostIdentity: host,
        request: req,
        nowMs: t0,
      });
      pendingChallenges.set(`${joiner.authorId}:${requestId}`, {
        roomId: room.roomId,
        epoch: room.currentEpoch,
        joinerId: joiner.authorId,
        request: req,
        hostNonceHex: ch.packet.hostNonceHex,
        hostSecretScalarHex: ch.hostSecretScalarHex,
        hostShareHex: ch.packet.pakeShareBHex,
        joinerFingerprint: v2.fingerprint,
        receivedAtMs: t0,
        expiresAtMs: t0 + 90_000,
      });

      const chVerdict = await verifyJoinChallengePacket({
        packet: ch.packet,
        expectedJoinerId: joiner.authorId,
      });
      expect(chVerdict.ok).toBe(true);
      if (chVerdict.ok) {
        expect(chVerdict.ownerId).toBe(host.authorId);
      }

      const authRes = await buildJoinAuthPacket({
        identity: joiner,
        canonicalCode: room.joinCode,
        challenge: ch.packet,
      });
      const hostAuth = await processIncomingJoinAuth({
        packet: authRes.packet,
        rooms: { [room.roomId]: room },
        hostId: host.authorId,
        rateLimiter: limiter,
        replayCache: replay,
        pendingChallenges,
      });
      expect(hostAuth.status).toBe('ok');
      if (hostAuth.status !== 'ok') throw new Error('expected host auth ok');

      const approval = await createHostJoinApproval({
        room,
        hostIdentity: host,
        request: req,
      });
      const accept = await buildJoinAcceptPacket({
        room,
        senderIdentity: host,
        request: req,
        approval,
        keyConfirmBHex: hostAuth.keyConfirmBHex,
      });

      const incomingAuth = await authenticateIncomingJoinAccept({
        identity: joiner,
        packet: accept,
        pending: {
          canonicalCode: room.joinCode,
          expectedHostId: host.authorId,
          expectedHostFingerprint: null,
          pake: {
            roomId: room.roomId,
            epoch: room.currentEpoch,
            hostNonceHex: ch.packet.hostNonceHex,
            joinerShareHex: authRes.packet.pakeShareAHex,
            hostShareHex: ch.packet.pakeShareBHex,
            joinerSharedPointHex: authRes.sharedPointHex,
          },
        },
        replayCache: replay,
      });
      expect(incomingAuth.ok).toBe(true);

      const joinedMember = accept.roomMeta.members[joiner.authorId];
      expect(joinedMember.slot).toBe(expectedSlot);
      expect(accept.roomMeta.members[host.authorId].slot).toBe('host');

      const entry = await createSignedMemberLogEntry({
        room,
        actorIdentity: host,
        operation: 'add_member',
        targetMemberId: joiner.authorId,
        targetDisplayName: joiner.displayName,
        targetSlot: joinedMember.slot,
        targetPublicKeyJwk: joiner.publicKeyJwk,
      });
      room.members[joiner.authorId] = joinedMember;
      room.nextMemberSlot = accept.roomMeta.nextMemberSlot;
      room.memberLog = [...(room.memberLog ?? []), entry];
      room.memberLogHeadHash = computeMemberLogEntryHash(entry);
    }

    await runFullJoin(peer1, '1');
    await runFullJoin(peer2, '2');

    room.members[peer1.authorId] = { ...room.members[peer1.authorId], status: 'removed' };
    await runFullJoin(peer3, '3');
    expect(room.members[peer1.authorId].slot).toBe('1');
    expect(room.members[peer3.authorId].slot).toBe('3');
  });

  it('rejects host identity mismatch when responder ownerId differs from requested Host DevChat ID', async () => {
    const honestHost = await generateIdentityKeypair('HonestHost');
    const impostorHost = await generateIdentityKeypair('ImpostorHost');
    const joiner = await generateIdentityKeypair('Joiner');
    const room = makeOwnedRoom(impostorHost);

    const limiter = new JoinAttemptRateLimiter();
    const replay = new AuthenticatedReplayCache();
    const pendingChallenges = new Map();
    const requestId = 'req-mismatch';
    const t0 = Date.now();

    const req = await createJoinRequest({
      identity: joiner,
      canonicalCode: room.joinCode,
      requestId,
      timestampMs: t0,
    });
    const ch = await buildJoinChallengePacket({
      room,
      hostIdentity: impostorHost,
      request: req,
      nowMs: t0,
    });
    pendingChallenges.set(`${joiner.authorId}:${requestId}`, {
      roomId: room.roomId,
      epoch: room.currentEpoch,
      joinerId: joiner.authorId,
      request: req,
      hostNonceHex: ch.packet.hostNonceHex,
      hostSecretScalarHex: ch.hostSecretScalarHex,
      hostShareHex: ch.packet.pakeShareBHex,
      joinerFingerprint: await computePublicKeyFingerprint(joiner.publicKeyJwk),
      receivedAtMs: t0,
      expiresAtMs: t0 + 90_000,
    });
    const authRes = await buildJoinAuthPacket({
      identity: joiner,
      canonicalCode: room.joinCode,
      challenge: ch.packet,
    });
    const hostAuth = await processIncomingJoinAuth({
      packet: authRes.packet,
      rooms: { [room.roomId]: room },
      hostId: impostorHost.authorId,
      rateLimiter: limiter,
      replayCache: replay,
      pendingChallenges,
    });
    expect(hostAuth.status).toBe('ok');
    if (hostAuth.status !== 'ok') return;

    const approval = await createHostJoinApproval({
      room,
      hostIdentity: impostorHost,
      request: req,
    });
    const accept = await buildJoinAcceptPacket({
      room,
      senderIdentity: impostorHost,
      request: req,
      approval,
      keyConfirmBHex: hostAuth.keyConfirmBHex,
    });

    const authVerdict = await authenticateIncomingJoinAccept({
      identity: joiner,
      packet: accept,
      pending: {
        canonicalCode: room.joinCode,
        expectedHostId: honestHost.authorId,
        expectedHostFingerprint: null,
        pake: {
          roomId: room.roomId,
          epoch: room.currentEpoch,
          hostNonceHex: ch.packet.hostNonceHex,
          joinerShareHex: authRes.packet.pakeShareAHex,
          hostShareHex: ch.packet.pakeShareBHex,
          joinerSharedPointHex: authRes.sharedPointHex,
        },
      },
      replayCache: replay,
    });
    expect(authVerdict).toEqual({ ok: false, reason: 'wrong_host_id' });
  });

  it('verifies host approval rejection packet and handles network/candidate refresh by Host DevChat ID', async () => {
    const host = await generateIdentityKeypair('Host');
    const joiner = await generateIdentityKeypair('Joiner');
    const room = makeOwnedRoom(host);

    const rejectPkt = await buildJoinRejectPacket({
      room,
      senderId: host.authorId,
      targetId: joiner.authorId,
      requestId: 'req-decline-1',
      reason: 'Join request declined by the room owner.',
      attemptsRemaining: 2,
    });
    expect(
      await verifyJoinRejectPacket({
        packet: rejectPkt,
        localJoinCode: room.joinCode,
      }),
    ).toBe(true);

    const dir = new PeerEndpointDirectory();
    const t1 = Date.now();
    const eid = 'c'.repeat(64);
    const upserted1 = dir.upsertRendezvousAnnouncement({
      announcement: {
        version: 1,
        authorId: host.authorId,
        endpointId: eid,
        relayUrl: 'https://relay.devchat.example',
        directAddrs: ['203.0.113.10:41740'],
        roomTags: ['0123456789abcdef0123456789abcdef'],
        issuedAtMs: t1,
        expiresAtMs: t1 + 180_000,
        nonce: 'n-1',
        signatureHex: 'd'.repeat(128),
      },
      nowMs: t1,
    });
    expect(upserted1.candidate?.authorId).toBe(host.authorId);

    const t2 = t1 + 10_000;
    const upserted2 = dir.upsertRendezvousAnnouncement({
      announcement: {
        version: 1,
        authorId: host.authorId,
        endpointId: eid,
        relayUrl: 'https://relay.devchat.example',
        directAddrs: ['198.51.100.77:41745'],
        roomTags: ['0123456789abcdef0123456789abcdef'],
        issuedAtMs: t2,
        expiresAtMs: t2 + 180_000,
        nonce: 'n-2',
        signatureHex: 'e'.repeat(128),
      },
      nowMs: t2,
    });
    expect(upserted2.candidate?.directAddrs).toEqual(['198.51.100.77:41745']);
    const selected = selectHostAnnouncement({
      announcements: [
        {
          version: 1,
          authorId: host.authorId,
          endpointId: eid,
          relayUrl: 'https://relay.devchat.example',
          directAddrs: ['198.51.100.77:41745'],
          roomTags: [],
          issuedAtMs: t2,
          expiresAtMs: t2 + 180_000,
          nonce: 'n-2',
          signatureHex: 'e'.repeat(128),
        },
      ],
      selfAuthorId: joiner.authorId,
      nowMs: t2,
    });
    expect(selected?.authorId).toBe(host.authorId);
    expect(selected?.relayUrl).toBe('https://relay.devchat.example');
  });
});
