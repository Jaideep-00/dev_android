import { describe, expect, it } from 'vitest';
import { computePublicKeyFingerprint, generateIdentityKeypair, signPayload } from './crypto';
import { canonicalAdminDelegationPayload } from './messageAuth';
import {
  canMemberManageInvites,
  createRoomInviteUri,
  createSignedRoomInviteUri,
  encodeQrMatrix,
  parseRoomInviteInput,
  validateSafeEndpointId,
  validateSafeRelayUrl,
  verifyAndParseRoomInviteInput,
} from './qrInvite';
import type { RoomData } from './types';

const SAMPLE_FP = 'a'.repeat(64);
const SAMPLE_EID = 'b'.repeat(64);
const SAMPLE_ROOM_ID = '0123456789abcdef0123456789abcdef';

describe('qrInvite - cross-network endpoint and relay validation', () => {
  it('round-trips devchat://join with roomId, endpointId, rendezvous, and relay hints without LAN addr', () => {
    const payload = createRoomInviteUri({
      joinCode: '7K2P-9QXM-4TDA',
      roomId: SAMPLE_ROOM_ID,
      hostFingerprint: SAMPLE_FP,
      roomName: 'Core Team',
      hostEndpointId: SAMPLE_EID,
      hostRelayUrl: 'https://relay.devchat.example',
      rendezvousServer: 'rv.devchat.example:8443',
    });

    expect(payload.uri).toContain(`rid=${SAMPLE_ROOM_ID}`);
    expect(payload.uri).toContain(`eid=${SAMPLE_EID}`);
    expect(payload.uri).toContain('relay=https%3A%2F%2Frelay.devchat.example');
    expect(payload.uri).toContain('rv=rv.devchat.example%3A8443');

    const parsed = parseRoomInviteInput(payload.uri);
    expect(parsed.ok).toBe(true);
    if (parsed.ok) {
      expect(parsed.invite.canonicalCode).toBe('7K2P9QXM4TDA');
      expect(parsed.invite.roomId).toBe(SAMPLE_ROOM_ID);
      expect(parsed.invite.hostFingerprint).toBe(SAMPLE_FP);
      expect(parsed.invite.hostAddr).toBeUndefined();
      expect(parsed.invite.hostEndpointId).toBe(SAMPLE_EID);
      expect(parsed.invite.hostRelayUrl).toBe('https://relay.devchat.example');
      expect(parsed.invite.rendezvousServer).toBe('rv.devchat.example:8443');
    }

    const matrix = encodeQrMatrix(payload.uri);
    expect(matrix.version).toBeLessThanOrEqual(20);
    expect(matrix.modules.length).toBe(17 + matrix.version * 4);
  });

  it('rejects insecure relay URLs, malformed endpoint IDs, and secret-leaking invite URLs', () => {
    expect(validateSafeRelayUrl('http://insecure.local')).toBeUndefined();
    expect(validateSafeRelayUrl('https://user:pass@relay.example')).toBeUndefined();
    expect(validateSafeRelayUrl('turn:user:pass@turn.example:3478')).toBeUndefined();
    expect(validateSafeRelayUrl('https://relay.example?token=1')).toBeUndefined();
    expect(validateSafeRelayUrl('https://relay.devchat.example')).toBe('https://relay.devchat.example');
    expect(validateSafeRelayUrl('turn:turn.devchat.example:3478')).toBe('turn:turn.devchat.example:3478');
    expect(validateSafeEndpointId('not-hex')).toBeUndefined();
    expect(validateSafeEndpointId(SAMPLE_EID.toUpperCase())).toBe(SAMPLE_EID);

    const badSecret = parseRoomInviteInput(
      `devchat://join?code=7K2P-9QXM-4TDA&fp=${SAMPLE_FP}&keyBase64=leak`,
    );
    expect(badSecret.ok).toBe(false);
    const badRoomKey = parseRoomInviteInput(
      `devchat://join?code=7K2P-9QXM-4TDA&fp=${SAMPLE_FP}&roomKey=leak`,
    );
    expect(badRoomKey.ok).toBe(false);
  });

  it('signs and verifies v2 QR invites and rejects tampering, expiry, and replay', async () => {
    const keys = await generateIdentityKeypair('Alice');
    const fp = await computePublicKeyFingerprint(keys.publicKeyJwk);
    const now = Date.now();
    const signed = await createSignedRoomInviteUri({
      joinCode: '7K2P-9QXM-4TDA',
      roomId: SAMPLE_ROOM_ID,
      hostFingerprint: fp,
      hostPublicKeyJwk: keys.publicKeyJwk,
      hostPrivateKeyJwk: keys.privateKeyJwk,
      inviterName: 'Alice',
      roomName: 'CrossNet',
      hostEndpointId: SAMPLE_EID,
      hostRelayUrl: 'https://relay.devchat.example',
      rendezvousServer: 'rv.devchat.example:8443',
      expiresAtMs: now + 120_000,
    });

    expect(signed.uri).toContain('v=2');
    expect(encodeQrMatrix(signed.uri).version).toBeLessThanOrEqual(20);

    const verified = await verifyAndParseRoomInviteInput(signed.uri, now + 1_000);
    expect(verified.ok).toBe(true);
    if (verified.ok) {
      expect(verified.invite.protocolVersion).toBe(2);
      expect(verified.invite.signatureValid).toBe(true);
      expect(verified.invite.roomId).toBe(SAMPLE_ROOM_ID);
      expect(verified.invite.hostEndpointId).toBe(SAMPLE_EID);
      expect(verified.invite.hostRelayUrl).toBe('https://relay.devchat.example');
      expect(verified.invite.rendezvousServer).toBe('rv.devchat.example:8443');
      expect(verified.invite.inviteToken).toBeTruthy();

      const replayRes = await verifyAndParseRoomInviteInput(signed.uri, now + 1_000, {
        consumedTokens: new Set([verified.invite.inviteToken!]),
      });
      expect(replayRes.ok).toBe(false);
    }

    const tampered = signed.uri.replace(SAMPLE_EID, 'c'.repeat(64));
    const tamperedRes = await verifyAndParseRoomInviteInput(tampered, now + 1_000);
    expect(tamperedRes.ok).toBe(false);

    const expiredRes = await verifyAndParseRoomInviteInput(signed.uri, now + 240_000);
    expect(expiredRes.ok).toBe(false);
  });

  it('allows delegated Admins to sign QR invites, encodes dense QR matrices, and rejects unauthorized Admins', async () => {
    const owner = await generateIdentityKeypair('Owner');
    const admin = await generateIdentityKeypair('AdminBob');
    const intruder = await generateIdentityKeypair('MemberEve');
    const ownerFp = await computePublicKeyFingerprint(owner.publicKeyJwk);
    const now = Date.now();

    const delegationPayload = canonicalAdminDelegationPayload({
      roomId: SAMPLE_ROOM_ID,
      senderId: owner.authorId,
      adminId: admin.authorId,
      permissions: ['generate_invites', 'manage_join_requests'],
      issuedAtMs: now - 10_000,
      expiresAtMs: 0,
      version: 1,
    });
    const ownerSignatureHex = await signPayload(owner.privateKeyJwk, delegationPayload);

    const adminQr = await createSignedRoomInviteUri({
      joinCode: '7K2P-9QXM-4TDA',
      roomId: SAMPLE_ROOM_ID,
      hostFingerprint: ownerFp,
      hostPublicKeyJwk: admin.publicKeyJwk,
      hostPrivateKeyJwk: admin.privateKeyJwk,
      inviterRole: 'admin',
      adminDelegation: {
        version: 1,
        permissions: ['generate_invites', 'manage_join_requests'],
        issuedAtMs: now - 10_000,
        expiresAtMs: 0,
        ownerSignatureHex,
        ownerPublicKeyJwk: owner.publicKeyJwk,
      },
      inviterName: 'AdminBob',
      roomName: 'AdminRoom',
      hostEndpointId: SAMPLE_EID,
      hostRelayUrl: 'https://relay.devchat.example',
      rendezvousServer: 'rv.devchat.example:8443',
      expiresAtMs: now + 120_000,
    });

    const matrix = encodeQrMatrix(adminQr.uri);
    expect(matrix.version).toBeLessThanOrEqual(26);

    const verified = await verifyAndParseRoomInviteInput(adminQr.uri, now + 1_000);
    expect(verified.ok).toBe(true);
    if (verified.ok) {
      expect(verified.invite.inviterRole).toBe('admin');
      expect(verified.invite.signatureValid).toBe(true);
      expect(verified.invite.delegationValid).toBe(true);
    }

    // Tamper delegation signature -> forged admin delegation must be rejected
    const forgedAdminQr = adminQr.uri.replace(/&ds=[^&]+/, `&ds=${'A'.repeat(86)}`);
    const forgedRes = await verifyAndParseRoomInviteInput(forgedAdminQr, now + 1_000);
    expect(forgedRes.ok).toBe(false);

    // Role gating check for Members vs Owner vs delegated Admin
    const mockRoom = {
      roomId: SAMPLE_ROOM_ID,
      ownerId: owner.authorId,
      members: {
        [owner.authorId]: {
          id: owner.authorId,
          displayName: 'Owner',
          role: 'owner',
          status: 'active',
          joinedEpoch: 1,
          presence: 'connected',
          publicKeyJwk: owner.publicKeyJwk,
        },
        [admin.authorId]: {
          id: admin.authorId,
          displayName: 'AdminBob',
          role: 'admin',
          status: 'active',
          joinedEpoch: 1,
          presence: 'connected',
          publicKeyJwk: admin.publicKeyJwk,
        },
        [intruder.authorId]: {
          id: intruder.authorId,
          displayName: 'MemberEve',
          role: 'member',
          status: 'active',
          joinedEpoch: 1,
          presence: 'connected',
          publicKeyJwk: intruder.publicKeyJwk,
        },
      },
      adminDelegations: {
        [admin.authorId]: {
          adminId: admin.authorId,
          permissions: ['generate_invites'],
          version: 1,
          issuedAtMs: now - 10_000,
          expiresAtMs: 0,
          ownerSignatureHex,
          ownerFingerprint: ownerFp,
        },
      },
    } as unknown as RoomData;

    expect(canMemberManageInvites(mockRoom, owner.authorId, now)).toBe(true);
    expect(canMemberManageInvites(mockRoom, admin.authorId, now)).toBe(true);
    expect(canMemberManageInvites(mockRoom, intruder.authorId, now)).toBe(false);
  });
});
