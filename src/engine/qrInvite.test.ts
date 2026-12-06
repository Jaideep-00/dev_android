import { describe, expect, it } from 'vitest';
import { computePublicKeyFingerprint, generateIdentityKeypair } from './crypto';
import {
  createRoomInviteUri,
  createSignedRoomInviteUri,
  encodeQrMatrix,
  parseRoomInviteInput,
  validateSafeEndpointId,
  validateSafeRelayUrl,
  verifyAndParseRoomInviteInput,
} from './qrInvite';

const SAMPLE_FP = 'a'.repeat(64);
const SAMPLE_EID = 'b'.repeat(64);

describe('qrInvite - cross-network endpoint and relay validation', () => {
  it('round-trips devchat://join with endpointId and https relay URL while staying QR-encodable', () => {
    const payload = createRoomInviteUri({
      joinCode: '7K2P-9QXM-4TDA',
      hostFingerprint: SAMPLE_FP,
      roomName: 'Core Team',
      hostAddr: '192.168.1.42:41739',
      hostEndpointId: SAMPLE_EID,
      hostRelayUrl: 'https://relay.devchat.example',
    });

    expect(payload.uri).toContain(`eid=${SAMPLE_EID}`);
    expect(payload.uri).toContain('relay=https%3A%2F%2Frelay.devchat.example');

    const parsed = parseRoomInviteInput(payload.uri);
    expect(parsed.ok).toBe(true);
    if (parsed.ok) {
      expect(parsed.invite.canonicalCode).toBe('7K2P9QXM4TDA');
      expect(parsed.invite.hostFingerprint).toBe(SAMPLE_FP);
      expect(parsed.invite.hostAddr).toBe('192.168.1.42:41739');
      expect(parsed.invite.hostEndpointId).toBe(SAMPLE_EID);
      expect(parsed.invite.hostRelayUrl).toBe('https://relay.devchat.example');
    }

    const matrix = encodeQrMatrix(payload.uri);
    expect(matrix.version).toBeLessThanOrEqual(14);
    expect(matrix.modules.length).toBe(17 + matrix.version * 4);
  });

  it('rejects non-https relay URLs, malformed endpoint IDs, and key-leaking invite URLs', () => {
    expect(validateSafeRelayUrl('http://insecure.local')).toBeUndefined();
    expect(validateSafeRelayUrl('https://user:pass@relay.example')).toBeUndefined();
    expect(validateSafeRelayUrl('https://relay.example?token=1')).toBeUndefined();
    expect(validateSafeRelayUrl('https://relay.devchat.example')).toBe('https://relay.devchat.example');
    expect(validateSafeEndpointId('not-hex')).toBeUndefined();
    expect(validateSafeEndpointId(SAMPLE_EID.toUpperCase())).toBe(SAMPLE_EID);

    const badSecret = parseRoomInviteInput(
      `devchat://join?code=7K2P-9QXM-4TDA&fp=${SAMPLE_FP}&keyBase64=leak`,
    );
    expect(badSecret.ok).toBe(false);
  });

  it('creates, encodes, and verifies signed v2 QR invites and rejects expired, forged, or unsupported invites', async () => {
    const host = await generateIdentityKeypair('Alice Host');
    const fp = await computePublicKeyFingerprint(host.publicKeyJwk);
    const futureExp = Date.now() + 10 * 60_000;

    const signed = await createSignedRoomInviteUri({
      joinCode: '7K2P-9QXM-4TDA',
      hostFingerprint: fp,
      hostPublicKeyJwk: host.publicKeyJwk,
      hostPrivateKeyJwk: host.privateKeyJwk,
      inviterName: host.displayName,
      expiresAtMs: futureExp,
      roomName: 'Android P2P',
      hostEndpointId: SAMPLE_EID,
      hostRelayUrl: 'https://relay.devchat.example',
    });

    expect(signed.protocolVersion).toBe(2);
    expect(signed.uri).toContain('v=2');
    const matrix = encodeQrMatrix(signed.uri);
    expect(matrix.version).toBeLessThanOrEqual(20);
    expect(matrix.modules.length).toBe(17 + matrix.version * 4);

    const verified = await verifyAndParseRoomInviteInput(signed.uri, futureExp - 1000);
    expect(verified.ok).toBe(true);
    if (verified.ok) {
      expect(verified.invite.protocolVersion).toBe(2);
      expect(verified.invite.signatureValid).toBe(true);
      expect(verified.invite.inviterName).toBe('Alice Host');
      expect(verified.invite.roomName).toBe('Android P2P');
      expect(verified.invite.hostFingerprint).toBe(fp);
      expect(verified.invite.hostEndpointId).toBe(SAMPLE_EID);
    }

    // Reject expired invite
    const expired = await verifyAndParseRoomInviteInput(signed.uri, futureExp + 1);
    expect(expired.ok).toBe(false);

    // Reject tampered room name (forged payload)
    const tampered = signed.uri.replace('Android+P2P', 'Evil+Room');
    const forged = await verifyAndParseRoomInviteInput(tampered, futureExp - 1000);
    expect(forged.ok).toBe(false);

    // Reject unsupported protocol version
    const unsupportedVer = parseRoomInviteInput(signed.uri.replace('v=2', 'v=9'));
    expect(unsupportedVer.ok).toBe(false);

    // Reject unsafe non-devchat URL scheme
    const unsafeUrl = parseRoomInviteInput('https://evil.example/join?code=7K2P-9QXM-4TDA');
    expect(unsafeUrl.ok).toBe(false);
  });
});
