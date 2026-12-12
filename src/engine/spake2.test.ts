import { describe, expect, it } from 'vitest';
import { p256 } from '@noble/curves/nist.js';
import {
  SPAKE2_SHARE_HEX_LENGTH,
  createSpake2HostChallenge,
  createSpake2HostNonce,
  createSpake2JoinerAuth,
  isValidSpake2ConfirmHex,
  isValidSpake2HostNonce,
  isValidSpake2ShareHex,
  verifySpake2HostConfirm,
  verifySpake2JoinerAuth,
} from './spake2';

const Point = p256.Point;

const CODE = '7K2P9QXM4TDA';
const ctx = { roomId: 'room-abc123', epoch: 3, hostId: 'host-1', joinerId: 'joiner-2' };

function runHandshake(
  code: string,
  context = ctx,
): {
  hostNonce: string;
  hostShare: string;
  hostConfirm: string;
  joinerShare: string;
  joinerConfirm: string;
} {
  const hostNonce = createSpake2HostNonce();
  const challenge = createSpake2HostChallenge(context, code, hostNonce);
  const auth = createSpake2JoinerAuth(context, code, hostNonce, challenge.shareHex);
  const verified = verifySpake2JoinerAuth(
    context,
    code,
    hostNonce,
    challenge.secretScalarHex,
    challenge.shareHex,
    auth.shareHex,
    auth.keyConfirmHex,
  );
  if (!verified.ok || !verified.keyConfirmHex) {
    throw new Error('handshake failed');
  }
  return {
    hostNonce,
    hostShare: challenge.shareHex,
    hostConfirm: verified.keyConfirmHex,
    joinerShare: auth.shareHex,
    joinerConfirm: auth.keyConfirmHex,
  };
}

describe('spake2 - RFC 9382 P-256 constants and helpers', () => {
  it('uses the RFC 9382 P-256 blinding generators on-curve', () => {
    expect(Point.fromHex('02886e2f97ace46e55ba9dd7242579f2993b64e16ef3dcab95afd497333d8fa12f').toBytes(true).length).toBe(33);
    expect(() =>
      Point.fromHex('03d8bbd6c639c62937b04d997f38c3770719c629d7014d49a24b4f98baa1292b49').assertValidity(),
    ).not.toThrow();
  });

  it('generates well-formed host nonces and validates share/confirm formats', () => {
    const nonce = createSpake2HostNonce();
    expect(isValidSpake2HostNonce(nonce)).toBe(true);
    expect(isValidSpake2HostNonce(nonce.slice(0, 63))).toBe(false);
    expect(isValidSpake2ShareHex('a'.repeat(SPAKE2_SHARE_HEX_LENGTH))).toBe(true);
    expect(isValidSpake2ShareHex('zz')).toBe(false);
    expect(isValidSpake2ConfirmHex('b'.repeat(64))).toBe(true);
    expect(isValidSpake2ConfirmHex('b'.repeat(63))).toBe(false);
  });
});

describe('spake2 - mutual authentication handshake', () => {
  it('completes a full handshake', () => {
    const session = runHandshake(CODE);
    expect(session.hostConfirm).toMatch(/^[0-9a-f]{64}$/);
    expect(session.joinerConfirm).toMatch(/^[0-9a-f]{64}$/);
  });

  it('verifies the host confirmation when the joiner retains its shared point', () => {
    const hostNonce = createSpake2HostNonce();
    const challenge = createSpake2HostChallenge(ctx, CODE, hostNonce);
    const auth = createSpake2JoinerAuth(ctx, CODE, hostNonce, challenge.shareHex);
    const hostVerified = verifySpake2JoinerAuth(
      ctx,
      CODE,
      hostNonce,
      challenge.secretScalarHex,
      challenge.shareHex,
      auth.shareHex,
      auth.keyConfirmHex,
    );
    expect(hostVerified.ok).toBe(true);
    expect(hostVerified.keyConfirmHex).toBeDefined();

    expect(
      verifySpake2HostConfirm(
        ctx,
        CODE,
        hostNonce,
        auth.shareHex,
        challenge.shareHex,
        auth.sharedPointHex,
        hostVerified.keyConfirmHex!,
      ),
    ).toBe(true);
  });

  it('rejects a joiner confirmation computed with the wrong code', () => {
    const hostNonce = createSpake2HostNonce();
    const challenge = createSpake2HostChallenge(ctx, CODE, hostNonce);
    const auth = createSpake2JoinerAuth(ctx, '4TDA7K2P9QXM', hostNonce, challenge.shareHex);
    const hostVerified = verifySpake2JoinerAuth(
      ctx,
      CODE,
      hostNonce,
      challenge.secretScalarHex,
      challenge.shareHex,
      auth.shareHex,
      auth.keyConfirmHex,
    );
    expect(hostVerified.ok).toBe(false);
  });

  it('rejects tampered joiner confirmations and malformed shares', () => {
    const session = runHandshake(CODE);
    const hostNonce = createSpake2HostNonce();
    const challenge = createSpake2HostChallenge(ctx, CODE, hostNonce);
    const flipped = (() => {
      const chars = session.joinerConfirm.split('');
      chars[0] = chars[0] === '0' ? '1' : '0';
      return chars.join('');
    })();
    const bad = verifySpake2JoinerAuth(
      ctx,
      CODE,
      hostNonce,
      challenge.secretScalarHex,
      challenge.shareHex,
      session.joinerShare,
      flipped,
    );
    expect(bad.ok).toBe(false);

    expect(
      verifySpake2JoinerAuth(
        ctx,
        CODE,
        hostNonce,
        challenge.secretScalarHex,
        challenge.shareHex,
        'zz',
        session.joinerConfirm,
      ).ok,
    ).toBe(false);
  });

  it('rejects a host share tampered after the challenge', () => {
    const hostNonce = createSpake2HostNonce();
    const challenge = createSpake2HostChallenge(ctx, CODE, hostNonce);
    const tamperedShare =
      challenge.shareHex.slice(0, 4) +
      (challenge.shareHex[4] === 'a' ? 'b' : 'a') +
      challenge.shareHex.slice(5);
    let auth: ReturnType<typeof createSpake2JoinerAuth> | null = null;
    try {
      auth = createSpake2JoinerAuth(ctx, CODE, hostNonce, tamperedShare);
    } catch {
      // A tampered share that no longer parses is rejected outright.
      return;
    }
    const hostVerified = verifySpake2JoinerAuth(
      ctx,
      CODE,
      hostNonce,
      challenge.secretScalarHex,
      challenge.shareHex,
      auth.shareHex,
      auth.keyConfirmHex,
    );
    expect(hostVerified.ok).toBe(false);
  });
});

describe('spake2 - transcript binding and replay resistance', () => {
  it('binds confirmations to the room id and epoch', () => {
    const session = runHandshake(CODE);
    const hostNonce = createSpake2HostNonce();
    const otherRoomCtx = { ...ctx, roomId: 'other-room-999', epoch: 4 };
    const challenge = createSpake2HostChallenge(otherRoomCtx, CODE, hostNonce);
    const auth = createSpake2JoinerAuth(otherRoomCtx, CODE, hostNonce, challenge.shareHex);
    expect(
      verifySpake2JoinerAuth(
        ctx,
        CODE,
        hostNonce,
        challenge.secretScalarHex,
        challenge.shareHex,
        auth.shareHex,
        auth.keyConfirmHex,
      ).ok,
    ).toBe(false);
    void session;
  });

  it('rejects replaying a joiner confirmation into a fresh session', () => {
    const first = runHandshake(CODE);
    const hostNonce = createSpake2HostNonce();
    const challenge = createSpake2HostChallenge(ctx, CODE, hostNonce);
    expect(
      verifySpake2JoinerAuth(
        ctx,
        CODE,
        hostNonce,
        challenge.secretScalarHex,
        challenge.shareHex,
        first.joinerShare,
        first.joinerConfirm,
      ).ok,
    ).toBe(false);
  });

  it('rejects role confusion when shares are swapped', () => {
    const session = runHandshake(CODE);
    const hostNonce = createSpake2HostNonce();
    const challenge = createSpake2HostChallenge(ctx, CODE, hostNonce);
    expect(
      verifySpake2JoinerAuth(
        ctx,
        CODE,
        hostNonce,
        challenge.secretScalarHex,
        challenge.shareHex,
        session.hostShare, // host share replayed as the joiner share
        session.joinerConfirm,
      ).ok,
    ).toBe(false);
  });

  it('rejects an invalid host nonce on both roles', () => {
    expect(() => createSpake2HostChallenge(ctx, CODE, 'nope')).toThrow();
    expect(() => createSpake2JoinerAuth(ctx, CODE, 'nope', 'a'.repeat(66))).toThrow();
  });
});
