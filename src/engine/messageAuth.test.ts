import { describe, it, expect, beforeAll } from 'vitest';
import {
  canonicalMessagePayload,
  signMessage,
  verifyMessage,
  type SignableMessageFields,
} from './messageAuth';
import { generateIdentityKeypair } from './crypto';
import type { LocalIdentity } from './types';

const baseFields: SignableMessageFields = {
  roomId: '0123456789abcdef0123456789abcdef',
  epoch: 1,
  authorId: 'author-alice',
  authorName: 'Alice',
  sequence: 7,
  hlc: { physicalMs: 1_700_000_000_000, logical: 3 },
  kind: { type: 'text' },
  ciphertextHex: 'deadbeef',
};

describe('messageAuth - canonical payload', () => {
  it('is deterministic for identical values regardless of property order', () => {
    const reordered = {
      ciphertextHex: baseFields.ciphertextHex,
      kind: baseFields.kind,
      hlc: { logical: baseFields.hlc.logical, physicalMs: baseFields.hlc.physicalMs },
      sequence: baseFields.sequence,
      authorName: baseFields.authorName,
      authorId: baseFields.authorId,
      epoch: baseFields.epoch,
      roomId: baseFields.roomId,
    } as SignableMessageFields;

    expect(canonicalMessagePayload(reordered)).toBe(canonicalMessagePayload(baseFields));
  });

  it('produces a stable, sorted JSON representation', () => {
    const payload = canonicalMessagePayload(baseFields);
    // Domain-separated and key-sorted, so roomId appears after kind and before sequence.
    expect(payload).toBe(
      'devchat:message:v1:{"authorId":"author-alice","authorName":"Alice",' +
        '"ciphertextHex":"deadbeef","epoch":1,' +
        '"hlc":{"logical":3,"physicalMs":1700000000000},"kind":{"type":"text"},' +
        '"roomId":"0123456789abcdef0123456789abcdef","sequence":7}',
    );
  });

  it('changes when each authenticated field changes', () => {
    const original = canonicalMessagePayload(baseFields);
    const mutations: Array<Partial<SignableMessageFields>> = [
      { roomId: 'ffffffffffffffffffffffffffffffff' },
      { epoch: 2 },
      { authorId: 'author-mallory' },
      { authorName: 'Mallory' },
      { sequence: 8 },
      { hlc: { physicalMs: 1_700_000_000_001, logical: 3 } },
      { hlc: { physicalMs: 1_700_000_000_000, logical: 4 } },
      { kind: { type: 'code', language: 'rust' } },
      { kind: { type: 'system_join', memberName: 'Alice' } },
      { ciphertextHex: 'deadbeee' },
    ];

    for (const mutation of mutations) {
      const mutated = canonicalMessagePayload({ ...baseFields, ...mutation });
      expect(mutated).not.toBe(original);
    }
  });

  it('covers the message kind contents', () => {
    const a = canonicalMessagePayload({
      ...baseFields,
      kind: { type: 'system_removal', removedName: 'Bob', newEpoch: 2 },
    });
    const b = canonicalMessagePayload({
      ...baseFields,
      kind: { type: 'system_removal', removedName: 'Bob', newEpoch: 3 },
    });
    expect(a).not.toBe(b);
  });
});

describe('messageAuth - signing and verification', () => {
  let alice: LocalIdentity;
  let mallory: LocalIdentity;
  let signature: string;

  beforeAll(async () => {
    alice = await generateIdentityKeypair('Alice');
    mallory = await generateIdentityKeypair('Mallory');
    signature = await signMessage(alice.privateKeyJwk, baseFields);
  });

  it('verifies a signature produced by the matching key', async () => {
    expect(await verifyMessage(alice.publicKeyJwk, baseFields, signature)).toBe(true);
  });

  it('rejects a signature from a different key', async () => {
    expect(await verifyMessage(mallory.publicKeyJwk, baseFields, signature)).toBe(false);
  });

  it('rejects a tampered signature', async () => {
    const tampered = signature.slice(0, -2) + (signature.endsWith('00') ? 'ff' : '00');
    expect(await verifyMessage(alice.publicKeyJwk, baseFields, tampered)).toBe(false);
  });

  it('rejects a malformed signature', async () => {
    expect(await verifyMessage(alice.publicKeyJwk, baseFields, 'not-hex')).toBe(false);
  });

  it('rejects when ciphertext is tampered after signing', async () => {
    const tampered = { ...baseFields, ciphertextHex: 'deadbeee' };
    expect(await verifyMessage(alice.publicKeyJwk, tampered, signature)).toBe(false);
  });

  it('rejects when any metadata field is tampered after signing', async () => {
    const mutations: Array<Partial<SignableMessageFields>> = [
      { roomId: 'ffffffffffffffffffffffffffffffff' },
      { epoch: 2 },
      { authorId: 'author-mallory' },
      { authorName: 'Mallory' },
      { sequence: 8 },
      { hlc: { physicalMs: 1_700_000_000_001, logical: 3 } },
      { hlc: { physicalMs: 1_700_000_000_000, logical: 4 } },
      { kind: { type: 'code', language: 'rust' } },
      { kind: { type: 'system_removal', removedName: 'Alice', newEpoch: 9 } },
    ];

    for (const mutation of mutations) {
      const tampered = { ...baseFields, ...mutation };
      expect(await verifyMessage(alice.publicKeyJwk, tampered, signature)).toBe(false);
    }
  });

  it('accepts a wire-shaped object (no body / no verified fields)', async () => {
    const wireShaped: SignableMessageFields = {
      roomId: baseFields.roomId,
      epoch: baseFields.epoch,
      authorId: baseFields.authorId,
      authorName: baseFields.authorName,
      sequence: baseFields.sequence,
      hlc: baseFields.hlc,
      kind: baseFields.kind,
      ciphertextHex: baseFields.ciphertextHex,
    };
    expect(await verifyMessage(alice.publicKeyJwk, wireShaped, signature)).toBe(true);
  });

  it('signs the same message to the same signature-independent verification result', async () => {
    const first = await signMessage(alice.privateKeyJwk, baseFields);
    const second = await signMessage(alice.privateKeyJwk, baseFields);
    expect(await verifyMessage(alice.publicKeyJwk, baseFields, first)).toBe(true);
    expect(await verifyMessage(alice.publicKeyJwk, baseFields, second)).toBe(true);
  });

  it('signs optional replyTo reference and rejects reply preview or target tampering', async () => {
    const withReply: SignableMessageFields = {
      ...baseFields,
      sequence: 8,
      replyTo: {
        messageId: `${alice.authorId}:7`,
        preview: 'Meet at 5pm',
        authorName: 'Alice',
        timestampMs: 1_700_000_000_000,
      },
    };
    const sig = await signMessage(alice.privateKeyJwk, withReply);
    expect(await verifyMessage(alice.publicKeyJwk, withReply, sig)).toBe(true);
    expect(
      await verifyMessage(
        alice.publicKeyJwk,
        {
          ...withReply,
          replyTo: { ...withReply.replyTo!, preview: 'Forged reply quote' },
        },
        sig,
      ),
    ).toBe(false);
    expect(
      await verifyMessage(
        alice.publicKeyJwk,
        {
          ...withReply,
          replyTo: { ...withReply.replyTo!, messageId: `${alice.authorId}:99` },
        },
        sig,
      ),
    ).toBe(false);
  });
});
