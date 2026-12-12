import { describe, expect, it } from 'vitest';
import {
  JOIN_CODE_ALPHABET,
  deriveBlindedJoinCodeTag,
  formatGroupedCode,
  generateJoinCode,
  parseJoinCode,
} from './joinCode';

describe('joinCode - Task E canonical alphabet and cross-language vectors', () => {
  it('uses an exact 32-character power-of-2 alphabet matching Rust JOIN_ALPHABET', () => {
    expect(JOIN_CODE_ALPHABET).toBe('23456789ABCDEFGHJKLMNPQRSTUVWXYZ');
    expect(JOIN_CODE_ALPHABET.length).toBe(32);
    for (const excluded of ['0', '1', 'I', 'O']) {
      expect(JOIN_CODE_ALPHABET.includes(excluded)).toBe(false);
    }
    expect(JOIN_CODE_ALPHABET.includes('L')).toBe(true);
  });

  it('generates valid 12-character grouped codes that round-trip parseJoinCode', () => {
    for (let i = 0; i < 32; i += 1) {
      const code = generateJoinCode();
      expect(code).toMatch(/^[2-9A-HJ-NP-Z]{4}-[2-9A-HJ-NP-Z]{4}-[2-9A-HJ-NP-Z]{4}$/);
      const parsed = parseJoinCode(code);
      expect(parsed.ok).toBe(true);
      if (parsed.ok) {
        expect(parsed.grouped).toBe(code);
        expect(parsed.canonical.length).toBe(12);
        expect(formatGroupedCode(parsed.canonical)).toBe(code);
      }
    }
  });

  it('agrees with Rust on shared cross-language valid vectors (including L, lowercase, spaces)', () => {
    const validVectors: Array<[string, string, string]> = [
      ['7K2P-9QXM-4TDA', '7K2P9QXM4TDA', '7K2P-9QXM-4TDA'],
      ['abcd-efgh-jklm', 'ABCDEFGHJKLM', 'ABCD-EFGH-JKLM'],
      [' 2345 6789 lmnP ', '23456789LMNP', '2345-6789-LMNP'],
      ['qrSt-uVwX-yZ23', 'QRSTUVWXYZ23', 'QRST-UVWX-YZ23'],
    ];
    for (const [input, canonical, grouped] of validVectors) {
      const res = parseJoinCode(input);
      expect(res.ok).toBe(true);
      if (res.ok) {
        expect(res.canonical).toBe(canonical);
        expect(res.grouped).toBe(grouped);
      }
    }
  });

  it('agrees with Rust on shared invalid test vectors', () => {
    const invalidVectors = [
      '',
      '7K2P-9QXM-4TD',
      '7K2P-9QXM-4TDAA',
      '0BCD-EFGH-JKLM',
      '1BCD-EFGH-JKLM',
      'IBCD-EFGH-JKLM',
      'OBCD-EFGH-JKLM',
      '7K2P-9QXM-4TD!',
    ];
    for (const input of invalidVectors) {
      const res = parseJoinCode(input);
      expect(res.ok).toBe(false);
    }
  });

  it('derives a deterministic blinded 32-hex tag from grouped or canonical codes', async () => {
    const grouped = '7K2P-9QXM-4TDA';
    const canonical = '7K2P9QXM4TDA';
    const tag1 = await deriveBlindedJoinCodeTag(grouped);
    const tag2 = await deriveBlindedJoinCodeTag(canonical);
    const tagOther = await deriveBlindedJoinCodeTag('ABCD-EFGH-JKLM');

    expect(tag1).toMatch(/^[0-9a-f]{32}$/);
    expect(tag1).toBe(tag2);
    expect(tag1).not.toBe(tagOther);
    expect(tag1).not.toContain('7K2P');
    expect(tag1).not.toContain('9QXM');
  });
});
