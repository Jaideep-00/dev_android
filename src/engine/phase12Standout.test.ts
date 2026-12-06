import { describe, expect, it } from 'vitest';
import {
  generateIdentityKeypair,
  randomRoomId,
} from './crypto';
import { validateOutgoingFileCandidate } from './fileTransfer';
import { validateLanWirePacket } from './lanChannel';
import { INITIAL_DIAGNOSTICS } from './seed';
import {
  DEFAULT_SECRET_SCAN_PREFS,
  SECRET_SCAN_DISCLAIMER,
  buildLabControlPacket,
  buildLocalhostShareRequest,
  buildLocalhostShareResponse,
  buildLocalhostShareRevoke,
  canManageLabAnnouncements,
  inspectGitDiffOrPatch,
  isGitDiffOrPatchFilename,
  scanForSensitiveSecrets,
  validateLocalhostShareInputs,
  verifyAndApplyLabControlPacket,
  verifyLocalhostSharePacket,
} from './standoutFeatures';
import {
  filterRoomMessagesByQuery,
  ingestMessage,
} from './sync';
import type { LocalIdentity, Member, Message, MessageKind, RoomData } from './types';

function makeMember(identity: LocalIdentity, role: Member['role']): Member {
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

function makeRoom(name: string, joinCode: string, owner: LocalIdentity, others: LocalIdentity[]): RoomData {
  const now = 1_700_000_000_000;
  const members: Record<string, Member> = {
    [owner.authorId]: makeMember(owner, 'owner'),
  };
  for (const peer of others) {
    members[peer.authorId] = makeMember(peer, 'member');
  }
  return {
    roomId: randomRoomId(),
    name,
    joinCode,
    ownerId: owner.authorId,
    currentEpoch: 1,
    inviteActive: true,
    inviteExpiresAtMs: null,
    muted: false,
    createdAtMs: now,
    joinedAtMs: now,
    lastReadHlc: { physicalMs: now, logical: 0 },
    unreadCount: 0,
    keys: {
      1: {
        epoch: 1,
        keyBase64: btoa('0123456789abcdef0123456789abcdef'),
        createdAtMs: now,
      },
    },
    members,
    logs: {},
    messages: {},
    clock: { physicalMs: now, logical: 0 },
    localNextSeq: 1,
  };
}

function makeSignedMessage(
  room: RoomData,
  authorId: string,
  sequence: number,
  kind: MessageKind,
  body: string,
): Message {
  return {
    id: `${authorId}:${sequence}`,
    roomId: room.roomId,
    authorId,
    authorName: room.members[authorId]?.displayName ?? 'Peer',
    sequence,
    epoch: room.currentEpoch,
    hlc: { physicalMs: 1_700_000_000_000 + sequence * 1000, logical: 0 },
    kind,
    body,
    ciphertextHex: 'aa'.repeat(32),
    signatureHex: 'bb'.repeat(64),
    verified: true,
    deliveredTo: 0,
  };
}

describe('Phase 12.1 — Git diff and patch inspection', () => {
  it('detects diff/patch files, reports summary stats + warnings, and preserves exact bytes', async () => {
    expect(isGitDiffOrPatchFilename('fix-bug.patch')).toBe(true);
    expect(isGitDiffOrPatchFilename('feature.DIFF')).toBe(true);
    expect(isGitDiffOrPatchFilename('notes.md')).toBe(false);

    const rawPatchText = [
      'diff --git a/src/auth.ts b/src/auth.ts',
      'index 1111111..2222222 100644',
      '--- a/src/auth.ts',
      '+++ b/src/auth.ts',
      '@@ -10,3 +10,4 @@ export function check() {',
      '-  return false;',
      '+  return verifyToken();',
      '+  // rm -rf /tmp/old-cache',
      'diff --git a/obsolete.sql b/obsolete.sql',
      'deleted file mode 100644',
      '--- a/obsolete.sql',
      '+++ /dev/null',
      '@@ -1 +0,0 @@',
      '-SELECT 1;',
    ].join('\n');

    const originalBytes = new TextEncoder().encode(rawPatchText);
    const snapshotCopy = new Uint8Array(originalBytes);

    const summary = inspectGitDiffOrPatch('update.patch', originalBytes);
    expect(summary.isPatch).toBe(true);
    expect(summary.changedFiles).toEqual(['src/auth.ts', 'obsolete.sql']);
    expect(summary.additions).toBe(2);
    expect(summary.deletions).toBe(2);
    expect(summary.hunks).toBe(2);
    expect(summary.destructiveWarnings.length).toBeGreaterThanOrEqual(2);
    expect(summary.previewText).toContain('diff --git a/src/auth.ts');

    expect(Array.from(originalBytes)).toEqual(Array.from(snapshotCopy));
    const validated = await validateOutgoingFileCandidate({
      rawName: 'update.patch',
      size: originalBytes.byteLength,
      mimeType: 'text/x-diff',
      bytes: originalBytes,
    });
    expect(validated.bytes).toEqual(snapshotCopy);

    const regularSummary = inspectGitDiffOrPatch(
      'readme.txt',
      new TextEncoder().encode('Hello DevChat team!'),
    );
    expect(regularSummary.isPatch).toBe(false);
  });
});

describe('Phase 12.2 — On-device secret & .env detection', () => {
  it('flags .env filenames, AWS keys, GitHub tokens, sk- keys, JWTs, PEM headers, and redacts matches', () => {
    const res = scanForSensitiveSecrets({
      filename: '.env.production',
      text: [
        'AWS_ACCESS_KEY_ID=AKIA1234567890ABCDEF',
        'GITHUB_TOKEN=ghp_1234567890abcdefghijklmnopqrstuvwxyz',
        'OPENAI_API_KEY=sk-proj-1234567890abcdefghijklmnop',
        'AUTH=Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.signaturepart',
        '-----BEGIN RSA PRIVATE KEY-----',
      ].join('\n'),
      prefs: DEFAULT_SECRET_SCAN_PREFS,
    });

    expect(res.hasWarnings).toBe(true);
    expect(res.disclaimer).toBe(SECRET_SCAN_DISCLAIMER);
    expect(res.findings.map((f) => f.category)).toEqual(
      expect.arrayContaining(['env_file', 'api_key', 'token', 'private_key']),
    );
    for (const f of res.findings) {
      expect(f.sampleRedacted).not.toContain('AKIA1234567890ABCDEF');
      expect(f.sampleRedacted).not.toContain('ghp_1234567890abcdefghijklmnopqrstuvwxyz');
    }
  });

  it('respects user secret scan settings toggles', () => {
    const disabled = scanForSensitiveSecrets({
      filename: '.env',
      text: 'AKIA1234567890ABCDEF',
      prefs: { enabled: false, detectEnvFiles: true },
    });
    expect(disabled.hasWarnings).toBe(false);
    expect(disabled.findings).toEqual([]);

    const noEnvFilenameCheck = scanForSensitiveSecrets({
      filename: '.env',
      text: 'PORT=5173',
      prefs: { enabled: true, detectEnvFiles: false },
    });
    expect(noEnvFilenameCheck.hasWarnings).toBe(false);
  });
});

describe('Phase 12.4 — Scoped localhost sharing verification & bounds', () => {
  it('rejects privileged ports, excessive durations, 0.0.0.0 exposure, and forged packets', async () => {
    expect(
      validateLocalhostShareInputs({ port: 80, durationMinutes: 15, label: 'HTTP' }).ok,
    ).toBe(false);
    expect(
      validateLocalhostShareInputs({ port: 70000, durationMinutes: 15, label: 'Bad' }).ok,
    ).toBe(false);
    expect(
      validateLocalhostShareInputs({ port: 5173, durationMinutes: 180, label: 'Long' }).ok,
    ).toBe(false);
    expect(
      validateLocalhostShareInputs({
        port: 5173,
        durationMinutes: 15,
        label: 'Wildcard',
        bindAllInterfaces: true,
      }).ok,
    ).toBe(false);

    const host = await generateIdentityKeypair('Host');
    const peer = await generateIdentityKeypair('Peer');
    const outsider = await generateIdentityKeypair('Outsider');
    const room = makeRoom('Local Preview Room', 'DEV-1234', host, [peer]);

    const req = await buildLocalhostShareRequest({
      room,
      senderIdentity: host,
      targetId: peer.authorId,
      port: 5173,
      durationMinutes: 30,
      label: 'Vite frontend',
    });
    expect(validateLanWirePacket(req)).toBe(true);
    expect(
      await verifyLocalhostSharePacket({
        room,
        localAuthorId: peer.authorId,
        packet: req,
      }),
    ).toBe(true);

    // Tampered port breaks signature verification
    expect(
      await verifyLocalhostSharePacket({
        room,
        localAuthorId: peer.authorId,
        packet: { ...req, port: 8080 },
      }),
    ).toBe(false);

    // Wrong target or outsider fails verification
    expect(
      await verifyLocalhostSharePacket({
        room,
        localAuthorId: outsider.authorId,
        packet: req,
      }),
    ).toBe(false);

    // Peer approves and host later revokes cleanly
    const resp = await buildLocalhostShareResponse({
      room,
      senderIdentity: peer,
      request: req,
      approved: true,
    });
    expect(validateLanWirePacket(resp)).toBe(true);
    expect(
      await verifyLocalhostSharePacket({
        room,
        localAuthorId: host.authorId,
        packet: resp,
      }),
    ).toBe(true);

    const revoke = await buildLocalhostShareRevoke({
      room,
      senderIdentity: host,
      targetId: peer.authorId,
      shareId: req.shareId,
      reason: 'Session finished',
    });
    expect(validateLanWirePacket(revoke)).toBe(true);
    expect(
      await verifyLocalhostSharePacket({
        room,
        localAuthorId: peer.authorId,
        packet: revoke,
      }),
    ).toBe(true);
  });
});

describe('Phase 12.5 — Lab Mode role-based announcements and submissions', () => {
  it('enforces owner/teacher permissions and tracks submitted -> reviewed transitions', async () => {
    const owner = await generateIdentityKeypair('Prof');
    const ta = await generateIdentityKeypair('TA');
    const student = await generateIdentityKeypair('Student');
    let room = makeRoom('Systems Lab 101', 'LAB-9999', owner, [ta, student]);

    // Non-owner cannot toggle Lab Mode or set teacher role
    await expect(
      buildLabControlPacket({
        room,
        senderIdentity: student,
        action: 'toggle_lab',
        enabled: true,
      }),
    ).rejects.toThrow();

    // Owner enables Lab Mode and promotes TA to teacher
    const enablePkt = await buildLabControlPacket({
      room,
      senderIdentity: owner,
      action: 'toggle_lab',
      enabled: true,
    });
    const enabledRes = await verifyAndApplyLabControlPacket({ room, packet: enablePkt });
    expect(enabledRes.ok).toBe(true);
    if (!enabledRes.ok) return;
    room = enabledRes.room;
    expect(room.labModeEnabled).toBe(true);

    const promotePkt = await buildLabControlPacket({
      room,
      senderIdentity: owner,
      action: 'set_role',
      targetMemberId: ta.authorId,
      targetRole: 'teacher',
    });
    const promoteRes = await verifyAndApplyLabControlPacket({ room, packet: promotePkt });
    expect(promoteRes.ok).toBe(true);
    if (!promoteRes.ok) return;
    room = promoteRes.room;

    expect(canManageLabAnnouncements(room, owner.authorId)).toBe(true);
    expect(canManageLabAnnouncements(room, ta.authorId)).toBe(true);
    expect(canManageLabAnnouncements(room, student.authorId)).toBe(false);

    // Student cannot sneak a lab_announcement into ingestMessage
    const studentSpoofAnnouncement = makeSignedMessage(
      room,
      student.authorId,
      1,
      { type: 'lab_announcement', title: 'Exam cancelled', assignmentId: 'lab-2' },
      'Spoofed',
    );
    const spoofIngest = ingestMessage(room, INITIAL_DIAGNOSTICS, studentSpoofAnnouncement, true, true);
    expect(spoofIngest.accepted).toBe(false);
    expect(spoofIngest.dropReason).toBe('invalid_signature');

    // Teacher announcement IS accepted
    const taAnnouncement = makeSignedMessage(
      room,
      ta.authorId,
      1,
      { type: 'lab_announcement', title: 'Lab 2 Rubric', assignmentId: 'lab-2' },
      'Submit your thread pool patch before 17:00.',
    );
    const taIngest = ingestMessage(room, INITIAL_DIAGNOSTICS, taAnnouncement, true, true);
    expect(taIngest.accepted).toBe(true);
    room = taIngest.room;

    // Student posts a lab_submission
    const studentSubmission = makeSignedMessage(
      room,
      student.authorId,
      1,
      { type: 'lab_submission', assignmentId: 'lab-2', status: 'submitted' },
      'Attached my lock-free queue benchmark results.',
    );
    const subIngest = ingestMessage(room, INITIAL_DIAGNOSTICS, studentSubmission, true, true);
    expect(subIngest.accepted).toBe(true);
    room = subIngest.room;

    // Plain student cannot mark submissions reviewed
    await expect(
      buildLabControlPacket({
        room,
        senderIdentity: student,
        action: 'review_submission',
        submissionMsgId: studentSubmission.id,
        status: 'reviewed',
      }),
    ).rejects.toThrow();

    // Teacher marks student's submission reviewed
    const reviewPkt = await buildLabControlPacket({
      room,
      senderIdentity: ta,
      action: 'review_submission',
      submissionMsgId: studentSubmission.id,
      status: 'reviewed',
    });
    expect(validateLanWirePacket(reviewPkt)).toBe(true);
    const reviewRes = await verifyAndApplyLabControlPacket({ room, packet: reviewPkt });
    expect(reviewRes.ok).toBe(true);
    if (!reviewRes.ok) return;
    room = reviewRes.room;

    expect(room.labSubmissions?.[studentSubmission.id]?.status).toBe('reviewed');
    const updatedMsg = room.messages[studentSubmission.id];
    expect(updatedMsg.kind.type === 'lab_submission' ? updatedMsg.kind.status : null).toBe(
      'reviewed',
    );

    // Search filter indexes lab_announcement & lab_submission titles/IDs
    const allMsgs = Object.values(room.messages);
    expect(filterRoomMessagesByQuery(allMsgs, 'Rubric').map((m) => m.id)).toEqual([
      taAnnouncement.id,
    ]);
    expect(filterRoomMessagesByQuery(allMsgs, 'lab-2').map((m) => m.id)).toEqual(
      expect.arrayContaining([taAnnouncement.id, studentSubmission.id]),
    );
  });
});
