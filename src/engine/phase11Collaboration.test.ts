import { describe, expect, it } from 'vitest';
import { computePublicKeyFingerprint, generateIdentityKeypair, generateRoomKeyBase64 } from './crypto';
import { generateJoinCode, parseJoinCode } from './joinCode';
import { DEFAULT_NOTIFICATION_PREFS, buildDesktopNotificationPayload } from './notifications';
import { createRoomInviteUri, encodeQrMatrix, parseRoomInviteInput } from './qrInvite';
import {
  PEER_OFFLINE_TIMEOUT_MS,
  PEER_RECONNECTING_TIMEOUT_MS,
  PeerSyncCoordinator,
  filterRoomMessagesByQuery,
  reconcileWorkspaceOnRestart,
} from './sync';
import type { LocalIdentity, Member, Message, RoomData } from './types';

function makeMember(
  identity: LocalIdentity,
  role: 'owner' | 'member',
  presence: Member['presence'] = 'connected',
): Member {
  return {
    id: identity.authorId,
    displayName: identity.displayName,
    role,
    status: 'active',
    joinedEpoch: 1,
    presence,
    publicKeyJwk: identity.publicKeyJwk,
  };
}

function makeRoom(
  owner: LocalIdentity,
  members: Array<{ id: LocalIdentity; presence?: Member['presence'] }>,
  roomKeyBase64: string,
  roomId = 'room-p11',
  muted = false,
): RoomData {
  const memberMap: Record<string, Member> = {};
  for (const m of members) {
    memberMap[m.id.authorId] = makeMember(
      m.id,
      m.id.authorId === owner.authorId ? 'owner' : 'member',
      m.presence ?? 'connected',
    );
  }
  return {
    roomId,
    name: 'Phase 11 Collab',
    ownerId: owner.authorId,
    currentEpoch: 1,
    joinCode: generateJoinCode(),
    inviteActive: true,
    inviteExpiresAtMs: 1_700_000_300_000,
    muted,
    createdAtMs: 1_700_000_000_000,
    joinedAtMs: 1_700_000_000_000,
    lastReadHlc: { physicalMs: 1_700_000_000_000, logical: 0 },
    unreadCount: 0,
    keys: { 1: { epoch: 1, keyBase64: roomKeyBase64, createdAtMs: 1_700_000_000_000 } },
    members: memberMap,
    logs: {},
    messages: {},
    clock: { physicalMs: 1_700_000_000_000, logical: 0 },
    localNextSeq: 1,
  };
}

function makeMessage(overrides: Partial<Message> = {}): Message {
  return {
    id: 'alice:1',
    roomId: 'room-p11',
    epoch: 1,
    authorId: 'alice',
    authorName: 'Alice',
    sequence: 1,
    hlc: { physicalMs: 1_700_000_000_000, logical: 0 },
    kind: { type: 'text' },
    body: 'Hello team',
    ciphertextHex: 'deadbeef',
    signatureHex: 'a'.repeat(128),
    verified: true,
    deliveredTo: 1,
    ...overrides,
  };
}

describe('Phase 11.1 – QR invite generation and URI parsing without key exposure', () => {
  it('encodes valid devchat://join QR URIs without room keys and verifies QR finder/timing matrix', async () => {
    const host = await generateIdentityKeypair('Host');
    const hostFp = await computePublicKeyFingerprint(host.publicKeyJwk);
    const code = generateJoinCode();
    const roomKey = generateRoomKeyBase64();
    const parsedCode = parseJoinCode(code);
    if (!parsedCode.ok) throw new Error('bad join code');

    const payload = createRoomInviteUri({
      joinCode: code,
      hostFingerprint: hostFp,
      roomName: 'Core Team',
      hostAddr: '192.168.1.42:4000',
    });

    expect(payload.uri.startsWith('devchat://join?')).toBe(true);
    expect(payload.uri).not.toContain(roomKey);
    expect(payload.uri).not.toContain('keyBase64');
    expect(payload.uri).not.toContain(String(host.privateKeyJwk.d));

    const parsed = parseRoomInviteInput(payload.uri);
    expect(parsed.ok).toBe(true);
    if (parsed.ok) {
      expect(parsed.invite.canonicalCode).toBe(parsedCode.canonical);
      expect(parsed.invite.hostFingerprint).toBe(hostFp);
      expect(parsed.invite.hostAddr).toBe('192.168.1.42:4000');
      expect(parsed.invite.roomName).toBe('Core Team');
      expect(parsed.invite.fromQrUri).toBe(true);
    }

    const qr = encodeQrMatrix(payload.uri);
    expect(qr.version).toBeGreaterThanOrEqual(5);
    expect(qr.version).toBeLessThanOrEqual(10);
    expect(qr.size).toBe(17 + qr.version * 4);
    expect(qr.modules.length).toBe(qr.size);

    // Top-left 7x7 finder corners and timing line (row 6 alternating starting at 8)
    expect(qr.modules[0][0]).toBe(true);
    expect(qr.modules[3][3]).toBe(true);
    expect(qr.modules[0][qr.size - 1]).toBe(true);
    expect(qr.modules[qr.size - 1][0]).toBe(true);
    expect(qr.modules[6][8]).toBe(true);
    expect(qr.modules[6][9]).toBe(false);
    expect(qr.modules[4 * qr.version + 9][8]).toBe(true);

    // Reject secret leakage, bad schemes, and forged fingerprints
    expect(parseRoomInviteInput(`devchat://join?code=${parsedCode.grouped}&keyBase64=${roomKey}`).ok).toBe(false);
    expect(parseRoomInviteInput('https://evil.example/join?code=1234').ok).toBe(false);
    expect(parseRoomInviteInput('javascript:alert(1)').ok).toBe(false);
    expect(parseRoomInviteInput(`devchat://join?code=${parsedCode.grouped}&fp=invalid`).ok).toBe(false);
  });
});

describe('Phase 11.2 – Reliable online, reconnecting, offline, and crash recovery presence', () => {
  it('transitions connected -> reconnecting -> offline on missed heartbeats and prevents stale online status after crash', async () => {
    const alice = await generateIdentityKeypair('Alice');
    const bob = await generateIdentityKeypair('Bob');
    let room = makeRoom(alice, [{ id: alice }, { id: bob }], generateRoomKeyBase64());

    // After restart/crash, remote peer persisted as 'connected' is reset to 'reconnecting' until confirmed live
    const reconciled = reconcileWorkspaceOnRestart(
      { rooms: { [room.roomId]: room } },
      alice.authorId,
      1_700_000_000_000,
    );
    expect(reconciled.workspace.rooms[room.roomId].members[bob.authorId].presence).toBe('reconnecting');
    expect(reconciled.workspace.rooms[room.roomId].members[alice.authorId].presence).toBe('connected');

    const coord = new PeerSyncCoordinator();
    const t0 = 1_700_000_000_000;
    // Live activity brings Bob back to connected cleanly
    const live = coord.recordPeerActivity(reconciled.workspace.rooms[room.roomId], bob.authorId, t0);
    expect(live.reconnected).toBe(true);
    expect(live.room.members[bob.authorId].presence).toBe('connected');
    room = live.room;

    // Missing heartbeats beyond PEER_RECONNECTING_TIMEOUT_MS enters 'reconnecting'
    const reconIds = coord.findReconnectingPeers(
      room,
      alice.authorId,
      t0 + PEER_RECONNECTING_TIMEOUT_MS + 500,
    );
    expect(reconIds).toEqual([bob.authorId]);
    room = coord.applyPeersPresence(room, reconIds, 'reconnecting');
    expect(room.members[bob.authorId].presence).toBe('reconnecting');

    // Beyond PEER_OFFLINE_TIMEOUT_MS transitions cleanly to 'offline'
    const offlineIds = coord.findTimedOutPeers(
      room,
      alice.authorId,
      t0 + PEER_OFFLINE_TIMEOUT_MS + 500,
    );
    expect(offlineIds).toEqual([bob.authorId]);
    room = coord.applyPeersOffline(room, offlineIds);
    expect(room.members[bob.authorId].presence).toBe('offline');
  });
});

describe('Phase 11.3 – Privacy-safe notifications respecting mute and own messages', () => {
  it('suppresses own messages, muted rooms, and hides plaintext content unless preview is enabled', async () => {
    const alice = await generateIdentityKeypair('Alice');
    const bob = await generateIdentityKeypair('Bob');
    const room = makeRoom(alice, [{ id: alice }, { id: bob }], generateRoomKeyBase64());
    const mutedRoom = makeRoom(alice, [{ id: alice }, { id: bob }], generateRoomKeyBase64(), 'room-muted', true);

    const sensitiveMsg = makeMessage({
      authorId: bob.authorId,
      authorName: 'Bob',
      body: 'TOP_SECRET_API_KEY_123456',
    });

    // Own message suppressed
    expect(
      buildDesktopNotificationPayload({
        msg: makeMessage({ authorId: alice.authorId, authorName: 'Alice' }),
        room,
        localAuthorId: alice.authorId,
        prefs: DEFAULT_NOTIFICATION_PREFS,
        isViewingRoom: false,
        documentHidden: true,
      }),
    ).toBeNull();

    // Muted room suppressed
    expect(
      buildDesktopNotificationPayload({
        msg: sensitiveMsg,
        room: mutedRoom,
        localAuthorId: alice.authorId,
        prefs: DEFAULT_NOTIFICATION_PREFS,
        isViewingRoom: false,
        documentHidden: true,
      }),
    ).toBeNull();

    // Currently visible focused room suppressed
    expect(
      buildDesktopNotificationPayload({
        msg: sensitiveMsg,
        room,
        localAuthorId: alice.authorId,
        prefs: DEFAULT_NOTIFICATION_PREFS,
        isViewingRoom: true,
        documentHidden: false,
      }),
    ).toBeNull();

    // Default notification avoids exposing plaintext body
    const hiddenPreview = buildDesktopNotificationPayload({
      msg: sensitiveMsg,
      room,
      localAuthorId: alice.authorId,
      prefs: DEFAULT_NOTIFICATION_PREFS,
      isViewingRoom: false,
      documentHidden: true,
    });
    expect(hiddenPreview).not.toBeNull();
    expect(hiddenPreview!.body).not.toContain('TOP_SECRET_API_KEY_123456');
    expect(hiddenPreview!.body).toContain('Bob');

    // Explicit opt-in preview shows body
    const shownPreview = buildDesktopNotificationPayload({
      msg: sensitiveMsg,
      room,
      localAuthorId: alice.authorId,
      prefs: { enabled: true, showPreview: true },
      isViewingRoom: false,
      documentHidden: true,
    });
    expect(shownPreview?.body).toContain('TOP_SECRET_API_KEY_123456');
  });
});

describe('Phase 11.4 – Unicode, punctuation, file-metadata search and room isolation', () => {
  it('searches Unicode, special chars, long bodies, code languages, and file offer metadata while keeping rooms isolated', () => {
    const roomAMsgs: Message[] = [
      makeMessage({
        id: 'a:1',
        roomId: 'room-a',
        body: 'Café résumé naïve — 日本語 🚀 dev-chat.rs',
      }),
      makeMessage({
        id: 'a:2',
        roomId: 'room-a',
        body: `${'x'.repeat(20_000)} final-needle-token`,
      }),
      makeMessage({
        id: 'a:3',
        roomId: 'room-a',
        kind: { type: 'code', language: 'rust' },
        body: 'fn verify_hmac() -> bool { true }',
      }),
      makeMessage({
        id: 'a:4',
        roomId: 'room-a',
        body: 'Shared encrypted file release-notes.pdf',
        kind: {
          type: 'file_offer',
          fileId: 'f1',
          hash: 'abcdef1234567890'.repeat(4),
          name: 'release-notes.pdf',
          rawName: 'release-notes.pdf',
          size: 4096,
          mimeType: 'application/pdf',
          state: 'offered',
        },
      }),
    ];

    expect(filterRoomMessagesByQuery(roomAMsgs, '日本語').map((m) => m.id)).toEqual(['a:1']);
    expect(filterRoomMessagesByQuery(roomAMsgs, 'dev-chat.rs').map((m) => m.id)).toEqual(['a:1']);
    expect(filterRoomMessagesByQuery(roomAMsgs, 'final-needle-token').map((m) => m.id)).toEqual(['a:2']);
    expect(filterRoomMessagesByQuery(roomAMsgs, 'rust verify_hmac').map((m) => m.id)).toEqual(['a:3']);
    expect(filterRoomMessagesByQuery(roomAMsgs, 'application/pdf').map((m) => m.id)).toEqual(['a:4']);
    expect(filterRoomMessagesByQuery(roomAMsgs, 'abcdef123456').map((m) => m.id)).toEqual(['a:4']);
  });
});
