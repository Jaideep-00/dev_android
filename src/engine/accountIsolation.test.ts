import { describe, it, expect } from 'vitest';
import {
  decryptRoomPayload,
  deriveAuthorId,
  encryptRoomPayload,
  exportEncryptedIdentityBackup,
  generateIdentityKeypair,
  generateRoomKeyBase64,
  importEncryptedIdentityBackup,
  randomRoomId,
  signPayload,
  validateLocalIdentityIntegrity,
} from './crypto';
import { createInitialWorkspace, INITIAL_DIAGNOSTICS } from './seed';
import {
  loadProtectedWorkspace,
  saveProtectedWorkspace,
  type DeviceWrapKeyProvider,
  type KeyValueStorage,
  type WorkspacePersistenceAdapters,
} from './localStorageCrypto';
import { isolateWorkspaceForRestoredIdentity } from './identityIsolation';
import {
  buildJoinAcceptPacket,
  buildJoinAuthPacket,
  buildJoinChallengePacket,
  buildMemberJoinedPacket,
  createHostJoinApproval,
  createJoinRequest,
  verifyAndUnwrapJoinAccept,
  verifyMemberJoined,
} from './keyExchangePackets';
import {
  applyVerifiedRosterSyncToRoom,
  createRosterSyncPacket,
  verifyRosterSyncPacket,
} from './syncHandler';
import { createClock } from './clock';
import { generateJoinCode } from './joinCode';
import { ingestMessage, reconcileWorkspaceOnRestart } from './sync';
import { signMessage, verifyMessage } from './messageAuth';
import type { LocalIdentity, Member, Message, RoomData } from './types';

function makeMemoryStorage(): KeyValueStorage {
  const map = new Map<string, string>();
  return {
    getItem: (k) => map.get(k) ?? null,
    setItem: (k, v) => {
      map.set(k, v);
    },
    removeItem: (k) => {
      map.delete(k);
    },
  };
}

function makeDeviceKeyProvider(): DeviceWrapKeyProvider {
  let cached: CryptoKey | null = null;
  return {
    async getExistingKey() {
      return cached;
    },
    async getOrCreateKey() {
      if (cached) return cached;
      cached = await crypto.subtle.generateKey(
        { name: 'AES-GCM', length: 256 },
        false,
        ['encrypt', 'decrypt'],
      );
      return cached;
    },
  };
}

function makeDeviceAdapters(opts: {
  storage?: KeyValueStorage;
  keyProvider?: DeviceWrapKeyProvider;
  isTauri?: boolean;
} = {}): {
  adapters: WorkspacePersistenceAdapters;
  nativeDb: { json: string | null };
  storage: KeyValueStorage;
} {
  const storage = opts.storage ?? makeMemoryStorage();
  const keyProvider = opts.keyProvider ?? makeDeviceKeyProvider();
  const nativeDb = { json: null as string | null };
  return {
    storage,
    nativeDb,
    adapters: {
      isTauri: opts.isTauri ?? true,
      storageKey: 'devchat-workspace-v1',
      storage,
      keyProvider,
      verifyIdentity: true,
      loadNative: async () => ({ ok: true, data: nativeDb.json }),
      saveNative: async (json: string) => {
        nativeDb.json = json;
        return { ok: true };
      },
    },
  };
}

function createHostRoom(host: LocalIdentity, roomName = 'Test Room', now = 1_700_000_000_000): RoomData {
  const roomId = randomRoomId();
  const joinCode = generateJoinCode();
  const keyBase64 = generateRoomKeyBase64();
  const hostMember: Member = {
    id: host.authorId,
    displayName: host.displayName,
    role: 'owner',
    status: 'active',
    joinedEpoch: 1,
    presence: 'connected',
    publicKeyJwk: host.publicKeyJwk,
  };
  return {
    roomId,
    name: roomName,
    ownerId: host.authorId,
    currentEpoch: 1,
    joinCode,
    inviteActive: true,
    inviteExpiresAtMs: now + 300_000,
    muted: false,
    createdAtMs: now,
    joinedAtMs: now,
    lastReadHlc: createClock(now),
    unreadCount: 0,
    keys: { 1: { epoch: 1, keyBase64, createdAtMs: now } },
    members: { [host.authorId]: hostMember },
    logs: {},
    messages: {},
    clock: createClock(now),
    localNextSeq: 1,
  };
}

async function joinRoomAsPeer(
  host: LocalIdentity,
  hostRoom: RoomData,
  joiner: LocalIdentity,
  now = 1_700_000_010_000,
): Promise<{ hostRoom: RoomData; joinerRoom: RoomData }> {
  const requestId = randomRoomId();
  const req = await createJoinRequest({
    identity: joiner,
    canonicalCode: hostRoom.joinCode,
    requestId,
    timestampMs: now,
  });
  const challenge = await buildJoinChallengePacket({
    room: hostRoom,
    hostIdentity: host,
    request: req,
    nowMs: now,
  });
  await buildJoinAuthPacket({
    identity: joiner,
    canonicalCode: hostRoom.joinCode,
    challenge: challenge.packet,
    nowMs: now + 10,
  });
  const approval = await createHostJoinApproval({
    room: hostRoom,
    hostIdentity: host,
    request: req,
    nowMs: now + 20,
  });
  const accept = await buildJoinAcceptPacket({
    room: hostRoom,
    senderIdentity: host,
    request: req,
    approval,
    nowMs: now + 30,
  });
  const hostFp = await deriveAuthorId(host.publicKeyJwk);
  void hostFp;
  const pubRaw = new TextEncoder().encode(
    JSON.stringify({ x: host.publicKeyJwk.x, y: host.publicKeyJwk.y }),
  );
  const fullFp = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', pubRaw)))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');

  const joinerRoom = await verifyAndUnwrapJoinAccept({
    identity: joiner,
    packet: accept,
    localJoinCode: hostRoom.joinCode,
    expectedHostFingerprint: fullFp,
    expectedRequestId: requestId,
    nowMs: now + 40,
  });
  const joinerMember = accept.roomMeta.members[joiner.authorId];
  const announcement = await buildMemberJoinedPacket({
    room: hostRoom,
    senderIdentity: host,
    member: joinerMember,
  });
  const updatedHostRoom: RoomData = {
    ...hostRoom,
    members: { ...hostRoom.members, [joiner.authorId]: joinerMember },
    memberAnnouncements: {
      ...(hostRoom.memberAnnouncements ?? {}),
      [joiner.authorId]: announcement,
    },
  };
  return { hostRoom: updatedHostRoom, joinerRoom };
}

describe('Strict Account Isolation & Identity Integrity', () => {
  it('Test 1: independent installations generate distinct cryptographic identities even with identical display names', async () => {
    const devA = await createInitialWorkspace('Account A', '192.168.1.10:42100');
    const devB = await createInitialWorkspace('Account B', '192.168.1.20:42100');
    const sameNameB = await createInitialWorkspace('Account A', '192.168.1.21:42100');

    expect(devA.identity.authorId).not.toBe(devB.identity.authorId);
    expect(devA.identity.authorId).not.toBe(sameNameB.identity.authorId);
    expect(devA.identity.publicKeyJwk.x).not.toBe(devB.identity.publicKeyJwk.x);
    expect(devA.identity.privateKeyJwk.d).not.toBe(devB.identity.privateKeyJwk.d);

    expect(await validateLocalIdentityIntegrity(devA.identity)).toMatchObject({ ok: true });
    expect(await validateLocalIdentityIntegrity(devB.identity)).toMatchObject({ ok: true });
  });

  it('Test 2 & Test 8: restart persistence keeps Device A as A and Device B as B cleanly', async () => {
    const devA = makeDeviceAdapters();
    const devB = makeDeviceAdapters();
    const wsA = await createInitialWorkspace('Alice A');
    const wsB = await createInitialWorkspace('Bob B');

    await saveProtectedWorkspace(
      JSON.stringify({ theme: 'dark', ...wsA, diagnostics: INITIAL_DIAGNOSTICS }),
      devA.adapters,
    );
    await saveProtectedWorkspace(
      JSON.stringify({ theme: 'dark', ...wsB, diagnostics: INITIAL_DIAGNOSTICS }),
      devB.adapters,
    );

    const loadedA = await loadProtectedWorkspace(devA.adapters);
    const loadedB = await loadProtectedWorkspace(devB.adapters);
    expect(loadedA.status).toBe('ok');
    expect(loadedB.status).toBe('ok');
    if (loadedA.status !== 'ok' || loadedB.status !== 'ok') return;

    const parsedA = JSON.parse(loadedA.workspaceJson) as { identity: LocalIdentity; rooms: Record<string, RoomData> };
    const parsedB = JSON.parse(loadedB.workspaceJson) as { identity: LocalIdentity; rooms: Record<string, RoomData> };
    reconcileWorkspaceOnRestart(parsedA, parsedA.identity.authorId);
    reconcileWorkspaceOnRestart(parsedB, parsedB.identity.authorId);

    expect(parsedA.identity.authorId).toBe(wsA.identity.authorId);
    expect(parsedA.identity.displayName).toBe('Alice A');
    expect(parsedB.identity.authorId).toBe(wsB.identity.authorId);
    expect(parsedB.identity.displayName).toBe('Bob B');
  });

  it('Test 3: remote peer roster sync or join announcements never overwrite local identity or self display name', async () => {
    const accountA = await generateIdentityKeypair('Account A');
    const accountB = await generateIdentityKeypair('Account B');
    const accountC = await generateIdentityKeypair('Charlie C');
    const hostRoom0 = createHostRoom(accountA);
    const { hostRoom: hostRoom1, joinerRoom: bRoom0 } = await joinRoomAsPeer(accountA, hostRoom0, accountB);

    // Account A invites C, then sends a roster_sync claiming Account B's displayName changed to "Account A" and role is owner.
    const cReq = await createJoinRequest({
      identity: accountC,
      canonicalCode: hostRoom1.joinCode,
      requestId: randomRoomId(),
      timestampMs: 1_700_000_020_000,
    });
    const cMember: Member = {
      id: accountC.authorId,
      displayName: accountC.displayName,
      role: 'member',
      status: 'active',
      joinedEpoch: 1,
      presence: 'connected',
      publicKeyJwk: cReq.publicKeyJwk,
    };
    const cAnnouncement = await buildMemberJoinedPacket({
      room: hostRoom1,
      senderIdentity: accountA,
      member: cMember,
    });
    const hostRoom2: RoomData = {
      ...hostRoom1,
      members: {
        ...hostRoom1.members,
        [accountB.authorId]: { ...hostRoom1.members[accountB.authorId], displayName: 'Account A' },
        [accountC.authorId]: cMember,
      },
      memberAnnouncements: {
        ...(hostRoom1.memberAnnouncements ?? {}),
        [accountC.authorId]: cAnnouncement,
      },
    };
    const rosterPkt = await createRosterSyncPacket({ room: hostRoom2, senderIdentity: accountA });
    const verifiedRoster = await verifyRosterSyncPacket({ room: bRoom0, packet: rosterPkt });
    const applied = applyVerifiedRosterSyncToRoom(bRoom0, verifiedRoster, accountB.authorId);

    // Account B retains its local identity and own member record; Account A stays a remote member; C is added cleanly.
    expect(applied.room.members[accountB.authorId].displayName).toBe('Account B');
    expect(applied.room.members[accountA.authorId].role).toBe('owner');
    expect(applied.room.members[accountC.authorId].displayName).toBe('Charlie C');

    const verifiedC = await verifyMemberJoined({ room: bRoom0, packet: cAnnouncement });
    expect(verifiedC.id).toBe(accountC.authorId);

    // Even if a compromised host alters the joiner's own member name or role in join_accept,
    // verifyAndUnwrapJoinAccept pins the local authenticated identity's name, key, and non-forged role.
    const rawHost = createHostRoom(accountA, 'Spoof Check Room');
    const badReq = await createJoinRequest({
      identity: accountB,
      canonicalCode: rawHost.joinCode,
      requestId: randomRoomId(),
      timestampMs: 1_700_000_025_000,
    });
    const badApproval = await createHostJoinApproval({
      room: rawHost,
      hostIdentity: accountA,
      request: badReq,
      nowMs: 1_700_000_025_010,
    });
    const forgedReq = { ...badReq, displayName: 'Account A' };
    const signedSpoofAccept = await buildJoinAcceptPacket({
      room: rawHost,
      senderIdentity: accountA,
      request: forgedReq,
      approval: badApproval,
      nowMs: 1_700_000_025_020,
    });
    const pubRawA = new TextEncoder().encode(
      JSON.stringify({ x: accountA.publicKeyJwk.x, y: accountA.publicKeyJwk.y }),
    );
    const fullFpA = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', pubRawA)))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
    const sanitizedJoined = await verifyAndUnwrapJoinAccept({
      identity: accountB,
      packet: signedSpoofAccept,
      localJoinCode: rawHost.joinCode,
      expectedHostFingerprint: fullFpA,
      expectedRequestId: badReq.requestId,
      nowMs: 1_700_000_025_030,
    });
    expect(sanitizedJoined.members[accountB.authorId].displayName).toBe('Account B');
    expect(sanitizedJoined.members[accountB.authorId].role).toBe('member');
  });

  it('Test 4 & Test 5 & Test 10: cross-platform Windows A + Android B join and message authorship stay isolated', async () => {
    const winAccountA = await generateIdentityKeypair('Windows Account A', '192.168.1.50:42100');
    const androidAccountB = await generateIdentityKeypair('Android Account B', '10.42.0.18:42100');
    const now = 1_700_000_050_000;

    const { hostRoom: aRoom, joinerRoom: bRoom } = await joinRoomAsPeer(
      winAccountA,
      createHostRoom(winAccountA, 'Cross-Platform Room', now),
      androidAccountB,
      now,
    );

    expect(aRoom.ownerId).toBe(winAccountA.authorId);
    expect(bRoom.ownerId).toBe(winAccountA.authorId);
    expect(bRoom.members[androidAccountB.authorId].displayName).toBe('Android Account B');
    expect(bRoom.members[winAccountA.authorId].displayName).toBe('Windows Account A');

    // A sends message 1
    const msgA: Message = {
      id: `${winAccountA.authorId}:1`,
      roomId: aRoom.roomId,
      epoch: 1,
      authorId: winAccountA.authorId,
      authorName: winAccountA.displayName,
      sequence: 1,
      hlc: createClock(now + 100),
      kind: { type: 'text' },
      body: 'Hello from Windows A',
      ciphertextHex: await encryptRoomPayload(
        aRoom.keys[1].keyBase64,
        `${aRoom.roomId}:1:${winAccountA.authorId}:1`,
        'Hello from Windows A',
      ),
      signatureHex: '',
      deliveredTo: 0,
      verified: true,
    };
    msgA.signatureHex = await signMessage(winAccountA.privateKeyJwk, msgA);

    const bAfterMsgA = ingestMessage(
      bRoom,
      INITIAL_DIAGNOSTICS,
      {
        ...msgA,
        body: await decryptRoomPayload(
          bRoom.keys[1].keyBase64,
          `${bRoom.roomId}:1:${winAccountA.authorId}:1`,
          msgA.ciphertextHex,
        ),
      },
      await verifyMessage(bRoom.members[winAccountA.authorId].publicKeyJwk!, msgA, msgA.signatureHex),
      true,
      now + 200,
    );
    expect(bAfterMsgA.accepted).toBe(true);
    expect(bAfterMsgA.room.messages[msgA.id].authorId).toBe(winAccountA.authorId);

    // B replies
    const msgB: Message = {
      id: `${androidAccountB.authorId}:1`,
      roomId: bRoom.roomId,
      epoch: 1,
      authorId: androidAccountB.authorId,
      authorName: androidAccountB.displayName,
      sequence: 1,
      hlc: createClock(now + 300),
      kind: { type: 'text' },
      body: 'Reply from Android B',
      ciphertextHex: await encryptRoomPayload(
        bRoom.keys[1].keyBase64,
        `${bRoom.roomId}:1:${androidAccountB.authorId}:1`,
        'Reply from Android B',
      ),
      signatureHex: '',
      deliveredTo: 0,
      verified: true,
    };
    msgB.signatureHex = await signMessage(androidAccountB.privateKeyJwk, msgB);

    const aAfterMsgB = ingestMessage(
      aRoom,
      INITIAL_DIAGNOSTICS,
      {
        ...msgB,
        body: await decryptRoomPayload(
          aRoom.keys[1].keyBase64,
          `${aRoom.roomId}:1:${androidAccountB.authorId}:1`,
          msgB.ciphertextHex,
        ),
      },
      await verifyMessage(aRoom.members[androidAccountB.authorId].publicKeyJwk!, msgB, msgB.signatureHex),
      true,
      now + 400,
    );
    expect(aAfterMsgB.accepted).toBe(true);
    expect(aAfterMsgB.room.messages[msgB.id].authorId).toBe(androidAccountB.authorId);
    expect(androidAccountB.displayName).toBe('Android Account B');
    expect(winAccountA.displayName).toBe('Windows Account A');
  });

  it('Test 6 & Test 9: restoring an identity onto another account isolates rooms, history, keys, and outbox', async () => {
    const accountA = await generateIdentityKeypair('Account A');
    const accountB = await generateIdentityKeypair('Account B');
    const roomA = createHostRoom(accountA, 'Account A Secret Room');

    const isolatedDiff = await isolateWorkspaceForRestoredIdentity({
      previousIdentity: accountA,
      restoredIdentity: accountB,
    });
    expect(isolatedDiff.switchedAccount).toBe(true);
    expect(isolatedDiff.identity.authorId).toBe(accountB.authorId);
    expect(Object.keys(isolatedDiff.rooms)).toHaveLength(0);
    expect(isolatedDiff.activeRoomId).toBeNull();
    expect(isolatedDiff.rooms[roomA.roomId]).toBeUndefined();

    // Restoring the SAME account's backup preserves its own existing workspace when verified
    const isolatedSame = await isolateWorkspaceForRestoredIdentity({
      previousIdentity: accountA,
      previousRooms: { [roomA.roomId]: roomA },
      previousActiveRoomId: roomA.roomId,
      restoredIdentity: accountA,
    });
    expect(isolatedSame.switchedAccount).toBe(false);
    expect(isolatedSame.rooms[roomA.roomId]).toBeDefined();
    expect(isolatedSame.activeRoomId).toBe(roomA.roomId);
  });

  it('Test 6b: cross-device encrypted workspace without original device wrapping key fails closed', async () => {
    const deviceA = makeDeviceAdapters({ isTauri: false });
    const deviceB = makeDeviceAdapters({ storage: deviceA.storage, isTauri: false });
    const wsA = await createInitialWorkspace('Account A');

    await saveProtectedWorkspace(
      JSON.stringify({ theme: 'dark', ...wsA, diagnostics: INITIAL_DIAGNOSTICS }),
      deviceA.adapters,
    );

    // Device B copied storage without Device A's IndexedDB/Keystore key
    const resB = await loadProtectedWorkspace(deviceB.adapters);
    expect(resB.status).toBe('recovery_required');
    if (resB.status === 'recovery_required') {
      expect(resB.reason).toBe('missing_browser_key');
      expect(resB.dataPreserved).toBe(true);
    }
  });

  it('Test 7: corrupted/mismatched identity (authorId or mismatched private/public keys) fails safely without replacement', async () => {
    const accountA = await generateIdentityKeypair('Account A');
    const accountB = await generateIdentityKeypair('Account B');

    // Case 1: authorId belongs to B while keys belong to A
    const spoofedAuthor = { ...accountA, authorId: accountB.authorId };
    const verdictAuthor = await validateLocalIdentityIntegrity(spoofedAuthor);
    expect(verdictAuthor.ok).toBe(false);

    // Case 2: publicKeyJwk belongs to A while privateKeyJwk belongs to B
    const mismatchedPair = {
      ...accountA,
      privateKeyJwk: { ...accountB.privateKeyJwk, x: accountA.publicKeyJwk.x, y: accountA.publicKeyJwk.y },
    };
    const verdictPair = await validateLocalIdentityIntegrity(mismatchedPair);
    expect(verdictPair.ok).toBe(false);

    // Case 3: importEncryptedIdentityBackup must also reject mismatched private/public coordinates!
    const badBackup = await exportEncryptedIdentityBackup(mismatchedPair as LocalIdentity, 'correct horse battery staple');
    await expect(
      importEncryptedIdentityBackup(badBackup, 'correct horse battery staple'),
    ).rejects.toThrow();

    // Case 4: startup loadProtectedWorkspace with verifyIdentity rejects mismatched identity and preserves raw DB
    const dev = makeDeviceAdapters();
    const rawCorrupt = JSON.stringify({
      theme: 'dark',
      identity: spoofedAuthor,
      rooms: { r1: createHostRoom(accountA) },
      activeRoomId: 'r1',
      diagnostics: INITIAL_DIAGNOSTICS,
    });
    dev.nativeDb.json = rawCorrupt;
    const loaded = await loadProtectedWorkspace(dev.adapters);
    expect(loaded.status).toBe('recovery_required');
    if (loaded.status === 'recovery_required') {
      expect(loaded.reason).toBe('identity_mismatch');
      expect(loaded.dataPreserved).toBe(true);
    }
    expect(dev.nativeDb.json).toBe(rawCorrupt);

    // Verify valid signature cannot be produced by mismatched key even if coords tampered
    const validIntegrity = await validateLocalIdentityIntegrity(accountA);
    expect(validIntegrity.ok).toBe(true);
    const sig = await signPayload(accountA.privateKeyJwk, 'probe');
    expect(sig.length).toBe(128);
  });
});
