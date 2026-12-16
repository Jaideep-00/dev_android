import { tickLocal } from './clock';
import { encryptRoomPayload, generateRoomKeyBase64 } from './crypto';
import { generateJoinCode } from './joinCode';
import {
  applyKeyRotation,
  buildKeyRotationPacket,
  verifyRoomDelegationAuthority,
  type KeyRotatePacket,
} from './keyExchangePackets';
import { EMERGENCY_REKEY_SENTINEL_ID } from './lanChannel';
import { computeMemberLogEntryHash, createSignedMemberLogEntry } from './memberLog';
import { signMessage } from './messageAuth';
import { createEmptyLogState, getActiveMemberCount, recordSequence } from './sync';
import type {
  AuthorId,
  Epoch,
  LocalIdentity,
  MemberLogEntry,
  Message,
  MessageKind,
  RoomData,
  RoomId,
  Sequence,
} from './types';

export interface MemberRemovalResult {
  ok: boolean;
  error?: string;
  rotationPacket?: KeyRotatePacket;
  systemMessage?: Message;
  memberLogEntry?: MemberLogEntry;
}

export type EmergencyRekeyResult = MemberRemovalResult;

export interface ExecuteEmergencyRekeyParams {
  roomId: RoomId;
  inFlightRooms: Set<RoomId>;
  getIdentity: () => LocalIdentity | null;
  getRoom: (roomId: RoomId) => RoomData | undefined;
  commitRoom: (
    roomId: RoomId,
    validateAndBuild: (latest: RoomData) => RoomData | null,
  ) => boolean;
  nowFn?: () => number;
  generateKey?: () => string;
  generateCode?: () => string;
  buildRotation?: typeof buildKeyRotationPacket;
  encryptPayload?: typeof encryptRoomPayload;
  signMsg?: typeof signMessage;
}

export interface ExecuteMemberRemovalParams extends ExecuteEmergencyRekeyParams {
  targetId: AuthorId;
}

function activeMemberIdsSignature(room: RoomData): string {
  return Object.values(room.members)
    .filter((m) => m.status === 'active')
    .map((m) => m.id)
    .sort()
    .join(',');
}

interface InternalRotationSpec {
  base: ExecuteEmergencyRekeyParams;
  rotationKind: 'member_removal' | 'emergency_rekey';
  targetId?: AuthorId;
  busyMessage: string;
  abortMessage: string;
}

async function executeEpochRotation(
  spec: InternalRotationSpec,
): Promise<MemberRemovalResult> {
  const {
    roomId,
    inFlightRooms,
    getIdentity,
    getRoom,
    commitRoom,
  } = spec.base;

  if (inFlightRooms.has(roomId)) {
    return { ok: false, error: spec.busyMessage };
  }
  inFlightRooms.add(roomId);

  try {
    const identity = getIdentity();
    if (!identity) {
      return { ok: false, error: 'Local identity is not initialized.' };
    }

    const snapshot = getRoom(roomId);
    if (!snapshot) {
      return { ok: false, error: 'Room not found.' };
    }
    const selfMember = snapshot.members[identity.authorId];
    if (!selfMember || selfMember.status !== 'active') {
      return {
        ok: false,
        error:
          spec.rotationKind === 'member_removal'
            ? 'Removed members cannot remove other members.'
            : 'Removed members cannot perform an emergency room re-key.',
      };
    }
    const requiredPerm = spec.rotationKind === 'member_removal' ? 'remove_member' : 'rotate_keys';
    const auth = await verifyRoomDelegationAuthority({
      room: snapshot,
      actorId: identity.authorId,
      requiredPermission: requiredPerm,
    });
    if (!auth.ok) {
      return {
        ok: false,
        error:
          spec.rotationKind === 'member_removal'
            ? 'Only the room owner or a delegated Admin can remove members.'
            : 'Only the room owner or a delegated Admin can perform an emergency room re-key.',
      };
    }

    let removedDisplayName = '';
    const targetId = spec.targetId;
    if (spec.rotationKind === 'member_removal') {
      if (!targetId || targetId === snapshot.ownerId) {
        return { ok: false, error: 'The room owner cannot be removed.' };
      }
      const target = snapshot.members[targetId];
      if (!target || target.status !== 'active') {
        return { ok: false, error: 'Member is not active in this room.' };
      }
      if (target.role === 'admin' && !auth.isOwner) {
        return { ok: false, error: 'Only the room owner can remove an Admin.' };
      }
      removedDisplayName = target.displayName;
    }

    const expectedEpoch: Epoch = snapshot.currentEpoch;
    const expectedSeq: Sequence = snapshot.localNextSeq;
    const expectedActiveSig = activeMemberIdsSignature(snapshot);
    const newEpoch = expectedEpoch + 1;

    const newKey = (spec.base.generateKey ?? generateRoomKeyBase64)();
    const newCode = (spec.base.generateCode ?? generateJoinCode)();
    const now = (spec.base.nowFn ?? Date.now)();
    const hlc = tickLocal(snapshot.clock, now);

    const wireRemovedMemberId =
      spec.rotationKind === 'member_removal' && targetId
        ? targetId
        : EMERGENCY_REKEY_SENTINEL_ID;

    const buildRotation = spec.base.buildRotation ?? buildKeyRotationPacket;
    const rotationPacket = await buildRotation({
      room: snapshot,
      senderIdentity: identity,
      removedMemberId: wireRemovedMemberId,
      rotationKind: spec.rotationKind,
      newEpoch,
      newKeyBase64: newKey,
      newJoinCode: newCode,
    });

    const body =
      spec.rotationKind === 'member_removal'
        ? `${removedDisplayName} was removed by ${identity.displayName}. Room key rotated to Epoch ${newEpoch} and join code reset.`
        : `Emergency room re-key triggered by ${identity.displayName}. Fresh room key issued at Epoch ${newEpoch} and join code reset.`;
    const kind: MessageKind =
      spec.rotationKind === 'member_removal'
        ? { type: 'system_removal', removedName: removedDisplayName, newEpoch }
        : { type: 'system_code_reset', epoch: newEpoch };

    const aad = `${snapshot.roomId}:${newEpoch}:${identity.authorId}:${expectedSeq}`;
    const encryptPayload = spec.base.encryptPayload ?? encryptRoomPayload;
    const ciphertextHex = await encryptPayload(newKey, aad, body);

    const activeCount = getActiveMemberCount(snapshot);
    const sysMsg: Message = {
      id: `${identity.authorId}:${expectedSeq}`,
      roomId: snapshot.roomId,
      epoch: newEpoch,
      authorId: identity.authorId,
      authorName: 'system',
      sequence: expectedSeq,
      hlc,
      kind,
      body,
      ciphertextHex,
      signatureHex: '',
      verified: true,
      deliveredTo: Math.max(
        1,
        spec.rotationKind === 'member_removal' ? activeCount - 1 : activeCount,
      ),
    };
    const signMsg = spec.base.signMsg ?? signMessage;
    sysMsg.signatureHex = await signMsg(identity.privateKeyJwk, sysMsg);

    const expectedLogLength = snapshot.memberLog?.length ?? 0;
    const removalLogEntry =
      spec.rotationKind === 'member_removal' && targetId
        ? await createSignedMemberLogEntry({
            room: snapshot,
            actorIdentity: identity,
            operation: 'remove_member',
            targetMemberId: targetId,
            epoch: newEpoch,
            timestampMs: now,
          })
        : undefined;

    const pendingAckIds = Object.values(snapshot.members)
      .filter(
        (m) =>
          m.status === 'active' &&
          m.id !== identity.authorId &&
          (spec.rotationKind !== 'member_removal' || m.id !== targetId),
      )
      .map((m) => m.id);

    const committed = commitRoom(roomId, (latest) => {
      const latestActor = latest.members[identity.authorId];
      if (!latestActor || latestActor.status !== 'active') return null;
      if (latest.ownerId !== identity.authorId) {
        const del = latest.adminDelegations?.[identity.authorId];
        if (
          latestActor.role !== 'admin' ||
          !del ||
          del.status === 'revoked' ||
          (del.version ?? 1) <= (latest.revokedDelegationVersions?.[identity.authorId] ?? 0) ||
          !del.permissions.includes(requiredPerm)
        ) {
          return null;
        }
      }
      if (
        spec.rotationKind === 'member_removal' &&
        (!targetId || latest.members[targetId]?.status !== 'active')
      ) {
        return null;
      }
      if (latest.currentEpoch !== expectedEpoch) return null;
      if (latest.localNextSeq !== expectedSeq) return null;
      if (activeMemberIdsSignature(latest) !== expectedActiveSig) return null;
      if (removalLogEntry && (latest.memberLog?.length ?? 0) !== expectedLogLength) return null;

      const rotated = applyKeyRotation(
        latest,
        {
          roomId,
          fromEpoch: expectedEpoch,
          newEpoch,
          keyBase64: newKey,
          joinCode: newCode,
          removedMemberId: wireRemovedMemberId,
          rotationKind: spec.rotationKind,
        },
        now,
        { packet: rotationPacket, pendingAckIds },
      );
      if (rotated.currentEpoch !== newEpoch) return null;

      const nextLog = recordSequence(
        rotated.logs[identity.authorId] ?? createEmptyLogState(),
        expectedSeq,
      ).next;

      return {
        ...rotated,
        ...(removalLogEntry
          ? {
              memberLog: [...(rotated.memberLog ?? []), removalLogEntry],
              memberLogHeadHash: computeMemberLogEntryHash(removalLogEntry),
            }
          : {}),
        clock: hlc,
        localNextSeq: expectedSeq + 1,
        logs: { ...rotated.logs, [identity.authorId]: nextLog },
        messages: { ...rotated.messages, [sysMsg.id]: sysMsg },
      };
    });

    if (!committed) {
      return {
        ok: false,
        error: spec.abortMessage,
      };
    }

    return {
      ok: true,
      rotationPacket,
      systemMessage: sysMsg,
      ...(removalLogEntry ? { memberLogEntry: removalLogEntry } : {}),
    };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : 'Unable to rotate the room key.',
    };
  } finally {
    inFlightRooms.delete(roomId);
  }
}

/**
 * Coordinates an atomic, concurrency-safe member removal and key rotation.
 *
 * Ensures only one removal runs per room at a time, re-validates epoch,
 * sequence, and active membership immediately before committing, and never
 * emits packets unless the local room transition committed cleanly.
 */
export async function executeMemberRemoval(
  params: ExecuteMemberRemovalParams,
): Promise<MemberRemovalResult> {
  return executeEpochRotation({
    base: params,
    rotationKind: 'member_removal',
    targetId: params.targetId,
    busyMessage: 'A member removal is already in progress for this room.',
    abortMessage: 'Room state changed while rotating keys; member removal was aborted.',
  });
}

/**
 * Coordinates an atomic, owner-triggered emergency room re-key.
 *
 * Shares the per-room lock with member removal, generates a fresh AES-256
 * room key and join code at `currentEpoch + 1`, excludes already-removed
 * members automatically, and returns packets only after atomic commit.
 */
export async function executeEmergencyRekey(
  params: ExecuteEmergencyRekeyParams,
): Promise<EmergencyRekeyResult> {
  return executeEpochRotation({
    base: params,
    rotationKind: 'emergency_rekey',
    busyMessage: 'A key rotation is already in progress for this room.',
    abortMessage: 'Room state changed while rotating keys; emergency re-key was aborted.',
  });
}
