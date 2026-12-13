import { validateLocalIdentityIntegrity } from './crypto';
import type { AuthorId, LocalIdentity, RoomData, RoomId } from './types';

export interface RestoredWorkspaceIsolationResult {
  identity: LocalIdentity;
  rooms: Record<RoomId, RoomData>;
  activeRoomId: RoomId | null;
  switchedAccount: boolean;
}

/**
 * Ensures a room's member entry for the local user can never be spoofed by
 * remote packets (always preserving local displayName, keypair, and non-forged role).
 */
export function sanitizeSelfMemberInRoom(
  room: RoomData,
  localIdentity: LocalIdentity,
): RoomData {
  const existing = room.members[localIdentity.authorId];
  if (!existing) return room;
  const safeRole =
    room.ownerId === localIdentity.authorId
      ? 'owner'
      : existing.role === 'owner'
        ? 'member'
        : existing.role;
  const needsUpdate =
    existing.displayName !== localIdentity.displayName ||
    existing.role !== safeRole ||
    existing.publicKeyJwk?.x !== localIdentity.publicKeyJwk.x ||
    existing.publicKeyJwk?.y !== localIdentity.publicKeyJwk.y;
  if (!needsUpdate) return room;
  return {
    ...room,
    members: {
      ...room.members,
      [localIdentity.authorId]: {
        ...existing,
        displayName: localIdentity.displayName,
        role: safeRole,
        publicKeyJwk: localIdentity.publicKeyJwk,
      },
    },
  };
}

/**
 * Enforces strict per-account workspace isolation when restoring or importing
 * an encrypted identity backup:
 * - Always verifies cryptographic keypair & authorId consistency.
 * - Preserves existing rooms ONLY when restoring the same account (`authorId` matches).
 * - Clears all rooms and active room selection when switching to a different `authorId`,
 *   preventing Account A's private rooms/history/keys from leaking under Account B.
 */
export async function isolateWorkspaceForRestoredIdentity(params: {
  previousIdentity: LocalIdentity | null;
  previousRooms?: Record<RoomId, RoomData>;
  previousActiveRoomId?: RoomId | null;
  restoredIdentity: unknown;
}): Promise<RestoredWorkspaceIsolationResult> {
  const check = await validateLocalIdentityIntegrity(params.restoredIdentity);
  if (!check.ok) {
    throw new Error(check.message);
  }
  const verified = check.identity;
  const sameAccount =
    params.previousIdentity !== null &&
    params.previousIdentity.authorId === verified.authorId;

  if (!sameAccount) {
    return {
      identity: verified,
      rooms: {},
      activeRoomId: null,
      switchedAccount: true,
    };
  }

  const sanitizedRooms: Record<RoomId, RoomData> = {};
  for (const [roomId, room] of Object.entries(params.previousRooms ?? {})) {
    sanitizedRooms[roomId] = sanitizeSelfMemberInRoom(room, verified);
  }

  return {
    identity: verified,
    rooms: sanitizedRooms,
    activeRoomId:
      params.previousActiveRoomId && sanitizedRooms[params.previousActiveRoomId]
        ? params.previousActiveRoomId
        : Object.keys(sanitizedRooms)[0] ?? null,
    switchedAccount: false,
  };
}
