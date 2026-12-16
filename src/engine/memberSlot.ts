import type { AuthorId, Member, MemberSlot, RoomData } from './types';

const NUMERIC_SLOT_PATTERN = /^[1-9]\d{0,5}$/;

/** Validates whether a raw slot label is `'host'` or a positive decimal integer (`'1'`, `'2'`, ...). */
export function isValidMemberSlot(value: unknown): value is MemberSlot {
  return value === 'host' || (typeof value === 'string' && NUMERIC_SLOT_PATTERN.test(value));
}

/** Parses a positive numeric member slot (`'1'` -> `1`), returning `null` for `'host'` or invalid values. */
export function parseNumericMemberSlot(slot?: string): number | null {
  if (typeof slot !== 'string' || !NUMERIC_SLOT_PATTERN.test(slot)) return null;
  const parsed = Number.parseInt(slot, 10);
  return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : null;
}

/** Returns a stable display label for a member's permanent room slot (`'host'`, `'1'`, `'2'`, ...). */
export function getMemberSlotLabel(
  member: Pick<Member, 'id' | 'slot'>,
  ownerId: AuthorId,
): string {
  if (member.id === ownerId) return 'host';
  return isValidMemberSlot(member.slot) && member.slot !== 'host' ? member.slot : '?';
}

/**
 * Allocates the next permanent numeric room slot (`'1'`, `'2'`, `'3'`, ...) without ever
 * reusing any slot assigned to active or previously removed members.
 */
export function allocateNextMemberSlot(room: RoomData): {
  slot: MemberSlot;
  nextMemberSlot: number;
} {
  const used = new Set<number>();
  let maxAssigned = 0;

  for (const member of Object.values(room.members)) {
    if (member.id === room.ownerId) continue;
    const n = parseNumericMemberSlot(member.slot);
    if (n !== null) {
      used.add(n);
      if (n > maxAssigned) maxAssigned = n;
    }
  }

  let candidate = Math.max(1, room.nextMemberSlot ?? 1, maxAssigned + 1);
  while (used.has(candidate)) {
    candidate += 1;
  }

  return {
    slot: String(candidate) as MemberSlot,
    nextMemberSlot: candidate + 1,
  };
}

/**
 * Deterministically backfills or repairs permanent slots on a room without reusing
 * removed members' slots or allowing non-owners to hold `'host'`.
 */
export function normalizeRoomMemberSlots(room: RoomData): RoomData {
  const nextMembers: Record<AuthorId, Member> = {};
  const used = new Set<number>();
  let maxAssigned = 0;
  let changed = false;

  for (const [id, member] of Object.entries(room.members)) {
    if (id === room.ownerId) {
      if (member.slot !== 'host') {
        nextMembers[id] = { ...member, slot: 'host' };
        changed = true;
      } else {
        nextMembers[id] = member;
      }
      continue;
    }

    const parsed = parseNumericMemberSlot(member.slot);
    if (parsed !== null && !used.has(parsed)) {
      used.add(parsed);
      if (parsed > maxAssigned) maxAssigned = parsed;
      nextMembers[id] = member;
    } else {
      nextMembers[id] = member;
    }
  }

  let cursor = Math.max(1, room.nextMemberSlot ?? 1, maxAssigned + 1);
  const unassignedIds = Object.keys(nextMembers)
    .filter((id) => {
      if (id === room.ownerId) return false;
      const m = nextMembers[id];
      const parsed = parseNumericMemberSlot(m.slot);
      return parsed === null || nextMembers[id].slot === 'host';
    })
    .sort((a, b) => {
      const ma = nextMembers[a];
      const mb = nextMembers[b];
      if (ma.joinedEpoch !== mb.joinedEpoch) return ma.joinedEpoch - mb.joinedEpoch;
      return a.localeCompare(b);
    });

  for (const id of unassignedIds) {
    while (used.has(cursor)) {
      cursor += 1;
    }
    used.add(cursor);
    if (cursor > maxAssigned) maxAssigned = cursor;
    nextMembers[id] = { ...nextMembers[id], slot: String(cursor) as MemberSlot };
    cursor += 1;
    changed = true;
  }

  const nextCounter = Math.max(room.nextMemberSlot ?? 1, maxAssigned + 1, cursor);
  if (!changed && room.nextMemberSlot === nextCounter) {
    return room;
  }
  return {
    ...room,
    members: nextMembers,
    nextMemberSlot: nextCounter,
  };
}
