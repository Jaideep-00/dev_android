import { buildDataPacket, type LanSendResult, type LanWirePacket } from './lanChannel';
import type { RoomData, AuthorId } from './sync';

/**
 * Peer-to-peer message forwarding.
 * When peer A has messages for peer B, and peer C connects to both,
 * C can forward A's messages to B.
 */
export interface ForwardingRequest {
  sourcePeerId: AuthorId;
  targetPeerId: AuthorId;
  roomId: string;
  messageIds: string[];
}

export async function forwardMessages(
  room: RoomData,
  request: ForwardingRequest,
  sendToPeer: (targetId: string, packet: LanWirePacket) => Promise<LanSendResult>,
): Promise<{ forwarded: number; failed: number }> {
  let forwarded = 0;
  let failed = 0;

  for (const msgId of request.messageIds) {
    const msg = room.messages[msgId];
    if (!msg) {
      failed++;
      continue;
    }

    // Only forward if source peer authored the message
    if (msg.authorId !== request.sourcePeerId) {
      failed++;
      continue;
    }

    // Check if target peer is an active member
    const targetMember = room.members[request.targetPeerId];
    if (!targetMember || targetMember.status !== 'active') {
      failed++;
      continue;
    }

    const dataPacket = buildDataPacket(request.sourcePeerId, room.roomId, msg);

    const res = await sendToPeer(request.targetPeerId, dataPacket);
    if (res.ok) {
      forwarded++;
    } else {
      failed++;
    }
  }

  return { forwarded, failed };
}
