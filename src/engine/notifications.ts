import type { AuthorId, Message, NotificationPreferences, RoomData } from './types';

export const DEFAULT_NOTIFICATION_PREFS: NotificationPreferences = {
  enabled: true,
  showPreview: false,
};

export interface DesktopNotificationPayload {
  title: string;
  body: string;
  tag: string;
}

/**
 * Builds privacy-preserving desktop notification content for incoming room messages.
 *
 * Respects user preferences, room mute status, suppresses own messages and active
 * visible rooms, and hides plaintext message content unless explicitly enabled.
 */
export function buildDesktopNotificationPayload(params: {
  msg: Message;
  room: RoomData;
  localAuthorId: AuthorId;
  prefs: NotificationPreferences;
  isViewingRoom: boolean;
  documentHidden: boolean;
}): DesktopNotificationPayload | null {
  const { msg, room, localAuthorId, prefs, isViewingRoom, documentHidden } = params;

  if (!prefs.enabled) return null;
  if (room.muted) return null;
  if (msg.authorId === localAuthorId) return null;
  if (isViewingRoom && !documentHidden) return null;

  const isSystem =
    msg.kind.type === 'system_join' ||
    msg.kind.type === 'system_removal' ||
    msg.kind.type === 'system_code_reset';
  if (isSystem) return null;

  const title = `DevChat · ${room.name}`;
  const tag = `devchat-room-${room.roomId}`;

  if (msg.kind.type === 'file_offer') {
    return {
      title,
      body: `${msg.authorName} offered an encrypted file (${msg.kind.name})`,
      tag,
    };
  }

  if (!prefs.showPreview) {
    return {
      title,
      body:
        msg.kind.type === 'code'
          ? `New code snippet from ${msg.authorName}`
          : `New encrypted message from ${msg.authorName}`,
      tag,
    };
  }

  const sanitizedPreview = msg.body.replace(/[\x00-\x1f\x7f]/g, ' ').trim();
  const clipped =
    sanitizedPreview.length > 100
      ? `${sanitizedPreview.slice(0, 97)}…`
      : sanitizedPreview || '(empty message)';
  return {
    title,
    body: `${msg.authorName}: ${clipped}`,
    tag,
  };
}
