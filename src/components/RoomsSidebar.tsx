import { BellOff, Pin, Plus, Search, UserPlus } from 'lucide-react';
import { formatHlcTime } from '../engine/clock';
import { getActiveMemberCount, getConnectedPeerCount, getOrderedMessages } from '../engine/sync';
import type { AuthorId, RoomData, RoomId, SyncDotState } from '../engine/types';
import { RoomSigil } from './RoomSigil';

interface RoomsSidebarProps {
  rooms: RoomData[];
  pinnedRoomIds: string[];
  pinnedRoomCount: number;
  activeRoomId: RoomId | null;
  isRoomScreen: boolean;
  selfId: AuthorId;
  allPeersOffline: boolean;
  getRoomSyncState: (room: RoomData) => SyncDotState;
  onSelectRoom: (roomId: RoomId) => void;
  onOpenCommandPalette: () => void;
  onCreateRoom: () => void;
  onJoinRoom: () => void;
}

function formatShortTime(tsMs: number): string {
  const d = new Date(tsMs);
  return `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`;
}

export function RoomsSidebar({
  rooms,
  pinnedRoomIds,
  pinnedRoomCount,
  activeRoomId,
  isRoomScreen,
  selfId,
  allPeersOffline,
  getRoomSyncState,
  onSelectRoom,
  onOpenCommandPalette,
  onCreateRoom,
  onJoinRoom,
}: RoomsSidebarProps) {
  const pinnedSet = new Set(pinnedRoomIds);

  return (
    <aside
      aria-label="Rooms and conversations"
      className="w-full md:w-[264px] shrink-0 h-full min-h-0 flex-1 md:flex-none flex flex-col border-r overflow-hidden"
      style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border)' }}
    >
      {/* Header */}
      <div className="px-4 pt-3.5 pb-2.5 flex items-center justify-between gap-2 shrink-0">
        <h2 className="text-[18px] font-semibold tracking-tight m-0" style={{ color: 'var(--text)' }}>
          Rooms
        </h2>
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={onJoinRoom}
            title="Join room with invite code or QR"
            aria-label="Join room"
            className="min-w-[38px] min-h-[38px] md:w-8 md:h-8 md:min-w-0 md:min-h-0 rounded-[8px] border inline-flex items-center justify-center cursor-pointer transition-colors hover:bg-[var(--hover)]"
            style={{
              backgroundColor: 'var(--bg)',
              borderColor: 'var(--border)',
              color: 'var(--text)',
            }}
          >
            <UserPlus className="w-4 h-4" />
          </button>
          <button
            type="button"
            onClick={onCreateRoom}
            title="Create new encrypted room"
            aria-label="Create room"
            className="min-w-[38px] min-h-[38px] md:w-8 md:h-8 md:min-w-0 md:min-h-0 rounded-[8px] inline-flex items-center justify-center cursor-pointer transition-opacity hover:opacity-90 border-0"
            style={{
              backgroundColor: 'var(--accent-fill)',
              color: 'var(--accent-on-fill)',
            }}
          >
            <Plus className="w-4 h-4" />
          </button>
        </div>
      </div>

      {/* Search / Command trigger */}
      <div className="px-3 pb-2.5 shrink-0">
        <button
          type="button"
          onClick={onOpenCommandPalette}
          className="w-full h-10 md:h-9 px-3 rounded-[8px] border flex items-center justify-between gap-2 text-xs cursor-pointer transition-colors hover:bg-[var(--hover)]"
          style={{
            backgroundColor: 'var(--bg)',
            borderColor: 'var(--border)',
            color: 'var(--muted)',
          }}
        >
          <span className="inline-flex items-center gap-2 truncate">
            <Search className="w-3.5 h-3.5 shrink-0" />
            <span className="truncate">Search rooms and actions</span>
          </span>
          <span className="hidden md:inline font-mono text-[10px] shrink-0 opacity-85">Ctrl K</span>
        </button>
      </div>

      {/* Unified Pinned-First Room List (no separate Pinned section) */}
      <ul
        role="listbox"
        aria-label="Joined rooms"
        className="m-0 px-2 pb-3 list-none space-y-0.5 overflow-y-auto overscroll-contain flex-1 min-h-0"
      >
        {rooms.map((room, index) => {
          const selected = isRoomScreen && room.roomId === activeRoomId;
          const pinned = pinnedSet.has(room.roomId);
          const syncState = getRoomSyncState(room);
          const msgs = getOrderedMessages(room);
          const latestMsg = msgs.length > 0 ? msgs[msgs.length - 1] : null;
          const pendingLocalCount = Object.values(room.messages).filter(
            (m) =>
              m.authorId === selfId &&
              (m.deliveryStatus === 'pending' ||
                m.deliveryStatus === 'sending' ||
                m.deliveryStatus === 'failed'),
          ).length;
          const activeCount = getActiveMemberCount(room);
          const connectedPeers = allPeersOffline ? 0 : getConnectedPeerCount(room, selfId);
          const hasReconnecting = Object.values(room.members).some(
            (m) => m.status === 'active' && m.id !== selfId && m.presence === 'reconnecting',
          );

          let previewText = 'No messages yet';
          let previewColor = 'var(--muted)';
          if (pendingLocalCount > 0 || hasReconnecting) {
            previewText =
              pendingLocalCount > 0
                ? `${hasReconnecting ? 'Reconnecting · ' : ''}${pendingLocalCount} message${pendingLocalCount === 1 ? '' : 's'} queued`
                : 'Reconnecting to peers…';
            previewColor = 'var(--warning)';
          } else if (latestMsg) {
            const prefix = latestMsg.authorId === selfId ? 'You: ' : `${latestMsg.authorName.split(' ')[0]}: `;
            const content =
              latestMsg.kind.type === 'file_offer'
                ? latestMsg.kind.name
                : latestMsg.body || `[${latestMsg.kind.type}]`;
            previewText = `${prefix}${content}`;
          } else if (activeCount > 1 && connectedPeers === 0) {
            previewText = 'No peers nearby';
          }

          const timeLabel = latestMsg
            ? formatHlcTime(latestMsg.hlc)
            : formatShortTime(room.joinedAtMs);

          const statusColor =
            syncState === 'syncing' || hasReconnecting
              ? 'var(--warning)'
              : syncState === 'connected' && (activeCount <= 1 || connectedPeers > 0)
                ? 'var(--success)'
                : 'var(--muted)';

          return (
            <li
              key={room.roomId}
              className={
                index === pinnedRoomCount && pinnedRoomCount > 0
                  ? 'mt-2 pt-2 border-t'
                  : ''
              }
              style={
                index === pinnedRoomCount && pinnedRoomCount > 0
                  ? { borderColor: 'var(--border)' }
                  : undefined
              }
            >
              <button
                type="button"
                role="option"
                aria-selected={selected}
                onClick={() => onSelectRoom(room.roomId)}
                className="w-full px-2.5 py-2.5 rounded-[8px] flex items-center gap-3 text-left cursor-pointer transition-colors border"
                style={{
                  backgroundColor: selected ? 'var(--raised)' : 'transparent',
                  borderColor: selected ? 'var(--border)' : 'transparent',
                  color: 'var(--text)',
                }}
              >
                <div className="relative shrink-0">
                  <RoomSigil roomId={room.roomId} name={room.name} size="md" />
                  <span
                    className="absolute -bottom-0.5 -right-0.5 w-2.5 h-2.5 rounded-full border-2"
                    style={{
                      backgroundColor: statusColor,
                      borderColor: selected ? 'var(--raised)' : 'var(--surface)',
                    }}
                    aria-hidden="true"
                  />
                </div>

                <div className="min-w-0 flex-1 space-y-0.5">
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-1 min-w-0">
                      <span className="truncate text-[13.5px] font-semibold">
                        {room.name}
                      </span>
                      {pinned && (
                        <Pin
                          className="w-3 h-3 shrink-0 opacity-70"
                          style={{ color: 'var(--muted)' }}
                          aria-label="Pinned"
                        />
                      )}
                      {room.muted && (
                        <BellOff
                          className="w-3 h-3 shrink-0 opacity-70"
                          style={{ color: 'var(--muted)' }}
                          aria-label="Muted"
                        />
                      )}
                    </div>
                    <span
                      className="text-[11px] font-mono tabular-nums shrink-0"
                      style={{ color: 'var(--muted)' }}
                    >
                      {timeLabel}
                    </span>
                  </div>

                  <div className="flex items-center justify-between gap-2">
                    <span
                      className="text-xs truncate"
                      style={{ color: previewColor }}
                    >
                      {previewText}
                    </span>
                    {room.unreadCount > 0 && (
                      <span
                        className="min-w-[18px] h-[18px] px-1.5 rounded-full text-[11px] font-semibold font-mono tabular-nums flex items-center justify-center shrink-0"
                        style={{
                          backgroundColor: 'var(--accent-fill)',
                          color: 'var(--accent-on-fill)',
                        }}
                      >
                        {room.unreadCount}
                      </span>
                    )}
                  </div>
                </div>
              </button>
            </li>
          );
        })}

        {rooms.length === 0 && (
          <li className="px-3 py-6 text-xs text-center space-y-2" style={{ color: 'var(--muted)' }}>
            <div>No rooms joined yet.</div>
            <div>Use + above to create a room or join with an invite code.</div>
          </li>
        )}
      </ul>
    </aside>
  );
}
