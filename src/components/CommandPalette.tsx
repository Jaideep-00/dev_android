import { useEffect, useRef, useState } from 'react';
import { Search } from 'lucide-react';
import { RoomSigil } from './RoomSigil';
import type { RoomData } from '../engine/types';

interface CommandPaletteProps {
  open: boolean;
  rooms: RoomData[];
  onSelectRoom: (roomId: string) => void;
  onNavigate: (screen: 'create' | 'join' | 'diagnostics' | 'settings') => void;
  onClose: () => void;
}

type PaletteEntry =
  | { kind: 'room'; room: RoomData }
  | { kind: 'action'; id: 'create' | 'join' | 'diagnostics' | 'settings'; label: string; hint: string };

export function CommandPalette({
  open,
  rooms,
  onSelectRoom,
  onNavigate,
  onClose,
}: CommandPaletteProps) {
  const [query, setQuery] = useState('');
  const [selectedIdx, setSelectedIdx] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (open) {
      setQuery('');
      setSelectedIdx(0);
      setTimeout(() => inputRef.current?.focus(), 10);
    }
  }, [open]);

  if (!open) return null;

  const q = query.trim().toLowerCase();
  const actions: Array<Extract<PaletteEntry, { kind: 'action' }>> = [
    { kind: 'action', id: 'create', label: 'Create new room', hint: 'Generate 60-bit code' },
    { kind: 'action', id: 'join', label: 'Join room with code', hint: 'PAKE / QR LAN join' },
    { kind: 'action', id: 'diagnostics', label: 'Security & network diagnostics', hint: 'Peers & telemetry' },
    { kind: 'action', id: 'settings', label: 'Settings & identity backup', hint: 'Theme, keys' },
  ];

  const entries: PaletteEntry[] = [
    ...rooms
      .filter((r) => r.name.toLowerCase().includes(q))
      .map((room): PaletteEntry => ({ kind: 'room', room })),
    ...actions.filter((a) => a.label.toLowerCase().includes(q) || a.hint.toLowerCase().includes(q)),
  ];

  const clampedIdx = entries.length > 0 ? Math.min(selectedIdx, entries.length - 1) : 0;

  function triggerEntry(entry: PaletteEntry) {
    if (entry.kind === 'room') {
      onSelectRoom(entry.room.roomId);
    } else {
      onNavigate(entry.id);
    }
    onClose();
  }

  function handleKeyDown(e: React.KeyboardEvent) {
    if (e.key === 'Escape') {
      e.preventDefault();
      onClose();
    } else if (e.key === 'ArrowDown' && entries.length > 0) {
      e.preventDefault();
      setSelectedIdx((clampedIdx + 1) % entries.length);
    } else if (e.key === 'ArrowUp' && entries.length > 0) {
      e.preventDefault();
      setSelectedIdx((clampedIdx - 1 + entries.length) % entries.length);
    } else if (e.key === 'Enter' && entries[clampedIdx]) {
      e.preventDefault();
      triggerEntry(entries[clampedIdx]);
    }
  }

  return (
    <div
      className="fixed inset-0 z-50 flex justify-center pt-20 px-4 bg-black/55"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-label="Switch room or run command"
        onKeyDown={handleKeyDown}
        className="w-full max-w-[460px] h-fit rounded-[12px] border p-3"
        style={{
          backgroundColor: 'var(--raised)',
          borderColor: 'var(--border)',
          boxShadow: 'var(--shadow-raised)',
        }}
      >
        <div
          className="h-9 px-3 rounded-[8px] border flex items-center gap-2 mb-2"
          style={{ backgroundColor: 'var(--bg)', borderColor: 'var(--border)' }}
        >
          <Search className="w-4 h-4 shrink-0" style={{ color: 'var(--muted)' }} />
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setSelectedIdx(0);
            }}
            placeholder="Jump to room or action…"
            className="flex-1 bg-transparent border-0 text-sm focus:outline-none"
            style={{ color: 'var(--text)' }}
          />
          <span className="font-mono text-[10px]" style={{ color: 'var(--muted)' }}>
            ESC
          </span>
        </div>

        <ul role="listbox" className="m-0 p-0 list-none max-h-[290px] overflow-y-auto space-y-0.5">
          {entries.length === 0 ? (
            <li className="px-3 py-3 text-xs text-center" style={{ color: 'var(--muted)' }}>
              No matching rooms or actions
            </li>
          ) : (
            entries.map((entry, idx) => {
              const active = idx === clampedIdx;
              const key = entry.kind === 'room' ? entry.room.roomId : entry.id;
              return (
                <li key={key}>
                  <button
                    type="button"
                    role="option"
                    aria-selected={active}
                    onMouseEnter={() => setSelectedIdx(idx)}
                    onClick={() => triggerEntry(entry)}
                    className="w-full min-h-[36px] px-2.5 py-1.5 rounded-[7px] flex items-center justify-between gap-3 text-left cursor-pointer border-0 transition-colors"
                    style={{
                      backgroundColor: active ? 'var(--surface)' : 'transparent',
                      color: active ? 'var(--accent-text)' : 'var(--text)',
                    }}
                  >
                    <span className="flex items-center gap-2.5 min-w-0">
                      {entry.kind === 'room' && (
                        <RoomSigil roomId={entry.room.roomId} name={entry.room.name} size="xs" />
                      )}
                      <span className="truncate font-medium text-[13px]">
                        {entry.kind === 'room' ? entry.room.name : entry.label}
                      </span>
                    </span>
                    <span
                      className="text-[11px] font-mono tabular-nums shrink-0"
                      style={{ color: 'var(--muted)' }}
                    >
                      {entry.kind === 'room'
                        ? entry.room.unreadCount > 0
                          ? `${entry.room.unreadCount} unread`
                          : `epoch ${entry.room.currentEpoch}`
                        : entry.hint}
                    </span>
                  </button>
                </li>
              );
            })
          )}
        </ul>
      </div>
    </div>
  );
}
