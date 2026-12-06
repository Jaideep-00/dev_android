import { computeInitials, deterministicTint } from './PeerAvatar';

interface RoomSigilProps {
  roomId: string;
  name?: string;
  size?: 'xs' | 'sm' | 'md' | 'lg';
}

const SIGIL_SIZES: Record<NonNullable<RoomSigilProps['size']>, string> = {
  xs: 'w-5 h-5 text-[9px] rounded-[5px]',
  sm: 'w-7 h-7 text-[11px] rounded-[7px]',
  md: 'w-9 h-9 text-xs rounded-[8px]',
  lg: 'w-12 h-12 text-sm rounded-[11px]',
};

export function RoomSigil({ roomId, name = '', size = 'md' }: RoomSigilProps) {
  const bg = deterministicTint(roomId);
  const label = computeInitials(name || roomId, roomId);
  return (
    <span
      className={`inline-flex items-center justify-center font-semibold shrink-0 select-none tracking-tight ${SIGIL_SIZES[size]}`}
      style={{ backgroundColor: bg, color: '#0E1017' }}
      aria-hidden="true"
    >
      {label}
    </span>
  );
}
