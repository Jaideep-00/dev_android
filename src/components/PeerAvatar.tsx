interface PeerAvatarProps {
  id: string;
  name: string;
  size?: 'xs' | 'sm' | 'md' | 'lg';
  className?: string;
}

const AVATAR_COLORS = [
  '#7D8DFB',
  '#56B8D6',
  '#4EC582',
  '#D98AD6',
  '#E09E4F',
  '#9FA8C7',
];

export function computeInitials(name: string, fallback = '??'): string {
  const parts = name
    .trim()
    .split(/[\s\-_]+/)
    .filter(Boolean);
  if (parts.length >= 2) {
    return `${parts[0][0] ?? ''}${parts[1][0] ?? ''}`.toUpperCase();
  }
  const clean = name.replace(/[^a-zA-Z0-9]/g, '').toUpperCase();
  if (clean.length >= 2) return clean.slice(0, 2);
  if (clean.length === 1) return clean;
  return fallback.slice(0, 2).toUpperCase();
}

export function deterministicTint(seed: string): string {
  let hash = 2166136261;
  for (let i = 0; i < seed.length; i++) {
    hash ^= seed.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  return AVATAR_COLORS[Math.abs(hash) % AVATAR_COLORS.length];
}

const SIZE_CLASSES: Record<NonNullable<PeerAvatarProps['size']>, string> = {
  xs: 'w-6 h-6 text-[10px]',
  sm: 'w-7 h-7 text-[11px]',
  md: 'w-8 h-8 text-xs',
  lg: 'w-11 h-11 text-sm',
};

export function PeerAvatar({ id, name, size = 'md', className = '' }: PeerAvatarProps) {
  const bg = deterministicTint(id || name);
  const initials = computeInitials(name, id);
  return (
    <span
      className={`inline-flex items-center justify-center rounded-full font-semibold shrink-0 select-none ${SIZE_CLASSES[size]} ${className}`}
      style={{ backgroundColor: bg, color: '#0E1017' }}
      aria-hidden="true"
    >
      {initials}
    </span>
  );
}
