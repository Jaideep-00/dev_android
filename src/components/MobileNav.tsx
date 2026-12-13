import { GraduationCap, MessageSquare, Settings, ShieldCheck } from 'lucide-react';
import type { NavRailSection } from './NavRail';

interface MobileNavProps {
  activeSection: NavRailSection;
  totalUnread: number;
  labRoomCount: number;
  securityAlertCount: number;
  lanConnected: boolean;
  onSelectSection: (section: NavRailSection) => void;
}

/**
 * Bottom navigation for phones (< md). Mirrors the desktop NavRail sections so
 * every section stays reachable without the 64px side rail. Rendered in normal
 * flow (not fixed) so page content can never be covered by it.
 */
export function MobileNav({
  activeSection,
  totalUnread,
  labRoomCount,
  securityAlertCount,
  lanConnected,
  onSelectSection,
}: MobileNavProps) {
  const items = [
    { id: 'rooms', label: 'Rooms', icon: MessageSquare, badge: totalUnread, lanDot: false },
    { id: 'lab', label: 'Lab', icon: GraduationCap, badge: labRoomCount, lanDot: false },
    { id: 'security', label: 'Security', icon: ShieldCheck, badge: securityAlertCount, lanDot: true },
    { id: 'settings', label: 'Settings', icon: Settings, badge: 0, lanDot: false },
  ] as const;

  return (
    <nav
      aria-label="Primary sections"
      className="md:hidden shrink-0 border-t flex items-stretch px-1.5 pt-1 safe-bottom select-none"
      style={{ backgroundColor: 'var(--rail-bg)', borderColor: 'var(--border)' }}
    >
      {items.map((item) => {
        const Icon = item.icon;
        const active = activeSection === item.id;
        return (
          <button
            key={item.id}
            type="button"
            onClick={() => onSelectSection(item.id)}
            aria-current={active ? 'page' : undefined}
            className="flex-1 min-w-0 h-14 rounded-[10px] relative flex flex-col items-center justify-center gap-1 cursor-pointer transition-colors border-0 bg-transparent"
            style={{
              backgroundColor: active ? 'var(--raised)' : 'transparent',
              color: active ? 'var(--accent-text)' : 'var(--muted)',
            }}
          >
            <span className="relative inline-flex">
              <Icon className="w-5 h-5" />
              {item.lanDot && (
                <span
                  className="absolute -top-0.5 -right-1 w-1.5 h-1.5 rounded-full"
                  style={{ backgroundColor: lanConnected ? 'var(--success)' : 'var(--warning)' }}
                  aria-hidden="true"
                />
              )}
            </span>
            <span
              className="text-[10px] leading-none max-w-full truncate px-0.5"
              style={{ fontWeight: active ? 600 : 500 }}
            >
              {item.label}
            </span>
            {item.badge > 0 && (
              <span
                className="absolute top-1 right-[20%] min-w-[15px] h-[15px] px-1 rounded-full text-[9px] font-semibold font-mono tabular-nums flex items-center justify-center"
                style={{ backgroundColor: 'var(--accent-fill)', color: 'var(--accent-on-fill)' }}
              >
                {item.badge > 99 ? '99+' : item.badge}
              </span>
            )}
          </button>
        );
      })}
    </nav>
  );
}
