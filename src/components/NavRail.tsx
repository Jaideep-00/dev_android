import { GraduationCap, MessageSquare, Settings, ShieldCheck, Terminal } from 'lucide-react';
import { PeerAvatar } from './PeerAvatar';

export type NavRailSection = 'rooms' | 'lab' | 'security' | 'settings';

interface NavRailProps {
  orientation?: 'left' | 'bottom';
  activeSection: NavRailSection;
  totalUnread: number;
  labRoomCount: number;
  securityAlertCount: number;
  lanConnected: boolean;
  identityName: string;
  identityId: string;
  onSelectSection: (section: NavRailSection) => void;
}

export function NavRail({
  orientation = 'left',
  activeSection,
  totalUnread,
  labRoomCount,
  securityAlertCount,
  lanConnected,
  identityName,
  identityId,
  onSelectSection,
}: NavRailProps) {
  if (orientation === 'bottom') {
    const mobileTabBtn = (active: boolean) =>
      `relative flex-1 min-h-[50px] py-1.5 px-1 rounded-[10px] flex flex-col items-center justify-center gap-0.5 cursor-pointer transition-colors border-0 ${
        active ? 'font-semibold' : ''
      }`;
    return (
      <nav
        aria-label="Mobile sections"
        className="w-full px-2 py-1 flex items-center justify-around gap-1 select-none"
        style={{ backgroundColor: 'var(--rail-bg)' }}
      >
        <button
          type="button"
          onClick={() => onSelectSection('rooms')}
          aria-current={activeSection === 'rooms' ? 'page' : undefined}
          className={mobileTabBtn(activeSection === 'rooms')}
          style={{
            backgroundColor: activeSection === 'rooms' ? 'var(--raised)' : 'transparent',
            color: activeSection === 'rooms' ? 'var(--accent-text)' : 'var(--muted)',
          }}
        >
          <MessageSquare className="w-[18px] h-[18px]" />
          <span className="text-[10px] leading-none">Rooms</span>
          {totalUnread > 0 && (
            <span
              className="absolute top-1 right-4 min-w-[16px] h-4 px-1 rounded-full text-[10px] font-semibold font-mono tabular-nums flex items-center justify-center"
              style={{ backgroundColor: 'var(--accent-fill)', color: 'var(--accent-on-fill)' }}
            >
              {totalUnread > 99 ? '99+' : totalUnread}
            </span>
          )}
        </button>

        <button
          type="button"
          onClick={() => onSelectSection('lab')}
          aria-current={activeSection === 'lab' ? 'page' : undefined}
          className={mobileTabBtn(activeSection === 'lab')}
          style={{
            backgroundColor: activeSection === 'lab' ? 'var(--raised)' : 'transparent',
            color: activeSection === 'lab' ? 'var(--accent-text)' : 'var(--muted)',
          }}
        >
          <GraduationCap className="w-[18px] h-[18px]" />
          <span className="text-[10px] leading-none">Lab</span>
        </button>

        <button
          type="button"
          onClick={() => onSelectSection('security')}
          aria-current={activeSection === 'security' ? 'page' : undefined}
          className={mobileTabBtn(activeSection === 'security')}
          style={{
            backgroundColor: activeSection === 'security' ? 'var(--raised)' : 'transparent',
            color: activeSection === 'security' ? 'var(--accent-text)' : 'var(--muted)',
          }}
        >
          <ShieldCheck className="w-[18px] h-[18px]" />
          <span className="text-[10px] leading-none">Network</span>
          <span
            className="absolute top-1.5 right-4 w-1.5 h-1.5 rounded-full"
            style={{ backgroundColor: securityAlertCount > 0 ? 'var(--warning)' : lanConnected ? 'var(--success)' : 'var(--warning)' }}
            aria-hidden="true"
          />
        </button>

        <button
          type="button"
          onClick={() => onSelectSection('settings')}
          aria-current={activeSection === 'settings' ? 'page' : undefined}
          className={mobileTabBtn(activeSection === 'settings')}
          style={{
            backgroundColor: activeSection === 'settings' ? 'var(--raised)' : 'transparent',
            color: activeSection === 'settings' ? 'var(--accent-text)' : 'var(--muted)',
          }}
        >
          <Settings className="w-[18px] h-[18px]" />
          <span className="text-[10px] leading-none">Settings</span>
        </button>
      </nav>
    );
  }

  const navBtnClass = (active: boolean) =>
    `relative w-12 py-2 rounded-[10px] flex flex-col items-center justify-center gap-1 cursor-pointer transition-colors ${
      active ? 'font-semibold' : 'hover:bg-[var(--hover)]'
    }`;

  return (
    <nav
      aria-label="Primary sections"
      className="w-[64px] shrink-0 h-full min-h-0 flex flex-col items-center py-3 border-r select-none overflow-y-auto overscroll-contain"
      style={{ backgroundColor: 'var(--rail-bg)', borderColor: 'var(--border)' }}
    >
      <button
        type="button"
        onClick={() => onSelectSection('rooms')}
        title="DevChat"
        aria-label="DevChat Home"
        className="w-10 h-10 rounded-[10px] flex items-center justify-center mb-4 cursor-pointer border-0"
        style={{ backgroundColor: 'var(--accent-fill)', color: 'var(--accent-on-fill)' }}
      >
        <Terminal className="w-5 h-5" />
      </button>

      <div className="flex flex-col items-center gap-1.5 flex-1">
        <button
          type="button"
          onClick={() => onSelectSection('rooms')}
          aria-current={activeSection === 'rooms' ? 'page' : undefined}
          className={navBtnClass(activeSection === 'rooms')}
          style={{
            backgroundColor: activeSection === 'rooms' ? 'var(--raised)' : 'transparent',
            color: activeSection === 'rooms' ? 'var(--accent-text)' : 'var(--muted)',
          }}
        >
          <MessageSquare className="w-[18px] h-[18px]" />
          <span className="text-[10px] leading-none">Rooms</span>
          {totalUnread > 0 && (
            <span
              className="absolute top-1 right-1 min-w-[16px] h-4 px-1 rounded-full text-[10px] font-semibold font-mono tabular-nums flex items-center justify-center"
              style={{ backgroundColor: 'var(--accent-fill)', color: 'var(--accent-on-fill)' }}
            >
              {totalUnread > 99 ? '99+' : totalUnread}
            </span>
          )}
        </button>

        <button
          type="button"
          onClick={() => onSelectSection('lab')}
          aria-current={activeSection === 'lab' ? 'page' : undefined}
          className={navBtnClass(activeSection === 'lab')}
          style={{
            backgroundColor: activeSection === 'lab' ? 'var(--raised)' : 'transparent',
            color: activeSection === 'lab' ? 'var(--accent-text)' : 'var(--muted)',
          }}
        >
          <GraduationCap className="w-[18px] h-[18px]" />
          <span className="text-[10px] leading-none">Lab</span>
          {labRoomCount > 0 && activeSection !== 'lab' && (
            <span
              className="absolute top-1.5 right-2 w-1.5 h-1.5 rounded-full"
              style={{ backgroundColor: 'var(--accent-fill)' }}
              aria-hidden="true"
            />
          )}
        </button>

        <button
          type="button"
          onClick={() => onSelectSection('security')}
          aria-current={activeSection === 'security' ? 'page' : undefined}
          className={navBtnClass(activeSection === 'security')}
          style={{
            backgroundColor: activeSection === 'security' ? 'var(--raised)' : 'transparent',
            color: activeSection === 'security' ? 'var(--accent-text)' : 'var(--muted)',
          }}
        >
          <ShieldCheck className="w-[18px] h-[18px]" />
          <span className="text-[10px] leading-none">Security</span>
          {securityAlertCount > 0 && (
            <span
              className="absolute top-1.5 right-2 w-1.5 h-1.5 rounded-full"
              style={{ backgroundColor: 'var(--warning)' }}
              aria-hidden="true"
            />
          )}
        </button>
      </div>

      <div className="flex flex-col items-center gap-3 pt-2">
        <button
          type="button"
          onClick={() => onSelectSection('settings')}
          aria-current={activeSection === 'settings' ? 'page' : undefined}
          className={navBtnClass(activeSection === 'settings')}
          style={{
            backgroundColor: activeSection === 'settings' ? 'var(--raised)' : 'transparent',
            color: activeSection === 'settings' ? 'var(--accent-text)' : 'var(--muted)',
          }}
        >
          <Settings className="w-[18px] h-[18px]" />
          <span className="text-[10px] leading-none">Settings</span>
        </button>

        <button
          type="button"
          onClick={() => onSelectSection('settings')}
          title={`${identityName} (${identityId.slice(0, 8)})`}
          className="rounded-full p-0.5 cursor-pointer border-2 transition-colors"
          style={{
            borderColor: activeSection === 'settings' ? 'var(--accent-fill)' : 'transparent',
          }}
        >
          <PeerAvatar id={identityId} name={identityName} size="md" />
        </button>

        <button
          type="button"
          onClick={() => onSelectSection('security')}
          title={lanConnected ? 'LAN transport active' : 'All peers offline'}
          className="inline-flex items-center gap-1 text-[10px] font-medium cursor-pointer bg-transparent border-0 p-0"
          style={{ color: lanConnected ? 'var(--muted)' : 'var(--warning)' }}
        >
          <span
            className="w-1.5 h-1.5 rounded-full shrink-0"
            style={{ backgroundColor: lanConnected ? 'var(--success)' : 'var(--warning)' }}
          />
          <span>LAN</span>
        </button>
      </div>
    </nav>
  );
}
