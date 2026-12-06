import { useEffect } from 'react';
import { Keyboard, X } from 'lucide-react';

interface ShortcutsDialogProps {
  open: boolean;
  onClose: () => void;
}

const SHORTCUTS = [
  { keys: 'Ctrl + K', desc: 'Open room & command switcher' },
  { keys: 'Ctrl + /', desc: 'Toggle keyboard shortcuts help' },
  { keys: 'Ctrl + F', desc: 'Search message history in current room' },
  { keys: 'Enter', desc: 'Send message' },
  { keys: 'Shift + Enter', desc: 'Insert newline in composer' },
  { keys: 'Ctrl + Shift + V', desc: 'Toggle code block mode in composer' },
  { keys: 'Escape', desc: 'Close active dialog or search bar' },
];

export function ShortcutsDialog({ open, onClose }: ShortcutsDialogProps) {
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/55"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="shortcuts-title"
        className="w-full max-w-[440px] rounded-[12px] border p-5"
        style={{
          backgroundColor: 'var(--raised)',
          borderColor: 'var(--border)',
          boxShadow: 'var(--shadow-raised)',
        }}
      >
        <div className="flex items-center justify-between mb-4">
          <h2 id="shortcuts-title" className="text-sm font-semibold m-0 inline-flex items-center gap-2">
            <Keyboard className="w-4 h-4" style={{ color: 'var(--accent-text)' }} />
            <span>Keyboard shortcuts</span>
          </h2>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close shortcuts"
            className="p-1 rounded-[6px] hover:bg-[var(--surface)] cursor-pointer border-0 bg-transparent"
            style={{ color: 'var(--muted)' }}
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <dl className="m-0 space-y-2.5">
          {SHORTCUTS.map((s) => (
            <div
              key={s.keys}
              className="flex items-center justify-between gap-4 pb-2.5 border-b last:border-b-0 last:pb-0"
              style={{ borderColor: 'var(--border)' }}
            >
              <dt className="text-xs">{s.desc}</dt>
              <dd
                className="m-0 font-mono text-[11px] px-2 py-0.5 rounded-[5px] border shrink-0"
                style={{
                  backgroundColor: 'var(--bg)',
                  borderColor: 'var(--border)',
                  color: 'var(--accent-text)',
                }}
              >
                {s.keys}
              </dd>
            </div>
          ))}
        </dl>
      </div>
    </div>
  );
}
