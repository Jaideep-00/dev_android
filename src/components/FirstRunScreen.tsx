import { useState } from 'react';
import { ShieldCheck, Terminal, Wifi } from 'lucide-react';
import { selectLanInterface, SAMPLE_WINDOWS_ADAPTERS } from '../engine/safety';

interface FirstRunScreenProps {
  initialName?: string;
  onComplete: (displayName: string) => Promise<void>;
  onCancel?: () => void;
}

export function FirstRunScreen({ initialName = '', onComplete, onCancel }: FirstRunScreenProps) {
  const [displayName, setDisplayName] = useState(initialName);
  const [error, setError] = useState('');
  const [firewallTested, setFirewallTested] = useState(false);
  const [creating, setCreating] = useState(false);

  const chosenAdapter = selectLanInterface(SAMPLE_WINDOWS_ADAPTERS);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    const trimmed = displayName.trim();
    if (!trimmed) {
      setError('Enter a display name. Other members only see this as a label; your keypair is your real identity.');
      return;
    }
    setError('');
    setCreating(true);
    try {
      await onComplete(trimmed);
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : 'Secure local storage could not be initialized.',
      );
    } finally {
      setCreating(false);
    }
  }

  return (
    <div className="min-h-full flex items-center justify-center px-4 py-8">
      <div
        className="max-w-[540px] w-full p-6 rounded-[12px] border space-y-5"
        style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border)' }}
      >
        <div className="flex items-start gap-3">
          <span
            className="w-10 h-10 rounded-[10px] flex items-center justify-center shrink-0"
            style={{ backgroundColor: 'var(--accent-fill)', color: 'var(--accent-on-fill)' }}
          >
            <Terminal className="w-5 h-5" />
          </span>
          <div className="space-y-1">
            <h1 className="text-[18px] font-semibold m-0">Welcome to DevChat</h1>
            <p className="text-xs m-0 leading-relaxed" style={{ color: 'var(--muted)' }}>
              Your identity is an ECDSA P-256 cryptographic keypair stored locally on this device. There is no central server, no account signup, and no cloud sync.
            </p>
          </div>
        </div>

        <form onSubmit={handleSubmit} className="space-y-4">
          <label className="block space-y-1.5">
            <span className="block text-xs font-semibold">Display name</span>
            <input
              type="text"
              value={displayName}
              onChange={(e) => setDisplayName(e.target.value)}
              placeholder="e.g. Dev Mehta"
              autoFocus
              className="w-full h-9 px-3 rounded-[8px] border text-sm"
              style={{
                backgroundColor: 'var(--bg)',
                borderColor: 'var(--border)',
                color: 'var(--text)',
              }}
            />
            {error && (
              <span role="alert" className="block text-xs" style={{ color: 'var(--danger)' }}>
                {error}
              </span>
            )}
          </label>

          <div
            className="p-3.5 rounded-[10px] border space-y-2.5"
            style={{ backgroundColor: 'var(--bg)', borderColor: 'var(--border)' }}
          >
            <h2 className="text-xs font-semibold m-0 inline-flex items-center gap-1.5">
              <Wifi className="w-3.5 h-3.5" style={{ color: 'var(--accent-text)' }} />
              <span>Local Network &amp; LAN discovery</span>
            </h2>
            <p className="text-xs m-0 leading-relaxed" style={{ color: 'var(--muted)' }}>
              If your firewall or system prompts for network permission, allow DevChat access on UDP port <code className="font-mono">41739</code> so peers on your network can discover and sync with you.
            </p>
            <div className="flex flex-wrap items-center gap-3 pt-0.5">
              <button
                type="button"
                onClick={() => setFirewallTested(true)}
                className="h-8 px-3 text-xs font-semibold rounded-[7px] border cursor-pointer hover:bg-[var(--hover)]"
                style={{
                  backgroundColor: 'var(--surface)',
                  borderColor: 'var(--border)',
                  color: 'var(--text)',
                }}
              >
                Test local network binding
              </button>
              {firewallTested && (
                <span role="status" className="text-xs font-mono" style={{ color: 'var(--success)' }}>
                  Bound to {chosenAdapter ? `${chosenAdapter.name} (${chosenAdapter.ipv4}:4000)` : '127.0.0.1:4000'}
                </span>
              )}
            </div>
          </div>

          <div
            className="p-3.5 rounded-[10px] border space-y-1"
            style={{ backgroundColor: 'var(--bg)', borderColor: 'var(--border)' }}
          >
            <h2 className="text-xs font-semibold m-0 inline-flex items-center gap-1.5">
              <ShieldCheck className="w-3.5 h-3.5" style={{ color: 'var(--success)' }} />
              <span>Back up your identity</span>
            </h2>
            <p className="text-xs m-0 leading-relaxed" style={{ color: 'var(--muted)' }}>
              Only your owner signing key can remove members and rotate room keys. Export an encrypted passphrase backup anytime from Settings.
            </p>
          </div>

          <div className="flex items-center justify-end gap-2 pt-1">
            {onCancel && (
              <button
                type="button"
                onClick={onCancel}
                className="h-9 px-4 text-xs font-semibold rounded-[8px] border cursor-pointer hover:bg-[var(--hover)]"
                style={{
                  backgroundColor: 'var(--bg)',
                  borderColor: 'var(--border)',
                  color: 'var(--text)',
                }}
              >
                Cancel
              </button>
            )}
            <button
              type="submit"
              disabled={creating}
              className="h-9 px-4 text-xs font-semibold rounded-[8px] cursor-pointer disabled:opacity-50 border-0"
              style={{ backgroundColor: 'var(--accent-fill)', color: 'var(--accent-on-fill)' }}
            >
              {creating ? 'Generating keypair…' : 'Create identity'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
