import { useState } from 'react';
import { ArrowLeft, Check, Copy, Plus } from 'lucide-react';
import { isValidGitHubRepoUrl } from '../engine/lanChannel';

interface CreateRoomModalProps {
  listenAddr: string;
  alternateAddrs?: string[];
  listenAddrStatus?: string;
  onCreate: (name: string, githubRepoUrl: string) => Promise<{ roomId: string; joinCode: string }>;
  onCancel: () => void;
  onEnterRoom: (roomId: string) => void;
}

export function CreateRoomModal({
  listenAddr,
  alternateAddrs = [],
  listenAddrStatus,
  onCreate,
  onCancel,
  onEnterRoom,
}: CreateRoomModalProps) {
  const [name, setName] = useState('');
  const [githubRepoUrl, setGithubRepoUrl] = useState('');
  const [error, setError] = useState('');
  const [created, setCreated] = useState<{ roomId: string; joinCode: string } | null>(null);
  const [copied, setCopied] = useState(false);
  const [copiedAddr, setCopiedAddr] = useState(false);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    const trimmed = name.trim();
    if (!trimmed) {
      setError('Room name cannot be empty.');
      return;
    }
    setError('');
    const repo = githubRepoUrl.trim();

    if (repo && !isValidGitHubRepoUrl(repo)) {
      setError('Enter a valid HTTPS GitHub repository URL, e.g. https://github.com/owner/repo.');
      return;
    }

    const result = await onCreate(trimmed, repo);
    setCreated(result);
  }

  async function copyCode() {
    if (!created) return;
    try {
      await navigator.clipboard.writeText(created.joinCode);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      // ignore
    }
  }

  async function copyListenAddr() {
    if (!listenAddr) return;
    try {
      await navigator.clipboard.writeText(listenAddr);
      setCopiedAddr(true);
      setTimeout(() => setCopiedAddr(false), 1500);
    } catch {
      // ignore
    }
  }

  const desktopAutoFocus =
    typeof window !== 'undefined' &&
    window.innerWidth >= 768 &&
    typeof navigator !== 'undefined' &&
    !/Android/i.test(navigator.userAgent);

  return (
    <div className="max-w-[520px] w-full mx-auto my-2 md:my-8 px-3 md:px-4 pb-8">
      <div
        className="p-4 md:p-6 rounded-[12px] border space-y-5"
        style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border)' }}
      >
        {!created ? (
          <form onSubmit={handleSubmit} className="space-y-4">
            <div className="flex items-start justify-between gap-3">
              <div>
                <h1 className="text-[18px] font-semibold m-0 mb-1">Create room</h1>
                <p className="text-xs m-0" style={{ color: 'var(--muted)' }}>
                  Generates a random 256-bit AES-GCM room key and a 60-bit 12-character PAKE join code.
                </p>
              </div>
              <button
                type="button"
                onClick={onCancel}
                className="h-8 px-3 rounded-[8px] border inline-flex items-center gap-1.5 text-xs font-semibold cursor-pointer shrink-0 hover:bg-[var(--hover)]"
                style={{
                  backgroundColor: 'var(--bg)',
                  borderColor: 'var(--border)',
                  color: 'var(--text)',
                }}
              >
                <ArrowLeft className="w-3.5 h-3.5" />
                <span>Back</span>
              </button>
            </div>

            <label className="block space-y-1.5">
              <span className="block text-xs font-semibold">Room name</span>
              <input
                type="text"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="e.g. capstone-core"
                autoFocus={desktopAutoFocus}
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

            <label className="block space-y-1.5">
              <span className="block text-xs font-semibold">
                GitHub repository (optional)
              </span>
              <input
                type="url"
                value={githubRepoUrl}
                onChange={(e) => setGithubRepoUrl(e.target.value)}
                placeholder="https://github.com/owner/repo"
                className="w-full h-9 px-3 rounded-[8px] border text-sm"
                style={{
                  backgroundColor: 'var(--bg)',
                  borderColor: 'var(--border)',
                  color: 'var(--text)',
                }}
              />
              <span className="block text-[11px]" style={{ color: 'var(--muted)' }}>
                Validated HTTPS github.com repository link shown in Room Info.
              </span>
            </label>

            <div className="flex items-center justify-end gap-2 pt-2">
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
              <button
                type="submit"
                className="h-9 px-4 text-xs font-semibold rounded-[8px] inline-flex items-center gap-1.5 cursor-pointer border-0"
                style={{ backgroundColor: 'var(--accent-fill)', color: 'var(--accent-on-fill)' }}
              >
                <Plus className="w-3.5 h-3.5" />
                <span>Create room</span>
              </button>
            </div>
          </form>
        ) : (
          <div className="space-y-4">
            <div>
              <h1 className="text-[18px] font-semibold m-0 mb-1">Room ready — {name}</h1>
              <p className="text-xs m-0" style={{ color: 'var(--muted)' }}>
                Invite mode is open for 5 minutes. Share this code aloud or via QR on your local network.
              </p>
            </div>

            <div
              className="p-4 rounded-[10px] border space-y-2.5"
              style={{ backgroundColor: 'var(--bg)', borderColor: 'var(--border)' }}
            >
              <div className="text-[11px]" style={{ color: 'var(--muted)' }}>
                12-character join code (60-bit PAKE secret)
              </div>
              <div className="flex items-center justify-between gap-3">
                <span
                  className="font-mono text-lg font-semibold tracking-wider"
                  style={{ color: 'var(--accent-text)' }}
                >
                  {created.joinCode}
                </span>
                <button
                  type="button"
                  onClick={copyCode}
                  className="h-8 inline-flex items-center gap-1.5 px-3 text-xs font-semibold rounded-[8px] border cursor-pointer hover:bg-[var(--hover)]"
                  style={{ borderColor: 'var(--border)', color: 'var(--text)' }}
                >
                  {copied ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                  <span>{copied ? 'Copied' : 'Copy code'}</span>
                </button>
              </div>
              <div className="text-xs font-mono space-y-1.5" style={{ color: 'var(--muted)' }}>
                {listenAddr ? (
                  <>
                    <div className="flex items-center justify-between gap-2">
                      <span>Manual fallback address: {listenAddr}</span>
                      <button
                        type="button"
                        onClick={copyListenAddr}
                        className="h-7 inline-flex items-center gap-1 px-2.5 text-[11px] font-sans font-semibold rounded-[6px] border cursor-pointer hover:bg-[var(--hover)] shrink-0"
                        style={{ borderColor: 'var(--border)', color: 'var(--text)' }}
                      >
                        {copiedAddr ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                        <span>{copiedAddr ? 'Copied' : 'Copy address'}</span>
                      </button>
                    </div>
                    {alternateAddrs.length > 0 && (
                      <div className="text-[11px]">
                        Other LAN interfaces: {alternateAddrs.join(', ')}
                      </div>
                    )}
                  </>
                ) : (
                  <div>
                    Manual fallback address:{' '}
                    {listenAddrStatus || 'Unavailable (no active LAN IPv4 address)'}
                  </div>
                )}
              </div>
            </div>

            <div className="flex items-center justify-end gap-2">
              <button
                type="button"
                onClick={() => onEnterRoom(created.roomId)}
                className="h-9 px-4 text-xs font-semibold rounded-[8px] cursor-pointer border-0"
                style={{ backgroundColor: 'var(--accent-fill)', color: 'var(--accent-on-fill)' }}
              >
                Open room
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
