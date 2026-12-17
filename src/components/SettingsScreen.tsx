import { useEffect, useRef, useState } from 'react';
import {
  Bell,
  Check,
  Copy,
  Database,
  Download,
  HardDrive,
  Keyboard,
  Palette,
  ShieldCheck,
  Trash2,
  Upload,
  User,
} from 'lucide-react';
import {
  computePublicKeyFingerprint,
  computeShortMemberFingerprintSync,
  exportEncryptedIdentityBackup,
  importEncryptedIdentityBackup,
  type EncryptedIdentityBackup,
} from '../engine/crypto';
import type {
  LocalIdentity,
  NotificationPreferences,
  SecretScanPreferences,
} from '../engine/types';

type SettingsSectionId =
  | 'appearance'
  | 'notifications'
  | 'identity'
  | 'security'
  | 'backup'
  | 'local-data';

interface SettingsScreenProps {
  identity: LocalIdentity;
  theme: 'dark' | 'light';
  notificationPrefs: NotificationPreferences;
  secretScanPrefs: SecretScanPreferences;
  onBack: () => void;
  onUpdateDisplayName: (name: string) => void;
  onChangeTheme: (theme: 'dark' | 'light') => void;
  onChangeNotificationPrefs: (next: NotificationPreferences) => void;
  onChangeSecretScanPrefs: (next: SecretScanPreferences) => void;
  onRestoreIdentity: (identity: LocalIdentity) => Promise<void> | void;
  onOpenFirstRun: () => void;
  onOpenShortcuts?: () => void;
  onResetWorkspace: () => void;
}

function ToggleSwitch({
  checked,
  disabled = false,
  label,
  onChange,
}: {
  checked: boolean;
  disabled?: boolean;
  label: string;
  onChange: (next: boolean) => void;
}) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      disabled={disabled}
      onClick={() => onChange(!checked)}
      className="relative inline-flex items-center w-10 h-5 rounded-full transition-colors cursor-pointer shrink-0 border-0 disabled:opacity-45"
      style={{
        backgroundColor: checked ? 'var(--accent-fill)' : 'var(--border)',
      }}
    >
      <span
        className={`inline-block w-4 h-4 rounded-full transition-transform ${
          checked ? 'translate-x-5' : 'translate-x-0.5'
        }`}
        style={{ backgroundColor: '#FFFFFF' }}
      />
    </button>
  );
}

export function SettingsScreen({
  identity,
  theme,
  notificationPrefs,
  secretScanPrefs,
  onUpdateDisplayName,
  onChangeTheme,
  onChangeNotificationPrefs,
  onChangeSecretScanPrefs,
  onRestoreIdentity,
  onOpenFirstRun,
  onOpenShortcuts,
  onResetWorkspace,
}: SettingsScreenProps) {
  const [activeNav, setActiveNav] = useState<SettingsSectionId>('appearance');
  const [nameInput, setNameInput] = useState(identity.displayName);
  const [exportPassphrase, setExportPassphrase] = useState('');
  const [importPassphrase, setImportPassphrase] = useState('');
  const [fingerprintHex, setFingerprintHex] = useState<string>('');
  const [copiedFp, setCopiedFp] = useState(false);
  const [copiedDevChatId, setCopiedDevChatId] = useState(false);
  const [confirmReset, setConfirmReset] = useState(false);
  const [statusMsg, setStatusMsg] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null);
  const fileRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    setNameInput(identity.displayName);
    let cancelled = false;
    void computePublicKeyFingerprint(identity.publicKeyJwk)
      .then((fp) => {
        if (!cancelled) setFingerprintHex(fp);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [identity]);

  function scrollToSection(id: SettingsSectionId) {
    setActiveNav(id);
    document.getElementById(`settings-sec-${id}`)?.scrollIntoView({
      behavior: 'smooth',
      block: 'nearest',
    });
  }

  function handleSaveName(e: React.FormEvent) {
    e.preventDefault();
    const trimmed = nameInput.trim();
    if (!trimmed) {
      setStatusMsg({ kind: 'err', text: 'Display name cannot be empty.' });
      return;
    }
    onUpdateDisplayName(trimmed);
    setStatusMsg({ kind: 'ok', text: `Display name updated to "${trimmed}".` });
  }

  async function handleExportBackup() {
    if (exportPassphrase.length < 8) {
      setStatusMsg({
        kind: 'err',
        text: 'Use a backup passphrase of at least 8 characters (PBKDF2-SHA256 600,000 iterations + AES-256-GCM).',
      });
      return;
    }
    const backup = await exportEncryptedIdentityBackup(identity, exportPassphrase);
    const blob = new Blob([JSON.stringify(backup, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `devchat-identity-${identity.authorId.slice(0, 8)}.devchat-key.json`;
    a.click();
    URL.revokeObjectURL(url);
    setExportPassphrase('');
    setStatusMsg({
      kind: 'ok',
      text: 'Encrypted identity backup downloaded. Keep your passphrase safe.',
    });
  }

  async function handleImportFile(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    if (!importPassphrase) {
      setStatusMsg({ kind: 'err', text: 'Enter the backup passphrase before selecting a file.' });
      e.target.value = '';
      return;
    }
    try {
      const text = await file.text();
      const parsed = JSON.parse(text) as EncryptedIdentityBackup;
      const restored = await importEncryptedIdentityBackup(parsed, importPassphrase);
      const switched = restored.authorId !== identity.authorId;
      await onRestoreIdentity(restored);
      setNameInput(restored.displayName);
      setImportPassphrase('');
      setStatusMsg({
        kind: 'ok',
        text: switched
          ? `Restored identity "${restored.displayName}" (${restored.authorId.slice(0, 12)}). Previous account rooms and sessions were cleared for isolation.`
          : `Restored identity "${restored.displayName}" (${restored.authorId.slice(0, 12)}).`,
      });
    } catch (err) {
      setStatusMsg({
        kind: 'err',
        text:
          err instanceof Error && err.message
            ? `${err.message} Existing identity was left unchanged.`
            : 'Could not decrypt backup. Verify the passphrase and file format.',
      });
    } finally {
      e.target.value = '';
    }
  }

  const navItems: Array<{
    id: SettingsSectionId;
    label: string;
    icon: React.ReactNode;
  }> = [
    { id: 'appearance', label: 'Appearance', icon: <Palette className="w-4 h-4" /> },
    { id: 'notifications', label: 'Notifications', icon: <Bell className="w-4 h-4" /> },
    { id: 'identity', label: 'Identity', icon: <User className="w-4 h-4" /> },
    { id: 'security', label: 'Security', icon: <ShieldCheck className="w-4 h-4" /> },
    { id: 'backup', label: 'Backup & recovery', icon: <HardDrive className="w-4 h-4" /> },
    { id: 'local-data', label: 'Local data', icon: <Database className="w-4 h-4" /> },
  ];

  return (
    <div className="flex flex-col md:flex-row flex-1 min-h-0 min-w-0 overflow-hidden">
      {/* Settings Inner Sidebar matching Image 6 (horizontal tab strip on phones) */}
      <aside
        aria-label="Settings sections"
        className="w-full md:w-[248px] shrink-0 border-b md:border-b-0 md:border-r flex flex-col min-h-0 overflow-hidden md:overflow-y-auto overscroll-contain"
        style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border)' }}
      >
        <div className="p-2 md:p-3 flex flex-col md:flex-1 min-w-0">
          <div className="hidden md:block px-2 pt-1 pb-3">
            <h2 className="text-[18px] font-semibold m-0 leading-tight">Settings</h2>
            <p className="text-xs m-0 mt-0.5" style={{ color: 'var(--muted)' }}>
              Stored on this device
            </p>
          </div>

          <ul className="m-0 p-0 list-none flex md:flex-col gap-1.5 md:gap-0 md:space-y-1 flex-1 min-w-0 overflow-x-auto md:overflow-visible">
            {navItems.map((item) => {
              const active = activeNav === item.id;
              return (
                <li key={item.id} className="shrink-0 md:shrink">
                  <button
                    type="button"
                    onClick={() => scrollToSection(item.id)}
                    className="w-auto md:w-full h-9 px-3 rounded-full md:rounded-[8px] flex items-center gap-2 md:gap-2.5 text-xs font-medium cursor-pointer transition-colors text-left border md:border-0 whitespace-nowrap"
                    style={{
                      backgroundColor: active ? 'var(--raised)' : 'transparent',
                      borderColor: 'var(--border)',
                      color: active ? 'var(--text)' : 'var(--muted)',
                    }}
                  >
                    <span style={{ color: active ? 'var(--accent-text)' : 'var(--muted)' }}>
                      {item.icon}
                    </span>
                    <span>{item.label}</span>
                  </button>
                </li>
              );
            })}

            {onOpenShortcuts && (
              <li className="shrink-0 md:shrink md:pt-2 md:mt-2 md:border-t" style={{ borderColor: 'var(--border)' }}>
                <button
                  type="button"
                  onClick={onOpenShortcuts}
                  className="w-auto md:w-full h-9 px-3 rounded-full md:rounded-[8px] flex items-center justify-between gap-2 text-xs font-medium cursor-pointer transition-colors hover:bg-[var(--hover)] text-left border md:border-0 whitespace-nowrap"
                  style={{ backgroundColor: 'transparent', borderColor: 'var(--border)', color: 'var(--muted)' }}
                >
                  <span className="inline-flex items-center gap-2 md:gap-2.5">
                    <Keyboard className="w-4 h-4" />
                    <span>Keyboard shortcuts</span>
                  </span>
                  <span className="hidden md:inline font-mono text-[10px]">Ctrl /</span>
                </button>
              </li>
            )}
          </ul>
        </div>
      </aside>

      {/* Main Bento Settings Content */}
      <div className="flex-1 min-h-0 min-w-0 overflow-y-auto overscroll-contain">
        <div className="px-4 py-4 md:px-7 md:py-6">
          <div className="max-w-[1060px] mx-auto space-y-5">
          <div>
            <h1 className="text-[18px] font-semibold m-0">Settings</h1>
            <p className="text-xs m-0 mt-0.5" style={{ color: 'var(--muted)' }}>
              Appearance, notifications, identity and security
            </p>
          </div>

          {statusMsg && (
            <div
              role="status"
              className="px-3.5 py-2.5 rounded-[10px] border text-xs"
              style={{
                backgroundColor: 'var(--surface)',
                borderColor: statusMsg.kind === 'ok' ? 'var(--success)' : 'var(--danger)',
                color: statusMsg.kind === 'ok' ? 'var(--success)' : 'var(--danger)',
              }}
            >
              {statusMsg.text}
            </div>
          )}

          <div className="grid grid-cols-1 xl:grid-cols-2 gap-4 items-start">
            {/* Left Column: Appearance, Notifications, Security */}
            <div className="space-y-4">
              {/* Appearance */}
              <section
                id="settings-sec-appearance"
                className="p-4 rounded-[12px] border space-y-3"
                style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border)' }}
              >
                <div className="flex items-center gap-2">
                  <Palette className="w-4 h-4" style={{ color: 'var(--muted)' }} />
                  <h2 className="text-sm font-semibold m-0">Appearance</h2>
                </div>

                <div className="grid grid-cols-2 gap-3">
                  <button
                    type="button"
                    onClick={() => onChangeTheme('dark')}
                    className="p-2.5 rounded-[10px] border text-left cursor-pointer space-y-2 transition-colors"
                    style={{
                      backgroundColor: '#0E1017',
                      borderColor: theme === 'dark' ? 'var(--accent-fill)' : 'var(--border)',
                      boxShadow: theme === 'dark' ? '0 0 0 1px var(--accent-fill)' : 'none',
                    }}
                  >
                    <div className="h-14 rounded-[6px] border p-2 flex gap-2" style={{ borderColor: '#222638', backgroundColor: '#131620' }}>
                      <div className="w-7 rounded-[4px]" style={{ backgroundColor: '#090A10' }} />
                      <div className="flex-1 flex flex-col justify-center gap-1.5">
                        <div className="h-2 w-12 rounded-full self-start" style={{ backgroundColor: '#24293D' }} />
                        <div className="h-2.5 w-14 rounded-full self-end" style={{ backgroundColor: '#5B6CFA' }} />
                      </div>
                    </div>
                    <div className="text-xs font-semibold" style={{ color: '#ECEEF5' }}>
                      Dark
                    </div>
                  </button>

                  <button
                    type="button"
                    onClick={() => onChangeTheme('light')}
                    className="p-2.5 rounded-[10px] border text-left cursor-pointer space-y-2 transition-colors"
                    style={{
                      backgroundColor: '#F6F7FB',
                      borderColor: theme === 'light' ? 'var(--accent-fill)' : 'var(--border)',
                      boxShadow: theme === 'light' ? '0 0 0 1px var(--accent-fill)' : 'none',
                    }}
                  >
                    <div className="h-14 rounded-[6px] border p-2 flex gap-2" style={{ borderColor: '#DCE0EC', backgroundColor: '#FFFFFF' }}>
                      <div className="w-7 rounded-[4px]" style={{ backgroundColor: '#EAEDF6' }} />
                      <div className="flex-1 flex flex-col justify-center gap-1.5">
                        <div className="h-2 w-12 rounded-full self-start" style={{ backgroundColor: '#E6E9F3' }} />
                        <div className="h-2.5 w-14 rounded-full self-end" style={{ backgroundColor: '#5464EB' }} />
                      </div>
                    </div>
                    <div className="text-xs font-semibold" style={{ color: '#161926' }}>
                      Light
                    </div>
                  </button>
                </div>
              </section>

              {/* Notifications */}
              <section
                id="settings-sec-notifications"
                className="p-4 rounded-[12px] border space-y-3.5"
                style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border)' }}
              >
                <div className="flex items-center gap-2">
                  <Bell className="w-4 h-4" style={{ color: 'var(--muted)' }} />
                  <h2 className="text-sm font-semibold m-0">Notifications</h2>
                </div>

                <div className="flex items-center justify-between gap-4">
                  <div className="min-w-0">
                    <div className="text-[13px] font-medium">Desktop notifications</div>
                    <div className="text-[11px]" style={{ color: 'var(--muted)' }}>
                      Muted rooms stay silent
                    </div>
                  </div>
                  <ToggleSwitch
                    checked={notificationPrefs.enabled}
                    label="Desktop notifications"
                    onChange={(nextEnabled) => {
                      onChangeNotificationPrefs({ ...notificationPrefs, enabled: nextEnabled });
                      if (
                        nextEnabled &&
                        typeof Notification !== 'undefined' &&
                        Notification.permission === 'default'
                      ) {
                        void Notification.requestPermission().catch(() => {});
                      }
                    }}
                  />
                </div>

                <div className="flex items-center justify-between gap-4">
                  <div className="min-w-0">
                    <div className="text-[13px] font-medium">Show message preview</div>
                    <div className="text-[11px]" style={{ color: 'var(--muted)' }}>
                      Off by default to protect lock screens
                    </div>
                  </div>
                  <ToggleSwitch
                    checked={notificationPrefs.showPreview}
                    disabled={!notificationPrefs.enabled}
                    label="Show message preview"
                    onChange={(nextPreview) =>
                      onChangeNotificationPrefs({
                        ...notificationPrefs,
                        showPreview: nextPreview,
                      })
                    }
                  />
                </div>
              </section>

              {/* Security */}
              <section
                id="settings-sec-security"
                className="p-4 rounded-[12px] border space-y-3.5"
                style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border)' }}
              >
                <div className="flex items-start gap-2">
                  <ShieldCheck className="w-4 h-4 mt-0.5" style={{ color: 'var(--muted)' }} />
                  <div>
                    <h2 className="text-sm font-semibold m-0">Security</h2>
                    <p className="text-[11px] m-0 mt-0.5" style={{ color: 'var(--muted)' }}>
                      Checked strictly on this device only (best-effort pattern detector)
                    </p>
                  </div>
                </div>

                <div className="flex items-center justify-between gap-4">
                  <div className="min-w-0">
                    <div className="text-[13px] font-medium">Warn before sending secrets</div>
                    <div className="text-[11px]" style={{ color: 'var(--muted)' }}>
                      API keys, tokens, private key blocks
                    </div>
                  </div>
                  <ToggleSwitch
                    checked={secretScanPrefs.enabled}
                    label="Warn before sending secrets"
                    onChange={(enabled) =>
                      onChangeSecretScanPrefs({ ...secretScanPrefs, enabled })
                    }
                  />
                </div>

                <div className="flex items-center justify-between gap-4">
                  <div className="min-w-0">
                    <div className="text-[13px] font-medium">Warn on sensitive filenames</div>
                    <div className="text-[11px]" style={{ color: 'var(--muted)' }}>
                      .env, .pem, id_rsa
                    </div>
                  </div>
                  <ToggleSwitch
                    checked={secretScanPrefs.detectEnvFiles}
                    disabled={!secretScanPrefs.enabled}
                    label="Warn on sensitive filenames"
                    onChange={(detectEnvFiles) =>
                      onChangeSecretScanPrefs({ ...secretScanPrefs, detectEnvFiles })
                    }
                  />
                </div>
              </section>
            </div>

            {/* Right Column: Identity, Backup & Recovery, Local Data */}
            <div className="space-y-4">
              {/* Identity */}
              <section
                id="settings-sec-identity"
                className="p-4 rounded-[12px] border space-y-3.5"
                style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border)' }}
              >
                <div className="flex items-center gap-2">
                  <User className="w-4 h-4" style={{ color: 'var(--muted)' }} />
                  <h2 className="text-sm font-semibold m-0">Identity</h2>
                </div>

                <form onSubmit={handleSaveName} className="space-y-1.5">
                  <label className="block text-xs" style={{ color: 'var(--muted)' }}>
                    Display name
                  </label>
                  <div className="flex items-center gap-2">
                    <input
                      type="text"
                      value={nameInput}
                      onChange={(e) => setNameInput(e.target.value)}
                      className="flex-1 h-9 px-3 rounded-[8px] border text-sm"
                      style={{
                        backgroundColor: 'var(--bg)',
                        borderColor: 'var(--border)',
                        color: 'var(--text)',
                      }}
                    />
                    <button
                      type="submit"
                      className="px-4 h-9 text-xs font-semibold rounded-[8px] cursor-pointer border-0"
                      style={{
                        backgroundColor: 'var(--accent-fill)',
                        color: 'var(--accent-on-fill)',
                      }}
                    >
                      Save
                    </button>
                  </div>
                </form>

                <div className="flex items-center justify-between gap-2 text-xs pt-1">
                  <span style={{ color: 'var(--muted)' }}>Short fingerprint</span>
                  <span className="font-mono font-semibold" style={{ color: 'var(--accent-text)' }}>
                    {identity.displayName} · {computeShortMemberFingerprintSync({ publicKeyJwk: identity.publicKeyJwk, authorId: identity.authorId })}
                  </span>
                </div>

                <div className="space-y-1 pt-1">
                  <div className="flex items-center justify-between gap-2 text-xs">
                    <span style={{ color: 'var(--muted)' }}>Permanent DevChat ID</span>
                    <button
                      type="button"
                      onClick={() => {
                        void navigator.clipboard?.writeText(identity.authorId).catch(() => {});
                        setCopiedDevChatId(true);
                        setTimeout(() => setCopiedDevChatId(false), 1600);
                      }}
                      className="text-[11px] font-semibold cursor-pointer bg-transparent border-0 p-0"
                      style={{ color: 'var(--accent-text)' }}
                    >
                      {copiedDevChatId ? 'Copied ID' : 'Copy DevChat ID'}
                    </button>
                  </div>
                  <div className="font-mono text-[11px] break-all" title={identity.authorId}>
                    {identity.authorId}
                  </div>
                  <div className="text-[11px]" style={{ color: 'var(--muted)' }}>
                    Cryptographic public-key identity across all rooms and networks (distinct from room slots like :host or :1).
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-3 pt-1">
                  <button
                    type="button"
                    onClick={() => {
                      if (!fingerprintHex) return;
                      void navigator.clipboard?.writeText(fingerprintHex).catch(() => {});
                      setCopiedFp(true);
                      setTimeout(() => setCopiedFp(false), 1600);
                    }}
                    className="h-8 px-3 rounded-[8px] border inline-flex items-center gap-1.5 text-xs font-semibold cursor-pointer hover:bg-[var(--hover)]"
                    style={{
                      backgroundColor: 'var(--bg)',
                      borderColor: 'var(--border)',
                      color: 'var(--text)',
                    }}
                  >
                    {copiedFp ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                    <span>{copiedFp ? 'Copied fingerprint' : 'Copy fingerprint'}</span>
                  </button>

                  <button
                    type="button"
                    onClick={onOpenFirstRun}
                    className="text-xs font-medium cursor-pointer bg-transparent border-0 p-1 hover:underline"
                    style={{ color: 'var(--text)' }}
                  >
                    First-time setup
                  </button>
                </div>
              </section>

              {/* Backup & Recovery */}
              <section
                id="settings-sec-backup"
                className="p-4 rounded-[12px] border space-y-3"
                style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border)' }}
              >
                <div className="flex items-start gap-2">
                  <HardDrive className="w-4 h-4 mt-0.5" style={{ color: 'var(--muted)' }} />
                  <div>
                    <h2 className="text-sm font-semibold m-0">Backup and recovery</h2>
                    <p className="text-[11px] m-0 mt-0.5" style={{ color: 'var(--muted)' }}>
                      Encrypted identity file (PBKDF2-SHA256 600k + AES-256-GCM v2)
                    </p>
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  <input
                    type="password"
                    value={exportPassphrase}
                    onChange={(e) => setExportPassphrase(e.target.value)}
                    placeholder="New backup passphrase"
                    className="flex-1 min-w-[180px] h-9 px-3 rounded-[8px] border text-xs"
                    style={{
                      backgroundColor: 'var(--bg)',
                      borderColor: 'var(--border)',
                      color: 'var(--text)',
                    }}
                  />
                  <button
                    type="button"
                    onClick={handleExportBackup}
                    className="inline-flex items-center gap-1.5 px-3.5 h-9 text-xs font-semibold rounded-[8px] cursor-pointer border-0 shrink-0"
                    style={{
                      backgroundColor: 'var(--accent-fill)',
                      color: 'var(--accent-on-fill)',
                    }}
                  >
                    <Download className="w-3.5 h-3.5" />
                    <span>Export backup</span>
                  </button>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  <input
                    type="password"
                    value={importPassphrase}
                    onChange={(e) => setImportPassphrase(e.target.value)}
                    placeholder="Passphrase for backup file"
                    className="flex-1 min-w-[180px] h-9 px-3 rounded-[8px] border text-xs"
                    style={{
                      backgroundColor: 'var(--bg)',
                      borderColor: 'var(--border)',
                      color: 'var(--text)',
                    }}
                  />
                  <input
                    ref={fileRef}
                    type="file"
                    accept=".json"
                    onChange={handleImportFile}
                    className="hidden"
                  />
                  <button
                    type="button"
                    onClick={() => fileRef.current?.click()}
                    className="inline-flex items-center gap-1.5 px-3.5 h-9 text-xs font-semibold rounded-[8px] border cursor-pointer hover:bg-[var(--hover)] shrink-0"
                    style={{
                      backgroundColor: 'var(--bg)',
                      borderColor: 'var(--border)',
                      color: 'var(--text)',
                    }}
                  >
                    <Upload className="w-3.5 h-3.5" />
                    <span>Restore backup</span>
                  </button>
                </div>
              </section>

              {/* Local Data */}
              <section
                id="settings-sec-local-data"
                className="p-4 rounded-[12px] border space-y-3"
                style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border)' }}
              >
                <div className="flex items-start gap-2">
                  <Database className="w-4 h-4 mt-0.5" style={{ color: 'var(--muted)' }} />
                  <div>
                    <h2 className="text-sm font-semibold m-0">Local data</h2>
                    <p className="text-[11px] m-0 mt-0.5" style={{ color: 'var(--muted)' }}>
                      Sealed with Windows DPAPI (or encrypted browser storage)
                    </p>
                  </div>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-3">
                  <span className="text-xs" style={{ color: 'var(--muted)' }}>
                    Erases identity, rooms and history on this device.
                  </span>

                  {confirmReset ? (
                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        onClick={() => {
                          setConfirmReset(false);
                          onResetWorkspace();
                        }}
                        className="h-8 px-3 rounded-[8px] text-xs font-semibold cursor-pointer border-0"
                        style={{ backgroundColor: 'var(--danger)', color: '#fff' }}
                      >
                        Confirm erase
                      </button>
                      <button
                        type="button"
                        onClick={() => setConfirmReset(false)}
                        className="h-8 px-2 text-xs cursor-pointer bg-transparent border-0"
                        style={{ color: 'var(--muted)' }}
                      >
                        Cancel
                      </button>
                    </div>
                  ) : (
                    <button
                      type="button"
                      onClick={() => setConfirmReset(true)}
                      className="h-8 inline-flex items-center gap-1.5 px-3 text-xs font-semibold rounded-[8px] border cursor-pointer shrink-0"
                      style={{
                        borderColor: 'var(--danger)',
                        color: 'var(--danger)',
                        backgroundColor: 'transparent',
                      }}
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                      <span>Reset workspace</span>
                    </button>
                  )}
                </div>
              </section>
            </div>
          </div>
          </div>
        </div>
      </div>
    </div>
  );
}
