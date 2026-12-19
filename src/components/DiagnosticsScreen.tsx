import { useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  Check,
  Copy,
  Download,
  Fingerprint,
  FlaskConical,
  HardDrive,
  Radio,
  RefreshCw,
  ShieldAlert,
  Upload,
  Users,
  Wifi,
  WifiOff,
} from 'lucide-react';
import {
  computePublicKeyFingerprint,
  deriveDiscoveryToken,
  exportEncryptedIdentityBackup,
  formatPublicKeyFingerprint,
  importEncryptedIdentityBackup,
  type EncryptedIdentityBackup,
} from '../engine/crypto';
import {
  SAMPLE_WINDOWS_ADAPTERS,
  isVirtualAdapter,
  selectLanInterface,
} from '../engine/safety';
import {
  getNativeRuntimeInfo,
  listNativeWindowsAdapters,
  type NativeRuntimeInfo,
  type RelayConfig,
  type RelayConfigMode,
} from '../engine/tauriBridge';
import {
  formatConnectionStateLabel,
  type PeerTransportSnapshot,
  type ResourceProfile,
} from '../engine/transport';
import { validateCustomCaPemInput } from '../engine/rendezvous';
import {
  formatTransportHealthStatus,
  normalizeDiagnosticReason,
  sanitizeDiagnosticsCounters,
} from '../engine/diagnostics';
import type {
  DiagnosticsCounters,
  DiscoveryStage,
  LocalIdentity,
  Member,
  NetworkInterfaceCandidate,
  RoomData,
  SimNetSettings,
} from '../engine/types';
import { PeerAvatar } from './PeerAvatar';

type SecurityNavId =
  | 'identity'
  | 'backup'
  | 'peers'
  | 'diagnostics'
  | 'events'
  | 'harness';

interface DiagnosticsScreenProps {
  identity: LocalIdentity;
  rooms: RoomData[];
  activeRoom: RoomData | null;
  diagnostics: DiagnosticsCounters;
  discoveryStage: DiscoveryStage;
  simNet: SimNetSettings;
  allPeersOffline: boolean;
  resourceProfile?: ResourceProfile;
  peerSnapshots?: PeerTransportSnapshot[];
  relayConfig?: RelayConfig;
  rendezvousServer?: string;
  rendezvousCustomCaPem?: string;
  rendezvousStatus?: string | null;
  onChangeResourceProfile?: (next: ResourceProfile) => void;
  onConfigureRelay?: (cfg: RelayConfig) => Promise<string | null>;
  onConfigureRendezvous?: (
    serverHostPort: string,
    customCaPem?: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  onCheckRendezvousHealth?: (
    serverHostPort: string,
    customCaPem?: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  onBack: () => void;
  onRestoreIdentity: (identity: LocalIdentity) => Promise<void> | void;
  onCycleDiscoveryStage: () => void;
  onToggleAllPeersOffline: () => void;
  onUpdateSimNet: (patch: Partial<SimNetSettings>) => void;
  onInjectGap: () => void;
  onRunHaveWantSync: () => void;
  onSimulateSecurityTest: (
    kind: 'forged_sig' | 'duplicate_replay' | 'oversized' | 'removed_peer',
  ) => void;
}

export function DiagnosticsScreen({
  identity,
  rooms,
  activeRoom,
  diagnostics,
  discoveryStage,
  simNet,
  allPeersOffline,
  resourceProfile = 'good_network',
  peerSnapshots = [],
  relayConfig,
  rendezvousServer = '',
  rendezvousCustomCaPem = '',
  rendezvousStatus = null,
  onChangeResourceProfile,
  onConfigureRelay,
  onConfigureRendezvous,
  onCheckRendezvousHealth,
  onRestoreIdentity,
  onCycleDiscoveryStage,
  onToggleAllPeersOffline,
  onUpdateSimNet,
  onInjectGap,
  onRunHaveWantSync,
  onSimulateSecurityTest,
}: DiagnosticsScreenProps) {
  const [activeNav, setActiveNav] = useState<SecurityNavId>('identity');
  const [tokens, setTokens] = useState<Record<string, string>>({});
  const [lastNotice, setLastNotice] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null);
  const [adapters, setAdapters] = useState<NetworkInterfaceCandidate[]>(SAMPLE_WINDOWS_ADAPTERS);
  const [nativeInfo, setNativeInfo] = useState<NativeRuntimeInfo | null>(null);
  const [fingerprintHex, setFingerprintHex] = useState<string>('');
  const [copiedFp, setCopiedFp] = useState(false);
  const [exportPassphrase, setExportPassphrase] = useState('');
  const [importPassphrase, setImportPassphrase] = useState('');
  const [customRelayUrl, setCustomRelayUrl] = useState('');
  const [relayModeInput, setRelayModeInput] = useState<RelayConfigMode>('default_public');
  const [savingRelay, setSavingRelay] = useState(false);
  const [rendezvousInput, setRendezvousInput] = useState(rendezvousServer);
  const [customCaPemInput, setCustomCaPemInput] = useState(rendezvousCustomCaPem);
  const [showCustomCaField, setShowCustomCaField] = useState(Boolean(rendezvousCustomCaPem));
  const [savingRendezvous, setSavingRendezvous] = useState(false);
  const backupFileRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    setRendezvousInput(rendezvousServer);
  }, [rendezvousServer]);

  useEffect(() => {
    setCustomCaPemInput(rendezvousCustomCaPem);
    if (rendezvousCustomCaPem) {
      setShowCustomCaField(true);
    }
  }, [rendezvousCustomCaPem]);

  useEffect(() => {
    if (!relayConfig) return;
    setRelayModeInput(relayConfig.mode);
    if (relayConfig.customRelayUrls[0]) {
      setCustomRelayUrl(relayConfig.customRelayUrls[0]);
    }
  }, [relayConfig]);

  useEffect(() => {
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

  useEffect(() => {
    let cancelled = false;
    async function loadNative() {
      const [hostAdapters, info] = await Promise.all([
        listNativeWindowsAdapters(),
        getNativeRuntimeInfo(),
      ]);
      if (cancelled) return;
      if (hostAdapters && hostAdapters.length > 0) setAdapters(hostAdapters);
      if (info) {
        setNativeInfo(info);
        if (info.relayMode) setRelayModeInput(info.relayMode);
        if (info.relayUrls?.[0]) setCustomRelayUrl(info.relayUrls[0]);
      }
    }
    void loadNative();
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    let cancelled = false;
    async function computeTokens() {
      const next: Record<string, string> = {};
      for (const room of rooms) {
        const key = room.keys[room.currentEpoch]?.keyBase64;
        if (key) {
          next[room.roomId] = await deriveDiscoveryToken(key);
        }
      }
      if (!cancelled) setTokens(next);
    }
    void computeTokens();
    return () => {
      cancelled = true;
    };
  }, [rooms]);

  const chosen = selectLanInterface(adapters);

  // Deduplicated cross-room peer inventory using real active member records
  const peerRows: Array<{ member: Member; epoch: number }> = [];
  const seenPeerIds = new Set<string>();
  for (const r of rooms) {
    for (const m of Object.values(r.members)) {
      if (m.id === identity.authorId || m.status !== 'active') continue;
      if (seenPeerIds.has(m.id)) continue;
      seenPeerIds.add(m.id);
      peerRows.push({ member: m, epoch: r.currentEpoch });
    }
  }

  const securityAlertCount =
    diagnostics.droppedInvalidSignature + diagnostics.droppedRemovedAuthor;

  // Always sanitize for display/export: fixed reason codes, hashed refs, bounded timeline.
  const safeDiagnostics = sanitizeDiagnosticsCounters(diagnostics);
  const safeRejectedReasons = Object.entries(safeDiagnostics.rejectedByReason ?? {})
    .map(([reason, count]) => ({ reason: normalizeDiagnosticReason(reason), count }))
    .filter((row) => row.count > 0)
    .sort((a, b) => b.count - a.count);
  const safeTimeline = safeDiagnostics.messageTimeline ?? [];
  const ackAvgLatencyMs =
    (safeDiagnostics.ackLatencySamples ?? 0) > 0
      ? Math.round(
          (safeDiagnostics.ackLatencyTotalMs ?? 0) / (safeDiagnostics.ackLatencySamples ?? 1),
        )
      : null;

  function scrollToSection(id: SecurityNavId) {
    setActiveNav(id);
    document.getElementById(`security-sec-${id}`)?.scrollIntoView({
      behavior: 'smooth',
      block: 'nearest',
    });
  }

  async function handleExportBackup() {
    if (exportPassphrase.length < 8) {
      setLastNotice({
        kind: 'err',
        text: 'Use a backup passphrase of at least 8 characters (PBKDF2-SHA256 600k + AES-256-GCM).',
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
    setLastNotice({
      kind: 'ok',
      text: 'Encrypted identity backup downloaded. Keep your passphrase offline and safe.',
    });
  }

  async function handleImportBackup(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    if (!importPassphrase) {
      setLastNotice({
        kind: 'err',
        text: 'Enter the backup passphrase before selecting a backup file.',
      });
      e.target.value = '';
      return;
    }
    try {
      const text = await file.text();
      const parsed = JSON.parse(text) as EncryptedIdentityBackup;
      const restored = await importEncryptedIdentityBackup(parsed, importPassphrase);
      const switched = restored.authorId !== identity.authorId;
      await onRestoreIdentity(restored);
      setImportPassphrase('');
      setLastNotice({
        kind: 'ok',
        text: switched
          ? `Restored identity "${restored.displayName}" (${restored.authorId.slice(0, 12)}). Previous account rooms and sessions were cleared for isolation.`
          : `Restored identity "${restored.displayName}" (${restored.authorId.slice(0, 12)}).`,
      });
    } catch (err) {
      setLastNotice({
        kind: 'err',
        text:
          err instanceof Error && err.message
            ? `${err.message} Existing identity was left unchanged.`
            : 'Could not decrypt backup. Existing identity was left unchanged.',
      });
    } finally {
      e.target.value = '';
    }
  }

  function handleExportDiagnostics() {
    const bundle = {
      exportedAt: new Date().toISOString(),
      note: 'Sanitized diagnostics bundle — contains zero message text or private key material.',
      chosenInterface: chosen,
      ignoredAdapters: adapters.filter((a) => isVirtualAdapter(a.name, a.description)),
      nativeRuntime: nativeInfo,
      firewallStatus: nativeInfo
        ? `Rust UDP/${nativeInfo.udpPort} (DPAPI ${nativeInfo.dpapiEnabled ? 'active' : 'off'})`
        : 'Allowed (Private & Public WiFi UDP/41739)',
      discoveryStage,
      peersSeen: peerRows.length,
      simNet,
      securityCounters: safeDiagnostics,
      transportHealth: {
        turn: formatTransportHealthStatus(safeDiagnostics.turnStatus),
        stun: formatTransportHealthStatus(safeDiagnostics.stunStatus),
        lastErrorCode: safeDiagnostics.lastTransportErrorCode
          ? normalizeDiagnosticReason(safeDiagnostics.lastTransportErrorCode)
          : null,
      },
      simulatedNetwork: {
        allPeersOffline,
        discoveryStage,
        autoReplyEnabled: simNet.autoReplyEnabled,
        dropRatePercent: simNet.dropRatePercent,
      },
      pipelineTimeline: safeTimeline,
      roomDiscoveryTokens: rooms.map((r) => ({
        roomIdPrefix: r.roomId.slice(0, 8),
        epoch: r.currentEpoch,
        rotatingToken: tokens[r.roomId] ?? 'pending',
      })),
    };
    const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'devchat-diagnostics-sanitized.json';
    a.click();
    URL.revokeObjectURL(url);
    setLastNotice({
      kind: 'ok',
      text: 'Exported sanitized diagnostics bundle (zero message text or keys included).',
    });
  }

  const discoveryLabel: Record<DiscoveryStage, string> = {
    mdns: 'mDNS, then UDP broadcast, then manual',
    udp_broadcast: 'UDP broadcast fallback (255.255.255.255:41739)',
    manual: 'Manual host ip:port only',
  };

  const navBtn = (id: SecurityNavId, label: string, icon: React.ReactNode, badge?: number, warn?: boolean) => {
    const active = activeNav === id;
    return (
      <button
        key={id}
        type="button"
        onClick={() => scrollToSection(id)}
        className="w-auto md:w-full h-9 px-3 rounded-full md:rounded-[8px] flex items-center justify-between gap-2 text-xs font-medium cursor-pointer transition-colors text-left border md:border-0 whitespace-nowrap shrink-0 md:shrink"
        style={{
          backgroundColor: active ? 'var(--raised)' : 'transparent',
          borderColor: 'var(--border)',
          color: active ? 'var(--text)' : 'var(--muted)',
        }}
      >
        <span className="inline-flex items-center gap-2.5 min-w-0">
          <span style={{ color: active ? 'var(--accent-text)' : 'var(--muted)' }}>{icon}</span>
          <span className="truncate">{label}</span>
        </span>
        {badge !== undefined && badge > 0 && (
          <span
            className="font-mono text-[11px] tabular-nums"
            style={{ color: warn ? 'var(--warning)' : 'var(--muted)' }}
          >
            {badge}
          </span>
        )}
      </button>
    );
  };

  return (
    <div className="flex flex-col md:flex-row flex-1 min-h-0 min-w-0 overflow-hidden">
      {/* Left Inner Sub-Sidebar matching Image 4 (horizontal tab strip on phones) */}
      <aside
        aria-label="Security sections"
        className="w-full md:w-[248px] shrink-0 border-b md:border-b-0 md:border-r flex flex-col min-h-0 overflow-hidden md:overflow-y-auto overscroll-contain"
        style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border)' }}
      >
        <div className="p-2 md:p-3 flex flex-col min-w-0">
          <div className="hidden md:block px-2 pt-1 pb-4">
            <h2 className="text-[18px] font-semibold m-0 leading-tight">Security</h2>
            <p className="text-xs m-0 mt-0.5" style={{ color: 'var(--muted)' }}>
              Identity, keys and network
            </p>
          </div>

          <div className="flex md:block items-center gap-1.5 md:space-y-4 overflow-x-auto md:overflow-visible">
            <div className="contents md:block md:space-y-1">
              <div className="hidden md:block px-3 text-[10px] font-semibold tracking-wider uppercase" style={{ color: 'var(--muted)' }}>
                You
              </div>
              {navBtn('identity', 'Identity', <Fingerprint className="w-4 h-4" />)}
              {navBtn('backup', 'Backup & recovery', <HardDrive className="w-4 h-4" />)}
            </div>

            <div className="contents md:block md:space-y-1">
              <div className="hidden md:block px-3 text-[10px] font-semibold tracking-wider uppercase" style={{ color: 'var(--muted)' }}>
                Network
              </div>
              {navBtn('peers', 'Peers', <Users className="w-4 h-4" />, peerRows.length)}
              {navBtn('diagnostics', 'Diagnostics', <Radio className="w-4 h-4" />)}
              {navBtn('events', 'Security events', <AlertTriangle className="w-4 h-4" />, securityAlertCount, true)}
              {navBtn('harness', 'Test harness', <FlaskConical className="w-4 h-4" />)}
            </div>
          </div>
        </div>
      </aside>

      {/* Main Security & Diagnostics Canvas */}
      <div className="flex-1 min-h-0 min-w-0 overflow-y-auto overscroll-contain">
        <div className="px-4 py-4 md:px-7 md:py-6">
          <div className="max-w-[1120px] mx-auto space-y-5">
          {/* Header Row */}
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h1 className="text-[18px] font-semibold m-0">Security and identity</h1>
              <p className="text-xs m-0 mt-0.5" style={{ color: 'var(--muted)' }}>
                Messages are encrypted and signed on this device
              </p>
            </div>
            <div
              className="px-3 py-1.5 rounded-full border inline-flex items-center gap-2 text-xs font-medium"
              style={{
                backgroundColor: 'var(--surface)',
                borderColor: 'var(--border)',
                color: allPeersOffline ? 'var(--warning)' : 'var(--success)',
              }}
            >
              <span
                className="w-2 h-2 rounded-full"
                style={{ backgroundColor: allPeersOffline ? 'var(--warning)' : 'var(--success)' }}
              />
              <span>{allPeersOffline ? 'All peers simulated offline' : 'Connected to LAN'}</span>
            </div>
          </div>

          {lastNotice && (
            <div
              role="status"
              className="px-3.5 py-2.5 rounded-[10px] border text-xs"
              style={{
                backgroundColor: 'var(--surface)',
                borderColor: lastNotice.kind === 'ok' ? 'var(--success)' : 'var(--danger)',
                color: lastNotice.kind === 'ok' ? 'var(--success)' : 'var(--danger)',
              }}
            >
              {lastNotice.text}
            </div>
          )}

          {/* Top 2-Column Bento Grid */}
          <div className="grid grid-cols-1 xl:grid-cols-2 gap-4 items-start">
            {/* Left Stack: Identity + Backup */}
            <div className="space-y-4">
              {/* Identity Card */}
              <section
                id="security-sec-identity"
                className="p-4 rounded-[12px] border space-y-3.5"
                style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border)' }}
              >
                <div className="flex items-center gap-2 text-sm font-semibold">
                  <Fingerprint className="w-4 h-4" style={{ color: 'var(--muted)' }} />
                  <span>Identity</span>
                </div>

                <div className="flex items-center justify-between gap-3">
                  <div className="flex items-center gap-3 min-w-0">
                    <PeerAvatar id={identity.authorId} name={identity.displayName} size="lg" />
                    <div className="min-w-0">
                      <div className="text-[15px] font-semibold truncate">{identity.displayName}</div>
                      <div className="font-mono text-xs truncate" style={{ color: 'var(--muted)' }}>
                        {identity.authorId.slice(0, 18)}…
                      </div>
                    </div>
                  </div>
                  <span
                    className="px-2.5 py-1 rounded-[6px] border font-mono text-xs font-semibold shrink-0"
                    style={{
                      backgroundColor: 'var(--bg)',
                      borderColor: 'var(--accent-fill)',
                      color: 'var(--accent-text)',
                    }}
                  >
                    ECDSA P-256
                  </span>
                </div>

                <div className="space-y-1">
                  <div className="text-[11px]" style={{ color: 'var(--muted)' }}>
                    Public-key fingerprint
                  </div>
                  <div className="font-mono text-xs leading-relaxed break-all">
                    {fingerprintHex ? formatPublicKeyFingerprint(fingerprintHex) : 'Computing SHA-256…'}
                  </div>
                </div>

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
              </section>

              {/* Backup & Recovery Card */}
              <section
                id="security-sec-backup"
                className="p-4 rounded-[12px] border space-y-3"
                style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border)' }}
              >
                <div className="flex items-start gap-2">
                  <HardDrive className="w-4 h-4 mt-0.5" style={{ color: 'var(--muted)' }} />
                  <div>
                    <h2 className="text-sm font-semibold m-0">Backup and recovery</h2>
                    <p className="text-[11px] m-0 mt-0.5" style={{ color: 'var(--muted)' }}>
                      Keep it offline
                    </p>
                  </div>
                </div>

                <div className="flex items-center gap-2">
                  <input
                    type="password"
                    value={exportPassphrase}
                    onChange={(e) => setExportPassphrase(e.target.value)}
                    placeholder="New backup passphrase"
                    className="flex-1 h-9 px-3 rounded-[8px] border text-xs"
                    style={{
                      backgroundColor: 'var(--bg)',
                      borderColor: 'var(--border)',
                      color: 'var(--text)',
                    }}
                  />
                  <button
                    type="button"
                    onClick={handleExportBackup}
                    className="h-9 px-3.5 rounded-[8px] inline-flex items-center gap-1.5 text-xs font-semibold cursor-pointer border-0 shrink-0"
                    style={{
                      backgroundColor: 'var(--accent-fill)',
                      color: 'var(--accent-on-fill)',
                    }}
                  >
                    <Download className="w-3.5 h-3.5" />
                    <span>Export</span>
                  </button>
                </div>

                <div className="flex items-center gap-2">
                  <input
                    type="password"
                    value={importPassphrase}
                    onChange={(e) => setImportPassphrase(e.target.value)}
                    placeholder="Passphrase for backup file"
                    className="flex-1 h-9 px-3 rounded-[8px] border text-xs"
                    style={{
                      backgroundColor: 'var(--bg)',
                      borderColor: 'var(--border)',
                      color: 'var(--text)',
                    }}
                  />
                  <input
                    ref={backupFileRef}
                    type="file"
                    accept=".json"
                    onChange={handleImportBackup}
                    className="hidden"
                  />
                  <button
                    type="button"
                    onClick={() => backupFileRef.current?.click()}
                    className="h-9 px-3.5 rounded-[8px] border inline-flex items-center gap-1.5 text-xs font-semibold cursor-pointer hover:bg-[var(--hover)] shrink-0"
                    style={{
                      backgroundColor: 'var(--bg)',
                      borderColor: 'var(--border)',
                      color: 'var(--text)',
                    }}
                  >
                    <Upload className="w-3.5 h-3.5" />
                    <span>Restore</span>
                  </button>
                </div>

                <p className="text-[11px] m-0" style={{ color: 'var(--muted)' }}>
                  Encrypted with PBKDF2-SHA256 (600k) and AES-256-GCM. A failed restore changes nothing.
                </p>
              </section>
            </div>

            {/* Right Stack: Peers + Network Diagnostics */}
            <div className="space-y-4">
              {/* Peers Table Card */}
              <section
                id="security-sec-peers"
                className="p-4 rounded-[12px] border space-y-3"
                style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border)' }}
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2 text-sm font-semibold">
                    <Users className="w-4 h-4" style={{ color: 'var(--muted)' }} />
                    <span>Peers</span>
                  </div>
                  <button
                    type="button"
                    onClick={() => {
                      if (allPeersOffline) onToggleAllPeersOffline();
                      else onRunHaveWantSync();
                      setLastNotice({
                        kind: 'ok',
                        text: 'Triggered LAN peer sync check across active rooms.',
                      });
                    }}
                    className="h-8 px-3 rounded-[8px] border inline-flex items-center gap-1.5 text-xs font-semibold cursor-pointer hover:bg-[var(--hover)]"
                    style={{
                      backgroundColor: 'var(--bg)',
                      borderColor: 'var(--border)',
                      color: 'var(--text)',
                    }}
                  >
                    <RefreshCw className="w-3.5 h-3.5" />
                    <span>Reconnect</span>
                  </button>
                </div>

                {peerRows.length === 0 ? (
                  <p className="text-xs m-0 py-3" style={{ color: 'var(--muted)' }}>
                    No remote peers joined in your rooms yet. Join a teammate or share an invite code over LAN.
                  </p>
                ) : (
                  <div className="overflow-x-auto">
                    <table className="w-full text-left border-collapse text-xs">
                      <thead>
                        <tr className="border-b" style={{ borderColor: 'var(--border)', color: 'var(--muted)' }}>
                          <th className="py-2 pr-3 font-medium">Peer</th>
                          <th className="py-2 pr-3 font-medium">LAN address</th>
                          <th className="py-2 pr-3 font-medium">Status</th>
                          <th className="py-2 font-medium text-right">Epoch</th>
                        </tr>
                      </thead>
                      <tbody>
                        {peerRows.map(({ member, epoch }) => {
                          const effective = allPeersOffline ? 'offline' : member.presence;
                          const color =
                            effective === 'connected'
                              ? 'var(--success)'
                              : effective === 'reconnecting'
                                ? 'var(--warning)'
                                : effective === 'nearby'
                                  ? 'var(--info)'
                                  : 'var(--muted)';
                          const label =
                            effective === 'connected'
                              ? 'Connected'
                              : effective === 'reconnecting'
                                ? 'Reconnecting'
                                : effective === 'nearby'
                                  ? 'Nearby'
                                  : 'Offline';
                          return (
                            <tr
                              key={member.id}
                              className="border-b last:border-b-0"
                              style={{ borderColor: 'var(--border)' }}
                            >
                              <td className="py-2.5 pr-3">
                                <div className="flex items-center gap-2.5">
                                  <PeerAvatar id={member.id} name={member.displayName} size="xs" />
                                  <span className="font-semibold">{member.displayName}</span>
                                </div>
                              </td>
                              <td className="py-2.5 pr-3 font-mono" style={{ color: 'var(--muted)' }}>
                                {(() => {
                                  const snap = peerSnapshots.find((s) => s.authorId === member.id);
                                  if (snap) return formatConnectionStateLabel(snap);
                                  return member.lanIp ? member.lanIp.split(':')[0] : 'LAN UDP';
                                })()}
                              </td>
                              <td className="py-2.5 pr-3">
                                <span className="inline-flex items-center gap-1.5" style={{ color }}>
                                  <span className="w-1.5 h-1.5 rounded-full" style={{ backgroundColor: color }} />
                                  <span>{label}</span>
                                </span>
                              </td>
                              <td className="py-2.5 text-right font-mono tabular-nums" style={{ color: 'var(--muted)' }}>
                                {epoch}
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                )}
              </section>

              {/* Network Diagnostics Card */}
              <section
                id="security-sec-diagnostics"
                className="p-4 rounded-[12px] border space-y-3"
                style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border)' }}
              >
                <div className="flex items-center gap-2 text-sm font-semibold">
                  <Radio className="w-4 h-4" style={{ color: 'var(--muted)' }} />
                  <span>Network diagnostics</span>
                </div>

                <dl className="m-0 space-y-2 text-xs">
                  <div className="flex items-center justify-between gap-3">
                    <dt style={{ color: 'var(--muted)' }}>Adapter</dt>
                    <dd className="m-0 font-mono text-right">
                      {chosen ? `${chosen.name} · ${chosen.ipv4}` : 'Loopback fallback'}
                    </dd>
                  </div>
                  <div className="flex items-center justify-between gap-3">
                    <dt style={{ color: 'var(--muted)' }}>Discovery</dt>
                    <dd className="m-0 font-medium text-right">{discoveryLabel[discoveryStage]}</dd>
                  </div>
                  <div className="flex items-center justify-between gap-3">
                    <dt style={{ color: 'var(--muted)' }}>Firewall</dt>
                    <dd
                      className="m-0 font-mono text-right"
                      style={{
                        color:
                          nativeInfo && (nativeInfo.lanListening === false || nativeInfo.udpPort === 0)
                            ? 'var(--warning)'
                            : 'var(--success)',
                      }}
                    >
                      {nativeInfo
                        ? nativeInfo.lanListening === false || nativeInfo.udpPort === 0
                          ? nativeInfo.lanError || 'LAN UDP listener unavailable'
                          : `UDP ${nativeInfo.udpPort} ready`
                        : 'Browser preview (no UDP socket)'}
                    </dd>
                  </div>
                  <div className="flex items-center justify-between gap-3">
                    <dt style={{ color: 'var(--muted)' }}>Local vault</dt>
                    <dd className="m-0 font-medium text-right">
                      {nativeInfo
                        ? nativeInfo.dpapiEnabled
                          ? 'Windows DPAPI sealed'
                          : 'SQLite local store'
                        : 'Browser AES-GCM vault'}
                    </dd>
                  </div>
                  {nativeInfo?.endpointId && (
                    <div className="flex items-center justify-between gap-3">
                      <dt style={{ color: 'var(--muted)' }}>P2P Endpoint ID</dt>
                      <dd className="m-0 font-mono text-right truncate max-w-[260px]" title={nativeInfo.endpointId}>
                        {nativeInfo.endpointId}
                      </dd>
                    </div>
                  )}
                </dl>

                <div className="pt-2 border-t space-y-2 text-xs" style={{ borderColor: 'var(--border)' }}>
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-semibold">Resource profile &amp; P2P relay</span>
                    {onChangeResourceProfile && (
                      <select
                        aria-label="Resource profile"
                        value={resourceProfile}
                        onChange={(e) => onChangeResourceProfile(e.target.value as ResourceProfile)}
                        className="h-7 px-2 rounded-[6px] border text-xs"
                        style={{ backgroundColor: 'var(--bg)', borderColor: 'var(--border)', color: 'var(--text)' }}
                      >
                        <option value="good_network">Balanced / Desktop</option>
                        <option value="weak_or_metered">Weak or Metered Network</option>
                        <option value="mobile_battery">Battery Saver / Mobile</option>
                      </select>
                    )}
                  </div>
                  {onConfigureRelay && (
                    <div className="flex flex-wrap items-center gap-2">
                      <select
                        aria-label="Relay mode"
                        value={relayModeInput}
                        onChange={(e) => setRelayModeInput(e.target.value as RelayConfigMode)}
                        className="h-8 px-2 rounded-[6px] border text-xs"
                        style={{ backgroundColor: 'var(--bg)', borderColor: 'var(--border)', color: 'var(--text)' }}
                      >
                        <option value="disabled">LAN + Direct Only</option>
                        <option value="custom">Custom Relay (TURN)</option>
                        <option value="default_public">Public Relays (if available)</option>
                      </select>
                      {relayModeInput === 'custom' && (
                        <input
                          type="text"
                          value={customRelayUrl}
                          onChange={(e) => setCustomRelayUrl(e.target.value)}
                          placeholder="turn:host:3478?username=...&password=... or https://relay.example.com"
                          className="flex-1 min-w-[180px] h-8 px-2.5 rounded-[6px] border font-mono text-xs"
                          style={{ backgroundColor: 'var(--bg)', borderColor: 'var(--border)', color: 'var(--text)' }}
                        />
                      )}
                      <button
                        type="button"
                        disabled={savingRelay}
                        onClick={() => {
                          setSavingRelay(true);
                          const cfg: RelayConfig = {
                            mode: relayModeInput,
                            customRelayUrls:
                              relayModeInput === 'custom' && customRelayUrl.trim()
                                ? [customRelayUrl.trim()]
                                : [],
                          };
                          void onConfigureRelay(cfg)
                            .then((eid) => {
                              setLastNotice(
                                eid
                                  ? {
                                      kind: 'ok',
                                      text: `Updated P2P relay mode (${relayModeInput}).`,
                                    }
                                  : {
                                      kind: 'err',
                                      text: `Failed to apply P2P relay mode (${relayModeInput}). Check custom HTTPS relay URL.`,
                                    },
                              );
                            })
                            .catch((err) => {
                              setLastNotice({
                                kind: 'err',
                                text:
                                  err instanceof Error
                                    ? err.message
                                    : 'Failed to configure P2P relay.',
                              });
                            })
                            .finally(() => setSavingRelay(false));
                        }}
                        className="h-8 px-3 rounded-[6px] border text-xs font-semibold cursor-pointer hover:bg-[var(--hover)]"
                        style={{ backgroundColor: 'var(--bg)', borderColor: 'var(--border)', color: 'var(--text)' }}
                      >
                        {savingRelay ? 'Applying…' : 'Apply relay'}
                      </button>
                    </div>
                  )}
                  {nativeInfo?.p2pError && (
                    <div className="text-[11px]" style={{ color: 'var(--danger)' }}>
                      P2P error: {nativeInfo.p2pError}
                    </div>
                  )}
                  {nativeInfo?.directAddrs && nativeInfo.directAddrs.length > 0 && (
                    <div className="text-[11px] font-mono break-all" style={{ color: 'var(--muted)' }}>
                      Direct endpoints: {nativeInfo.directAddrs.join(', ')}
                    </div>
                  )}
                  {nativeInfo?.relayUrls && nativeInfo.relayUrls.length > 0 && (
                    <div className="text-[11px] font-mono break-all" style={{ color: 'var(--accent-text)' }}>
                      Relay URLs: {nativeInfo.relayUrls.join(', ')}
                    </div>
                  )}
                  {nativeInfo?.relayMode !== undefined && (
                    <div className="text-[11px]" style={{ color: 'var(--muted)' }}>
                      Relay mode: {nativeInfo.relayMode === 'disabled' ? 'Disabled' : nativeInfo.relayMode === 'custom' ? 'Custom TURN' : nativeInfo.relayMode === 'default_public' ? 'Public TURN' : 'Unknown'}
                    </div>
                  )}
                  {onConfigureRendezvous && (
                    <div className="space-y-1.5 pt-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <input
                          type="text"
                          aria-label="Rendezvous server TLS host:port"
                          value={rendezvousInput}
                          onChange={(e) => setRendezvousInput(e.target.value)}
                          placeholder="https://rendezvous.example.com or host:8443"
                          className="flex-1 min-w-[200px] h-8 px-2.5 rounded-[6px] border font-mono text-xs"
                          style={{ backgroundColor: 'var(--bg)', borderColor: 'var(--border)', color: 'var(--text)' }}
                        />
                        <button
                          type="button"
                          disabled={savingRendezvous}
                          onClick={() => {
                            const caCheck = validateCustomCaPemInput(customCaPemInput);
                            if (!caCheck.ok) {
                              setLastNotice({ kind: 'err', text: caCheck.error });
                              return;
                            }
                            setSavingRendezvous(true);
                            void onConfigureRendezvous(rendezvousInput.trim(), caCheck.pem)
                              .then((res) => {
                                setLastNotice(
                                  res.ok
                                    ? {
                                        kind: 'ok',
                                        text: rendezvousInput.trim()
                                          ? `TLS rendezvous directory configured (${rendezvousInput.trim()}).`
                                          : 'Cleared rendezvous directory address.',
                                      }
                                    : {
                                        kind: 'err',
                                        text: res.error ?? 'Invalid TLS rendezvous host:port.',
                                      },
                                );
                              })
                              .finally(() => setSavingRendezvous(false));
                          }}
                          className="h-8 px-3 rounded-[6px] border text-xs font-semibold cursor-pointer hover:bg-[var(--hover)]"
                          style={{ backgroundColor: 'var(--bg)', borderColor: 'var(--border)', color: 'var(--text)' }}
                        >
                          {savingRendezvous ? 'Saving…' : 'Save directory'}
                        </button>
                        {onCheckRendezvousHealth && (
                          <button
                            type="button"
                            disabled={savingRendezvous || !rendezvousInput.trim()}
                            onClick={() => {
                              const caCheck = validateCustomCaPemInput(customCaPemInput);
                              if (!caCheck.ok) {
                                setLastNotice({ kind: 'err', text: caCheck.error });
                                return;
                              }
                              setSavingRendezvous(true);
                              void onCheckRendezvousHealth(rendezvousInput.trim(), caCheck.pem)
                                .then((res) => {
                                  setLastNotice(
                                    res.ok
                                      ? {
                                          kind: 'ok',
                                          text: `Verified TLS 1.2/1.3 rendezvous certificate and health endpoint at ${rendezvousInput.trim()}.`,
                                        }
                                      : {
                                          kind: 'err',
                                          text: res.error ?? 'TLS rendezvous health check failed.',
                                        },
                                  );
                                })
                                .finally(() => setSavingRendezvous(false));
                            }}
                            className="h-8 px-3 rounded-[6px] border text-xs font-semibold cursor-pointer hover:bg-[var(--hover)]"
                            style={{ backgroundColor: 'var(--bg)', borderColor: 'var(--border)', color: 'var(--text)' }}
                          >
                            Verify TLS
                          </button>
                        )}
                      </div>
                      <div className="space-y-1">
                        <button
                          type="button"
                          onClick={() => setShowCustomCaField((prev) => !prev)}
                          className="text-[11px] font-semibold underline cursor-pointer"
                          style={{ color: 'var(--muted)' }}
                        >
                          {showCustomCaField
                            ? 'Hide custom Root CA PEM'
                            : 'Configure optional private Root CA PEM (self-hosted TLS)'}
                        </button>
                        {showCustomCaField && (
                          <textarea
                            aria-label="Optional custom Root CA PEM"
                            value={customCaPemInput}
                            onChange={(e) => setCustomCaPemInput(e.target.value)}
                            rows={3}
                            placeholder="-----BEGIN CERTIFICATE-----&#10;...&#10;-----END CERTIFICATE-----"
                            className="w-full p-2 rounded-[6px] border font-mono text-[11px]"
                            style={{ backgroundColor: 'var(--bg)', borderColor: 'var(--border)', color: 'var(--text)' }}
                          />
                        )}
                      </div>
                      <div className="text-[11px]" style={{ color: 'var(--muted)' }}>
                        Uses TLS 1.2/1.3 with strict certificate and hostname validation. Only blinded room tags and signed endpoint hints are shared; optional for LAN.
                      </div>
                    </div>
                  )}
                  <div className="text-[11px]" style={{ color: 'var(--muted)' }}>
                    Rendezvous:{' '}
                    {rendezvousStatus ??
                      (rendezvousServer
                        ? `Configured (${rendezvousServer}) — awaiting next signed announce`
                        : 'Not configured (LAN messaging and QR direct P2P active)')}
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-2 pt-1">
                  <button
                    type="button"
                    onClick={() => {
                      onRunHaveWantSync();
                      setLastNotice({
                        kind: 'ok',
                        text: 'Executed Have/Want/Data reconciliation across active LAN peers.',
                      });
                    }}
                    className="h-8 px-3 rounded-[8px] border inline-flex items-center gap-1.5 text-xs font-semibold cursor-pointer hover:bg-[var(--hover)]"
                    style={{
                      backgroundColor: 'var(--bg)',
                      borderColor: 'var(--border)',
                      color: 'var(--text)',
                    }}
                  >
                    <RefreshCw className="w-3.5 h-3.5" />
                    <span>Run sync check</span>
                  </button>
                  <button
                    type="button"
                    onClick={handleExportDiagnostics}
                    className="h-8 px-3 rounded-[8px] border inline-flex items-center gap-1.5 text-xs font-semibold cursor-pointer hover:bg-[var(--hover)]"
                    style={{
                      backgroundColor: 'var(--bg)',
                      borderColor: 'var(--border)',
                      color: 'var(--text)',
                    }}
                  >
                    <Download className="w-3.5 h-3.5" />
                    <span>Export diagnostics</span>
                  </button>
                </div>
              </section>
            </div>
          </div>

          {/* Security Events Summary Bar */}
          <section
            id="security-sec-events"
            className="p-4 rounded-[12px] border space-y-3"
            style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border)' }}
          >
            <div className="flex items-start gap-2">
              <AlertTriangle className="w-4 h-4 mt-0.5" style={{ color: 'var(--muted)' }} />
              <div>
                <h2 className="text-sm font-semibold m-0">Security events</h2>
                <p className="text-[11px] m-0 mt-0.5" style={{ color: 'var(--muted)' }}>
                  Dropped packets counted since app start
                </p>
              </div>
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-3">
              {[
                {
                  label: 'Invalid signature',
                  value: diagnostics.droppedInvalidSignature,
                  color: diagnostics.droppedInvalidSignature > 0 ? 'var(--warning)' : 'var(--text)',
                },
                {
                  label: 'Removed or stale',
                  value: diagnostics.droppedRemovedAuthor,
                  color: diagnostics.droppedRemovedAuthor > 0 ? 'var(--warning)' : 'var(--text)',
                },
                {
                  label: 'Duplicate replay',
                  value: diagnostics.droppedDuplicate,
                  color: 'var(--text)',
                },
                {
                  label: 'Unknown author',
                  value: diagnostics.droppedUnknownAuthor,
                  color: 'var(--text)',
                },
                {
                  label: 'Oversized',
                  value: diagnostics.droppedOversized,
                  color: 'var(--text)',
                },
              ].map((stat) => (
                <div
                  key={stat.label}
                  className="p-3.5 rounded-[10px] border space-y-1"
                  style={{ backgroundColor: 'var(--bg)', borderColor: 'var(--border)' }}
                >
                  <div
                    className="text-[20px] font-semibold font-mono tabular-nums"
                    style={{ color: stat.color }}
                  >
                    {stat.value}
                  </div>
                  <div className="text-xs" style={{ color: 'var(--muted)' }}>
                    {stat.label}
                  </div>
                </div>
              ))}
            </div>
          </section>

          {/* Cross-network message delivery pipeline */}
          <section
            id="security-sec-pipeline"
            className="p-4 rounded-[12px] border space-y-4"
            style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border)' }}
          >
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-start gap-2">
                <Radio className="w-4 h-4 mt-0.5" style={{ color: 'var(--muted)' }} />
                <div>
                  <h2 className="text-sm font-semibold m-0">Message delivery pipeline</h2>
                  <p className="text-[11px] m-0 mt-0.5" style={{ color: 'var(--muted)' }}>
                    Counts, fixed reason codes and short hashed references only. No message text,
                    keys, credentials or network addresses are recorded.
                  </p>
                </div>
              </div>
              <span
                className="px-2.5 py-1 rounded-[6px] border text-[11px] font-medium shrink-0"
                style={{
                  backgroundColor: 'var(--bg)',
                  borderColor: allPeersOffline ? 'var(--warning)' : 'var(--border)',
                  color: allPeersOffline ? 'var(--warning)' : 'var(--muted)',
                }}
              >
                {allPeersOffline ? 'Simulated offline' : 'Live'} · {discoveryStage}
              </span>
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-3">
              {[
                { label: 'Send attempts', value: safeDiagnostics.sendAttempts ?? 0, color: 'var(--text)' },
                {
                  label: 'Transport errors',
                  value: safeDiagnostics.sendTransportErrors ?? 0,
                  color: (safeDiagnostics.sendTransportErrors ?? 0) > 0 ? 'var(--warning)' : 'var(--text)',
                },
                { label: 'P2P dials', value: safeDiagnostics.p2pDials ?? 0, color: 'var(--text)' },
                { label: 'P2P delivered', value: safeDiagnostics.p2pDelivered ?? 0, color: 'var(--text)' },
                {
                  label: 'P2P failed',
                  value: safeDiagnostics.p2pFailed ?? 0,
                  color: (safeDiagnostics.p2pFailed ?? 0) > 0 ? 'var(--warning)' : 'var(--text)',
                },
                { label: 'P2P timeouts', value: safeDiagnostics.p2pTimeouts ?? 0, color: 'var(--text)' },
                { label: 'Control queued', value: safeDiagnostics.p2pQueued ?? 0, color: 'var(--text)' },
                {
                  label: 'Control queue full',
                  value: safeDiagnostics.p2pQueueFull ?? 0,
                  color: (safeDiagnostics.p2pQueueFull ?? 0) > 0 ? 'var(--warning)' : 'var(--text)',
                },
                { label: 'ACK sent', value: safeDiagnostics.ackSent ?? 0, color: 'var(--text)' },
                {
                  label: 'ACK send failed',
                  value: safeDiagnostics.ackSendFailed ?? 0,
                  color: (safeDiagnostics.ackSendFailed ?? 0) > 0 ? 'var(--warning)' : 'var(--text)',
                },
                { label: 'ACK received', value: safeDiagnostics.ackReceived ?? 0, color: 'var(--text)' },
                { label: 'ACK validated', value: safeDiagnostics.ackValidated ?? 0, color: 'var(--text)' },
                {
                  label: 'ACK rejected',
                  value: safeDiagnostics.ackRejected ?? 0,
                  color: (safeDiagnostics.ackRejected ?? 0) > 0 ? 'var(--warning)' : 'var(--text)',
                },
                {
                  label: 'ACK avg latency',
                  value: ackAvgLatencyMs === null ? 'n/a' : `${ackAvgLatencyMs}ms`,
                  color: 'var(--text)',
                },
                { label: 'Spool deferred', value: safeDiagnostics.spoolDeferred ?? 0, color: 'var(--text)' },
                {
                  label: 'Spool overflow',
                  value: safeDiagnostics.spoolDeferredOverflow ?? 0,
                  color: (safeDiagnostics.spoolDeferredOverflow ?? 0) > 0 ? 'var(--warning)' : 'var(--text)',
                },
                {
                  label: 'Spool unreadable',
                  value: safeDiagnostics.spoolPageUnreadable ?? 0,
                  color: (safeDiagnostics.spoolPageUnreadable ?? 0) > 0 ? 'var(--warning)' : 'var(--text)',
                },
                { label: 'Spool recovered', value: safeDiagnostics.spoolRecovered ?? 0, color: 'var(--text)' },
                { label: 'Spool acked', value: safeDiagnostics.spoolAcked ?? 0, color: 'var(--text)' },
                { label: 'Outbox pending', value: safeDiagnostics.outboxPending ?? 0, color: 'var(--text)' },
                {
                  label: 'Outbox failed',
                  value: safeDiagnostics.outboxFailed ?? 0,
                  color: (safeDiagnostics.outboxFailed ?? 0) > 0 ? 'var(--warning)' : 'var(--text)',
                },
                { label: 'ACK intents pending', value: safeDiagnostics.ackIntentsPending ?? 0, color: 'var(--text)' },
                {
                  label: 'ACK intents failed',
                  value: safeDiagnostics.ackIntentsFailed ?? 0,
                  color: (safeDiagnostics.ackIntentsFailed ?? 0) > 0 ? 'var(--warning)' : 'var(--text)',
                },
                { label: 'Network changes', value: safeDiagnostics.networkChangeEvents ?? 0, color: 'var(--text)' },
                { label: 'Poll changes', value: safeDiagnostics.networkPollDetectedChanges ?? 0, color: 'var(--text)' },
              ].map((stat) => (
                <div
                  key={stat.label}
                  className="p-3 rounded-[10px] border space-y-1"
                  style={{ backgroundColor: 'var(--bg)', borderColor: 'var(--border)' }}
                >
                  <div
                    className="text-[18px] font-semibold font-mono tabular-nums"
                    style={{ color: stat.color }}
                  >
                    {stat.value}
                  </div>
                  <div className="text-[11px]" style={{ color: 'var(--muted)' }}>
                    {stat.label}
                  </div>
                </div>
              ))}
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-3 text-xs">
              <div
                className="p-3 rounded-[10px] border space-y-1.5"
                style={{ backgroundColor: 'var(--bg)', borderColor: 'var(--border)' }}
              >
                <div className="font-semibold">Transport health (fixed codes)</div>
                <div className="flex justify-between gap-2">
                  <span style={{ color: 'var(--muted)' }}>TURN / Relay</span>
                  <span className="font-mono">{formatTransportHealthStatus(safeDiagnostics.turnStatus)}</span>
                </div>
                <div className="flex justify-between gap-2">
                  <span style={{ color: 'var(--muted)' }}>STUN / Candidates</span>
                  <span className="font-mono">{formatTransportHealthStatus(safeDiagnostics.stunStatus)}</span>
                </div>
                <div className="flex justify-between gap-2">
                  <span style={{ color: 'var(--muted)' }}>Relay config errors</span>
                  <span className="font-mono tabular-nums">{safeDiagnostics.relayConfigErrors ?? 0}</span>
                </div>
                <div className="flex justify-between gap-2">
                  <span style={{ color: 'var(--muted)' }}>Last transport error code</span>
                  <span className="font-mono">
                    {safeDiagnostics.lastTransportErrorCode
                      ? normalizeDiagnosticReason(safeDiagnostics.lastTransportErrorCode)
                      : 'none'}
                  </span>
                </div>
                <div className="flex justify-between gap-2">
                  <span style={{ color: 'var(--muted)' }}>Rendezvous announce</span>
                  <span className="font-mono tabular-nums">
                    {safeDiagnostics.rendezvousAnnounceSuccesses ?? 0}/
                    {safeDiagnostics.rendezvousAnnounceAttempts ?? 0} ok (
                    {safeDiagnostics.rendezvousAnnounceFailures ?? 0} failed)
                  </span>
                </div>
                <div className="flex justify-between gap-2">
                  <span style={{ color: 'var(--muted)' }}>Rendezvous lookup</span>
                  <span className="font-mono tabular-nums">
                    {safeDiagnostics.rendezvousLookupHits ?? 0}/
                    {safeDiagnostics.rendezvousLookupAttempts ?? 0} hit (
                    {safeDiagnostics.rendezvousLookupFailures ?? 0} failed)
                  </span>
                </div>
              </div>

              <div
                className="p-3 rounded-[10px] border space-y-1.5"
                style={{ backgroundColor: 'var(--bg)', borderColor: 'var(--border)' }}
              >
                <div className="font-semibold">Rejections by normalized reason</div>
                {safeRejectedReasons.length === 0 ? (
                  <div style={{ color: 'var(--muted)' }}>No rejected packets recorded.</div>
                ) : (
                  <div className="flex flex-wrap gap-1.5">
                    {safeRejectedReasons.map((row) => (
                      <span
                        key={row.reason}
                        className="px-2 py-0.5 rounded-[6px] border font-mono text-[11px]"
                        style={{
                          borderColor: 'var(--border)',
                          color: row.reason === 'other' ? 'var(--warning)' : 'var(--text)',
                        }}
                      >
                        {row.reason}: {row.count}
                      </span>
                    ))}
                  </div>
                )}
                <div className="text-[11px]" style={{ color: 'var(--muted)' }}>
                  Simulated network: drop {simNet.dropRatePercent}% · auto-reply{' '}
                  {simNet.autoReplyEnabled ? 'on' : 'off'} · timeline dropped{' '}
                  {safeDiagnostics.timelineDropped ?? 0}
                </div>
              </div>
            </div>

            <div
              className="p-3 rounded-[10px] border space-y-1.5"
              style={{ backgroundColor: 'var(--bg)', borderColor: 'var(--border)' }}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="font-semibold text-xs">Recent pipeline timeline</span>
                <span className="text-[11px]" style={{ color: 'var(--muted)' }}>
                  {safeTimeline.length} event(s) (bounded)
                </span>
              </div>
              {safeTimeline.length === 0 ? (
                <div className="text-[11px]" style={{ color: 'var(--muted)' }}>
                  No pipeline events yet.
                </div>
              ) : (
                <div className="max-h-[260px] overflow-y-auto space-y-1">
                  {[...safeTimeline]
                    .slice(-25)
                    .reverse()
                    .map((evt, idx) => (
                      <div
                        key={`${evt.atMs}-${evt.stage}-${idx}`}
                        className="flex flex-wrap items-center gap-x-2 gap-y-0.5 font-mono text-[11px] border-b last:border-b-0 pb-1"
                        style={{ borderColor: 'var(--border)' }}
                      >
                        <span style={{ color: 'var(--muted)' }}>
                          {new Date(evt.atMs).toLocaleTimeString()}
                        </span>
                        <span style={{ color: 'var(--accent-text)' }}>{evt.stage}</span>
                        {evt.direction && <span style={{ color: 'var(--muted)' }}>{evt.direction}</span>}
                        {evt.pathKind && <span>{evt.pathKind}</span>}
                        {evt.lane && <span style={{ color: 'var(--muted)' }}>lane:{evt.lane}</span>}
                        {evt.reason && <span style={{ color: 'var(--warning)' }}>{evt.reason}</span>}
                        {evt.durationMs !== undefined && <span>{evt.durationMs}ms</span>}
                        {evt.count !== undefined && <span>n={evt.count}</span>}
                        {evt.messageRef && <span style={{ color: 'var(--muted)' }}>msg:{evt.messageRef}</span>}
                        {evt.roomRef && <span style={{ color: 'var(--muted)' }}>room:{evt.roomRef}</span>}
                        {evt.peerRef && <span style={{ color: 'var(--muted)' }}>peer:{evt.peerRef}</span>}
                      </div>
                    ))}
                </div>
              )}
            </div>
          </section>

          {/* SimNet Test Harness & Adapter Audit */}
          <section
            id="security-sec-harness"
            className="p-4 rounded-[12px] border space-y-4"
            style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border)' }}
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-start gap-2">
                <FlaskConical className="w-4 h-4 mt-0.5" style={{ color: 'var(--muted)' }} />
                <div>
                  <h2 className="text-sm font-semibold m-0">
                    Test harness &amp; adapter audit
                  </h2>
                  <p className="text-[11px] m-0 mt-0.5" style={{ color: 'var(--muted)' }}>
                    Exercise gap detection, Have/Want reconciliation, and security frame rejection on{' '}
                    <span className="font-mono">{activeRoom ? activeRoom.name : 'your workspace'}</span>.
                  </p>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={onCycleDiscoveryStage}
                  className="h-8 px-3 rounded-[8px] border inline-flex items-center gap-1.5 text-xs font-semibold cursor-pointer hover:bg-[var(--hover)]"
                  style={{ backgroundColor: 'var(--bg)', borderColor: 'var(--border)', color: 'var(--text)' }}
                >
                  <RefreshCw className="w-3 h-3" />
                  <span>Step fallback stage</span>
                </button>
                <button
                  type="button"
                  onClick={onToggleAllPeersOffline}
                  className="h-8 px-3 rounded-[8px] border inline-flex items-center gap-1.5 text-xs font-semibold cursor-pointer"
                  style={{
                    backgroundColor: 'var(--bg)',
                    borderColor: allPeersOffline ? 'var(--warning)' : 'var(--border)',
                    color: allPeersOffline ? 'var(--warning)' : 'var(--text)',
                  }}
                >
                  {allPeersOffline ? <Wifi className="w-3 h-3" /> : <WifiOff className="w-3 h-3" />}
                  <span>{allPeersOffline ? 'Reconnect LAN peers' : 'Simulate all peers offline'}</span>
                </button>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => {
                  onInjectGap();
                  setLastNotice({
                    kind: 'ok',
                    text: 'Injected out-of-order message (skipped sequence). Return to chat or run Have/Want sync.',
                  });
                }}
                className="h-8 px-3 text-xs font-semibold rounded-[8px] border cursor-pointer"
                style={{ borderColor: 'var(--warning)', color: 'var(--warning)', backgroundColor: 'var(--bg)' }}
              >
                Inject out-of-order gap
              </button>
              <button
                type="button"
                onClick={() => {
                  onRunHaveWantSync();
                  setLastNotice({
                    kind: 'ok',
                    text: 'Executed Have/Want/Data reconciliation across connected LAN peers.',
                  });
                }}
                className="h-8 px-3 text-xs font-semibold rounded-[8px] border cursor-pointer"
                style={{ borderColor: 'var(--success)', color: 'var(--success)', backgroundColor: 'var(--bg)' }}
              >
                Run Have/Want sync
              </button>
              <button
                type="button"
                onClick={() => {
                  onSimulateSecurityTest('forged_sig');
                  setLastNotice({
                    kind: 'ok',
                    text: 'Dropped forged-signature frame and incremented Invalid Signature counter.',
                  });
                }}
                className="h-8 inline-flex items-center gap-1.5 px-3 text-xs font-semibold rounded-[8px] border cursor-pointer"
                style={{ borderColor: 'var(--border)', color: 'var(--danger)', backgroundColor: 'var(--bg)' }}
              >
                <ShieldAlert className="w-3.5 h-3.5" />
                <span>Test forged signature</span>
              </button>
              <button
                type="button"
                onClick={() => {
                  onSimulateSecurityTest('duplicate_replay');
                  setLastNotice({
                    kind: 'ok',
                    text: 'Rejected duplicate (author_id, sequence) replay packet.',
                  });
                }}
                className="h-8 px-3 text-xs font-semibold rounded-[8px] border cursor-pointer"
                style={{ borderColor: 'var(--border)', color: 'var(--text)', backgroundColor: 'var(--bg)' }}
              >
                Test duplicate replay
              </button>
              <button
                type="button"
                onClick={() => {
                  onSimulateSecurityTest('oversized');
                  setLastNotice({
                    kind: 'ok',
                    text: 'Rejected oversized (> 28 KB plaintext / 65 KB UDP) frame before ingestion.',
                  });
                }}
                className="h-8 px-3 text-xs font-semibold rounded-[8px] border cursor-pointer"
                style={{ borderColor: 'var(--border)', color: 'var(--text)', backgroundColor: 'var(--bg)' }}
              >
                Test &gt;28 KB payload
              </button>
              <button
                type="button"
                onClick={() => {
                  onSimulateSecurityTest('removed_peer');
                  setLastNotice({
                    kind: 'ok',
                    text: 'Rejected post-removal epoch frame from banned peer.',
                  });
                }}
                className="h-8 px-3 text-xs font-semibold rounded-[8px] border cursor-pointer"
                style={{ borderColor: 'var(--border)', color: 'var(--text)', backgroundColor: 'var(--bg)' }}
              >
                Test banned peer frame
              </button>
            </div>

            <div className="flex flex-wrap items-center gap-6 text-xs">
              <label className="flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={simNet.autoReplyEnabled}
                  onChange={(e) => onUpdateSimNet({ autoReplyEnabled: e.target.checked })}
                />
                <span>Simulated LAN teammates respond to new messages</span>
              </label>
              <label className="flex items-center gap-2">
                <span style={{ color: 'var(--muted)' }}>Simulated packet drop:</span>
                <input
                  type="range"
                  min={0}
                  max={60}
                  step={10}
                  value={simNet.dropRatePercent}
                  onChange={(e) => onUpdateSimNet({ dropRatePercent: Number(e.target.value) })}
                />
                <span className="font-mono tabular-nums">{simNet.dropRatePercent}%</span>
              </label>
            </div>

            {rooms.length > 0 && (
              <div className="pt-3 border-t space-y-2" style={{ borderColor: 'var(--border)' }}>
                <div className="text-xs font-semibold">
                  5-minute rotating discovery tokens (HMAC-SHA256 from room key)
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                  {rooms.map((r) => (
                    <div
                      key={r.roomId}
                      className="px-3 py-2 rounded-[8px] border flex items-center justify-between gap-2 text-xs font-mono"
                      style={{ backgroundColor: 'var(--bg)', borderColor: 'var(--border)' }}
                    >
                      <span className="truncate font-sans font-semibold">{r.name}</span>
                      <span style={{ color: 'var(--accent-text)' }}>
                        {tokens[r.roomId] ?? 'computing…'}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            )}

            <div className="pt-3 border-t space-y-2" style={{ borderColor: 'var(--border)' }}>
              <div className="text-xs font-semibold">Windows adapter filter audit</div>
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b" style={{ borderColor: 'var(--border)', color: 'var(--muted)' }}>
                      <th className="py-2 pr-3 font-semibold">Adapter</th>
                      <th className="py-2 pr-3 font-semibold">Description</th>
                      <th className="py-2 pr-3 font-semibold">IPv4</th>
                      <th className="py-2 font-semibold">Selection</th>
                    </tr>
                  </thead>
                  <tbody>
                    {adapters.map((a) => {
                      const virt = isVirtualAdapter(a.name, a.description);
                      const isChosen = chosen?.name === a.name;
                      return (
                        <tr
                          key={a.name}
                          className="border-b last:border-b-0"
                          style={{ borderColor: 'var(--border)' }}
                        >
                          <td className="py-2 pr-3 font-mono">{a.name}</td>
                          <td className="py-2 pr-3" style={{ color: 'var(--muted)' }}>
                            {a.description}
                          </td>
                          <td className="py-2 pr-3 font-mono tabular-nums">{a.ipv4}</td>
                          <td
                            className="py-2 font-mono"
                            style={{
                              color: isChosen
                                ? 'var(--success)'
                                : virt
                                  ? 'var(--muted)'
                                  : 'var(--text)',
                            }}
                          >
                            {isChosen ? 'Selected (LAN)' : virt ? 'Ignored (virtual/VPN)' : 'Standby'}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          </section>
          </div>
        </div>
      </div>
    </div>
  );
}
