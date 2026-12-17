import { useRef, useState } from 'react';
import { ArrowLeft, Camera, Loader2, QrCode, ShieldCheck } from 'lucide-react';
import {
  formatPublicKeyFingerprint,
  parseHostDevChatId,
  parsePublicKeyFingerprint,
} from '../engine/crypto';
import { parseJoinCode } from '../engine/joinCode';
import { verifyAndParseRoomInviteInput } from '../engine/qrInvite';
import { DISCOVERABLE_LAN_ROOMS } from '../engine/seed';
import { canScanQrWithCamera, scanNativeQrCode } from '../engine/tauriBridge';

interface BarcodeDetectorLike {
  detect(source: ImageBitmapSource): Promise<Array<{ rawValue?: string }>>;
}

export interface PendingHostVerification {
  requestId: string;
  roomId: string;
  roomName: string;
  hostId: string;
  hostDisplayName: string;
  hostFingerprint: string;
}

export interface JoinRoomP2pHint {
  hostId?: string;
  hostAddr?: string;
  endpointId?: string;
  relayUrl?: string;
  rendezvousServer?: string;
  inviteToken?: string;
  roomId?: string;
}

interface JoinRoomModalProps {
  existingRoomIds: string[];
  consumedInviteTokens?: ReadonlySet<string>;
  pendingHostVerification?: PendingHostVerification | null;
  onConfirmHostVerification?: (requestId: string) => void;
  onRejectHostVerification?: (requestId: string) => void;
  onJoin: (
    canonicalCode: string,
    expectedHostId: string | null,
    manualAddr: string | null,
    expectedHostFingerprint?: string | null,
    p2pHint?: JoinRoomP2pHint | null,
  ) => Promise<
    | { ok: true; roomId: string }
    | { ok: false; kind: 'wrong-code' | 'not-found'; message: string; attemptsRemaining?: number }
  >;
  onCancel: () => void;
}

export function JoinRoomModal({
  existingRoomIds,
  consumedInviteTokens,
  pendingHostVerification = null,
  onConfirmHostVerification,
  onRejectHostVerification,
  onJoin,
  onCancel,
}: JoinRoomModalProps) {
  const [code, setCode] = useState('');
  const [hostIdInput, setHostIdInput] = useState('');
  const [expectedFingerprint, setExpectedFingerprint] = useState('');
  const [showAdvancedDev, setShowAdvancedDev] = useState(false);
  const [showDifferentNetwork, setShowDifferentNetwork] = useState(false);
  const [manualAddr, setManualAddr] = useState('');
  const [searching, setSearching] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [warnDetail, setWarnDetail] = useState<string | null>(null);
  const [qrInput, setQrInput] = useState('');
  const [qrStatus, setQrStatus] = useState<string | null>(null);
  const [cameraScanning, setCameraScanning] = useState(false);
  const [p2pHint, setP2pHint] = useState<JoinRoomP2pHint | null>(null);
  const qrFileRef = useRef<HTMLInputElement>(null);
  const scanInFlightRef = useRef(false);

  const hasPlatformBarcodeScanner =
    typeof window !== 'undefined' &&
    'BarcodeDetector' in window;

  // Android WebView has no BarcodeDetector, so it uses the native Tauri
  // camera activity (identical QR/invite protocol, just a native decoder).
  const hasNativeCameraScanner = canScanQrWithCamera();

  async function applyInviteInput(rawText: string) {
    setError(null);
    setQrStatus(null);
    const parsed = await verifyAndParseRoomInviteInput(rawText, Date.now(), {
      consumedTokens: consumedInviteTokens,
    });
    if (!parsed.ok) {
      setError(parsed.error);
      return;
    }
    if (parsed.invite.roomId && existingRoomIds.includes(parsed.invite.roomId)) {
      setError('You are already a member of this room (duplicate or replayed invite rejected).');
      return;
    }
    setCode(parsed.invite.groupedCode);
    const derivedHostId =
      parsed.invite.hostId ??
      (parsed.invite.hostFingerprint ? parsed.invite.hostFingerprint.slice(0, 32) : undefined);
    if (derivedHostId) {
      setHostIdInput(derivedHostId);
    }
    if (parsed.invite.hostFingerprint) {
      setExpectedFingerprint(parsed.invite.hostFingerprint);
    }
    if (
      derivedHostId ||
      parsed.invite.hostAddr ||
      parsed.invite.hostEndpointId ||
      parsed.invite.hostRelayUrl ||
      parsed.invite.rendezvousServer ||
      parsed.invite.inviteToken ||
      parsed.invite.roomId
    ) {
      setP2pHint({
        ...(derivedHostId ? { hostId: derivedHostId } : {}),
        ...(parsed.invite.hostAddr ? { hostAddr: parsed.invite.hostAddr } : {}),
        ...(parsed.invite.hostEndpointId ? { endpointId: parsed.invite.hostEndpointId } : {}),
        ...(parsed.invite.hostRelayUrl ? { relayUrl: parsed.invite.hostRelayUrl } : {}),
        ...(parsed.invite.rendezvousServer ? { rendezvousServer: parsed.invite.rendezvousServer } : {}),
        ...(parsed.invite.inviteToken ? { inviteToken: parsed.invite.inviteToken } : {}),
        ...(parsed.invite.roomId ? { roomId: parsed.invite.roomId } : {}),
      });
    } else {
      setP2pHint(null);
    }
    const roleTag = parsed.invite.inviterRole === 'admin' ? 'Admin-signed' : 'signed';
    setQrStatus(
      `Loaded ${parsed.invite.fromQrUri ? (parsed.invite.signatureValid ? `verified v2 (${roleTag}) QR invite` : 'QR invite') : 'join code'}${
        parsed.invite.roomName ? ` for "${parsed.invite.roomName}"` : ''
      }${derivedHostId ? ' (host DevChat ID pinned)' : ''}.`,
    );
  }

  async function handleQrImageSelected(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file || !hasPlatformBarcodeScanner) return;
    try {
      const DetectorCtor = (
        window as unknown as {
          BarcodeDetector?: new (opts: { formats: string[] }) => BarcodeDetectorLike;
        }
      ).BarcodeDetector;
      if (!DetectorCtor) {
        setError('QR scanning is not supported on this platform.');
        return;
      }
      const bitmap = await createImageBitmap(file);
      const detector = new DetectorCtor({ formats: ['qr_code'] });
      const results = await detector.detect(bitmap);
      bitmap.close?.();
      const rawValue = results.find((r) => typeof r.rawValue === 'string' && r.rawValue.trim())?.rawValue;
      if (!rawValue) {
        setError('No readable QR code found in that image.');
        return;
      }
      setQrInput(rawValue);
      void applyInviteInput(rawValue);
    } catch {
      setError('Could not scan QR image on this platform.');
    }
  }

  async function handleCameraScan() {
    if (scanInFlightRef.current) return;
    scanInFlightRef.current = true;
    setError(null);
    setQrStatus(null);
    setCameraScanning(true);
    try {
      const rawValue = await scanNativeQrCode();
      if (!rawValue || !rawValue.trim()) {
        setQrStatus('Camera scan cancelled.');
        return;
      }
      setQrInput(rawValue);
      await applyInviteInput(rawValue);
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : typeof err === 'string'
            ? err
            : 'Could not open the camera QR scanner.',
      );
    } finally {
      scanInFlightRef.current = false;
      setCameraScanning(false);
    }
  }

  const availableHints = DISCOVERABLE_LAN_ROOMS.filter(
    (r) => !existingRoomIds.includes(r.roomId),
  );

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setWarnDetail(null);

    const parsed = parseJoinCode(code);
    if (!parsed.ok) {
      setError(parsed.error);
      return;
    }

    // Host DevChat ID is only required when joining from a different network
    let parsedHostId: { ok: true; authorId: string } | { ok: false; error: string } = { ok: true, authorId: '' };
    if (showDifferentNetwork && hostIdInput.trim()) {
      parsedHostId = parseHostDevChatId(hostIdInput);
      if (!parsedHostId.ok) {
        setError(parsedHostId.error);
        return;
      }
    } else if (showDifferentNetwork && !hostIdInput.trim()) {
      setError('Host DevChat ID is required when joining from a different network.');
      return;
    }

    let normalizedFp: string | null = null;
    if (expectedFingerprint.trim()) {
      normalizedFp = parsePublicKeyFingerprint(expectedFingerprint);
      if (!normalizedFp) {
        setError(
          'Host public-key fingerprint must be 64 hex characters (SHA-256; colons/spaces allowed).',
        );
        return;
      }
      if (parsedHostId.ok && normalizedFp.slice(0, 32) !== parsedHostId.authorId) {
        setError('Host DevChat ID does not match the expected host public-key fingerprint.');
        return;
      }
    }

    const devSocketOverride =
      showAdvancedDev && manualAddr.trim() ? manualAddr.trim() : null;
    if (devSocketOverride && !devSocketOverride.includes(':')) {
      setError('Developer socket override must be host:port, e.g. 192.168.1.58:41739.');
      return;
    }

    const effectiveSocketHint = devSocketOverride ?? p2pHint?.hostAddr ?? null;

    setSearching(true);
    const res = await onJoin(
      parsed.canonical,
      parsedHostId.ok && parsedHostId.authorId ? parsedHostId.authorId : null,
      effectiveSocketHint,
      normalizedFp,
      p2pHint,
    );
    setSearching(false);

    if (!res.ok) {
      if (res.kind === 'wrong-code') {
        setError(res.message);
      } else {
        setWarnDetail(res.message);
      }
    }
  }

  return (
    <div className="max-w-[540px] mx-auto my-4 md:my-8 px-3 md:px-4">
      <div
        className="p-4 md:p-6 rounded-[12px] border"
        style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border)' }}
      >
        <form onSubmit={handleSubmit} className="space-y-4">
          <div className="flex items-start justify-between gap-3">
            <div>
              <h1 className="text-[18px] font-semibold m-0 mb-1">Join room</h1>
              <p className="text-xs m-0" style={{ color: 'var(--muted)' }}>
                Scan an invite QR, paste an invite URI, or enter the room join code. For same-Wi-Fi joining, only the code is needed. Host approval still applies.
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

          <div
            className="p-3.5 rounded-[10px] border space-y-2.5 text-xs"
            style={{ backgroundColor: 'var(--bg)', borderColor: 'var(--border)' }}
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="inline-flex items-center gap-1.5 font-semibold">
                <QrCode className="w-3.5 h-3.5" style={{ color: 'var(--accent-text)' }} />
                <span>Import or scan invite QR</span>
              </span>
              <div className="flex flex-wrap items-center gap-1.5">
                {hasNativeCameraScanner && (
                  <button
                    type="button"
                    onClick={() => void handleCameraScan()}
                    disabled={cameraScanning || searching}
                    className="px-2.5 py-1 rounded-[6px] border text-xs font-semibold cursor-pointer inline-flex items-center gap-1.5 disabled:opacity-60 hover:bg-[var(--hover)]"
                    style={{ borderColor: 'var(--border)', color: 'var(--accent-text)' }}
                  >
                    {cameraScanning ? (
                      <Loader2 className="w-3.5 h-3.5 animate-spin" />
                    ) : (
                      <Camera className="w-3.5 h-3.5" />
                    )}
                    <span>{cameraScanning ? 'Scanning...' : 'Scan with camera'}</span>
                  </button>
                )}
                {hasPlatformBarcodeScanner && (
                  <>
                    <input
                      ref={qrFileRef}
                      type="file"
                      accept="image/*"
                      className="hidden"
                      onChange={(e) => void handleQrImageSelected(e)}
                    />
                    <button
                      type="button"
                      onClick={() => qrFileRef.current?.click()}
                      className="px-2.5 py-1 rounded-[6px] border text-xs font-semibold cursor-pointer hover:bg-[var(--hover)]"
                      style={{ borderColor: 'var(--border)', color: 'var(--accent-text)' }}
                    >
                      Scan QR image
                    </button>
                  </>
                )}
              </div>
            </div>
            <div className="flex items-center gap-2">
              <input
                type="text"
                value={qrInput}
                onChange={(e) => setQrInput(e.target.value)}
                placeholder="Paste devchat://join?code=...&fp=..."
                className="flex-1 h-8 px-2.5 rounded-[7px] border font-mono text-[11px]"
                style={{
                  backgroundColor: 'var(--surface)',
                  borderColor: 'var(--border)',
                  color: 'var(--text)',
                }}
              />
              <button
                type="button"
                onClick={() => {
                  void applyInviteInput(qrInput);
                }}
                disabled={!qrInput.trim()}
                className="px-3 h-8 rounded-[7px] border text-xs font-semibold cursor-pointer disabled:opacity-50 hover:bg-[var(--hover)]"
                style={{ borderColor: 'var(--border)', color: 'var(--text)' }}
              >
                Load URI
              </button>
            </div>
            {qrStatus && (
              <div style={{ color: 'var(--success)' }}>{qrStatus}</div>
            )}
          </div>

          <label className="block space-y-1.5">
            <span className="block text-xs font-semibold">Join code</span>
            <input
              type="text"
              value={code}
              onChange={(e) => setCode(e.target.value)}
              placeholder="7K2P-9QXM-4TDA"
              autoFocus
              className="w-full h-9 px-3 rounded-[8px] border font-mono text-sm uppercase tracking-wider"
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

          <details className="group">
            <summary className="cursor-pointer select-none flex items-center gap-2 p-2 rounded-[8px] border" style={{ backgroundColor: 'var(--bg)', borderColor: 'var(--border)', color: 'var(--text)' }}>
              <span className="font-semibold text-xs">Joining from a different network?</span>
              <span className="text-[11px]" style={{ color: 'var(--muted)' }}>Click to enter Host DevChat ID for cross-network joins</span>
            </summary>
            <div className="mt-2 space-y-3 border-l-2 pl-3" style={{ borderColor: 'var(--border)' }}>
              <label className="block space-y-1.5">
                <span className="block text-xs font-semibold">Host DevChat ID</span>
                <input
                  type="text"
                  value={hostIdInput}
                  onChange={(e) => { setHostIdInput(e.target.value); setShowDifferentNetwork(true); }}
                  placeholder="Enter the host's permanent DevChat ID"
                  className="w-full h-9 px-3 rounded-[8px] border font-mono text-xs"
                  style={{
                    backgroundColor: 'var(--bg)',
                    borderColor: 'var(--border)',
                    color: 'var(--text)',
                  }}
                />
                <span className="block text-[11px]" style={{ color: 'var(--muted)' }}>
                  32-character cryptographic ID shown on the host's Invite card or Settings (never an IP address or room slot like :host or :1).
                </span>
              </label>

              <label className="block space-y-1.5">
                <span className="block text-xs font-semibold">
                  Expected host public-key fingerprint (optional SHA-256)
                </span>
                <input
                  type="text"
                  value={expectedFingerprint}
                  onChange={(e) => setExpectedFingerprint(e.target.value)}
                  placeholder="Paste 64-hex host fingerprint to pin before joining"
                  className="w-full h-9 px-3 rounded-[8px] border font-mono text-xs"
                  style={{
                    backgroundColor: 'var(--bg)',
                    borderColor: 'var(--border)',
                    color: 'var(--text)',
                  }}
                />
                <span className="block text-[11px]" style={{ color: 'var(--muted)' }}>
                  Leave blank to inspect and verify the host fingerprint interactively after host approval.
                </span>
              </label>
            </div>
          </details>

          {showDifferentNetwork && hostIdInput.trim() && (
            <div className="p-2 rounded-[6px] text-[11px]" style={{ backgroundColor: 'var(--success)', color: 'var(--success-on)' }}>
              Host DevChat ID provided — cross-network join will use rendezvous lookup.
            </div>
          )}

          <label className="block space-y-1.5">
            <span className="block text-xs font-semibold">
              Expected host public-key fingerprint (optional SHA-256)
            </span>
            <input
              type="text"
              value={expectedFingerprint}
              onChange={(e) => setExpectedFingerprint(e.target.value)}
              placeholder="Paste 64-hex host fingerprint to pin before joining"
              className="w-full h-9 px-3 rounded-[8px] border font-mono text-xs"
              style={{
                backgroundColor: 'var(--bg)',
                borderColor: 'var(--border)',
                color: 'var(--text)',
              }}
            />
            <span className="block text-[11px]" style={{ color: 'var(--muted)' }}>
              Leave blank to inspect and verify the host fingerprint interactively after host approval.
            </span>
          </label>

          {pendingHostVerification && (
            <div
              role="region"
              aria-label="Verify host public-key fingerprint"
              className="p-3.5 rounded-[10px] border space-y-2.5 text-xs"
              style={{
                backgroundColor: 'var(--bg)',
                borderColor: 'var(--warning)',
                color: 'var(--text)',
              }}
            >
              <div className="font-semibold inline-flex items-center gap-1.5" style={{ color: 'var(--warning)' }}>
                <ShieldCheck className="w-4 h-4 shrink-0" />
                <span>Verify host identity before admitting room keys</span>
              </div>
              <div>
                <span className="font-semibold">{pendingHostVerification.roomName}</span>
                <span style={{ color: 'var(--muted)' }}>
                  {' '}
                  · Host: {pendingHostVerification.hostDisplayName} ({pendingHostVerification.hostId.slice(0, 8)})
                </span>
              </div>
              <div
                className="p-2.5 rounded-[8px] border font-mono text-[11px] break-all"
                style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border)', color: 'var(--accent-text)' }}
              >
                {formatPublicKeyFingerprint(pendingHostVerification.hostFingerprint)}
              </div>
              <p className="m-0 text-[11px]" style={{ color: 'var(--muted)' }}>
                Compare this SHA-256 public-key fingerprint with your room owner. Display names alone are not trusted.
              </p>
              <div className="flex items-center justify-end gap-2 pt-1">
                <button
                  type="button"
                  onClick={() => onRejectHostVerification?.(pendingHostVerification.requestId)}
                  className="h-8 px-3 text-xs font-semibold rounded-[8px] border cursor-pointer"
                  style={{ borderColor: 'var(--danger)', color: 'var(--danger)' }}
                >
                  Reject host
                </button>
                <button
                  type="button"
                  onClick={() => onConfirmHostVerification?.(pendingHostVerification.requestId)}
                  className="h-8 px-3.5 text-xs font-semibold rounded-[8px] cursor-pointer border-0"
                  style={{ backgroundColor: 'var(--accent-fill)', color: 'var(--accent-on-fill)' }}
                >
                  Trust fingerprint &amp; join
                </button>
              </div>
            </div>
          )}

          {searching && !pendingHostVerification && (
            <p role="status" className="text-xs m-0" style={{ color: 'var(--info)' }}>
              Resolving Host DevChat ID via LAN, direct P2P / hole punch, and encrypted relay… Waiting for host approval…
            </p>
          )}

          {warnDetail && (
            <div
              role="alert"
              className="p-3 rounded-[10px] border text-xs space-y-1"
              style={{
                backgroundColor: 'var(--bg)',
                borderColor: 'var(--warning)',
                color: 'var(--text)',
              }}
            >
              <div className="font-semibold" style={{ color: 'var(--warning)' }}>
                Unable to complete join with host
              </div>
              <p className="m-0" style={{ color: 'var(--muted)' }}>
                {warnDetail}
              </p>
            </div>
          )}

          {availableHints.length > 0 && (
            <div
              className="p-3 rounded-[10px] border space-y-2"
              style={{ backgroundColor: 'var(--bg)', borderColor: 'var(--border)' }}
            >
              <div className="text-xs font-semibold" style={{ color: 'var(--muted)' }}>
                Nearby rooms
              </div>
              <div className="space-y-1.5">
                {availableHints.map((room) => (
                  <div
                    key={room.roomId}
                    className="flex items-center justify-between gap-2 text-xs"
                  >
                    <div className="min-w-0 truncate">
                      <span className="font-semibold">{room.name}</span>
                      <span style={{ color: 'var(--muted)' }}>
                        {' '}
                        · hosted by {room.hostName}
                      </span>
                    </div>
                    <button
                      type="button"
                      onClick={() => setCode(room.joinCode)}
                      className="font-mono px-2 py-1 rounded-[6px] border shrink-0 cursor-pointer hover:bg-[var(--surface)]"
                      style={{ borderColor: 'var(--border)', color: 'var(--accent-text)' }}
                    >
                      {room.joinCode}
                    </button>
                  </div>
                ))}
              </div>
            </div>
          )}

          <div className="pt-1 border-t" style={{ borderColor: 'var(--border)' }}>
            <button
              type="button"
              onClick={() => setShowAdvancedDev((v) => !v)}
              className="text-[11px] underline cursor-pointer bg-transparent border-0 p-0"
              style={{ color: 'var(--muted)' }}
            >
              {showAdvancedDev
                ? 'Hide advanced developer diagnostics'
                : 'Advanced developer diagnostics (optional socket override)'}
            </button>
          </div>

          {showAdvancedDev && (
            <label className="block space-y-1.5">
              <span className="block text-xs font-semibold">
                Developer direct socket override (ip:port, optional)
              </span>
              <input
                type="text"
                value={manualAddr}
                onChange={(e) => setManualAddr(e.target.value)}
                placeholder="Optional diagnostics override (not required for normal joins)"
                className="w-full h-9 px-3 rounded-[8px] border font-mono text-xs"
                style={{
                  backgroundColor: 'var(--bg)',
                  borderColor: 'var(--border)',
                  color: 'var(--text)',
                }}
              />
            </label>
          )}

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
              disabled={searching}
              className="h-9 px-4 text-xs font-semibold rounded-[8px] cursor-pointer disabled:opacity-50 border-0"
              style={{ backgroundColor: 'var(--accent-fill)', color: 'var(--accent-on-fill)' }}
            >
              {searching ? 'Joining…' : 'Join room'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
