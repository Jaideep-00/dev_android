import { useRef, useState } from 'react';
import { ArrowLeft, Camera, QrCode, ShieldCheck } from 'lucide-react';
import {
  formatPublicKeyFingerprint,
  parsePublicKeyFingerprint,
} from '../engine/crypto';
import { parseJoinCode } from '../engine/joinCode';
import {
  verifyAndParseRoomInviteInput,
  type ParsedRoomInvite,
} from '../engine/qrInvite';
import { isAndroidRuntime, scanNativeQrCode } from '../engine/tauriBridge';
import { DISCOVERABLE_LAN_ROOMS } from '../engine/seed';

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

interface JoinRoomModalProps {
  existingRoomIds: string[];
  pendingHostVerification?: PendingHostVerification | null;
  onConfirmHostVerification?: (requestId: string) => void;
  onRejectHostVerification?: (requestId: string) => void;
  onJoin: (
    canonicalCode: string,
    manualAddr: string | null,
    expectedHostFingerprint?: string | null,
    p2pHint?: { endpointId?: string; relayUrl?: string } | null,
  ) => Promise<
    | { ok: true; roomId: string }
    | { ok: false; kind: 'wrong-code' | 'not-found'; message: string; attemptsRemaining?: number }
  >;
  onCancel: () => void;
}

export function JoinRoomModal({
  existingRoomIds,
  pendingHostVerification = null,
  onConfirmHostVerification,
  onRejectHostVerification,
  onJoin,
  onCancel,
}: JoinRoomModalProps) {
  const [code, setCode] = useState('');
  const [expectedFingerprint, setExpectedFingerprint] = useState('');
  const [showManual, setShowManual] = useState(false);
  const [manualAddr, setManualAddr] = useState('');
  const [searching, setSearching] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [warnDetail, setWarnDetail] = useState<string | null>(null);
  const [qrInput, setQrInput] = useState('');
  const [qrStatus, setQrStatus] = useState<string | null>(null);
  const [scanningCamera, setScanningCamera] = useState(false);
  const [reviewedInvite, setReviewedInvite] = useState<ParsedRoomInvite | null>(null);
  const [p2pHint, setP2pHint] = useState<{ endpointId?: string; relayUrl?: string } | null>(null);
  const qrFileRef = useRef<HTMLInputElement>(null);

  const hasNativeAndroidScanner = isAndroidRuntime();
  const hasPlatformBarcodeScanner =
    typeof window !== 'undefined' &&
    'BarcodeDetector' in window;

  async function applyInviteInput(rawText: string) {
    setError(null);
    setQrStatus(null);
    setReviewedInvite(null);
    const parsed = await verifyAndParseRoomInviteInput(rawText);
    if (!parsed.ok) {
      setError(parsed.error);
      return;
    }
    setCode(parsed.invite.groupedCode);
    if (parsed.invite.hostFingerprint) {
      setExpectedFingerprint(parsed.invite.hostFingerprint);
    }
    if (parsed.invite.hostAddr) {
      setManualAddr(parsed.invite.hostAddr);
      setShowManual(true);
    }
    if (parsed.invite.hostEndpointId || parsed.invite.hostRelayUrl) {
      setP2pHint({
        ...(parsed.invite.hostEndpointId ? { endpointId: parsed.invite.hostEndpointId } : {}),
        ...(parsed.invite.hostRelayUrl ? { relayUrl: parsed.invite.hostRelayUrl } : {}),
      });
    } else {
      setP2pHint(null);
    }
    if (parsed.invite.fromQrUri) {
      setReviewedInvite(parsed.invite);
    }
    setQrStatus(
      `Verified ${parsed.invite.fromQrUri ? `v${parsed.invite.protocolVersion} QR invite` : 'join code'}${
        parsed.invite.roomName ? ` for "${parsed.invite.roomName}"` : ''
      }. Review details below and tap Confirm to join.`,
    );
  }

  async function handleNativeCameraScan() {
    setError(null);
    setQrStatus(null);
    setScanningCamera(true);
    try {
      const scanRes = await scanNativeQrCode();
      if (!scanRes.ok) {
        setError(scanRes.error);
        return;
      }
      if (!scanRes.value) {
        return;
      }
      setQrInput(scanRes.value);
      await applyInviteInput(scanRes.value);
    } finally {
      setScanningCamera(false);
    }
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
      await applyInviteInput(rawValue);
    } catch {
      setError('Could not scan QR image on this platform.');
    }
  }

  const availableHints = DISCOVERABLE_LAN_ROOMS.filter(
    (r) => !existingRoomIds.includes(r.roomId),
  );

  async function executeJoinSubmit() {
    setError(null);
    setWarnDetail(null);

    const parsed = parseJoinCode(code);
    if (!parsed.ok) {
      setError(parsed.error);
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
    }

    if (showManual && manualAddr.trim() && !manualAddr.includes(':')) {
      setError('Enter host IP and port, e.g. 192.168.1.58:41739.');
      return;
    }

    setSearching(true);
    const res = await onJoin(
      parsed.canonical,
      showManual && manualAddr.trim() ? manualAddr.trim() : null,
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

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    await executeJoinSubmit();
  }

  return (
    <div className="max-w-[540px] mx-auto my-3 sm:my-8 px-3 sm:px-4">
      <div
        className="p-4 sm:p-6 rounded-[12px] border"
        style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border)' }}
      >
        <form onSubmit={handleSubmit} className="space-y-4">
          <div className="flex items-start justify-between gap-3">
            <div>
              <h1 className="text-[18px] font-semibold m-0 mb-1">Join room</h1>
              <p className="text-xs m-0" style={{ color: 'var(--muted)' }}>
                Enter a 12-character code, paste an invite QR URI (`devchat://join?...`), or scan a QR image. Host approval still applies.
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
                <span>Scan or import invite QR</span>
              </span>
              <div className="flex flex-wrap items-center gap-2">
                {hasNativeAndroidScanner && (
                  <button
                    type="button"
                    disabled={scanningCamera}
                    onClick={() => void handleNativeCameraScan()}
                    className="min-h-[38px] px-3 py-1.5 rounded-[7px] border-0 text-xs font-semibold inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-60"
                    style={{
                      backgroundColor: 'var(--accent-fill)',
                      color: 'var(--accent-on-fill)',
                    }}
                  >
                    <Camera className="w-3.5 h-3.5" />
                    <span>{scanningCamera ? 'Opening camera…' : 'Scan QR Code'}</span>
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
                      className="min-h-[38px] px-2.5 py-1 rounded-[6px] border text-xs font-semibold cursor-pointer hover:bg-[var(--hover)]"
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
                placeholder="Paste devchat://join?v=2&code=..."
                className="flex-1 min-h-[38px] px-2.5 rounded-[7px] border font-mono text-[11px]"
                style={{
                  backgroundColor: 'var(--surface)',
                  borderColor: 'var(--border)',
                  color: 'var(--text)',
                }}
              />
              <button
                type="button"
                onClick={() => void applyInviteInput(qrInput)}
                disabled={!qrInput.trim()}
                className="px-3 min-h-[38px] rounded-[7px] border text-xs font-semibold cursor-pointer disabled:opacity-50 hover:bg-[var(--hover)]"
                style={{ borderColor: 'var(--border)', color: 'var(--text)' }}
              >
                Verify URI
              </button>
            </div>
            {qrStatus && (
              <div style={{ color: 'var(--success)' }}>{qrStatus}</div>
            )}
          </div>

          {reviewedInvite && (
            <div
              role="region"
              aria-label="Confirm scanned QR invitation"
              className="p-3.5 rounded-[10px] border space-y-2.5 text-xs"
              style={{
                backgroundColor: 'var(--bg)',
                borderColor: 'var(--accent-fill)',
                color: 'var(--text)',
              }}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="font-semibold inline-flex items-center gap-1.5" style={{ color: 'var(--accent-text)' }}>
                  <ShieldCheck className="w-4 h-4 shrink-0" />
                  <span>Confirm QR Room Invitation</span>
                </span>
                <span className="font-mono text-[11px]" style={{ color: 'var(--success)' }}>
                  {reviewedInvite.signatureValid
                    ? 'v2 · Signature verified'
                    : `v${reviewedInvite.protocolVersion} · Code + FP`}
                </span>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-1.5 text-[11px]">
                <div>
                  <span style={{ color: 'var(--muted)' }}>Room: </span>
                  <span className="font-semibold">{reviewedInvite.roomName ?? 'Private room'}</span>
                </div>
                <div>
                  <span style={{ color: 'var(--muted)' }}>Inviter: </span>
                  <span className="font-semibold">{reviewedInvite.inviterName ?? 'Room host'}</span>
                </div>
                {reviewedInvite.expiresAtMs && (
                  <div className="sm:col-span-2">
                    <span style={{ color: 'var(--muted)' }}>Expires: </span>
                    <span className="font-mono">{new Date(reviewedInvite.expiresAtMs).toLocaleString()}</span>
                  </div>
                )}
              </div>
              {reviewedInvite.hostFingerprint && (
                <div
                  className="p-2 rounded-[7px] border font-mono text-[11px] break-all"
                  style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border)', color: 'var(--accent-text)' }}
                >
                  {formatPublicKeyFingerprint(reviewedInvite.hostFingerprint)}
                </div>
              )}
              <div className="flex items-center justify-end gap-2 pt-1">
                <button
                  type="button"
                  onClick={() => setReviewedInvite(null)}
                  className="min-h-[38px] px-3 text-xs font-semibold rounded-[8px] border cursor-pointer"
                  style={{ borderColor: 'var(--border)', color: 'var(--muted)' }}
                >
                  Dismiss
                </button>
                <button
                  type="button"
                  disabled={searching}
                  onClick={() => void executeJoinSubmit()}
                  className="min-h-[38px] px-3.5 text-xs font-semibold rounded-[8px] cursor-pointer border-0 disabled:opacity-50"
                  style={{ backgroundColor: 'var(--accent-fill)', color: 'var(--accent-on-fill)' }}
                >
                  {searching ? 'Joining…' : 'Confirm & Request Join'}
                </button>
              </div>
            </div>
          )}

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
              Sent PAKE join proof over LAN. Waiting for host approval on the owner’s device…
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
                No matching invite found on local network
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
                Nearby peers advertising open invites on 192.168.1.0/24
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
                        · hosted by {room.hostName} ({room.hostAddr})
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

          <div>
            <button
              type="button"
              onClick={() => setShowManual((v) => !v)}
              className="text-xs underline cursor-pointer bg-transparent border-0 p-0"
              style={{ color: 'var(--muted)' }}
            >
              {showManual
                ? 'Hide manual host address'
                : 'WiFi blocking mDNS discovery? Enter host ip:port manually'}
            </button>
          </div>

          {showManual && (
            <label className="block space-y-1.5">
              <span className="block text-xs font-semibold">Host IP and port</span>
              <input
                type="text"
                value={manualAddr}
                onChange={(e) => setManualAddr(e.target.value)}
                placeholder="192.168.1.58:41739"
                className="w-full h-9 px-3 rounded-[8px] border font-mono text-sm"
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
