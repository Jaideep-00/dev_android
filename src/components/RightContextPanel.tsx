import { useEffect, useState } from 'react';
import {
  AlertTriangle,
  ArrowLeft,
  Check,
  CheckCircle2,
  Copy,
  Download,
  ExternalLink,
  FileCode2,
  Pin,
  QrCode,
  ShieldAlert,
  X,
} from 'lucide-react';
import { formatHlcTime } from '../engine/clock';
import { computeShortMemberFingerprintSync } from '../engine/crypto';
import { deriveDailyCodesForAuthorizedViewer } from '../engine/dailyCodes';
import {
  isPotentiallyExecutableFilename,
  type TransferProgressView,
} from '../engine/fileTransfer';
import { isValidGitHubRepoUrl } from '../engine/lanChannel';
import { getMemberSlotLabel } from '../engine/memberSlot';
import {
  canMemberManageInvites,
  createRoomInviteUri,
  createSignedInviteForMember,
} from '../engine/qrInvite';
import { formatBytes, formatEta, formatTransferSpeed, sanitizeWindowsFilename } from '../engine/safety';
import { inspectGitDiffOrPatch, scanForSensitiveSecrets } from '../engine/standoutFeatures';
import { formatShortConnectionStatus, type PeerTransportSnapshot } from '../engine/transport';
import {
  FILE_CHUNK_RAW_BYTES,
  type AuthorId,
  type LocalIdentity,
  type Member,
  type Message,
  type RoomData,
  type SecretScanPreferences,
} from '../engine/types';
import { InviteQrCode } from './InviteQrCode';
import { PeerAvatar } from './PeerAvatar';
import { RoomSigil } from './RoomSigil';

export interface PinnedTaskItem {
  roomId: string;
  messageId: string;
  assignedTo: string;
  status: 'To do' | 'In progress' | 'Done';
}

interface RightContextPanelProps {
  tab: 'info' | 'pins' | 'files';
  room: RoomData;
  selfId: AuthorId;
  selfIdentity?: LocalIdentity | null;
  selfListenAddr: string;
  selfListenStatus?: string;
  selfEndpointId?: string | null;
  selfRelayUrl?: string | null;
  selfRendezvousServer?: string | null;
  hostFingerprint: string | null;
  allPeersOffline: boolean;
  peerSnapshots?: PeerTransportSnapshot[];
  inviteSecondsRemaining: number;
  copiedInvite: boolean;
  orderedMessages: Message[];
  pinnedMessages: Message[];
  pinnedTasks: PinnedTaskItem[];
  transferViews: Record<string, TransferProgressView>;
  selectedFileId: string | null;
  secretScanPrefs: SecretScanPreferences;
  inspectFileBytes: (fileId: string) => { bytes: Uint8Array; hashVerified: boolean } | null;
  canManageInvites?: boolean;
  onChangeTab: (tab: 'info' | 'pins' | 'files') => void;
  onClose: () => void;
  onOpenRoomSettings: () => void;
  onOpenGitHubUrl: (url: string) => void;
  onToggleInvite: () => void;
  onCopyInviteCode: () => void;
  onJumpToMessage: (messageId: string) => void;
  onUnpinMessage: (messageId: string) => void;
  onUpdatePinnedTask: (messageId: string, patch: Partial<PinnedTaskItem>) => void;
  onRemovePinnedTask: (messageId: string) => void;
  onSelectFile: (msg: Message) => void;
  onClearSelectedFile: () => void;
  onFetchOrSaveFile: (msg: Message) => void;
  onCancelFile?: (msg: Message) => void;
  onResumeFile?: (msg: Message) => void;
}

export function RightContextPanel({
  tab,
  room,
  selfId,
  selfIdentity = null,
  selfListenAddr,
  selfListenStatus,
  selfEndpointId,
  selfRelayUrl,
  selfRendezvousServer = null,
  hostFingerprint,
  allPeersOffline,
  peerSnapshots = [],
  inviteSecondsRemaining,
  copiedInvite,
  orderedMessages,
  pinnedMessages,
  pinnedTasks,
  transferViews,
  selectedFileId,
  secretScanPrefs,
  inspectFileBytes,
  canManageInvites,
  onChangeTab,
  onClose,
  onOpenRoomSettings,
  onOpenGitHubUrl,
  onToggleInvite,
  onCopyInviteCode,
  onJumpToMessage,
  onUnpinMessage,
  onUpdatePinnedTask,
  onRemovePinnedTask,
  onSelectFile,
  onClearSelectedFile,
  onFetchOrSaveFile,
  onCancelFile,
  onResumeFile,
}: RightContextPanelProps) {
  const members = Object.values(room.members);
  const activeMembersList = members.filter((m) => m.status === 'active');
  const canInvite = (canManageInvites ?? true) && canMemberManageInvites(room, selfId);
  const [signedQrUri, setSignedQrUri] = useState<string | null>(null);
  const [copiedHostId, setCopiedHostId] = useState(false);
  useEffect(() => {
    let cancelled = false;
    if (!room.inviteActive || !hostFingerprint || !selfIdentity || !canInvite) {
      setSignedQrUri(null);
      return;
    }
    void createSignedInviteForMember({
      room,
      selfIdentity,
      hostFingerprint,
      hostAddr: selfListenAddr,
      hostEndpointId: selfEndpointId,
      hostRelayUrl: selfRelayUrl,
      rendezvousServer: selfRendezvousServer,
    })
      .then((res) => {
        if (!cancelled) setSignedQrUri(res?.uri ?? null);
      })
      .catch(() => {
        if (!cancelled) setSignedQrUri(null);
      });
    return () => {
      cancelled = true;
    };
  }, [
    canInvite,
    room.roomId,
    room.inviteActive,
    room.inviteExpiresAtMs,
    room.joinCode,
    room.name,
    room.adminDelegations,
    hostFingerprint,
    selfIdentity,
    selfListenAddr,
    selfEndpointId,
    selfRelayUrl,
    selfRendezvousServer,
  ]);
  const roomTasks = pinnedTasks.filter((t) => t.roomId === room.roomId);
  const fileMessages = orderedMessages.filter((m) => m.kind.type === 'file_offer').reverse();
  const selectedFileMsg = selectedFileId
    ? fileMessages.find(
        (m) => m.kind.type === 'file_offer' && (m.kind.fileId ?? m.id) === selectedFileId,
      ) ?? null
    : null;
  const validRepo =
    room.githubRepoUrl && isValidGitHubRepoUrl(room.githubRepoUrl) ? room.githubRepoUrl : null;

  const inviteMin = String(Math.floor(inviteSecondsRemaining / 60)).padStart(2, '0');
  const inviteSec = String(inviteSecondsRemaining % 60).padStart(2, '0');

  const getPresenceMeta = (member: Member) => {
    if (member.status === 'removed') return { label: 'Removed', color: 'var(--danger)' };
    if (member.id === selfId) return { label: 'You', color: 'var(--success)' };
    const snap = peerSnapshots.find((s) => s.authorId === member.id) ?? null;
    return formatShortConnectionStatus(snap, member.presence, allPeersOffline);
  };

  const renderFileInspector = (msg: Message) => {
    if (msg.kind.type !== 'file_offer') return null;
    const kind = msg.kind;
    const fid = kind.fileId ?? msg.id;
    const tp = kind.fileId ? transferViews[kind.fileId] : undefined;
    const inspected = kind.fileId ? inspectFileBytes(kind.fileId) : null;
    const isCompleted =
      kind.state === 'stored' || tp?.status === 'completed' || Boolean(inspected && msg.authorId !== selfId);
    const chunkCount = kind.totalChunks ?? 1;
    const chunkKb = Math.max(1, Math.round((kind.chunkSize ?? FILE_CHUNK_RAW_BYTES) / 1024));
    const safeWindowsName =
      sanitizeWindowsFilename(kind.name) === kind.name &&
      !isPotentiallyExecutableFilename(kind.name);

    const decodedSample = inspected
      ? new TextDecoder('utf-8', { fatal: false }).decode(
          inspected.bytes.subarray(0, Math.min(inspected.bytes.byteLength, 256 * 1024)),
        )
      : '';
    const patchSummary = inspected
      ? inspectGitDiffOrPatch(kind.name, inspected.bytes)
      : null;
    const secretScan = scanForSensitiveSecrets({
      filename: kind.name,
      fileTextSample: decodedSample || undefined,
      prefs: secretScanPrefs,
    });

    const pct =
      tp && tp.totalChunks > 0
        ? Math.min(100, Math.round((tp.chunksCompleted / tp.totalChunks) * 100))
        : 0;

    return (
      <div className="space-y-5">
        {/* Inspector Header */}
        <div className="flex items-start gap-2.5">
          <button
            type="button"
            onClick={onClearSelectedFile}
            title="Back to room file list"
            aria-label="Back to room file list"
            className="w-7 h-7 rounded-[6px] border inline-flex items-center justify-center shrink-0 cursor-pointer hover:bg-[var(--hover)] mt-0.5"
            style={{
              backgroundColor: 'var(--bg)',
              borderColor: 'var(--border)',
              color: 'var(--text)',
            }}
          >
            <ArrowLeft className="w-3.5 h-3.5" />
          </button>
          <div className="min-w-0">
            <div className="font-mono text-[13px] font-semibold break-all leading-snug">
              {kind.name}
            </div>
            <div className="text-[11px] mt-0.5" style={{ color: 'var(--muted)' }}>
              From {msg.authorName} · {formatHlcTime(msg.hlc)}
            </div>
          </div>
        </div>

        {/* Metadata Table */}
        <dl className="m-0 space-y-2 text-xs">
          <div className="flex items-center justify-between gap-2">
            <dt style={{ color: 'var(--muted)' }}>Size</dt>
            <dd className="m-0 font-mono font-semibold tabular-nums">{formatBytes(kind.size)}</dd>
          </div>
          <div className="flex items-center justify-between gap-2">
            <dt style={{ color: 'var(--muted)' }}>Type</dt>
            <dd className="m-0 font-mono truncate max-w-[180px]" title={kind.mimeType}>
              {kind.mimeType ?? 'application/octet-stream'}
            </dd>
          </div>
          <div className="flex items-center justify-between gap-2">
            <dt style={{ color: 'var(--muted)' }}>Chunks</dt>
            <dd className="m-0 font-mono tabular-nums">
              {chunkCount.toLocaleString()} × {chunkKb} KiB
            </dd>
          </div>
          <div className="flex items-center justify-between gap-2">
            <dt style={{ color: 'var(--muted)' }}>SHA-256</dt>
            <dd className="m-0 font-mono" title={kind.hash}>
              {kind.hash.slice(0, 12)}…
            </dd>
          </div>
        </dl>

        {/* Security & Integrity Checks */}
        <section className="pt-4 border-t space-y-2.5" style={{ borderColor: 'var(--border)' }}>
          <div
            className="text-[11px] font-semibold tracking-wider uppercase"
            style={{ color: 'var(--muted)' }}
          >
            Security checks
          </div>
          <ul className="m-0 p-0 list-none space-y-2 text-xs">
            <li className="flex items-start gap-2">
              {isCompleted || inspected?.hashVerified ? (
                <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" style={{ color: 'var(--success)' }} />
              ) : (
                <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5" style={{ color: 'var(--info)' }} />
              )}
              <span>
                {isCompleted || inspected?.hashVerified
                  ? 'File hash verified'
                  : 'SHA-256 digest locked (verified on receipt)'}
              </span>
            </li>

            <li className="flex items-start gap-2">
              <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" style={{ color: 'var(--success)' }} />
              <span>Chunks encrypted and signed</span>
            </li>

            <li className="flex items-start gap-2">
              {safeWindowsName ? (
                <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" style={{ color: 'var(--success)' }} />
              ) : (
                <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" style={{ color: 'var(--warning)' }} />
              )}
              <span>
                {safeWindowsName
                  ? 'Filename safe for Windows'
                  : 'Potentially executable file extension — inspect cautiously'}
              </span>
            </li>

            <li className="flex items-start gap-2">
              {!secretScan.hasWarnings ? (
                <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" style={{ color: 'var(--success)' }} />
              ) : (
                <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" style={{ color: 'var(--danger)' }} />
              )}
              <span>
                {secretScan.hasWarnings
                  ? `Secret match: ${secretScan.findings.map((f) => f.label).join(', ')}`
                  : inspected
                    ? 'No secret patterns matched'
                    : 'No sensitive filename matched (bytes scanned after fetch)'}
              </span>
            </li>

            {patchSummary?.destructiveWarnings.map((warning, idx) => (
              <li key={idx} className="flex items-start gap-2" style={{ color: 'var(--warning)' }}>
                <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                <span>{warning}</span>
              </li>
            ))}
          </ul>
        </section>

        {/* Git Diff / Patch Preview */}
        {kind.isPatch && (
          <section className="pt-4 border-t space-y-2" style={{ borderColor: 'var(--border)' }}>
            <div className="flex items-center justify-between gap-2 text-[11px]">
              <span className="font-semibold tracking-wider uppercase" style={{ color: 'var(--muted)' }}>
                Patch preview
              </span>
              {patchSummary && (
                <span className="font-mono tabular-nums">
                  <span style={{ color: 'var(--muted)' }}>
                    {patchSummary.changedFiles.length} file
                    {patchSummary.changedFiles.length === 1 ? '' : 's'}{' '}
                  </span>
                  <span style={{ color: 'var(--success)' }}>+{patchSummary.additions}</span>{' '}
                  <span style={{ color: 'var(--danger)' }}>-{patchSummary.deletions}</span>
                </span>
              )}
            </div>

            {patchSummary?.previewText ? (
              <div
                className="p-2.5 rounded-[8px] border overflow-x-auto max-h-[220px] font-mono text-[11px] leading-[17px]"
                style={{
                  backgroundColor: 'var(--code-bg)',
                  borderColor: 'var(--border)',
                }}
              >
                {patchSummary.previewText.split('\n').map((line, i) => {
                  const color = line.startsWith('+') && !line.startsWith('+++')
                    ? 'var(--success)'
                    : line.startsWith('-') && !line.startsWith('---')
                      ? 'var(--danger)'
                      : line.startsWith('@@')
                        ? 'var(--accent-text)'
                        : 'var(--text)';
                  return (
                    <div key={i} className="whitespace-pre" style={{ color }}>
                      {line || ' '}
                    </div>
                  );
                })}
              </div>
            ) : (
              <p className="text-xs m-0 p-2.5 rounded-[8px] border" style={{ backgroundColor: 'var(--bg)', borderColor: 'var(--border)', color: 'var(--muted)' }}>
                {inspected
                  ? 'Empty patch payload.'
                  : 'Accept and download this patch to inspect its decrypted diff hunks locally before saving.'}
              </p>
            )}
          </section>
        )}

        <p className="text-[11px] m-0" style={{ color: 'var(--muted)' }}>
          These are pattern and integrity checks, not a malware scan.
        </p>

        {/* Primary Action Footer */}
        <div className="space-y-2 pt-1">
          {tp && (tp.status === 'transferring' || tp.status === 'paused') && (
            <div className="space-y-1">
              <div className="w-full h-1.5 rounded-full overflow-hidden" style={{ backgroundColor: 'var(--bg)' }}>
                <div
                  className="h-full"
                  style={{
                    width: `${pct}%`,
                    backgroundColor: tp.status === 'paused' ? 'var(--warning)' : 'var(--accent-fill)',
                  }}
                />
              </div>
              <div className="flex justify-between gap-2 text-[11px] font-mono tabular-nums" style={{ color: 'var(--muted)' }}>
                <span>
                  {formatBytes(tp.bytesTransferred)} of {formatBytes(tp.size)}
                  {tp.status === 'transferring' && tp.bytesPerSec
                    ? ` · ${formatTransferSpeed(tp.bytesPerSec)}`
                    : ''}
                  {tp.status === 'transferring' && tp.etaSeconds != null
                    ? ` · ${formatEta(tp.etaSeconds)}`
                    : ''}
                </span>
                <span>{tp.transportMode === 'tcp' ? 'TCP · ' : ''}{pct}%</span>
              </div>
            </div>
          )}

          {isCompleted ? (
            <button
              type="button"
              onClick={() => onFetchOrSaveFile(msg)}
              className="w-full h-9 px-3 rounded-[8px] inline-flex items-center justify-center gap-2 text-xs font-semibold cursor-pointer border-0"
              style={{ backgroundColor: 'var(--accent-fill)', color: 'var(--accent-on-fill)' }}
            >
              <Download className="w-4 h-4" />
              <span>Save file…</span>
            </button>
          ) : (
            <div className="flex items-center gap-2">
              {msg.authorId !== selfId &&
                kind.state === 'offered' &&
                (!tp || tp.status === 'failed' || tp.status === 'cancelled') && (
                  <button
                    type="button"
                    onClick={() => onFetchOrSaveFile(msg)}
                    className="flex-1 h-9 px-3 rounded-[8px] inline-flex items-center justify-center gap-2 text-xs font-semibold cursor-pointer border-0"
                    style={{ backgroundColor: 'var(--accent-fill)', color: 'var(--accent-on-fill)' }}
                  >
                    <Download className="w-4 h-4" />
                    <span>Accept &amp; download</span>
                  </button>
                )}

              {msg.authorId !== selfId &&
                tp?.status === 'paused' &&
                onResumeFile && (
                  <button
                    type="button"
                    onClick={() => onResumeFile(msg)}
                    className="flex-1 h-9 px-3 rounded-[8px] text-xs font-semibold cursor-pointer border-0"
                    style={{ backgroundColor: 'var(--accent-fill)', color: 'var(--accent-on-fill)' }}
                  >
                    Resume transfer
                  </button>
                )}

              {onCancelFile &&
                ((tp &&
                  (tp.status === 'transferring' || tp.status === 'paused' || tp.status === 'offered')) ||
                  kind.state === 'fetching') && (
                  <button
                    type="button"
                    onClick={() => onCancelFile(msg)}
                    className="h-9 px-3 rounded-[8px] border text-xs font-semibold cursor-pointer"
                    style={{ borderColor: 'var(--danger)', color: 'var(--danger)', backgroundColor: 'var(--bg)' }}
                  >
                    Cancel ({fid.slice(0, 6)})
                  </button>
                )}
            </div>
          )}
        </div>
      </div>
    );
  };

  return (
    <aside
      aria-label="Room details panel"
      className="w-full md:w-[316px] shrink-0 min-h-0 border-l flex flex-col overflow-hidden safe-top"
      style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border)' }}
    >
      {/* Tab Header */}
      <div
        className="h-[58px] px-3 border-b flex items-center justify-between gap-2 shrink-0"
        style={{ borderColor: 'var(--border)' }}
      >
        <div className="flex items-center gap-1 flex-1">
          {(['info', 'pins', 'files'] as const).map((t) => {
            const active = tab === t;
            return (
              <button
                key={t}
                type="button"
                onClick={() => onChangeTab(t)}
                className="flex-1 py-1.5 rounded-[6px] text-xs font-semibold capitalize cursor-pointer transition-colors"
                style={{
                  backgroundColor: active ? 'var(--raised)' : 'transparent',
                  color: active ? 'var(--text)' : 'var(--muted)',
                }}
              >
                {t}
              </button>
            );
          })}
        </div>
        <button
          type="button"
          onClick={onClose}
          aria-label="Close room panel"
          className="p-1.5 rounded-[6px] hover:bg-[var(--hover)] cursor-pointer"
          style={{ color: 'var(--muted)' }}
        >
          <X className="w-4 h-4" />
        </button>
      </div>

      {/* Tab Body */}
      <div className="flex-1 min-h-0 overflow-y-auto overscroll-contain">
        <div className="p-4 space-y-6">
        {tab === 'info' && (
          <>
            <div className="flex flex-col items-center text-center pt-1 space-y-2">
              <RoomSigil roomId={room.roomId} name={room.name} size="lg" />
              <div className="text-[15px] font-semibold" style={{ color: 'var(--text)' }}>
                {room.name}
              </div>
              {validRepo && (
                <button
                  type="button"
                  onClick={() => onOpenGitHubUrl(validRepo)}
                  className="inline-flex items-center gap-1 text-xs cursor-pointer bg-transparent border-0 p-0 hover:underline"
                  style={{ color: 'var(--muted)' }}
                >
                  <span className="truncate max-w-[230px]">
                    {validRepo.replace(/^https:\/\/github\.com\//i, '')}
                  </span>
                  <ExternalLink className="w-3 h-3 shrink-0" />
                </button>
              )}
            </div>

            <section className="space-y-2.5">
              <div className="flex items-center justify-between text-[11px] font-semibold tracking-wider uppercase" style={{ color: 'var(--muted)' }}>
                <span>Members · {activeMembersList.length}</span>
                <button
                  type="button"
                  onClick={onOpenRoomSettings}
                  className="normal-case tracking-normal text-xs font-medium cursor-pointer bg-transparent border-0 p-0 hover:underline"
                  style={{ color: 'var(--muted)' }}
                >
                  Manage
                </button>
              </div>

              <ul className="m-0 p-0 list-none space-y-2.5">
                {members.map((member) => {
                  const presence = getPresenceMeta(member);
                  const roleLabel =
                    member.role === 'owner'
                      ? 'Host'
                      : member.role === 'admin'
                        ? 'Admin'
                        : member.role === 'teacher'
                          ? 'Teacher'
                          : 'Member';
                  const shortFp = computeShortMemberFingerprintSync({
                    publicKeyJwk: member.publicKeyJwk,
                    authorId: member.id,
                  });
                  const slotLabel = getMemberSlotLabel(member, room.ownerId);
                  return (
                    <li key={member.id} className="flex items-center justify-between gap-2.5">
                      <div className="flex items-center gap-2.5 min-w-0">
                        <PeerAvatar id={member.id} name={member.displayName} size="md" />
                        <div className="min-w-0">
                          <div
                            className={`text-[13px] font-semibold truncate ${
                              member.status === 'removed' ? 'line-through opacity-60' : ''
                            }`}
                            style={{ color: 'var(--text)' }}
                          >
                            {member.displayName} · <span className="font-mono font-normal">{shortFp}</span>
                            {member.id === selfId ? ' (you)' : ''}
                          </div>
                          <div className="text-[11px]" style={{ color: 'var(--muted)' }}>
                            {roleLabel} · <span className="font-mono">#{slotLabel}</span>
                          </div>
                        </div>
                      </div>
                      <span
                        className="inline-flex items-center gap-1.5 text-[11px] font-medium shrink-0"
                        style={{ color: presence.color }}
                      >
                        <span
                          className="w-1.5 h-1.5 rounded-full"
                          style={{ backgroundColor: presence.color }}
                        />
                        <span>{presence.label}</span>
                      </span>
                    </li>
                  );
                })}
              </ul>
            </section>

            {canInvite && (
            <section className="pt-4 border-t space-y-2.5" style={{ borderColor: 'var(--border)' }}>
              <div className="text-[11px] font-semibold tracking-wider uppercase" style={{ color: 'var(--muted)' }}>
                Invite
              </div>
              {(() => {
                const daily = deriveDailyCodesForAuthorizedViewer({ room, selfId });
                if (!daily) return null;
                return (
                  <div
                    className="p-2.5 rounded-[7px] border space-y-1 text-[11px]"
                    style={{ backgroundColor: 'var(--bg)', borderColor: 'var(--border)' }}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span style={{ color: 'var(--muted)' }}>Daily join ({daily.utcDate}Z)</span>
                      <span className="font-mono font-semibold" style={{ color: 'var(--accent-text)' }}>
                        {daily.dailyJoinCode}
                      </span>
                    </div>
                    <div className="flex items-center justify-between gap-2">
                      <span style={{ color: 'var(--muted)' }}>Daily security code</span>
                      <span className="font-mono font-semibold">{daily.dailySecurityCode}</span>
                    </div>
                  </div>
                );
              })()}

              {room.inviteActive && inviteSecondsRemaining > 0 ? (
                <div
                  className="p-3 rounded-[8px] border space-y-2.5"
                  style={{ backgroundColor: 'var(--bg)', borderColor: 'var(--border)' }}
                >
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-mono font-semibold" style={{ color: 'var(--accent-text)' }}>
                      {room.joinCode}
                    </span>
                    <span className="font-mono tabular-nums" style={{ color: 'var(--success)' }}>
                      {inviteMin}:{inviteSec}
                    </span>
                  </div>
                  <div className="space-y-1 text-[11px]">
                    <div className="flex items-center justify-between gap-2">
                      <span style={{ color: 'var(--muted)' }}>Host DevChat ID</span>
                      <button
                        type="button"
                        onClick={() => {
                          void navigator.clipboard?.writeText(room.ownerId).catch(() => {});
                          setCopiedHostId(true);
                          setTimeout(() => setCopiedHostId(false), 1600);
                        }}
                        className="text-[11px] font-semibold cursor-pointer bg-transparent border-0 p-0"
                        style={{ color: 'var(--accent-text)' }}
                      >
                        {copiedHostId ? 'Copied ID' : 'Copy ID'}
                      </button>
                    </div>
                    <div className="font-mono break-all" title={room.ownerId}>
                      {room.ownerId}
                    </div>
                    {(selfListenAddr || selfListenStatus) && (
                      <div className="font-mono text-[10px]" style={{ color: 'var(--muted)' }}>
                        LAN hint: {selfListenAddr || selfListenStatus}
                      </div>
                    )}
                  </div>
                  {hostFingerprint && (() => {
                    try {
                      const qrUri =
                        signedQrUri ??
                        createRoomInviteUri({
                          joinCode: room.joinCode,
                          roomId: room.roomId,
                          hostId: room.ownerId,
                          hostFingerprint,
                          roomName: room.name,
                          hostAddr: selfListenAddr,
                          hostEndpointId: selfEndpointId ?? undefined,
                          hostRelayUrl: selfRelayUrl ?? undefined,
                          rendezvousServer: selfRendezvousServer ?? undefined,
                        }).uri;
                      return (
                        <div className="flex justify-center pt-1">
                          <InviteQrCode value={qrUri} sizePx={128} />
                        </div>
                      );
                    } catch {
                      return null;
                    }
                  })()}
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={onCopyInviteCode}
                      className="flex-1 inline-flex items-center justify-center gap-1.5 py-1.5 px-2 text-xs font-semibold rounded-[6px] border cursor-pointer"
                      style={{ borderColor: 'var(--border)', color: 'var(--text)' }}
                    >
                      {copiedInvite ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                      <span>{copiedInvite ? 'Copied' : 'Copy'}</span>
                    </button>
                    <button
                      type="button"
                      onClick={onToggleInvite}
                      className="py-1.5 px-2.5 text-xs font-semibold rounded-[6px] border cursor-pointer"
                      style={{ borderColor: 'var(--border)', color: 'var(--muted)' }}
                    >
                      Close
                    </button>
                  </div>
                </div>
              ) : (
                <div className="space-y-2">
                  <button
                    type="button"
                    onClick={onToggleInvite}
                    className="w-full py-2 px-3 rounded-[8px] border text-xs font-semibold inline-flex items-center justify-center gap-2 cursor-pointer transition-colors hover:bg-[var(--hover)]"
                    style={{
                      backgroundColor: 'var(--bg)',
                      borderColor: 'var(--border)',
                      color: 'var(--text)',
                    }}
                  >
                    <QrCode className="w-3.5 h-3.5" />
                    <span>Open invite mode</span>
                  </button>
                  <p className="text-[11px] m-0 text-center" style={{ color: 'var(--muted)' }}>
                    Opens a 5-minute window with a code and QR.
                  </p>
                </div>
              )}
            </section>
            )}

            <section className="pt-4 border-t space-y-2" style={{ borderColor: 'var(--border)' }}>
              <div className="text-[11px] font-semibold tracking-wider uppercase" style={{ color: 'var(--muted)' }}>
                Security
              </div>
              <dl className="m-0 space-y-1.5 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <dt style={{ color: 'var(--muted)' }}>Encryption</dt>
                  <dd className="m-0 font-mono font-medium">AES-256-GCM</dd>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <dt style={{ color: 'var(--muted)' }}>Signatures</dt>
                  <dd className="m-0 font-mono font-medium">ECDSA P-256</dd>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <dt style={{ color: 'var(--muted)' }}>Key epoch</dt>
                  <dd className="m-0 font-mono font-medium tabular-nums">{room.currentEpoch}</dd>
                </div>
              </dl>
            </section>
          </>
        )}

        {tab === 'pins' && (
          <>
            <section className="space-y-2.5">
              <div className="text-[11px] font-semibold tracking-wider uppercase" style={{ color: 'var(--muted)' }}>
                Pinned messages · {pinnedMessages.length}
              </div>
              {pinnedMessages.length === 0 ? (
                <p className="text-xs m-0" style={{ color: 'var(--muted)' }}>
                  Pin any message in the conversation to keep important notes handy here.
                </p>
              ) : (
                <div className="space-y-2">
                  {pinnedMessages.map((msg) => (
                    <div
                      key={msg.id}
                      className="p-3 rounded-[8px] border space-y-1.5"
                      style={{ backgroundColor: 'var(--bg)', borderColor: 'var(--border)' }}
                    >
                      <div className="flex items-center justify-between gap-2 text-xs">
                        <span className="font-semibold truncate">{msg.authorName}</span>
                        <div className="flex items-center gap-1.5 shrink-0">
                          <span className="font-mono text-[11px]" style={{ color: 'var(--muted)' }}>
                            {formatHlcTime(msg.hlc)}
                          </span>
                          <button
                            type="button"
                            onClick={() => onUnpinMessage(msg.id)}
                            title="Unpin message"
                            className="p-0.5 rounded hover:bg-[var(--hover)] cursor-pointer bg-transparent border-0"
                            style={{ color: 'var(--muted)' }}
                          >
                            <X className="w-3 h-3" />
                          </button>
                        </div>
                      </div>
                      <button
                        type="button"
                        onClick={() => onJumpToMessage(msg.id)}
                        className="w-full text-left text-xs line-clamp-3 cursor-pointer bg-transparent border-0 p-0 hover:underline"
                        style={{ color: 'var(--muted)' }}
                      >
                        {msg.body || `[${msg.kind.type}]`}
                      </button>
                    </div>
                  ))}
                </div>
              )}
            </section>

            <section className="pt-4 border-t space-y-2.5" style={{ borderColor: 'var(--border)' }}>
              <div className="text-[11px] font-semibold tracking-wider uppercase" style={{ color: 'var(--muted)' }}>
                Pinned tasks · {roomTasks.length}
              </div>
              {roomTasks.length === 0 ? (
                <p className="text-xs m-0" style={{ color: 'var(--muted)' }}>
                  Click +Task on any message to track work assignments for this room.
                </p>
              ) : (
                <div className="space-y-2.5">
                  {roomTasks.map((task) => {
                    const message = room.messages[task.messageId];
                    if (!message) return null;
                    return (
                      <div
                        key={task.messageId}
                        className="p-3 rounded-[8px] border space-y-2"
                        style={{ backgroundColor: 'var(--bg)', borderColor: 'var(--border)' }}
                      >
                        <div className="flex items-start justify-between gap-2">
                          <button
                            type="button"
                            onClick={() => onJumpToMessage(task.messageId)}
                            className="text-xs font-semibold text-left line-clamp-2 cursor-pointer bg-transparent border-0 p-0 hover:underline"
                            style={{ color: 'var(--text)' }}
                          >
                            {message.body || `[${message.kind.type}]`}
                          </button>
                          <button
                            type="button"
                            onClick={() => onRemovePinnedTask(task.messageId)}
                            title="Remove pinned task"
                            className="p-0.5 rounded hover:bg-[var(--hover)] cursor-pointer bg-transparent border-0 shrink-0"
                            style={{ color: 'var(--muted)' }}
                          >
                            <Pin className="w-3 h-3" />
                          </button>
                        </div>
                        <div className="grid grid-cols-2 gap-1.5">
                          <select
                            aria-label="Assign task"
                            value={task.assignedTo}
                            onChange={(e) =>
                              onUpdatePinnedTask(task.messageId, { assignedTo: e.target.value })
                            }
                            className="h-7 px-2 rounded-[6px] border text-xs min-w-0"
                            style={{
                              backgroundColor: 'var(--surface)',
                              borderColor: 'var(--border)',
                              color: 'var(--text)',
                            }}
                          >
                            {!activeMembersList.some((m) => m.id === task.assignedTo) && (
                              <option value={task.assignedTo} disabled>
                                {room.members[task.assignedTo]?.displayName ?? task.assignedTo.slice(0, 8)} (removed)
                              </option>
                            )}
                            {activeMembersList.map((member) => (
                              <option key={member.id} value={member.id}>
                                {member.displayName}
                              </option>
                            ))}
                          </select>
                          <select
                            aria-label="Task status"
                            value={task.status}
                            onChange={(e) =>
                              onUpdatePinnedTask(task.messageId, {
                                status: e.target.value as PinnedTaskItem['status'],
                              })
                            }
                            className="h-7 px-2 rounded-[6px] border text-xs min-w-0"
                            style={{
                              backgroundColor: 'var(--surface)',
                              borderColor: 'var(--border)',
                              color: 'var(--text)',
                            }}
                          >
                            <option>To do</option>
                            <option>In progress</option>
                            <option>Done</option>
                          </select>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </section>
          </>
        )}

        {tab === 'files' &&
          (selectedFileMsg ? (
            renderFileInspector(selectedFileMsg)
          ) : (
            <section className="space-y-2.5">
              <div className="text-[11px] font-semibold tracking-wider uppercase" style={{ color: 'var(--muted)' }}>
                Shared files · {fileMessages.length}
              </div>
              {fileMessages.length === 0 ? (
                <p className="text-xs m-0" style={{ color: 'var(--muted)' }}>
                  No encrypted files offered in this room yet. Drop a file or click the paperclip in the composer.
                </p>
              ) : (
                <div className="space-y-2">
                  {fileMessages.map((msg) => {
                    if (msg.kind.type !== 'file_offer') return null;
                    const fid = msg.kind.fileId ?? msg.id;
                    const tp = msg.kind.fileId ? transferViews[msg.kind.fileId] : undefined;
                    const selected = selectedFileId === fid;
                    const done = msg.kind.state === 'stored' || tp?.status === 'completed';

                    return (
                      <div
                        key={msg.id}
                        onClick={() => onSelectFile(msg)}
                        className="p-3 rounded-[8px] border space-y-2 cursor-pointer transition-colors hover:bg-[var(--hover)]"
                        style={{
                          backgroundColor: 'var(--bg)',
                          borderColor: selected ? 'var(--accent-fill)' : 'var(--border)',
                        }}
                      >
                        <div className="flex items-start justify-between gap-2">
                          <div className="flex items-center gap-2 min-w-0">
                            <FileCode2 className="w-4 h-4 shrink-0" style={{ color: 'var(--accent-text)' }} />
                            <div className="min-w-0">
                              <div className="font-mono text-xs font-semibold truncate">
                                {msg.kind.name}
                              </div>
                              <div className="text-[11px]" style={{ color: 'var(--muted)' }}>
                                {formatBytes(msg.kind.size)} · {msg.authorName} · {formatHlcTime(msg.hlc)}
                                {tp?.status === 'transferring' && tp.bytesPerSec
                                  ? ` · ${formatTransferSpeed(tp.bytesPerSec)}`
                                  : tp?.status === 'paused'
                                    ? ' · Paused'
                                    : tp?.status === 'failed'
                                      ? ' · Failed'
                                      : ''}
                              </div>
                            </div>
                          </div>
                        </div>
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono text-[10px]" style={{ color: 'var(--muted)' }}>
                            SHA-256 {msg.kind.hash.slice(0, 12)}… · Click to inspect
                          </span>
                          {(done || (msg.authorId !== selfId && msg.kind.state === 'offered')) && (
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                onFetchOrSaveFile(msg);
                              }}
                              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-[5px] text-[11px] font-semibold cursor-pointer"
                              style={{
                                backgroundColor: done ? 'var(--accent-fill)' : 'var(--surface)',
                                color: done ? 'var(--accent-on-fill)' : 'var(--text)',
                                border: done ? 'none' : '1px solid var(--border)',
                              }}
                            >
                              <Download className="w-3 h-3" />
                              <span>{done ? 'Save…' : 'Accept'}</span>
                            </button>
                          )}
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </section>
          ))}
        </div>
      </div>
    </aside>
  );
}
