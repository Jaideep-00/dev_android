import { useState } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCheck,
  Copy,
  Download,
  FileCode2,
  KeyRound,
  Pin,
  Reply,
  RotateCw,
  ShieldCheck,
  X,
} from 'lucide-react';
import { formatHlcTime } from '../engine/clock';
import { computeShortMemberFingerprintSync } from '../engine/crypto';
import { MAX_AUTO_RETRY_ATTEMPTS } from '../engine/delivery';
import type { TransferProgressView } from '../engine/fileTransfer';
import { formatBytes, formatEta, formatTransferSpeed } from '../engine/safety';
import type { MemberRole, MemberSlot, Message, ReplyReference } from '../engine/types';
import { PeerAvatar } from './PeerAvatar';

interface MessageLineProps {
  msg: Message;
  isSelf: boolean;
  showDelivery: boolean;
  totalActive: number;
  hasGapBefore: boolean;
  highlightQuery?: string;
  authorRole?: MemberRole;
  authorSlot?: MemberSlot;
  authorPublicKeyJwk?: JsonWebKey;
  transferProgress?: TransferProgressView | null;
  canReviewLab?: boolean;
  labSubmissionStatus?: 'submitted' | 'reviewed';
  selectedFileId?: string | null;
  onSelectFile?: (msg: Message) => void;
  onFetchFile: (msg: Message) => void;
  onCancelFile?: (msg: Message) => void;
  onResumeFile?: (msg: Message) => void;
  onRetryMessage?: (msg: Message) => void;
  onReviewLabSubmission?: (msg: Message) => void;
  onReplyMessage?: (msg: Message) => void;
  onJumpToReply?: (replyTo: ReplyReference) => void;
  isReplyTargetHighlighted?: boolean;
  isPinnedTask: boolean;
  onTogglePinnedTask: () => void;
  isPinnedMessage: boolean;
  onTogglePinnedMessage: () => void;
}

function renderHighlightedText(text: string, query?: string) {
  if (!query || !query.trim()) return text;
  const escaped = query.trim().replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const parts = text.split(new RegExp(`(${escaped})`, 'gi'));
  return parts.map((part, idx) =>
    part.toLowerCase() === query.trim().toLowerCase() ? (
      <mark
        key={idx}
        className="px-0.5 rounded-[2px]"
        style={{ backgroundColor: 'var(--accent-fill)', color: 'var(--accent-on-fill)' }}
      >
        {part}
      </mark>
    ) : (
      part
    ),
  );
}

export function MessageLine({
  msg,
  isSelf,
  showDelivery,
  totalActive,
  hasGapBefore,
  highlightQuery,
  authorRole,
  authorSlot,
  authorPublicKeyJwk,
  transferProgress = null,
  canReviewLab = false,
  labSubmissionStatus,
  selectedFileId = null,
  onSelectFile,
  onFetchFile,
  onCancelFile,
  onResumeFile,
  onRetryMessage,
  onReviewLabSubmission,
  onReplyMessage,
  onJumpToReply,
  isReplyTargetHighlighted = false,
  isPinnedTask,
  onTogglePinnedTask,
  isPinnedMessage,
  onTogglePinnedMessage,
}: MessageLineProps) {
  const [copied, setCopied] = useState(false);
  const [inspectOpen, setInspectOpen] = useState(false);

  const isSystem =
    msg.kind.type === 'system_join' ||
    msg.kind.type === 'system_removal' ||
    msg.kind.type === 'system_code_reset';

  async function handleCopyCode() {
    try {
      await navigator.clipboard.writeText(msg.body);
      setCopied(true);
      setTimeout(() => setCopied(false), 1400);
    } catch {
      // clipboard blocked in sandbox fallback
    }
  }

  if (isSystem) {
    return (
      <div id={`message-${msg.id}`} className="px-3 md:px-6 py-2 flex flex-col items-center">
        <button
          type="button"
          onClick={() => setInspectOpen((v) => !v)}
          title="Inspect cryptographic envelope"
          className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full border text-xs cursor-pointer transition-colors hover:bg-[var(--raised)]"
          style={{
            backgroundColor: 'var(--surface)',
            borderColor: 'var(--border)',
            color: 'var(--muted)',
          }}
        >
          <KeyRound className="w-3 h-3 shrink-0" />
          <span>{renderHighlightedText(msg.body, highlightQuery)}</span>
        </button>

        {inspectOpen && (
          <div
            className="mt-2 max-w-[520px] w-full p-2.5 rounded-[8px] border font-mono text-[11px] space-y-1"
            style={{
              backgroundColor: 'var(--surface)',
              borderColor: 'var(--border)',
              color: 'var(--muted)',
            }}
          >
            <div className="flex items-center gap-1.5" style={{ color: 'var(--success)' }}>
              <ShieldCheck className="w-3.5 h-3.5" />
              <span>ECDSA P-256 signature verified · AES-256-GCM encrypted</span>
            </div>
            <div>
              epoch: {msg.epoch} · seq: {msg.sequence} · hlc: {msg.hlc.physicalMs}:{msg.hlc.logical}
            </div>
            <div className="truncate">author_key: {msg.authorId}</div>
          </div>
        )}
      </div>
    );
  }

  const renderMessageContent = () => {
    if (msg.kind.type === 'code') {
      return (
        <div className="space-y-2 min-w-0">
          <div
            className="rounded-[8px] border overflow-hidden"
            style={{
              backgroundColor: 'var(--code-bg)',
              borderColor: isSelf ? 'rgba(255,255,255,0.22)' : 'var(--border)',
              color: 'var(--text)',
            }}
          >
            <div
              className="flex items-center justify-between px-3 py-1.5 border-b text-xs font-mono"
              style={{
                borderColor: 'var(--border)',
                color: 'var(--muted)',
                backgroundColor: 'var(--surface)',
              }}
            >
              <span className="inline-flex items-center gap-1.5">
                <FileCode2 className="w-3.5 h-3.5" />
                <span>{msg.kind.language || 'plaintext'}</span>
                <span className="opacity-70">
                  · {msg.body.split('\n').length} line{msg.body.split('\n').length === 1 ? '' : 's'}
                </span>
              </span>
              <button
                type="button"
                onClick={handleCopyCode}
                className="inline-flex items-center gap-1 px-2 py-0.5 rounded-[4px] hover:bg-[var(--hover)] transition-colors cursor-pointer"
                style={{ color: copied ? 'var(--success)' : 'var(--text)' }}
              >
                {copied ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                <span>{copied ? 'Copied' : 'Copy'}</span>
              </button>
            </div>
            <pre className="m-0 p-3 overflow-x-auto text-[12.5px] leading-[19px] font-mono">
              <code>
                {msg.body.split('\n').map((line, i) => (
                  <div key={i} className="table-row">
                    <span
                      className="table-cell pr-3 select-none text-right tabular-nums"
                      style={{ color: 'var(--muted)', minWidth: '28px' }}
                    >
                      {i + 1}
                    </span>
                    <span className="table-cell whitespace-pre">
                      {renderHighlightedText(line, highlightQuery)}
                    </span>
                  </div>
                ))}
              </code>
            </pre>
          </div>
        </div>
      );
    }

    if (msg.kind.type === 'file_offer') {
      const isSelected = Boolean(selectedFileId && msg.kind.fileId === selectedFileId);
      const isCompleted =
        msg.kind.state === 'stored' || transferProgress?.status === 'completed';
      const pct =
        transferProgress && transferProgress.totalChunks > 0
          ? Math.min(
              100,
              Math.round(
                (transferProgress.chunksCompleted / transferProgress.totalChunks) * 100,
              ),
            )
          : 0;

      return (
        <div
          onClick={() => onSelectFile?.(msg)}
          className={`flex flex-col gap-2.5 p-3 rounded-[10px] border min-w-0 sm:min-w-[290px] max-w-[440px] ${
            onSelectFile ? 'cursor-pointer' : ''
          }`}
          style={{
            backgroundColor: isSelf ? 'rgba(14, 16, 23, 0.25)' : 'var(--surface)',
            borderColor: isSelected
              ? 'var(--accent-fill)'
              : isSelf
                ? 'rgba(255,255,255,0.22)'
                : 'var(--border)',
            color: isSelf ? '#FFFFFF' : 'var(--text)',
          }}
        >
          <div className="flex items-center justify-between gap-3">
            <div className="flex items-center gap-2.5 min-w-0">
              <span
                className="w-9 h-9 rounded-[8px] flex items-center justify-center shrink-0"
                style={{
                  backgroundColor: 'var(--accent-soft)',
                  color: isSelf ? '#FFFFFF' : 'var(--accent-text)',
                }}
              >
                <FileCode2 className="w-4 h-4" />
              </span>
              <div className="min-w-0">
                <div className="font-mono text-[13px] font-semibold truncate">
                  {msg.kind.name}
                </div>
                <div
                  className="text-[11px] tabular-nums"
                  style={{ color: isSelf ? 'rgba(255,255,255,0.78)' : 'var(--muted)' }}
                >
                  {formatBytes(msg.kind.size)}
                  {msg.kind.isPatch ? ' · Git patch · inspect only' : msg.kind.mimeType ? ` · ${msg.kind.mimeType}` : ''}
                </div>
                <div
                  className="text-[11px] mt-0.5"
                  style={{
                    color: isCompleted
                      ? 'var(--success)'
                      : transferProgress?.status === 'paused'
                        ? 'var(--warning)'
                        : transferProgress?.status === 'failed'
                          ? 'var(--danger)'
                          : isSelf
                            ? 'rgba(255,255,255,0.85)'
                            : 'var(--accent-text)',
                  }}
                >
                  {isCompleted
                    ? isSelected
                      ? 'SHA-256 verified · selected for inspection'
                      : 'SHA-256 verified · never auto-opened'
                    : transferProgress?.status === 'transferring'
                      ? `Receiving chunks (${transferProgress.chunksCompleted.toLocaleString()} / ${transferProgress.totalChunks.toLocaleString()})`
                      : transferProgress?.status === 'paused'
                        ? 'Paused · waiting for peer'
                        : transferProgress?.status === 'verifying'
                          ? 'Verifying SHA-256 digest…'
                          : transferProgress?.status === 'cancelled'
                            ? 'Transfer cancelled'
                            : transferProgress?.status === 'failed'
                              ? `Failed: ${transferProgress.error ?? 'verification error'}`
                              : msg.kind.state === 'fetching'
                                ? 'Transferring encrypted chunks…'
                                : isSelf
                                  ? `Offered (${msg.kind.totalChunks ?? 1} encrypted chunks)`
                                  : 'Encrypted transfer · awaiting acceptance'}
                </div>
              </div>
            </div>

            <div
              className="flex items-center gap-1.5 shrink-0"
              onClick={(e) => e.stopPropagation()}
            >
              {isCompleted && (
                <button
                  type="button"
                  onClick={() => onFetchFile(msg)}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-[6px] border cursor-pointer"
                  style={{
                    backgroundColor: 'var(--bg)',
                    borderColor: 'var(--border)',
                    color: 'var(--text)',
                  }}
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>Save…</span>
                </button>
              )}

              {!isSelf &&
                msg.kind.state === 'offered' &&
                (!transferProgress ||
                  transferProgress.status === 'failed' ||
                  transferProgress.status === 'cancelled') && (
                  <button
                    type="button"
                    onClick={() => onFetchFile(msg)}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-[6px] border cursor-pointer"
                    style={{
                      borderColor: 'var(--accent-fill)',
                      backgroundColor: 'var(--raised)',
                      color: 'var(--accent-text)',
                    }}
                  >
                    <Download className="w-3.5 h-3.5" />
                    <span>Accept</span>
                  </button>
                )}

              {!isSelf &&
                (transferProgress?.status === 'paused' ||
                  (transferProgress?.status === 'failed' && msg.kind.state === 'fetching')) &&
                onResumeFile && (
                  <button
                    type="button"
                    onClick={() => onResumeFile(msg)}
                    className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-semibold rounded-[6px] border cursor-pointer"
                    style={{
                      borderColor: 'var(--border)',
                      color: 'var(--text)',
                      backgroundColor: 'var(--bg)',
                    }}
                  >
                    <span>Resume</span>
                  </button>
                )}

              {onCancelFile &&
                ((transferProgress &&
                  (transferProgress.status === 'transferring' ||
                    transferProgress.status === 'paused' ||
                    transferProgress.status === 'offered')) ||
                  msg.kind.state === 'fetching') && (
                  <button
                    type="button"
                    onClick={() => onCancelFile(msg)}
                    className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-semibold rounded-[6px] border cursor-pointer"
                    style={{
                      borderColor: 'var(--danger)',
                      color: 'var(--danger)',
                      backgroundColor: 'var(--bg)',
                    }}
                  >
                    <span>Cancel</span>
                  </button>
                )}
            </div>
          </div>

          {transferProgress &&
            transferProgress.totalChunks > 0 &&
            (transferProgress.status === 'transferring' ||
              transferProgress.status === 'paused' ||
              transferProgress.status === 'verifying') && (
              <div className="space-y-1">
                <div
                  className="w-full h-1.5 rounded-full overflow-hidden"
                  style={{ backgroundColor: 'var(--bg)' }}
                >
                  <div
                    className="h-full transition-all duration-150"
                    style={{
                      width: `${pct}%`,
                      backgroundColor:
                        transferProgress.status === 'paused'
                          ? 'var(--warning)'
                          : 'var(--accent-fill)',
                    }}
                  />
                </div>
                <div
                  className="flex items-center justify-between gap-2 text-[11px] font-mono tabular-nums"
                  style={{ color: isSelf ? 'rgba(255,255,255,0.78)' : 'var(--muted)' }}
                >
                  <span>
                    {formatBytes(transferProgress.bytesTransferred)} of{' '}
                    {formatBytes(transferProgress.size)}
                    {transferProgress.status === 'transferring' && transferProgress.bytesPerSec
                      ? ` · ${formatTransferSpeed(transferProgress.bytesPerSec)}`
                      : ''}
                    {transferProgress.status === 'transferring' && transferProgress.etaSeconds != null
                      ? ` · ${formatEta(transferProgress.etaSeconds)}`
                      : ''}
                  </span>
                  <span>
                    {transferProgress.transportMode === 'tcp' ? 'TCP · ' : ''}
                    {pct}%
                  </span>
                </div>
              </div>
            )}
        </div>
      );
    }

    if (msg.kind.type === 'lab_announcement') {
      return (
        <div
          className="p-3 rounded-[8px] border space-y-1"
          style={{
            backgroundColor: isSelf ? 'rgba(14,16,23,0.2)' : 'var(--surface)',
            borderColor: isSelf ? 'rgba(255,255,255,0.25)' : 'var(--accent-fill)',
          }}
        >
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <span className="font-semibold" style={{ color: isSelf ? '#fff' : 'var(--accent-text)' }}>
              Lab announcement · {msg.kind.title}
            </span>
            <span className="font-mono text-[11px]" style={{ color: isSelf ? 'rgba(255,255,255,0.8)' : 'var(--muted)' }}>
              {msg.kind.assignmentId}
            </span>
          </div>
          <div className="whitespace-pre-wrap break-words text-[13.5px]">
            {renderHighlightedText(msg.body, highlightQuery)}
          </div>
        </div>
      );
    }

    if (msg.kind.type === 'lab_submission') {
      const effectiveStatus = labSubmissionStatus ?? msg.kind.status;
      return (
        <div
          className="p-3 rounded-[8px] border space-y-1.5"
          style={{
            backgroundColor: isSelf ? 'rgba(14,16,23,0.2)' : 'var(--surface)',
            borderColor: isSelf ? 'rgba(255,255,255,0.25)' : 'var(--border)',
          }}
        >
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <span className="font-semibold">
              Submission · {msg.kind.assignmentId}
            </span>
            <div className="flex items-center gap-2">
              <span
                className="font-mono text-[11px] px-2 py-0.5 rounded-[5px] border"
                style={{
                  borderColor:
                    effectiveStatus === 'reviewed' ? 'var(--success)' : 'var(--warning)',
                  color:
                    effectiveStatus === 'reviewed' ? 'var(--success)' : 'var(--warning)',
                  backgroundColor: 'var(--bg)',
                }}
              >
                {effectiveStatus === 'reviewed' ? 'Reviewed' : 'Submitted'}
              </span>
              {canReviewLab && effectiveStatus !== 'reviewed' && onReviewLabSubmission && (
                <button
                  type="button"
                  onClick={() => onReviewLabSubmission(msg)}
                  className="px-2 py-0.5 text-[11px] font-semibold rounded-[5px] border cursor-pointer"
                  style={{
                    borderColor: 'var(--border)',
                    backgroundColor: 'var(--raised)',
                    color: 'var(--text)',
                  }}
                >
                  Mark reviewed
                </button>
              )}
            </div>
          </div>
          <div className="whitespace-pre-wrap break-words text-[13.5px]">
            {renderHighlightedText(msg.body, highlightQuery)}
          </div>
        </div>
      );
    }

    return (
      <div className="whitespace-pre-wrap break-words text-[13.5px] leading-[20px]">
        {renderHighlightedText(msg.body, highlightQuery)}
      </div>
    );
  };

  const renderReplyQuote = () => {
    if (!msg.replyTo) return null;
    const ref = msg.replyTo;
    return (
      <button
        type="button"
        onClick={(e) => {
          e.stopPropagation();
          onJumpToReply?.(ref);
        }}
        title="Jump to original message (quoted preview is an unverified display hint)"
        className="w-full text-left mb-2 px-2.5 py-1.5 rounded-[7px] border-l-2 cursor-pointer transition-opacity hover:opacity-90"
        style={{
          backgroundColor: isSelf ? 'rgba(255,255,255,0.12)' : 'var(--surface)',
          borderLeftColor: isSelf ? '#FFFFFF' : 'var(--accent-fill)',
          color: isSelf ? 'rgba(255,255,255,0.92)' : 'var(--text)',
        }}
      >
        <div
          className="text-[11px] font-semibold truncate"
          style={{ color: isSelf ? '#FFFFFF' : 'var(--accent-text)' }}
        >
          {ref.authorName || 'Message'}
        </div>
        <div
          className="text-[11px] truncate opacity-85"
          style={{ color: isSelf ? 'rgba(255,255,255,0.82)' : 'var(--muted)' }}
        >
          {ref.preview || '(empty message)'}
        </div>
      </button>
    );
  };

  const renderActionButtons = () => (
    <div className="inline-flex items-center gap-1 opacity-75 md:opacity-0 group-hover:opacity-100 focus-within:opacity-100 transition-opacity">
      {onReplyMessage && (
        <button
          type="button"
          onClick={() => onReplyMessage(msg)}
          title="Reply to message"
          aria-label="Reply to message"
          className="p-1 rounded-[5px] hover:bg-[var(--raised)] cursor-pointer"
          style={{ color: 'var(--muted)' }}
        >
          <Reply className="w-3 h-3" />
        </button>
      )}
      <button
        type="button"
        onClick={onTogglePinnedMessage}
        title={isPinnedMessage ? 'Unpin message' : 'Pin message'}
        aria-pressed={isPinnedMessage}
        className="p-1 rounded-[5px] hover:bg-[var(--raised)] cursor-pointer"
        style={{ color: isPinnedMessage ? 'var(--accent-text)' : 'var(--muted)' }}
      >
        <Pin className="w-3 h-3" />
      </button>
      <button
        type="button"
        onClick={onTogglePinnedTask}
        title={isPinnedTask ? 'Remove pinned task' : 'Pin as task'}
        aria-pressed={isPinnedTask}
        className="text-[10px] px-1.5 py-0.5 rounded-[5px] border cursor-pointer"
        style={{
          borderColor: isPinnedTask ? 'var(--accent-fill)' : 'var(--border)',
          color: isPinnedTask ? 'var(--accent-text)' : 'var(--muted)',
          backgroundColor: 'var(--surface)',
        }}
      >
        {isPinnedTask ? 'Task ✓' : '+Task'}
      </button>
    </div>
  );

  const renderDeliveryFooter = () => {
    if (isSelf && msg.deliveryStatus === 'failed') {
      return (
        <div className="mt-1 flex items-center justify-end gap-2 text-[11px]">
          <button
            type="button"
            onClick={() => setInspectOpen((v) => !v)}
            className="font-mono tabular-nums cursor-pointer hover:underline bg-transparent border-0 p-0"
            style={{ color: 'var(--muted)' }}
          >
            {formatHlcTime(msg.hlc)}
          </button>
          <span className="inline-flex items-center gap-1 font-medium" style={{ color: 'var(--danger)' }}>
            <AlertTriangle className="w-3 h-3 shrink-0" />
            <span>Failed to send</span>
            {msg.deliveryError && (
              <span
                className="font-normal"
                style={{ color: 'var(--muted)' }}
                title={msg.deliveryError}
              >
                · {msg.deliveryError.length > 60 ? `${msg.deliveryError.slice(0, 60)}…` : msg.deliveryError}
              </span>
            )}
          </span>
          {onRetryMessage && (
            <button
              type="button"
              onClick={() => onRetryMessage(msg)}
              className="inline-flex items-center gap-1 px-2 py-0.5 text-[11px] font-semibold rounded-[5px] border cursor-pointer"
              style={{
                borderColor: 'var(--border)',
                color: 'var(--text)',
                backgroundColor: 'var(--surface)',
              }}
            >
              <span>Retry</span>
            </button>
          )}
        </div>
      );
    }

    if (isSelf && (msg.deliveryStatus === 'pending' || msg.deliveryStatus === 'sending')) {
      return (
        <div className="mt-1 flex items-center justify-end gap-2 text-[11px] tabular-nums" style={{ color: 'var(--warning)' }}>
          <button
            type="button"
            onClick={() => setInspectOpen((v) => !v)}
            className="font-mono cursor-pointer hover:underline bg-transparent border-0 p-0"
            style={{ color: 'var(--muted)' }}
          >
            {formatHlcTime(msg.hlc)}
          </button>
          <span>
            {msg.deliveryStatus === 'sending'
              ? 'Sending…'
              : msg.retryCount && msg.retryCount > 0
                ? `Retrying (${msg.retryCount}/${MAX_AUTO_RETRY_ATTEMPTS})`
                : 'Queued locally'}
          </span>
          {msg.deliveryStatus === 'pending' && onRetryMessage && (
            <button
              type="button"
              onClick={() => onRetryMessage(msg)}
              className="inline-flex items-center gap-1 px-2 py-0.5 text-[11px] font-semibold rounded-[5px] border cursor-pointer"
              style={{
                borderColor: 'var(--warning)',
                color: 'var(--warning)',
                backgroundColor: 'var(--surface)',
              }}
            >
              <RotateCw className="w-2.5 h-2.5" />
              <span>Retry</span>
            </button>
          )}
        </div>
      );
    }

    if (!isSelf) return null;

    const isDelivered = msg.deliveryStatus === 'delivered' || msg.deliveredTo > 0;
    return (
      <div className="mt-1 flex items-center justify-end gap-1.5 text-[11px] tabular-nums">
        <button
          type="button"
          onClick={() => setInspectOpen((v) => !v)}
          title="Inspect cryptographic envelope (HLC, epoch, signature)"
          className="font-mono cursor-pointer hover:underline bg-transparent border-0 p-0"
          style={{ color: 'var(--muted)' }}
        >
          {formatHlcTime(msg.hlc)}
        </button>
        {showDelivery && (
          <span
            className="inline-flex items-center gap-1"
            style={{ color: isDelivered ? 'var(--success)' : 'var(--muted)' }}
          >
            <CheckCheck className="w-3.5 h-3.5" />
            <span>
              {isDelivered
                ? `Delivered to ${Math.min(msg.deliveredTo, totalActive)} of ${totalActive}`
                : 'Sent'}
            </span>
          </span>
        )}
      </div>
    );
  };

  return (
    <div>
      {hasGapBefore && (
        <div
          role="status"
          className="mx-6 my-2 px-3 py-1.5 text-xs rounded-[6px] border flex items-center justify-between gap-2"
          style={{
            backgroundColor: 'var(--surface)',
            borderColor: 'var(--warning)',
            color: 'var(--warning)',
          }}
        >
          <span>
            Waiting for earlier messages from {msg.authorName} (sequence gap detected; requesting via Want)…
          </span>
          <span className="font-mono text-[11px] shrink-0">seq #{msg.sequence}</span>
        </div>
      )}

      {isSelf ? (
        <article
          id={`message-${msg.id}`}
          className={`group px-3 md:px-6 py-1.5 flex flex-col items-end rounded-[10px] transition-all ${
            isReplyTargetHighlighted ? 'ring-2 ring-[var(--accent-fill)]' : ''
          }`}
        >
          <div className="flex items-center gap-2 max-w-[78%]">
            {renderActionButtons()}
            <div
              className="px-4 py-2.5 rounded-[12px] rounded-br-[4px]"
              style={{
                backgroundColor: 'var(--bubble-out)',
                color: 'var(--bubble-out-text)',
              }}
            >
              {renderReplyQuote()}
              {renderMessageContent()}
            </div>
          </div>

          {renderDeliveryFooter()}

          {inspectOpen && (
            <div
              className="mt-1.5 max-w-[460px] w-full p-2.5 rounded-[8px] border font-mono text-[11px] space-y-1 text-left"
              style={{
                backgroundColor: 'var(--surface)',
                borderColor: 'var(--border)',
                color: 'var(--muted)',
              }}
            >
              <div className="flex items-center gap-1.5" style={{ color: 'var(--success)' }}>
                <ShieldCheck className="w-3.5 h-3.5" />
                <span>ECDSA P-256 signature verified · AES-256-GCM encrypted</span>
              </div>
              <div>
                epoch: {msg.epoch} · seq: {msg.sequence} · hlc: {msg.hlc.physicalMs}:
                {msg.hlc.logical}
              </div>
              <div className="truncate">author_key: {msg.authorId}</div>
              <div className="truncate">ciphertext: {msg.ciphertextHex.slice(0, 56)}…</div>
              <div className="truncate">signature: {msg.signatureHex.slice(0, 56)}…</div>
            </div>
          )}
        </article>
      ) : (
        <article
          id={`message-${msg.id}`}
          className={`group px-3 md:px-6 py-1.5 flex items-start gap-3 rounded-[10px] transition-all ${
            isReplyTargetHighlighted ? 'ring-2 ring-[var(--accent-fill)]' : ''
          }`}
        >
          <div className="pt-0.5">
            <PeerAvatar id={msg.authorId} name={msg.authorName} size="md" />
          </div>

          <div className="min-w-0 flex-1 flex flex-col items-start">
            <div className="flex flex-wrap items-center gap-2 mb-1">
              <span
                className="font-semibold text-[13px]"
                style={{ color: 'var(--text)' }}
                title={`${msg.authorName} · ${computeShortMemberFingerprintSync({
                  publicKeyJwk: authorPublicKeyJwk,
                  authorId: msg.authorId,
                })} (${msg.authorId.slice(0, 8)})`}
              >
                {msg.authorName}
              </span>
              <span
                className="font-mono text-[10.5px]"
                style={{ color: 'var(--muted)' }}
                title="Public-key fingerprint"
              >
                ·{' '}
                {computeShortMemberFingerprintSync({
                  publicKeyJwk: authorPublicKeyJwk,
                  authorId: msg.authorId,
                })}
                {authorSlot ? ` · #${authorSlot}` : ''}
              </span>
              {(authorRole === 'owner' || authorRole === 'admin' || authorRole === 'teacher') && (
                <span
                  className="text-[10px] font-medium px-1.5 py-0.5 rounded-[4px] border"
                  style={{
                    borderColor: 'var(--border)',
                    color: authorRole === 'owner' || authorRole === 'admin' ? 'var(--accent-text)' : 'var(--muted)',
                    backgroundColor: 'var(--surface)',
                  }}
                >
                  {authorRole === 'owner' ? 'Host' : authorRole === 'admin' ? 'Admin' : 'Teacher'}
                </span>
              )}
              <button
                type="button"
                onClick={() => setInspectOpen((v) => !v)}
                title="Inspect cryptographic envelope (HLC, epoch, signature)"
                className="font-mono text-[11px] tabular-nums cursor-pointer hover:underline bg-transparent border-0 p-0"
                style={{ color: 'var(--muted)' }}
              >
                {formatHlcTime(msg.hlc)}
              </button>
              {renderActionButtons()}
            </div>

            <div
              className="px-4 py-2.5 rounded-[12px] rounded-tl-[4px] border max-w-[78%]"
              style={{
                backgroundColor: 'var(--bubble-in)',
                borderColor: 'var(--bubble-in-border)',
                color: 'var(--text)',
              }}
            >
              {renderReplyQuote()}
              {renderMessageContent()}
            </div>

            {inspectOpen && (
              <div
                className="mt-1.5 max-w-[460px] w-full p-2.5 rounded-[8px] border font-mono text-[11px] space-y-1"
                style={{
                  backgroundColor: 'var(--surface)',
                  borderColor: 'var(--border)',
                  color: 'var(--muted)',
                }}
              >
                <div className="flex items-center gap-1.5" style={{ color: 'var(--success)' }}>
                  <ShieldCheck className="w-3.5 h-3.5" />
                  <span>ECDSA P-256 signature verified · AES-256-GCM encrypted</span>
                </div>
                <div>
                  epoch: {msg.epoch} · seq: {msg.sequence} · hlc: {msg.hlc.physicalMs}:
                  {msg.hlc.logical}
                </div>
                <div className="truncate">author_key: {msg.authorId}</div>
                <div className="truncate">ciphertext: {msg.ciphertextHex.slice(0, 56)}…</div>
                <div className="truncate">signature: {msg.signatureHex.slice(0, 56)}…</div>
              </div>
            )}
          </div>
        </article>
      )}
    </div>
  );
}
