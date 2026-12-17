import { useEffect, useMemo, useState } from 'react';
import {
  ArrowLeft,
  Bell,
  BellOff,
  Check,
  Copy,
  Download,
  KeyRound,
  Link2,
  LogOut,
  Pin,
  QrCode,
  Radio,
  RefreshCw,
  ShieldAlert,
  Users,
} from 'lucide-react';
import { computeShortMemberFingerprintSync, formatPublicKeyFingerprint } from '../engine/crypto';
import { deriveDailyCodesForAuthorizedViewer } from '../engine/dailyCodes';
import type { JoinRequestPacket } from '../engine/keyExchangePackets';
import { getMemberSlotLabel } from '../engine/memberSlot';
import {
  canMemberManageInvites,
  createRoomInviteUri,
  createSignedInviteForMember,
} from '../engine/qrInvite';
import { getActiveMemberCount, getConnectedPeerCount, getOrderedMessages } from '../engine/sync';
import type { AdminPermission, AuthorId, LocalIdentity, Member, RoomData } from '../engine/types';
import { InviteQrCode } from './InviteQrCode';
import { PeerAvatar } from './PeerAvatar';

export interface PendingRoomApprovalItem {
  requestId: string;
  roomId: string;
  roomName: string;
  request: JoinRequestPacket;
  joinerFingerprint: string;
}

interface RoomSettingsScreenProps {
  room: RoomData;
  selfId: AuthorId;
  selfIdentity?: LocalIdentity | null;
  hostFingerprint: string;
  hostListenAddr?: string;
  hostAlternateAddrs?: string[];
  hostEndpointId?: string | null;
  hostRelayUrl?: string | null;
  hostRendezvousServer?: string | null;
  hostListenStatus?: string;
  isPinned?: boolean;
  inviteSecondsRemaining?: number;
  pendingApprovals?: PendingRoomApprovalItem[];
  onApproveJoinRequest?: (requestId: string) => void;
  onRejectJoinRequest?: (requestId: string) => void;
  onTogglePin?: () => void;
  onExportHistory?: (format: 'txt' | 'json') => void;
  onBack: () => void;
  onToggleInvite: () => void;
  onResetJoinCode: () => void;
  onEmergencyRekey: () => void;
  onRequestEpochCatchUp?: () => void;
  onRemoveMember: (memberId: AuthorId) => void;
  onToggleMute: () => void;
  onLeaveRoom: (eraseHistory: boolean) => void;
  onToggleLabMode?: (enabled: boolean) => void;
  onToggleAllowHistoryOnJoin?: (enabled: boolean) => void;
  onSetMemberRole?: (memberId: AuthorId, role: 'teacher' | 'member') => void;
  onSetAdminDelegation?: (
    adminId: AuthorId,
    permissions: AdminPermission[],
    revoke: boolean,
  ) => void;
  onRequestLocalhostShare?: (params: {
    targetId: AuthorId;
    port: number;
    durationMinutes: number;
    label: string;
  }) => void;
}

export function RoomSettingsScreen({
  room,
  selfId,
  selfIdentity = null,
  hostFingerprint,
  hostListenAddr,
  hostAlternateAddrs = [],
  hostEndpointId = null,
  hostRelayUrl = null,
  hostRendezvousServer = null,
  hostListenStatus,
  isPinned = false,
  inviteSecondsRemaining = 0,
  pendingApprovals = [],
  onApproveJoinRequest,
  onRejectJoinRequest,
  onTogglePin,
  onExportHistory,
  onBack,
  onToggleInvite,
  onResetJoinCode,
  onEmergencyRekey,
  onRequestEpochCatchUp,
  onRemoveMember,
  onToggleMute,
  onLeaveRoom,
  onToggleLabMode,
  onToggleAllowHistoryOnJoin,
  onSetMemberRole,
  onSetAdminDelegation,
  onRequestLocalhostShare,
}: RoomSettingsScreenProps) {
  const [confirmRemoveId, setConfirmRemoveId] = useState<AuthorId | null>(null);
  const [editingAdminId, setEditingAdminId] = useState<AuthorId | null>(null);
  const [draftAdminPerms, setDraftAdminPerms] = useState<AdminPermission[]>([
    'generate_invites',
    'manage_join_requests',
  ]);
  const [confirmRekey, setConfirmRekey] = useState(false);
  const [confirmLeave, setConfirmLeave] = useState(false);
  const [copiedCode, setCopiedCode] = useState(false);
  const [copiedQrUri, setCopiedQrUri] = useState(false);
  const [copiedFp, setCopiedFp] = useState(false);
  const [copiedHostId, setCopiedHostId] = useState(false);
  const [eraseOnLeave, setEraseOnLeave] = useState(false);
  const [sharePort, setSharePort] = useState('5173');
  const [shareDuration, setShareDuration] = useState('10');
  const [shareLabel, setShareLabel] = useState('Vite preview');
  const [shareTargetId, setShareTargetId] = useState<AuthorId>(
    Object.values(room.members).find((m) => m.id !== selfId && m.status === 'active')?.id ?? '',
  );

  const isOwner = room.ownerId === selfId;
  const selfDelegation = room.adminDelegations?.[selfId];
  const hasActiveDelegation = Boolean(
    room.members[selfId]?.status === 'active' &&
      room.members[selfId]?.role === 'admin' &&
      selfDelegation &&
      selfDelegation.status !== 'revoked' &&
      (selfDelegation.expiresAtMs === 0 || selfDelegation.expiresAtMs > Date.now()),
  );
  const canRemoveMembers =
    isOwner || (hasActiveDelegation && Boolean(selfDelegation?.permissions.includes('remove_member')));
  const canRotateKeys =
    isOwner || (hasActiveDelegation && Boolean(selfDelegation?.permissions.includes('rotate_keys')));
  const canManageInvites = canMemberManageInvites(room, selfId);
  const dailyCodes = useMemo(
    () => deriveDailyCodesForAuthorizedViewer({ room, selfId }),
    [room, selfId],
  );

  const [signedQrUri, setSignedQrUri] = useState<string | null>(null);
  useEffect(() => {
    let cancelled = false;
    if (!hostFingerprint || !room.inviteActive || !selfIdentity || !canManageInvites) {
      setSignedQrUri(null);
      return;
    }
    void createSignedInviteForMember({
      room,
      selfIdentity,
      hostFingerprint,
      hostAddr: hostListenAddr,
      hostEndpointId,
      hostRelayUrl,
      rendezvousServer: hostRendezvousServer,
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
    canManageInvites,
    hostFingerprint,
    room.roomId,
    room.inviteActive,
    room.inviteExpiresAtMs,
    room.joinCode,
    room.name,
    room.adminDelegations,
    selfIdentity,
    hostListenAddr,
    hostEndpointId,
    hostRelayUrl,
    hostRendezvousServer,
  ]);

  const inviteQrPayload = useMemo(() => {
    if (!hostFingerprint || !room.inviteActive || !canManageInvites) return null;
    try {
      const base = createRoomInviteUri({
        joinCode: room.joinCode,
        roomId: room.roomId,
        hostId: room.ownerId,
        hostFingerprint,
        roomName: room.name,
        hostAddr: hostListenAddr,
        hostEndpointId: hostEndpointId ?? undefined,
        hostRelayUrl: hostRelayUrl ?? undefined,
        rendezvousServer: hostRendezvousServer ?? undefined,
      });
      return signedQrUri ? { ...base, uri: signedQrUri } : base;
    } catch {
      return null;
    }
  }, [
    canManageInvites,
    hostFingerprint,
    room.inviteActive,
    room.joinCode,
    room.roomId,
    room.name,
    hostListenAddr,
    hostEndpointId,
    hostRelayUrl,
    hostRendezvousServer,
    signedQrUri,
  ]);
  const members = Object.values(room.members);
  const activeCount = getActiveMemberCount(room);
  const connectedCount = getConnectedPeerCount(room, selfId);
  const epochs = Object.values(room.keys).sort((a, b) => a.epoch - b.epoch);
  const retainedRange =
    epochs.length > 1
      ? `${epochs[0].epoch}–${epochs[epochs.length - 1].epoch}`
      : `${room.currentEpoch}`;

  const roomApprovals = pendingApprovals.filter((a) => a.roomId === room.roomId);
  const inviteMin = String(Math.floor(inviteSecondsRemaining / 60)).padStart(2, '0');
  const inviteSec = String(inviteSecondsRemaining % 60).padStart(2, '0');

  function handleExportArchive() {
    const ordered = getOrderedMessages(room);
    const payload = {
      format: 'devchat-room-archive-v1',
      exportedAt: new Date().toISOString(),
      roomId: room.roomId,
      roomName: room.name,
      ownerId: room.ownerId,
      currentEpoch: room.currentEpoch,
      memberCount: members.length,
      messages: ordered.map((m) => ({
        id: m.id,
        epoch: m.epoch,
        authorId: m.authorId,
        authorName: m.authorName,
        sequence: m.sequence,
        hlc: m.hlc,
        kind: m.kind,
        body: m.body,
        signatureHex: m.signatureHex,
      })),
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${room.name}-archive.json`;
    a.click();
    URL.revokeObjectURL(url);
  }

  function renderPresenceBadge(m: Member) {
    if (m.status === 'removed') {
      return (
        <span className="text-xs font-mono" style={{ color: 'var(--danger)' }}>
          Removed (E{m.removedEpoch ?? room.currentEpoch})
        </span>
      );
    }
    if (m.id === selfId) {
      return (
        <span className="inline-flex items-center gap-1.5 text-xs" style={{ color: 'var(--success)' }}>
          <span className="w-1.5 h-1.5 rounded-full" style={{ backgroundColor: 'var(--success)' }} />
          <span>This device</span>
        </span>
      );
    }
    const color =
      m.presence === 'connected'
        ? 'var(--success)'
        : m.presence === 'reconnecting'
          ? 'var(--warning)'
          : m.presence === 'nearby'
            ? 'var(--info)'
            : 'var(--muted)';
    const label =
      m.presence === 'connected'
        ? 'Connected'
        : m.presence === 'reconnecting'
          ? 'Reconnecting'
          : m.presence === 'nearby'
            ? 'Nearby'
            : 'Offline';
    return (
      <span className="inline-flex items-center gap-1.5 text-xs" style={{ color }}>
        <span className="w-1.5 h-1.5 rounded-full" style={{ backgroundColor: color }} />
        <span>{label}</span>
      </span>
    );
  }

  const inputClass =
    'h-9 px-3 rounded-[8px] border text-xs focus:outline-none';
  const inputStyle = {
    backgroundColor: 'var(--bg)',
    borderColor: 'var(--border)',
    color: 'var(--text)',
  };

  return (
    <div className="flex flex-col flex-1 min-h-0 min-w-0 overflow-hidden">
      {/* Top Bar matching Room Management design */}
      <header
        className="min-h-[58px] px-3 md:px-6 py-2 md:py-0 border-b flex flex-wrap md:flex-nowrap items-center justify-between gap-2 md:gap-4 shrink-0"
        style={{ backgroundColor: 'var(--bg)', borderColor: 'var(--border)' }}
      >
        <div className="min-w-0">
          <h1 className="text-[16px] font-semibold m-0 leading-tight">Room management</h1>
          <div className="text-xs truncate mt-0.5" style={{ color: 'var(--muted)' }}>
            {room.name} · {connectedCount} peer{connectedCount === 1 ? '' : 's'} connected · Encrypted, epoch{' '}
            {room.currentEpoch}
          </div>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          {onTogglePin && (
            <button
              type="button"
              onClick={onTogglePin}
              className="h-8 px-3 rounded-[8px] border inline-flex items-center gap-1.5 text-xs font-semibold cursor-pointer transition-colors hover:bg-[var(--hover)]"
              style={{
                backgroundColor: isPinned ? 'var(--raised)' : 'var(--surface)',
                borderColor: isPinned ? 'var(--accent-fill)' : 'var(--border)',
                color: isPinned ? 'var(--accent-text)' : 'var(--text)',
              }}
            >
              <Pin className="w-3.5 h-3.5" />
              <span>{isPinned ? 'Pinned' : 'Pin room'}</span>
            </button>
          )}

          <button
            type="button"
            onClick={onToggleMute}
            className="h-8 px-3 rounded-[8px] border inline-flex items-center gap-1.5 text-xs font-semibold cursor-pointer transition-colors hover:bg-[var(--hover)]"
            style={{
              backgroundColor: 'var(--surface)',
              borderColor: 'var(--border)',
              color: room.muted ? 'var(--warning)' : 'var(--text)',
            }}
          >
            {room.muted ? <BellOff className="w-3.5 h-3.5" /> : <Bell className="w-3.5 h-3.5" />}
            <span>{room.muted ? 'Unmute' : 'Mute'}</span>
          </button>

          <button
            type="button"
            onClick={onBack}
            className="h-8 px-3.5 rounded-[8px] inline-flex items-center gap-1.5 text-xs font-semibold cursor-pointer border-0"
            style={{ backgroundColor: 'var(--accent-fill)', color: 'var(--accent-on-fill)' }}
          >
            <ArrowLeft className="w-3.5 h-3.5" />
            <span>Back to chat</span>
          </button>
        </div>
      </header>

      {/* Main Content Scroll */}
      <div className="flex-1 min-h-0 min-w-0 overflow-y-auto overscroll-contain">
        <div className="px-4 py-4 md:px-6 md:py-5">
          <div className="max-w-[1120px] mx-auto space-y-5">
          {/* Room-specific Pending Join Approvals Banner */}
          {roomApprovals.length > 0 && (
            <div className="space-y-2">
              {roomApprovals.map((item) => (
                <div
                  key={item.requestId}
                  className="p-3.5 rounded-[12px] border flex flex-wrap items-center justify-between gap-3"
                  style={{
                    backgroundColor: 'var(--surface)',
                    borderColor: 'var(--accent-fill)',
                  }}
                >
                  <div className="flex items-center gap-3 min-w-0">
                    <PeerAvatar
                      id={item.request.senderId}
                      name={item.request.displayName}
                      size="md"
                    />
                    <div className="min-w-0">
                      <div className="text-sm font-semibold">
                        {item.request.displayName} wants to join
                      </div>
                      <div
                        className="font-mono text-[11px] break-all mt-0.5"
                        style={{ color: 'var(--muted)' }}
                      >
                        {formatPublicKeyFingerprint(item.joinerFingerprint)}
                      </div>
                    </div>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    {onRejectJoinRequest && (
                      <button
                        type="button"
                        onClick={() => onRejectJoinRequest(item.requestId)}
                        className="h-8 px-3 rounded-[8px] border text-xs font-semibold cursor-pointer"
                        style={{
                          backgroundColor: 'var(--bg)',
                          borderColor: 'var(--border)',
                          color: 'var(--text)',
                        }}
                      >
                        Decline
                      </button>
                    )}
                    {onApproveJoinRequest && (
                      <button
                        type="button"
                        onClick={() => onApproveJoinRequest(item.requestId)}
                        className="h-8 px-3.5 rounded-[8px] inline-flex items-center gap-1.5 text-xs font-semibold cursor-pointer border-0"
                        style={{
                          backgroundColor: 'var(--accent-fill)',
                          color: 'var(--accent-on-fill)',
                        }}
                      >
                        <Check className="w-3.5 h-3.5" />
                        <span>Approve</span>
                      </button>
                    )}
                  </div>
                </div>
              ))}
            </div>
          )}

          {/* 2-Column Workspace Grid */}
          <div className="grid grid-cols-1 lg:grid-cols-[1fr_320px] gap-5 items-start">
            {/* Left Column: Members, Localhost Sharing, Encryption/History, Danger Zone */}
            <div className="space-y-4 min-w-0">
              {/* Members Card */}
              <section
                className="p-4 rounded-[12px] border space-y-3"
                style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border)' }}
              >
                <div className="flex items-start gap-2.5">
                  <Users className="w-4 h-4 mt-0.5 shrink-0" style={{ color: 'var(--muted)' }} />
                  <div>
                    <h2 className="text-sm font-semibold m-0">Members</h2>
                    <p className="text-xs m-0 mt-0.5" style={{ color: 'var(--muted)' }}>
                      {activeCount} of 50 · removing someone rotates the room key
                    </p>
                  </div>
                </div>

                <ul className="m-0 p-0 list-none divide-y" style={{ borderColor: 'var(--border)' }}>
                  {members.map((m) => {
                    const memberDelegation = room.adminDelegations?.[m.id];
                    const hasAdminRole =
                      m.role === 'admin' &&
                      memberDelegation &&
                      memberDelegation.status !== 'revoked';
                    const roleText =
                      m.role === 'owner'
                        ? 'Owner'
                        : m.role === 'admin'
                          ? 'Admin'
                          : m.role === 'teacher'
                            ? 'Teacher'
                            : 'Member';
                    const canRemoveThisMember =
                      m.status === 'active' &&
                      m.id !== room.ownerId &&
                      m.id !== selfId &&
                      (isOwner || (canRemoveMembers && m.role !== 'admin'));
                    const permOptions: Array<{ id: AdminPermission; label: string }> = [
                      { id: 'generate_invites', label: 'Invites & QR' },
                      { id: 'manage_join_requests', label: 'Approve / reject joins' },
                      { id: 'remove_member', label: 'Remove members' },
                      { id: 'rotate_keys', label: 'Rotate keys' },
                      { id: 'promote_member', label: 'Promote' },
                      { id: 'demote_admin', label: 'Demote' },
                    ];
                    return (
                      <li
                        key={m.id}
                        className="py-3 flex flex-col gap-2.5 border-b last:border-b-0"
                        style={{ borderColor: 'var(--border)' }}
                      >
                        <div className="flex flex-wrap items-center justify-between gap-3">
                          <div className="flex items-center gap-3 min-w-[180px]">
                            <PeerAvatar id={m.id} name={m.displayName} size="md" />
                            <div className="min-w-0">
                              <div
                                className={`text-[13.5px] font-semibold truncate ${
                                  m.status === 'removed' ? 'line-through opacity-60' : ''
                                }`}
                              >
                                {m.displayName} ·{' '}
                                <span className="font-mono font-normal text-xs" style={{ color: 'var(--muted)' }}>
                                  {computeShortMemberFingerprintSync({
                                    publicKeyJwk: m.publicKeyJwk,
                                    authorId: m.id,
                                  })}
                                </span>
                                {m.id === selfId ? ' (you)' : ''}
                              </div>
                              <div className="font-mono text-[11px]" style={{ color: 'var(--muted)' }}>
                                #{getMemberSlotLabel(m, room.ownerId)} · {m.id.slice(0, 8)}
                                {hasAdminRole && memberDelegation.permissions.length > 0
                                  ? ` · ${memberDelegation.permissions.join(', ')}`
                                  : ''}
                              </div>
                            </div>
                          </div>

                          <div className="flex items-center gap-3">
                            <span
                              className="px-2 py-0.5 rounded-[5px] border text-[11px] font-medium"
                              style={{
                                borderColor:
                                  m.role === 'owner' || m.role === 'admin' || m.role === 'teacher'
                                    ? 'var(--accent-fill)'
                                    : 'var(--border)',
                                color:
                                  m.role === 'owner' || m.role === 'admin'
                                    ? 'var(--accent-text)'
                                    : m.role === 'teacher'
                                      ? 'var(--info)'
                                      : 'var(--muted)',
                                backgroundColor: 'var(--bg)',
                              }}
                            >
                              {roleText}
                            </span>
                            <div className="min-w-[92px]">{renderPresenceBadge(m)}</div>
                          </div>

                          <div className="flex items-center gap-2 shrink-0">
                            {m.id === selfId ? (
                              <span className="text-xs" style={{ color: 'var(--muted)' }}>
                                {isOwner ? 'Owner authority' : hasActiveDelegation ? 'Delegated Admin' : 'Member'}
                              </span>
                            ) : m.status === 'active' ? (
                              <>
                                {isOwner && onSetAdminDelegation && (
                                  <button
                                    type="button"
                                    onClick={() => {
                                      if (editingAdminId === m.id) {
                                        setEditingAdminId(null);
                                      } else {
                                        setEditingAdminId(m.id);
                                        setDraftAdminPerms(
                                          hasAdminRole && memberDelegation.permissions.length > 0
                                            ? [...memberDelegation.permissions]
                                            : ['generate_invites', 'manage_join_requests'],
                                        );
                                      }
                                    }}
                                    className="px-2.5 py-1.5 text-xs font-medium rounded-[7px] border cursor-pointer"
                                    style={{
                                      borderColor: 'var(--border)',
                                      color: 'var(--text)',
                                      backgroundColor: 'var(--bg)',
                                    }}
                                  >
                                    {m.role === 'admin' ? 'Manage Admin' : 'Make Admin'}
                                  </button>
                                )}

                                {isOwner && room.labModeEnabled && onSetMemberRole && (
                                  <button
                                    type="button"
                                    onClick={() =>
                                      onSetMemberRole(
                                        m.id,
                                        m.role === 'teacher' ? 'member' : 'teacher',
                                      )
                                    }
                                    className="px-2.5 py-1.5 text-xs font-medium rounded-[7px] hover:bg-[var(--hover)] cursor-pointer bg-transparent border-0"
                                    style={{ color: 'var(--text)' }}
                                  >
                                    {m.role === 'teacher' ? 'Set participant' : 'Make teacher'}
                                  </button>
                                )}

                                {canRemoveThisMember &&
                                  (confirmRemoveId === m.id ? (
                                    <div className="flex items-center gap-2">
                                      <button
                                        type="button"
                                        onClick={() => {
                                          onRemoveMember(m.id);
                                          setConfirmRemoveId(null);
                                        }}
                                        className="px-3 py-1.5 text-xs font-semibold rounded-[7px] border inline-flex items-center gap-1.5 cursor-pointer"
                                        style={{
                                          borderColor: 'var(--danger)',
                                          color: 'var(--danger)',
                                          backgroundColor: 'var(--bg)',
                                        }}
                                      >
                                        <KeyRound className="w-3.5 h-3.5" />
                                        <span>Remove &amp; rotate key</span>
                                      </button>
                                      <button
                                        type="button"
                                        onClick={() => setConfirmRemoveId(null)}
                                        className="px-2 py-1.5 text-xs rounded-[7px] cursor-pointer bg-transparent border-0"
                                        style={{ color: 'var(--muted)' }}
                                      >
                                        Cancel
                                      </button>
                                    </div>
                                  ) : (
                                    <button
                                      type="button"
                                      onClick={() => setConfirmRemoveId(m.id)}
                                      className="px-3 py-1.5 text-xs font-semibold rounded-[7px] border cursor-pointer"
                                      style={{
                                        borderColor: 'var(--danger)',
                                        color: 'var(--danger)',
                                        backgroundColor: 'transparent',
                                      }}
                                    >
                                      Remove
                                    </button>
                                  ))}
                              </>
                            ) : null}
                          </div>
                        </div>

                        {isOwner && editingAdminId === m.id && onSetAdminDelegation && (
                          <div
                            className="p-3 rounded-[9px] border space-y-2.5"
                            style={{ backgroundColor: 'var(--bg)', borderColor: 'var(--border)' }}
                          >
                            <div className="text-xs font-semibold">
                              Signed Admin Permissions for {m.displayName}
                            </div>
                            <div className="flex flex-wrap gap-2">
                              {permOptions.map((opt) => {
                                const checked = draftAdminPerms.includes(opt.id);
                                return (
                                  <label
                                    key={opt.id}
                                    className="inline-flex items-center gap-1.5 text-xs px-2 py-1 rounded-[6px] border cursor-pointer"
                                    style={{ borderColor: 'var(--border)' }}
                                  >
                                    <input
                                      type="checkbox"
                                      checked={checked}
                                      onChange={() =>
                                        setDraftAdminPerms((prev) =>
                                          prev.includes(opt.id)
                                            ? prev.filter((p) => p !== opt.id)
                                            : [...prev, opt.id],
                                        )
                                      }
                                    />
                                    <span>{opt.label}</span>
                                  </label>
                                );
                              })}
                            </div>
                            <div className="flex flex-wrap items-center gap-2">
                              <button
                                type="button"
                                disabled={draftAdminPerms.length === 0}
                                onClick={() => {
                                  onSetAdminDelegation(m.id, draftAdminPerms, false);
                                  setEditingAdminId(null);
                                }}
                                className="h-8 px-3 rounded-[7px] text-xs font-semibold cursor-pointer border-0 disabled:opacity-50"
                                style={{ backgroundColor: 'var(--accent-fill)', color: '#fff' }}
                              >
                                Sign &amp; grant Admin
                              </button>
                              {m.role === 'admin' && (
                                <button
                                  type="button"
                                  onClick={() => {
                                    onSetAdminDelegation(m.id, [], true);
                                    setEditingAdminId(null);
                                  }}
                                  className="h-8 px-3 rounded-[7px] border text-xs font-semibold cursor-pointer"
                                  style={{
                                    borderColor: 'var(--danger)',
                                    color: 'var(--danger)',
                                    backgroundColor: 'transparent',
                                  }}
                                >
                                  Revoke Admin
                                </button>
                              )}
                              <button
                                type="button"
                                onClick={() => setEditingAdminId(null)}
                                className="h-8 px-2 text-xs cursor-pointer bg-transparent border-0"
                                style={{ color: 'var(--muted)' }}
                              >
                                Cancel
                              </button>
                            </div>
                          </div>
                        )}
                      </li>
                    );
                  })}
                </ul>
              </section>

              {/* Lab Mode Toggle Card */}
              {isOwner && onToggleLabMode && (
                <section
                  className="p-4 rounded-[12px] border flex flex-wrap items-center justify-between gap-3"
                  style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border)' }}
                >
                  <div>
                    <h2 className="text-sm font-semibold m-0">Lab Mode</h2>
                    <p className="text-xs m-0 mt-0.5" style={{ color: 'var(--muted)' }}>
                      Enables teacher/owner announcements and student assignment submissions in this room.
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => onToggleLabMode(!room.labModeEnabled)}
                    className="h-8 px-3.5 rounded-[8px] border text-xs font-semibold cursor-pointer shrink-0"
                    style={{
                      backgroundColor: room.labModeEnabled ? 'var(--accent-soft)' : 'var(--bg)',
                      borderColor: room.labModeEnabled ? 'var(--accent-fill)' : 'var(--border)',
                      color: room.labModeEnabled ? 'var(--accent-text)' : 'var(--text)',
                    }}
                  >
                    {room.labModeEnabled ? 'Enabled (Turn off)' : 'Enable Lab Mode'}
                  </button>
                </section>
              )}

              {/* Localhost Sharing Card */}
              {onRequestLocalhostShare && (
                <section
                  className="p-4 rounded-[12px] border space-y-3"
                  style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border)' }}
                >
                  <div className="flex items-start gap-2.5">
                    <Radio className="w-4 h-4 mt-0.5 shrink-0" style={{ color: 'var(--muted)' }} />
                    <div>
                      <h2 className="text-sm font-semibold m-0">Localhost sharing</h2>
                      <p className="text-xs m-0 mt-0.5" style={{ color: 'var(--muted)' }}>
                        Peer approval required · 127.0.0.1 only · expires and can be revoked
                      </p>
                    </div>
                  </div>

                  {members.some((m) => m.id !== selfId && m.status === 'active') ? (
                    <div className="grid grid-cols-1 sm:grid-cols-[150px_90px_90px_1fr_auto] gap-2">
                      <select
                        aria-label="Target peer for localhost sharing"
                        value={shareTargetId}
                        onChange={(e) => setShareTargetId(e.target.value)}
                        className={inputClass}
                        style={inputStyle}
                      >
                        {members
                          .filter((m) => m.id !== selfId && m.status === 'active')
                          .map((m) => (
                            <option key={m.id} value={m.id}>
                              {m.displayName}
                            </option>
                          ))}
                      </select>
                      <input
                        type="number"
                        min={1024}
                        max={65535}
                        value={sharePort}
                        onChange={(e) => setSharePort(e.target.value)}
                        placeholder="Port"
                        className={`${inputClass} font-mono`}
                        style={inputStyle}
                      />
                      <input
                        type="number"
                        min={1}
                        max={120}
                        value={shareDuration}
                        onChange={(e) => setShareDuration(e.target.value)}
                        placeholder="Minutes"
                        className={`${inputClass} font-mono`}
                        style={inputStyle}
                      />
                      <input
                        type="text"
                        value={shareLabel}
                        onChange={(e) => setShareLabel(e.target.value)}
                        placeholder="Label (e.g. Vite preview)"
                        className={inputClass}
                        style={inputStyle}
                      />
                      <button
                        type="button"
                        disabled={!shareTargetId}
                        onClick={() => {
                          onRequestLocalhostShare({
                            targetId: shareTargetId,
                            port: Number(sharePort),
                            durationMinutes: Number(shareDuration),
                            label: shareLabel,
                          });
                          onBack();
                        }}
                        className="h-9 px-4 rounded-[8px] border text-xs font-semibold cursor-pointer disabled:opacity-50"
                        style={{
                          backgroundColor: 'var(--raised)',
                          borderColor: 'var(--border)',
                          color: 'var(--text)',
                        }}
                      >
                        Request
                      </button>
                    </div>
                  ) : (
                    <p className="text-xs m-0" style={{ color: 'var(--muted)' }}>
                      Invite at least one active peer to request a scoped loopback preview session.
                    </p>
                  )}
                </section>
              )}

              {/* Encryption & History Card */}
              <section
                className="p-4 rounded-[12px] border space-y-3.5"
                style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border)' }}
              >
                <div className="flex items-center gap-2">
                  <KeyRound className="w-4 h-4 shrink-0" style={{ color: 'var(--muted)' }} />
                  <h2 className="text-sm font-semibold m-0">Encryption and history</h2>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-x-8 gap-y-2 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <span style={{ color: 'var(--muted)' }}>Encryption</span>
                    <span className="font-mono font-semibold">AES-256-GCM</span>
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <span style={{ color: 'var(--muted)' }}>Active epoch</span>
                    <span className="font-mono font-semibold tabular-nums">{room.currentEpoch}</span>
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <span style={{ color: 'var(--muted)' }}>Key exchange</span>
                    <span className="font-mono font-semibold">ECDH P-256</span>
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <span style={{ color: 'var(--muted)' }}>Kept for history</span>
                    <span className="font-mono font-semibold tabular-nums">{retainedRange}</span>
                  </div>
                </div>

                {isOwner && onToggleAllowHistoryOnJoin && (
                  <label
                    className="flex items-center justify-between gap-3 p-2.5 rounded-[8px] border text-xs cursor-pointer"
                    style={{ backgroundColor: 'var(--bg)', borderColor: 'var(--border)' }}
                  >
                    <div>
                      <div className="font-semibold">Share prior history with new members</div>
                      <div className="text-[11px]" style={{ color: 'var(--muted)' }}>
                        Sends verified signed history encrypted per joiner (no old room keys are shared).
                      </div>
                    </div>
                    <input
                      type="checkbox"
                      checked={Boolean(room.allowHistoryOnJoin)}
                      onChange={(e) => onToggleAllowHistoryOnJoin(e.target.checked)}
                    />
                  </label>
                )}

                <div className="flex flex-wrap items-center gap-2 pt-1">
                  {onRequestEpochCatchUp && (
                    <button
                      type="button"
                      onClick={onRequestEpochCatchUp}
                      className="h-8 px-3 rounded-[8px] border inline-flex items-center gap-1.5 text-xs font-semibold cursor-pointer hover:bg-[var(--hover)]"
                      style={{
                        backgroundColor: 'var(--bg)',
                        borderColor: 'var(--border)',
                        color: 'var(--text)',
                      }}
                    >
                      <RefreshCw className="w-3.5 h-3.5" />
                      <span>Epoch catch-up</span>
                    </button>
                  )}

                  <button
                    type="button"
                    onClick={handleExportArchive}
                    className="h-8 px-3 rounded-[8px] border inline-flex items-center gap-1.5 text-xs font-semibold cursor-pointer hover:bg-[var(--hover)]"
                    style={{
                      backgroundColor: 'var(--bg)',
                      borderColor: 'var(--border)',
                      color: 'var(--text)',
                    }}
                  >
                    <Download className="w-3.5 h-3.5" />
                    <span>Signed archive</span>
                  </button>

                  {onExportHistory && (
                    <>
                      <button
                        type="button"
                        onClick={() => onExportHistory('txt')}
                        className="h-8 px-2.5 rounded-[8px] text-xs font-mono font-semibold cursor-pointer hover:bg-[var(--hover)] bg-transparent border-0"
                        style={{ color: 'var(--muted)' }}
                      >
                        TXT
                      </button>
                      <button
                        type="button"
                        onClick={() => onExportHistory('json')}
                        className="h-8 px-2.5 rounded-[8px] text-xs font-mono font-semibold cursor-pointer hover:bg-[var(--hover)] bg-transparent border-0"
                        style={{ color: 'var(--muted)' }}
                      >
                        JSON
                      </button>
                    </>
                  )}
                </div>
              </section>

              {/* Danger Zone Card */}
              <section
                className="p-4 rounded-[12px] border space-y-3"
                style={{
                  backgroundColor: 'var(--surface)',
                  borderColor: 'rgba(224, 90, 90, 0.35)',
                }}
              >
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <h2 className="text-sm font-semibold m-0" style={{ color: 'var(--danger)' }}>
                      Danger zone
                    </h2>
                    <p className="text-xs m-0 mt-0.5" style={{ color: 'var(--muted)' }}>
                      Emergency re-key issues a new key and join code immediately, excluding removed peers.
                    </p>
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    {(isOwner || canRotateKeys) &&
                      (confirmRekey ? (
                        <div className="flex items-center gap-1.5">
                          <button
                            type="button"
                            onClick={() => {
                              onEmergencyRekey();
                              setConfirmRekey(false);
                            }}
                            className="h-8 px-3 rounded-[8px] text-xs font-semibold cursor-pointer border-0"
                            style={{ backgroundColor: 'var(--danger)', color: '#fff' }}
                          >
                            Confirm re-key (E{room.currentEpoch + 1})
                          </button>
                          <button
                            type="button"
                            onClick={() => setConfirmRekey(false)}
                            className="h-8 px-2 text-xs cursor-pointer bg-transparent border-0"
                            style={{ color: 'var(--muted)' }}
                          >
                            Cancel
                          </button>
                        </div>
                      ) : (
                        <button
                          type="button"
                          onClick={() => setConfirmRekey(true)}
                          className="h-8 px-3 rounded-[8px] border inline-flex items-center gap-1.5 text-xs font-semibold cursor-pointer"
                          style={{
                            borderColor: 'var(--danger)',
                            color: 'var(--danger)',
                            backgroundColor: 'transparent',
                          }}
                        >
                          <ShieldAlert className="w-3.5 h-3.5" />
                          <span>Emergency re-key</span>
                        </button>
                      ))}

                    <button
                      type="button"
                      onClick={() => {
                        if (confirmLeave) {
                          onLeaveRoom(eraseOnLeave);
                        } else {
                          setConfirmLeave(true);
                        }
                      }}
                      className="h-8 px-3 rounded-[8px] border inline-flex items-center gap-1.5 text-xs font-semibold cursor-pointer"
                      style={{
                        borderColor: 'var(--danger)',
                        color: confirmLeave ? '#fff' : 'var(--danger)',
                        backgroundColor: confirmLeave ? 'var(--danger)' : 'transparent',
                      }}
                    >
                      <LogOut className="w-3.5 h-3.5" />
                      <span>{confirmLeave ? `Confirm leave ${room.name}` : 'Leave room'}</span>
                    </button>
                  </div>
                </div>

                {confirmLeave && (
                  <div className="pt-2 border-t flex flex-wrap items-center justify-between gap-2 text-xs" style={{ borderColor: 'var(--border)' }}>
                    <label className="inline-flex items-center gap-2 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={eraseOnLeave}
                        onChange={(e) => setEraseOnLeave(e.target.checked)}
                      />
                      <span>Erase local history &amp; FTS5 search index for this room on exit</span>
                    </label>
                    <button
                      type="button"
                      onClick={() => setConfirmLeave(false)}
                      className="underline cursor-pointer bg-transparent border-0 p-0 text-xs"
                      style={{ color: 'var(--muted)' }}
                    >
                      Keep room
                    </button>
                  </div>
                )}
              </section>
            </div>

            {/* Right Column: Dedicated Invite QR & Fingerprint Panel */}
            <aside
              className="p-4 rounded-[12px] border space-y-4"
              style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border)' }}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="inline-flex items-center gap-2 text-sm font-semibold">
                  <QrCode className="w-4 h-4" style={{ color: 'var(--muted)' }} />
                  <span>Invite</span>
                </span>
                {room.inviteActive && inviteSecondsRemaining > 0 ? (
                  <span className="text-xs font-mono tabular-nums" style={{ color: 'var(--success)' }}>
                    Open · {inviteMin}:{inviteSec} left
                  </span>
                ) : (
                  <span className="text-xs" style={{ color: 'var(--muted)' }}>
                    Closed
                  </span>
                )}
              </div>

              {canManageInvites ? (
                room.inviteActive && inviteSecondsRemaining > 0 ? (
                <>
                  {inviteQrPayload && (
                    <div className="flex justify-center pt-1">
                      <InviteQrCode value={inviteQrPayload.uri} sizePx={188} />
                    </div>
                  )}

                  <div className="text-center space-y-1.5">
                    <div
                      className="font-mono text-lg font-semibold tracking-widest"
                      style={{ color: 'var(--accent-text)' }}
                    >
                      {room.joinCode}
                    </div>
                    <div
                      className="p-2 rounded-[8px] border text-left space-y-1"
                      style={{ backgroundColor: 'var(--bg)', borderColor: 'var(--border)' }}
                    >
                      <div className="flex items-center justify-between gap-2 text-[11px]">
                        <span style={{ color: 'var(--muted)' }}>Host DevChat ID</span>
                        <button
                          type="button"
                          onClick={() => {
                            void navigator.clipboard?.writeText(room.ownerId).catch(() => {});
                            setCopiedHostId(true);
                            setTimeout(() => setCopiedHostId(false), 1600);
                          }}
                          className="font-semibold cursor-pointer bg-transparent border-0 p-0 text-[11px]"
                          style={{ color: 'var(--accent-text)' }}
                        >
                          {copiedHostId ? 'Copied ID' : 'Copy ID'}
                        </button>
                      </div>
                      <div className="font-mono text-[11px] break-all">{room.ownerId}</div>
                    </div>
                    {hostListenAddr ? (
                      <div className="font-mono text-[11px] space-y-0.5" style={{ color: 'var(--muted)' }}>
                        <div>LAN hint: {hostListenAddr}</div>
                        {hostAlternateAddrs.length > 0 && (
                          <div className="text-[10px]">
                            Alt: {hostAlternateAddrs.join(', ')}
                          </div>
                        )}
                      </div>
                    ) : hostListenStatus ? (
                      <div className="text-[11px]" style={{ color: 'var(--muted)' }}>
                        {hostListenStatus}
                      </div>
                    ) : null}
                  </div>

                  <div className="grid grid-cols-2 gap-2">
                    <button
                      type="button"
                      onClick={() => {
                        void navigator.clipboard?.writeText(room.joinCode).catch(() => {});
                        setCopiedCode(true);
                        setTimeout(() => setCopiedCode(false), 1600);
                      }}
                      className="h-9 px-3 rounded-[8px] border inline-flex items-center justify-center gap-1.5 text-xs font-semibold cursor-pointer hover:bg-[var(--hover)]"
                      style={{
                        backgroundColor: 'var(--bg)',
                        borderColor: 'var(--border)',
                        color: 'var(--text)',
                      }}
                    >
                      <Copy className="w-3.5 h-3.5" />
                      <span>{copiedCode ? 'Copied!' : 'Copy code'}</span>
                    </button>

                    <button
                      type="button"
                      disabled={!inviteQrPayload}
                      onClick={() => {
                        if (!inviteQrPayload) return;
                        void navigator.clipboard?.writeText(inviteQrPayload.uri).catch(() => {});
                        setCopiedQrUri(true);
                        setTimeout(() => setCopiedQrUri(false), 1600);
                      }}
                      className="h-9 px-3 rounded-[8px] border inline-flex items-center justify-center gap-1.5 text-xs font-semibold cursor-pointer hover:bg-[var(--hover)] disabled:opacity-45"
                      style={{
                        backgroundColor: 'var(--bg)',
                        borderColor: 'var(--border)',
                        color: 'var(--text)',
                      }}
                    >
                      <Link2 className="w-3.5 h-3.5" />
                      <span>{copiedQrUri ? 'Copied URI' : 'Copy link'}</span>
                    </button>
                  </div>

                  {hostFingerprint && (
                    <div className="pt-3 border-t space-y-1.5" style={{ borderColor: 'var(--border)' }}>
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-xs" style={{ color: 'var(--muted)' }}>
                          Host fingerprint · compare in person
                        </span>
                        <button
                          type="button"
                          onClick={() => {
                            void navigator.clipboard?.writeText(hostFingerprint).catch(() => {});
                            setCopiedFp(true);
                            setTimeout(() => setCopiedFp(false), 1600);
                          }}
                          className="text-[11px] font-semibold cursor-pointer bg-transparent border-0 p-0"
                          style={{ color: 'var(--accent-text)' }}
                        >
                          {copiedFp ? 'Copied' : 'Copy'}
                        </button>
                      </div>
                      <div className="font-mono text-[11px] leading-relaxed break-all">
                        {formatPublicKeyFingerprint(hostFingerprint)}
                      </div>
                    </div>
                  )}

                  {canManageInvites && dailyCodes && (
                    <div
                      className="p-2.5 rounded-[8px] border space-y-1.5 text-xs"
                      style={{ backgroundColor: 'var(--bg)', borderColor: 'var(--border)' }}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span style={{ color: 'var(--muted)' }}>Daily join code ({dailyCodes.utcDate} UTC)</span>
                        <span className="font-mono font-semibold" style={{ color: 'var(--accent-text)' }}>
                          {dailyCodes.dailyJoinCode}
                        </span>
                      </div>
                      <div className="flex items-center justify-between gap-2">
                        <span style={{ color: 'var(--muted)' }}>Daily security code</span>
                        <span className="font-mono font-semibold">
                          {dailyCodes.dailySecurityCode}
                        </span>
                      </div>
                    </div>
                  )}

                  {canManageInvites && (
                  <div className="pt-2 border-t flex items-center justify-between gap-2 text-xs" style={{ borderColor: 'var(--border)' }}>
                    <button
                      type="button"
                      onClick={onToggleInvite}
                      className="px-2 py-1 rounded-[6px] hover:bg-[var(--hover)] cursor-pointer bg-transparent border-0 font-medium"
                      style={{ color: 'var(--muted)' }}
                    >
                      Close invite
                    </button>
                    <button
                      type="button"
                      onClick={onResetJoinCode}
                      className="inline-flex items-center gap-1.5 px-2 py-1 rounded-[6px] hover:bg-[var(--hover)] cursor-pointer bg-transparent border-0 font-medium"
                      style={{ color: 'var(--text)' }}
                    >
                      <RefreshCw className="w-3.5 h-3.5" />
                      <span>Reset code</span>
                    </button>
                  </div>
                  )}
                </>
              ) : (
                <div className="space-y-3">
                  <p className="text-xs m-0" style={{ color: 'var(--muted)' }}>
                    Invite mode is closed. Open a 5-minute window to let trusted teammates request to join with this code and host approval.
                  </p>
                  <button
                    type="button"
                    onClick={onToggleInvite}
                    className="w-full h-9 px-3 rounded-[8px] text-xs font-semibold cursor-pointer border-0"
                    style={{
                      backgroundColor: 'var(--accent-fill)',
                      color: 'var(--accent-on-fill)',
                    }}
                  >
                    Open invite mode
                  </button>
                  {dailyCodes && (
                    <div
                      className="p-2.5 rounded-[8px] border space-y-1 text-xs"
                      style={{ backgroundColor: 'var(--bg)', borderColor: 'var(--border)' }}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span style={{ color: 'var(--muted)' }}>Daily join code ({dailyCodes.utcDate} UTC)</span>
                        <span className="font-mono font-semibold" style={{ color: 'var(--accent-text)' }}>
                          {dailyCodes.dailyJoinCode}
                        </span>
                      </div>
                      <div className="flex items-center justify-between gap-2">
                        <span style={{ color: 'var(--muted)' }}>Daily security code</span>
                        <span className="font-mono font-semibold">{dailyCodes.dailySecurityCode}</span>
                      </div>
                    </div>
                  )}
                </div>
              )
              ) : (
                <p className="text-xs m-0" style={{ color: 'var(--muted)' }}>
                  Only the room owner or a delegated Admin can generate QR invitations or view join codes.
                </p>
              )}
            </aside>
          </div>
          </div>
        </div>
      </div>
    </div>
  );
}
