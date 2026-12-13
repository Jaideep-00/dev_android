import { useMemo, useState } from 'react';
import {
  CheckCircle2,
  ClipboardList,
  Clock,
  Code2,
  GraduationCap,
  LayoutDashboard,
  Lock,
  Megaphone,
  PanelRight,
  Paperclip,
  Plus,
  Send,
  Upload,
  Users,
} from 'lucide-react';
import { formatHlcTime } from '../engine/clock';
import type { TransferProgressView } from '../engine/fileTransfer';
import { canManageLabAnnouncements } from '../engine/standoutFeatures';
import { getActiveMemberCount, getConnectedPeerCount, getOrderedMessages } from '../engine/sync';
import {
  MAX_TEXT_MESSAGE_BYTES,
  type AuthorId,
  type Message,
  type MessageKind,
  type RoomData,
  type RoomId,
} from '../engine/types';
import { MessageLine } from './MessageLine';
import { PeerAvatar } from './PeerAvatar';
import { RoomSigil } from './RoomSigil';

interface LabModeScreenProps {
  labRooms: RoomData[];
  fallbackActiveRoom: RoomData | null;
  selfId: AuthorId;
  allPeersOffline: boolean;
  transferViews: Record<string, TransferProgressView>;
  pinnedMessageIds: Record<string, string[]>;
  pinnedTasks: Array<{ roomId: string; messageId: string; assignedTo: string; status: string }>;
  onSelectRoom: (roomId: RoomId) => void;
  onOpenRoomSettings: (roomId: RoomId) => void;
  onToggleLabMode: (roomId: RoomId, enabled: boolean) => void;
  onSetMemberRole: (roomId: RoomId, memberId: AuthorId, role: 'teacher' | 'member') => void;
  onReviewLabSubmission: (msg: Message) => void;
  onSendLabMessage: (roomId: RoomId, kind: MessageKind, body: string) => Promise<boolean>;
  onAttachFile: (file: File) => void;
  onFetchFile: (msg: Message) => void;
  onCancelFile: (msg: Message) => void;
  onResumeFile: (msg: Message) => void;
  onRetryMessage: (roomId: RoomId, msgId: string) => void;
  onTogglePinnedMessage: (roomId: RoomId, msgId: string) => void;
  onTogglePinnedTask: (msg: Message) => void;
}

export function LabModeScreen({
  labRooms,
  fallbackActiveRoom,
  selfId,
  allPeersOffline,
  transferViews,
  pinnedMessageIds,
  pinnedTasks,
  onSelectRoom,
  onOpenRoomSettings,
  onToggleLabMode,
  onSetMemberRole,
  onReviewLabSubmission,
  onSendLabMessage,
  onAttachFile,
  onFetchFile,
  onCancelFile,
  onResumeFile,
  onRetryMessage,
  onTogglePinnedMessage,
  onTogglePinnedTask,
}: LabModeScreenProps) {
  const [selectedLabRoomId, setSelectedLabRoomId] = useState<RoomId | null>(
    () =>
      (fallbackActiveRoom?.labModeEnabled ? fallbackActiveRoom.roomId : labRooms[0]?.roomId) ??
      null,
  );
  const [selectedAssignmentId, setSelectedAssignmentId] = useState<string | null>(null);
  const [submissionFilter, setSubmissionFilter] = useState<'all' | 'to_review'>('all');
  const [rightOpen, setRightOpen] = useState(true);
  // Phone-only pane selector; the md: classes keep the desktop three-pane layout.
  const [mobileTab, setMobileTab] = useState<'workspace' | 'rooms' | 'members'>('workspace');
  const [newAnnOpen, setNewAnnOpen] = useState(false);
  const [annTitle, setAnnTitle] = useState('');
  const [annAssignmentId, setAnnAssignmentId] = useState('LAB-01');
  const [annBody, setAnnBody] = useState('');
  const [quickAssignId, setQuickAssignId] = useState('LAB-01');
  const [composerKind, setComposerKind] = useState<'normal' | 'lab_announcement' | 'lab_submission'>('normal');
  const [composerDraft, setComposerDraft] = useState('');
  const [composerAssignId, setComposerAssignId] = useState('LAB-01');

  const currentRoom =
    labRooms.find((r) => r.roomId === selectedLabRoomId) ??
    (fallbackActiveRoom?.labModeEnabled ? fallbackActiveRoom : labRooms[0]) ??
    null;

  const ordered = useMemo(
    () => (currentRoom ? getOrderedMessages(currentRoom) : []),
    [currentRoom],
  );

  // Build deduplicated assignment index cleanly from real lab announcements and submissions
  const assignments = useMemo(() => {
    if (!currentRoom) return [];
    const map = new Map<
      string,
      {
        assignmentId: string;
        title: string;
        latestAnnouncement: Message | null;
        submissionCount: number;
        pendingCount: number;
      }
    >();

    for (const msg of ordered) {
      if (msg.kind.type === 'lab_announcement') {
        const id = msg.kind.assignmentId || 'LAB-1';
        const existing = map.get(id);
        map.set(id, {
          assignmentId: id,
          title: msg.kind.title || existing?.title || id,
          latestAnnouncement: msg,
          submissionCount: existing?.submissionCount ?? 0,
          pendingCount: existing?.pendingCount ?? 0,
        });
      } else if (msg.kind.type === 'lab_submission') {
        const id = msg.kind.assignmentId || 'LAB-1';
        const existing = map.get(id);
        const effStatus = currentRoom.labSubmissions?.[msg.id]?.status ?? msg.kind.status;
        map.set(id, {
          assignmentId: id,
          title: existing?.title ?? `Assignment ${id}`,
          latestAnnouncement: existing?.latestAnnouncement ?? null,
          submissionCount: (existing?.submissionCount ?? 0) + 1,
          pendingCount: (existing?.pendingCount ?? 0) + (effStatus === 'reviewed' ? 0 : 1),
        });
      }
    }
    return Array.from(map.values()).reverse();
  }, [currentRoom, ordered]);

  const activeAssignment =
    assignments.find((a) => a.assignmentId === selectedAssignmentId) ?? assignments[0] ?? null;

  const submissions = useMemo(() => {
    if (!currentRoom) return [];
    return ordered
      .filter((m) => {
        if (m.kind.type !== 'lab_submission') return false;
        if (activeAssignment && m.kind.assignmentId !== activeAssignment.assignmentId) {
          return false;
        }
        return true;
      })
      .reverse();
  }, [currentRoom, ordered, activeAssignment]);

  const visibleSubmissions = submissions.filter((m) => {
    if (submissionFilter === 'all') return true;
    const status = currentRoom?.labSubmissions?.[m.id]?.status ?? (m.kind.type === 'lab_submission' ? m.kind.status : 'submitted');
    return status !== 'reviewed';
  });

  const discussionMessages = ordered.filter(
    (m) => m.kind.type !== 'lab_announcement' && m.kind.type !== 'lab_submission',
  );

  if (!currentRoom) {
    return (
      <div className="flex flex-col md:flex-row h-full overflow-hidden">
        <aside
          className="w-full md:w-[264px] shrink-0 border-b md:border-b-0 md:border-r p-4 flex flex-col"
          style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border)' }}
        >
          <h2 className="text-[18px] font-semibold m-0">Lab</h2>
          <p className="text-xs m-0 mt-0.5" style={{ color: 'var(--muted)' }}>
            Rooms with Lab Mode on
          </p>
          <p className="text-xs mt-6" style={{ color: 'var(--muted)' }}>
            No Lab Mode rooms enabled yet.
          </p>
        </aside>
        <div className="flex-1 flex flex-col items-center justify-center p-8 text-center space-y-3">
          <span
            className="w-12 h-12 rounded-[12px] flex items-center justify-center"
            style={{ backgroundColor: 'var(--accent-soft)', color: 'var(--accent-text)' }}
          >
            <GraduationCap className="w-6 h-6" />
          </span>
          <h1 className="text-[18px] font-semibold m-0">Lab Mode workspace</h1>
          <p className="text-xs max-w-[400px] m-0 leading-relaxed" style={{ color: 'var(--muted)' }}>
            Enable Lab Mode on any owned room to manage role-verified teacher announcements, student assignment submissions, and review tracking over encrypted LAN chat.
          </p>
          {fallbackActiveRoom && fallbackActiveRoom.ownerId === selfId && (
            <button
              type="button"
              onClick={() => {
                onToggleLabMode(fallbackActiveRoom.roomId, true);
                setSelectedLabRoomId(fallbackActiveRoom.roomId);
              }}
              className="h-9 px-4 rounded-[8px] text-xs font-semibold cursor-pointer border-0"
              style={{ backgroundColor: 'var(--accent-fill)', color: 'var(--accent-on-fill)' }}
            >
              Enable Lab Mode on {fallbackActiveRoom.name}
            </button>
          )}
        </div>
      </div>
    );
  }

  const isOwner = currentRoom.ownerId === selfId;
  const canReview = canManageLabAnnouncements(currentRoom, selfId);
  const members = Object.values(currentRoom.members).filter((m) => m.status === 'active');
  const teachingMembers = members.filter((m) => m.role === 'owner' || m.role === 'teacher');
  const studentMembers = members.filter((m) => m.role === 'member');
  const activeCount = getActiveMemberCount(currentRoom);
  const connectedCount = allPeersOffline ? 0 : getConnectedPeerCount(currentRoom, selfId);

  const pendingReviewTotal = submissions.filter((m) => {
    const status =
      currentRoom.labSubmissions?.[m.id]?.status ??
      (m.kind.type === 'lab_submission' ? m.kind.status : 'submitted');
    return status !== 'reviewed';
  }).length;
  const reviewedTotal = submissions.length - pendingReviewTotal;

  async function handlePostAnnouncement(e: React.FormEvent) {
    e.preventDefault();
    if (!currentRoom || !annBody.trim()) return;
    const aid = annAssignmentId.trim() || 'LAB-01';
    const title = annTitle.trim() || 'Lab announcement';
    const ok = await onSendLabMessage(
      currentRoom.roomId,
      { type: 'lab_announcement', title, assignmentId: aid },
      annBody,
    );
    if (ok) {
      setAnnTitle('');
      setAnnBody('');
      setNewAnnOpen(false);
      setSelectedAssignmentId(aid);
    }
  }

  async function handleSendLabComposer() {
    if (!currentRoom || !composerDraft.trim()) return;
    let kind: MessageKind = { type: 'text' };
    if (composerKind === 'lab_announcement' && canReview) {
      kind = {
        type: 'lab_announcement',
        title: annTitle.trim() || 'Lab announcement',
        assignmentId: composerAssignId.trim() || activeAssignment?.assignmentId || 'LAB-01',
      };
    } else if (composerKind === 'lab_submission') {
      kind = {
        type: 'lab_submission',
        assignmentId: composerAssignId.trim() || activeAssignment?.assignmentId || 'LAB-01',
        status: 'submitted',
      };
    }
    const ok = await onSendLabMessage(currentRoom.roomId, kind, composerDraft);
    if (ok) {
      setComposerDraft('');
    }
  }

  return (
    <div className="flex flex-col md:flex-row flex-1 min-h-0 min-w-0 overflow-hidden">
      {/* Phone pane switcher (hidden on desktop) */}
      <div
        className="md:hidden shrink-0 border-b px-2 py-2 flex items-center gap-1.5"
        style={{ borderColor: 'var(--border)', backgroundColor: 'var(--bg)' }}
        role="tablist"
        aria-label="Lab panes"
      >
        {(
          [
            { id: 'workspace', label: 'Workspace', icon: LayoutDashboard },
            { id: 'rooms', label: 'Rooms', icon: GraduationCap },
            { id: 'members', label: 'Members', icon: Users },
          ] as const
        ).map((tab) => {
          const Icon = tab.icon;
          const active = mobileTab === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              role="tab"
              aria-selected={active}
              onClick={() => setMobileTab(tab.id)}
              className="flex-1 h-9 rounded-full inline-flex items-center justify-center gap-1.5 text-xs font-medium cursor-pointer border"
              style={{
                backgroundColor: active ? 'var(--raised)' : 'transparent',
                borderColor: active ? 'var(--accent-fill)' : 'var(--border)',
                color: active ? 'var(--text)' : 'var(--muted)',
              }}
            >
              <Icon className="w-3.5 h-3.5" />
              <span className="truncate">{tab.label}</span>
            </button>
          );
        })}
      </div>

      {/* Column A: Lab Rooms & Assignments Sidebar */}
      <aside
        aria-label="Lab rooms and assignments"
        className={
          mobileTab === 'rooms'
            ? 'flex w-full md:w-[264px] shrink-0 border-b md:border-b-0 md:border-r flex-col min-h-0 overflow-y-auto overscroll-contain'
            : 'hidden md:flex w-full md:w-[264px] shrink-0 border-b md:border-b-0 md:border-r flex-col min-h-0 overflow-y-auto overscroll-contain'
        }
        style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border)' }}
      >
        <div className="p-3 flex flex-col gap-4">
        <div>
          <h2 className="text-[18px] font-semibold m-0 px-1">Lab</h2>
          <p className="text-xs m-0 mt-0.5 px-1" style={{ color: 'var(--muted)' }}>
            Rooms with Lab Mode on
          </p>
        </div>

        <ul className="m-0 p-0 list-none space-y-1">
          {labRooms.map((lr) => {
            const active = lr.roomId === currentRoom.roomId;
            const role = lr.members[selfId]?.role ?? 'member';
            const roleText =
              role === 'owner'
                ? 'Owner'
                : role === 'teacher'
                  ? 'You are a teacher'
                  : 'Student';
            const roomPendingCount = Object.values(lr.messages).filter((m) => {
              if (m.kind.type !== 'lab_submission') return false;
              const st = lr.labSubmissions?.[m.id]?.status ?? m.kind.status;
              return st !== 'reviewed';
            }).length;

            return (
              <li key={lr.roomId}>
                <button
                  type="button"
                  onClick={() => {
                    setSelectedLabRoomId(lr.roomId);
                    setSelectedAssignmentId(null);
                    onSelectRoom(lr.roomId);
                  }}
                  className="w-full px-2.5 py-2.5 rounded-[9px] border flex items-center justify-between gap-2 text-left cursor-pointer transition-colors"
                  style={{
                    backgroundColor: active ? 'var(--raised)' : 'transparent',
                    borderColor: active ? 'var(--border)' : 'transparent',
                    color: 'var(--text)',
                  }}
                >
                  <div className="flex items-center gap-2.5 min-w-0">
                    <RoomSigil roomId={lr.roomId} name={lr.name} size="md" />
                    <div className="min-w-0">
                      <div className="text-[13px] font-semibold truncate">{lr.name}</div>
                      <div className="text-[11px] truncate" style={{ color: 'var(--muted)' }}>
                        {roleText}
                      </div>
                    </div>
                  </div>
                  {roomPendingCount > 0 && (
                    <span
                      className="px-2 py-0.5 rounded-[5px] border text-[10px] font-semibold shrink-0"
                      style={{
                        borderColor: 'var(--warning)',
                        color: 'var(--warning)',
                        backgroundColor: 'var(--bg)',
                      }}
                    >
                      {roomPendingCount} to review
                    </span>
                  )}
                </button>
              </li>
            );
          })}
        </ul>

        <section className="pt-3 border-t space-y-2" style={{ borderColor: 'var(--border)' }}>
          <div className="px-1 text-[10px] font-semibold tracking-wider uppercase" style={{ color: 'var(--muted)' }}>
            Assignments
          </div>
          {assignments.length === 0 ? (
            <p className="text-xs px-1 m-0" style={{ color: 'var(--muted)' }}>
              Post a Lab announcement or submission to track assignments here.
            </p>
          ) : (
            <div className="space-y-1.5">
              {assignments.map((a) => {
                const selected = activeAssignment?.assignmentId === a.assignmentId;
                return (
                  <button
                    key={a.assignmentId}
                    type="button"
                    onClick={() => setSelectedAssignmentId(a.assignmentId)}
                    className="w-full p-2.5 rounded-[8px] border text-left cursor-pointer transition-colors"
                    style={{
                      backgroundColor: selected ? 'var(--bg)' : 'transparent',
                      borderColor: selected ? 'var(--accent-fill)' : 'var(--border)',
                    }}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-semibold truncate">{a.title}</span>
                      <span className="text-[11px] shrink-0" style={{ color: 'var(--muted)' }}>
                        {a.submissionCount > 0 ? `${a.submissionCount} submitted` : 'No pending'}
                      </span>
                    </div>
                    <div className="font-mono text-[10px] mt-0.5" style={{ color: 'var(--muted)' }}>
                      {a.assignmentId}
                    </div>
                  </button>
                );
              })}
            </div>
          )}
        </section>
        </div>
      </aside>

      {/* Column B: Main Lab Workspace */}
      <div
        className={
          mobileTab === 'workspace'
            ? 'flex flex-1 min-w-0 min-h-0 flex-col overflow-hidden'
            : 'hidden md:flex flex-1 min-w-0 min-h-0 flex-col overflow-hidden'
        }
      >
        {/* Room Header */}
        <header
          className="h-[58px] px-5 border-b flex items-center justify-between gap-3 shrink-0"
          style={{ borderColor: 'var(--border)', backgroundColor: 'var(--bg)' }}
        >
          <div className="flex items-center gap-3 min-w-0">
            <RoomSigil roomId={currentRoom.roomId} name={currentRoom.name} size="md" />
            <div className="min-w-0">
              <h1 className="text-[16px] font-semibold m-0 leading-tight truncate">
                {currentRoom.name}
              </h1>
              <div className="flex items-center gap-2 text-[11px] mt-0.5" style={{ color: 'var(--muted)' }}>
                <span className="inline-flex items-center gap-1">
                  <span
                    className="w-1.5 h-1.5 rounded-full"
                    style={{ backgroundColor: connectedCount > 0 ? 'var(--success)' : 'var(--warning)' }}
                  />
                  <span>{connectedCount} peer{connectedCount === 1 ? '' : 's'} connected</span>
                </span>
                <span>·</span>
                <span>{activeCount} member{activeCount === 1 ? '' : 's'}</span>
                <span>·</span>
                <span className="inline-flex items-center gap-1">
                  <Lock className="w-3 h-3" />
                  <span>Encrypted, epoch {currentRoom.currentEpoch}</span>
                </span>
              </div>
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <div className="hidden md:flex items-center -space-x-2 mr-1">
              {members.slice(0, 4).map((m) => (
                <PeerAvatar key={m.id} id={m.id} name={m.displayName} size="sm" />
              ))}
            </div>
            <button
              type="button"
              onClick={() => onOpenRoomSettings(currentRoom.roomId)}
              className="h-8 px-3 rounded-[7px] border text-xs font-semibold cursor-pointer hover:bg-[var(--hover)]"
              style={{
                backgroundColor: 'var(--surface)',
                borderColor: 'var(--border)',
                color: 'var(--text)',
              }}
            >
              Manage room
            </button>
            <button
              type="button"
              onClick={() => setRightOpen((v) => !v)}
              title="Toggle Lab panel"
              className="hidden md:inline-flex w-8 h-8 rounded-[7px] border items-center justify-center cursor-pointer"
              style={{
                backgroundColor: rightOpen ? 'var(--raised)' : 'transparent',
                borderColor: rightOpen ? 'var(--accent-fill)' : 'var(--border)',
                color: rightOpen ? 'var(--accent-text)' : 'var(--muted)',
              }}
            >
              <PanelRight className="w-4 h-4" />
            </button>
          </div>
        </header>

        {/* Scrollable Lab Assignments + Submissions + Discussion */}
        <div className="flex-1 min-h-0 min-w-0 overflow-y-auto overscroll-contain">
          <div className="px-5 py-4 space-y-4">
          {/* Announcement Card */}
          <section
            className="p-4 rounded-[12px] border space-y-2"
            style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border)' }}
          >
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div className="flex items-start gap-3 min-w-0">
                <span
                  className="w-9 h-9 rounded-[8px] flex items-center justify-center shrink-0"
                  style={{ backgroundColor: 'var(--accent-soft)', color: 'var(--accent-text)' }}
                >
                  <Megaphone className="w-4 h-4" />
                </span>
                <div className="min-w-0">
                  <div className="text-[14px] font-semibold">
                    {activeAssignment?.title ?? 'Lab assignment instructions'}
                  </div>
                  <div className="font-mono text-[11px] mt-0.5" style={{ color: 'var(--muted)' }}>
                    {activeAssignment?.latestAnnouncement
                      ? `${activeAssignment.assignmentId} · ${activeAssignment.latestAnnouncement.authorName} · ${formatHlcTime(activeAssignment.latestAnnouncement.hlc)}`
                      : 'No announcement posted yet'}
                  </div>
                </div>
              </div>

              {canReview && (
                <button
                  type="button"
                  onClick={() => setNewAnnOpen((v) => !v)}
                  className="h-8 px-3 rounded-[8px] border inline-flex items-center gap-1.5 text-xs font-semibold cursor-pointer hover:bg-[var(--hover)]"
                  style={{
                    backgroundColor: 'var(--bg)',
                    borderColor: 'var(--border)',
                    color: 'var(--text)',
                  }}
                >
                  <Plus className="w-3.5 h-3.5" />
                  <span>{newAnnOpen ? 'Close form' : 'New announcement'}</span>
                </button>
              )}
            </div>

            {activeAssignment?.latestAnnouncement && (
              <p className="text-xs m-0 leading-relaxed pl-12" style={{ color: 'var(--text)' }}>
                {activeAssignment.latestAnnouncement.body}
              </p>
            )}

            {newAnnOpen && canReview && (
              <form
                onSubmit={handlePostAnnouncement}
                className="mt-3 p-3 rounded-[8px] border space-y-2.5"
                style={{ backgroundColor: 'var(--bg)', borderColor: 'var(--border)' }}
              >
                <div className="grid grid-cols-1 sm:grid-cols-[1fr_140px] gap-2">
                  <input
                    type="text"
                    value={annTitle}
                    onChange={(e) => setAnnTitle(e.target.value)}
                    placeholder="Announcement title (e.g. Socket programming)"
                    className="h-8 px-2.5 rounded-[7px] border text-xs"
                    style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border)', color: 'var(--text)' }}
                  />
                  <input
                    type="text"
                    value={annAssignmentId}
                    onChange={(e) => setAnnAssignmentId(e.target.value)}
                    placeholder="LAB-04"
                    className="h-8 px-2.5 rounded-[7px] border font-mono text-xs"
                    style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border)', color: 'var(--text)' }}
                  />
                </div>
                <textarea
                  rows={2}
                  value={annBody}
                  onChange={(e) => setAnnBody(e.target.value)}
                  placeholder="Instructions for students…"
                  className="w-full p-2.5 rounded-[7px] border text-xs resize-none"
                  style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border)', color: 'var(--text)' }}
                />
                <div className="flex justify-end">
                  <button
                    type="submit"
                    disabled={!annBody.trim()}
                    className="h-8 px-3.5 rounded-[7px] text-xs font-semibold cursor-pointer disabled:opacity-45 border-0"
                    style={{ backgroundColor: 'var(--accent-fill)', color: 'var(--accent-on-fill)' }}
                  >
                    Post announcement
                  </button>
                </div>
              </form>
            )}
          </section>

          {/* Submissions Card */}
          <section
            className="p-4 rounded-[12px] border space-y-3"
            style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border)' }}
          >
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-start gap-2.5">
                <ClipboardList className="w-4 h-4 mt-0.5" style={{ color: 'var(--muted)' }} />
                <div>
                  <h2 className="text-sm font-semibold m-0">Submissions</h2>
                  <p className="text-[11px] m-0 mt-0.5" style={{ color: 'var(--muted)' }}>
                    {pendingReviewTotal} to review · {reviewedTotal} reviewed
                  </p>
                </div>
              </div>

              <div className="flex items-center gap-1 p-0.5 rounded-[7px] border" style={{ backgroundColor: 'var(--bg)', borderColor: 'var(--border)' }}>
                {(['all', 'to_review'] as const).map((f) => {
                  const active = submissionFilter === f;
                  return (
                    <button
                      key={f}
                      type="button"
                      onClick={() => setSubmissionFilter(f)}
                      className="px-2.5 py-1 rounded-[5px] text-xs font-semibold cursor-pointer border-0"
                      style={{
                        backgroundColor: active ? 'var(--accent-fill)' : 'transparent',
                        color: active ? 'var(--accent-on-fill)' : 'var(--muted)',
                      }}
                    >
                      {f === 'all' ? 'All' : 'To review'}
                    </button>
                  );
                })}
              </div>
            </div>

            {visibleSubmissions.length === 0 ? (
              <p className="text-xs m-0 py-2" style={{ color: 'var(--muted)' }}>
                {submissions.length === 0
                  ? 'No submissions received yet. Students can send work from the composer below.'
                  : 'All submissions have been reviewed.'}
              </p>
            ) : (
              <ul className="m-0 p-0 list-none divide-y" style={{ borderColor: 'var(--border)' }}>
                {visibleSubmissions.map((sub) => {
                  const rawStatus = sub.kind.type === 'lab_submission' ? sub.kind.status : 'submitted';
                  const effectiveStatus = currentRoom.labSubmissions?.[sub.id]?.status ?? rawStatus;
                  const isReviewed = effectiveStatus === 'reviewed';
                  return (
                    <li
                      key={sub.id}
                      className="py-3 flex flex-wrap items-center justify-between gap-3 border-b last:border-b-0"
                      style={{ borderColor: 'var(--border)' }}
                    >
                      <div className="flex items-center gap-3 min-w-0 flex-1">
                        <PeerAvatar id={sub.authorId} name={sub.authorName} size="md" />
                        <div className="min-w-0 md:min-w-[110px]">
                          <div className="text-[13px] font-semibold truncate">{sub.authorName}</div>
                          <div className="font-mono text-[11px]" style={{ color: 'var(--muted)' }}>
                            {formatHlcTime(sub.hlc)}
                          </div>
                        </div>
                        <div className="min-w-0 flex-1">
                          <div className="text-xs truncate" style={{ color: 'var(--text)' }}>
                            {sub.body}
                          </div>
                          {sub.kind.type === 'lab_submission' && (
                            <div className="font-mono text-[11px]" style={{ color: 'var(--muted)' }}>
                              {sub.kind.assignmentId}
                            </div>
                          )}
                        </div>
                      </div>

                      <div className="flex items-center gap-2 shrink-0">
                        <span
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded-[6px] border text-[11px] font-semibold"
                          style={{
                            borderColor: isReviewed ? 'var(--success)' : 'var(--warning)',
                            color: isReviewed ? 'var(--success)' : 'var(--warning)',
                            backgroundColor: 'var(--bg)',
                          }}
                        >
                          {isReviewed ? (
                            <CheckCircle2 className="w-3 h-3" />
                          ) : (
                            <Clock className="w-3 h-3" />
                          )}
                          <span>{isReviewed ? 'Reviewed' : 'Submitted'}</span>
                        </span>

                        {canReview && !isReviewed && (
                          <button
                            type="button"
                            onClick={() => onReviewLabSubmission(sub)}
                            className="h-7 px-3 rounded-[6px] border text-xs font-semibold cursor-pointer hover:bg-[var(--hover)]"
                            style={{
                              backgroundColor: 'var(--bg)',
                              borderColor: 'var(--border)',
                              color: 'var(--text)',
                            }}
                          >
                            Mark reviewed
                          </button>
                        )}
                      </div>
                    </li>
                  );
                })}
              </ul>
            )}
          </section>

          {/* Lab Room Discussion Messages */}
          <div className="pt-2 space-y-1">
            {discussionMessages.map((msg) => (
              <MessageLine
                key={msg.id}
                msg={msg}
                isSelf={msg.authorId === selfId}
                showDelivery={false}
                totalActive={activeCount}
                hasGapBefore={false}
                authorRole={currentRoom.members[msg.authorId]?.role}
                transferProgress={
                  msg.kind.type === 'file_offer' && msg.kind.fileId
                    ? transferViews[msg.kind.fileId] ?? null
                    : null
                }
                onFetchFile={onFetchFile}
                onCancelFile={onCancelFile}
                onResumeFile={onResumeFile}
                onRetryMessage={(m) => onRetryMessage(currentRoom.roomId, m.id)}
                canReviewLab={canReview}
                labSubmissionStatus={currentRoom.labSubmissions?.[msg.id]?.status}
                onReviewLabSubmission={onReviewLabSubmission}
                isPinnedMessage={(pinnedMessageIds[currentRoom.roomId] || []).includes(msg.id)}
                onTogglePinnedMessage={() => onTogglePinnedMessage(currentRoom.roomId, msg.id)}
                isPinnedTask={pinnedTasks.some((t) => t.messageId === msg.id)}
                onTogglePinnedTask={() => onTogglePinnedTask(msg)}
              />
            ))}
          </div>
          </div>
        </div>

        {/* Lab Mode Composer Dock */}
        <footer className="px-5 pb-3 pt-2 shrink-0 space-y-1.5" style={{ backgroundColor: 'var(--bg)' }}>
          <div
            className="rounded-[12px] border px-3 py-2 flex items-center gap-2"
            style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border)' }}
          >
            <select
              aria-label="Lab composer message mode"
              value={composerKind}
              onChange={(e) =>
                setComposerKind(e.target.value as 'normal' | 'lab_announcement' | 'lab_submission')
              }
              className="h-8 px-2.5 rounded-[7px] border text-xs font-semibold shrink-0"
              style={{
                backgroundColor: 'var(--bg)',
                borderColor: 'var(--border)',
                color: 'var(--text)',
              }}
            >
              <option value="normal">Message</option>
              {canReview && <option value="lab_announcement">Announcement</option>}
              <option value="lab_submission">Submission</option>
            </select>

            {composerKind !== 'normal' && (
              <input
                type="text"
                value={composerAssignId}
                onChange={(e) => setComposerAssignId(e.target.value)}
                placeholder="LAB-04"
                className="w-24 h-8 px-2 rounded-[7px] border font-mono text-xs shrink-0"
                style={{
                  backgroundColor: 'var(--bg)',
                  borderColor: 'var(--border)',
                  color: 'var(--text)',
                }}
              />
            )}

            <label
              title="Attach encrypted file"
              className="w-8 h-8 rounded-[7px] inline-flex items-center justify-center cursor-pointer hover:bg-[var(--hover)] shrink-0"
              style={{ color: 'var(--muted)' }}
            >
              <Paperclip className="w-4 h-4" />
              <input
                type="file"
                className="hidden"
                onChange={(e) => {
                  const f = e.target.files?.[0];
                  if (f) onAttachFile(f);
                  e.target.value = '';
                }}
              />
            </label>

            <input
              type="text"
              value={composerDraft}
              onChange={(e) => setComposerDraft(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter' && !e.shiftKey) {
                  e.preventDefault();
                  void handleSendLabComposer();
                }
              }}
              placeholder={
                composerKind === 'lab_submission'
                  ? `Submit work for ${composerAssignId || 'assignment'}…`
                  : composerKind === 'lab_announcement'
                    ? 'Write announcement details…'
                    : `Message ${currentRoom.name}`
              }
              className="flex-1 bg-transparent border-0 text-sm focus:outline-none"
              style={{ color: 'var(--text)' }}
            />

            <Code2 className="w-4 h-4 shrink-0 opacity-40" />

            <button
              type="button"
              onClick={() => void handleSendLabComposer()}
              disabled={
                !composerDraft.trim() ||
                new TextEncoder().encode(composerDraft).length > MAX_TEXT_MESSAGE_BYTES
              }
              aria-label="Send lab message"
              className="w-9 h-8 rounded-[8px] inline-flex items-center justify-center cursor-pointer shrink-0 disabled:opacity-45 border-0"
              style={{ backgroundColor: 'var(--accent-fill)', color: 'var(--accent-on-fill)' }}
            >
              <Send className="w-4 h-4" />
            </button>
          </div>
          <div className="text-center text-[11px]" style={{ color: 'var(--muted)' }}>
            Enter sends · Shift+Enter for a new line · Drop a file to share, up to 100 MB
          </div>
        </footer>
      </div>

      {/* Column C: Right Lab Role & Quick Submit Panel */}
      {(rightOpen || mobileTab === 'members') && (
        <aside
          aria-label="Lab mode controls"
          className={
            mobileTab === 'members'
              ? 'flex w-full md:w-[308px] shrink-0 border-t md:border-t-0 md:border-l flex-col min-h-0 overflow-y-auto overscroll-contain'
              : 'hidden md:flex w-full md:w-[308px] shrink-0 border-t md:border-t-0 md:border-l flex-col min-h-0 overflow-y-auto overscroll-contain'
          }
          style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border)' }}
        >
          <div className="p-4 flex flex-col gap-5">
          <section className="space-y-1.5">
            <div className="flex items-center justify-between gap-2">
              <span className="text-[11px] font-semibold tracking-wider uppercase" style={{ color: 'var(--muted)' }}>
                Lab Mode
              </span>
              {isOwner && (
                <button
                  type="button"
                  role="switch"
                  aria-checked={Boolean(currentRoom.labModeEnabled)}
                  aria-label="Toggle Lab Mode"
                  onClick={() => onToggleLabMode(currentRoom.roomId, !currentRoom.labModeEnabled)}
                  className="relative inline-flex items-center w-10 h-5 rounded-full transition-colors cursor-pointer border-0"
                  style={{
                    backgroundColor: currentRoom.labModeEnabled
                      ? 'var(--accent-fill)'
                      : 'var(--border)',
                  }}
                >
                  <span
                    className={`inline-block w-4 h-4 rounded-full transition-transform ${
                      currentRoom.labModeEnabled ? 'translate-x-5' : 'translate-x-0.5'
                    }`}
                    style={{ backgroundColor: '#fff' }}
                  />
                </button>
              )}
            </div>
            <p className="text-xs m-0" style={{ color: 'var(--muted)' }}>
              Role-checked announcements and submissions.
            </p>
          </section>

          <section className="pt-4 border-t space-y-2.5" style={{ borderColor: 'var(--border)' }}>
            <div className="text-[11px] font-semibold tracking-wider uppercase" style={{ color: 'var(--muted)' }}>
              Teaching · {teachingMembers.length}
            </div>
            <ul className="m-0 p-0 list-none space-y-2.5">
              {teachingMembers.map((m) => (
                <li key={m.id} className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2.5 min-w-0">
                    <PeerAvatar id={m.id} name={m.displayName} size="md" />
                    <div className="min-w-0">
                      <div className="text-xs font-semibold truncate">
                        {m.displayName}
                        {m.id === selfId ? ' (you)' : ''}
                      </div>
                      <div className="text-[11px] capitalize" style={{ color: 'var(--muted)' }}>
                        {m.role}
                      </div>
                    </div>
                  </div>
                  <span
                    className="text-[11px] inline-flex items-center gap-1 shrink-0"
                    style={{
                      color:
                        m.id === selfId || m.presence === 'connected'
                          ? 'var(--success)'
                          : 'var(--muted)',
                    }}
                  >
                    <span
                      className="w-1.5 h-1.5 rounded-full"
                      style={{
                        backgroundColor:
                          m.id === selfId || m.presence === 'connected'
                            ? 'var(--success)'
                            : 'var(--muted)',
                      }}
                    />
                    <span>{m.id === selfId ? 'You' : m.presence}</span>
                  </span>
                </li>
              ))}
            </ul>
          </section>

          <section className="pt-4 border-t space-y-2.5" style={{ borderColor: 'var(--border)' }}>
            <div className="text-[11px] font-semibold tracking-wider uppercase" style={{ color: 'var(--muted)' }}>
              Students · {studentMembers.length}
            </div>
            <ul className="m-0 p-0 list-none space-y-2.5">
              {studentMembers.map((m) => (
                <li key={m.id} className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2.5 min-w-0">
                    <PeerAvatar id={m.id} name={m.displayName} size="md" />
                    <div className="min-w-0">
                      <div className="text-xs font-semibold truncate">
                        {m.displayName}
                        {m.id === selfId ? ' (you)' : ''}
                      </div>
                      {isOwner && m.id !== selfId ? (
                        <button
                          type="button"
                          onClick={() => onSetMemberRole(currentRoom.roomId, m.id, 'teacher')}
                          className="text-[10px] underline cursor-pointer bg-transparent border-0 p-0"
                          style={{ color: 'var(--accent-text)' }}
                        >
                          Promote to teacher
                        </button>
                      ) : (
                        <div className="text-[11px]" style={{ color: 'var(--muted)' }}>
                          Member
                        </div>
                      )}
                    </div>
                  </div>
                  <span
                    className="text-[11px] inline-flex items-center gap-1 shrink-0 capitalize"
                    style={{
                      color: m.presence === 'connected' ? 'var(--success)' : 'var(--info)',
                    }}
                  >
                    <span
                      className="w-1.5 h-1.5 rounded-full"
                      style={{
                        backgroundColor:
                          m.presence === 'connected' ? 'var(--success)' : 'var(--info)',
                      }}
                    />
                    <span>{m.presence}</span>
                  </span>
                </li>
              ))}
            </ul>
          </section>

          <section
            className="mt-auto p-3.5 rounded-[10px] border space-y-2.5"
            style={{ backgroundColor: 'var(--bg)', borderColor: 'var(--border)' }}
          >
            <div className="text-[11px] font-semibold tracking-wider uppercase" style={{ color: 'var(--muted)' }}>
              What students see
            </div>
            <p className="text-xs m-0 leading-relaxed" style={{ color: 'var(--muted)' }}>
              Announcements and a submit action. Review controls are hidden for non-teachers.
            </p>
            <div className="flex items-center gap-2">
              <input
                type="text"
                value={quickAssignId}
                onChange={(e) => setQuickAssignId(e.target.value)}
                placeholder="LAB-04"
                className="w-24 h-8 px-2.5 rounded-[7px] border font-mono text-xs"
                style={{
                  backgroundColor: 'var(--surface)',
                  borderColor: 'var(--border)',
                  color: 'var(--text)',
                }}
              />
              <button
                type="button"
                onClick={() => {
                  setComposerKind('lab_submission');
                  setComposerAssignId(quickAssignId.trim() || activeAssignment?.assignmentId || 'LAB-01');
                }}
                className="flex-1 h-8 px-3 rounded-[7px] inline-flex items-center justify-center gap-1.5 text-xs font-semibold cursor-pointer border-0"
                style={{ backgroundColor: 'var(--accent-fill)', color: 'var(--accent-on-fill)' }}
              >
                <Upload className="w-3.5 h-3.5" />
                <span>Submit work</span>
              </button>
            </div>
          </section>
          </div>
        </aside>
      )}
    </div>
  );
}
