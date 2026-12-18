import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { openUrl } from '@tauri-apps/plugin-opener';
import {
  Bell,
  BellOff,
  ChevronDown,
  ChevronLeft,
  ChevronUp,
  Code2,
  ExternalLink,
  FileText,
  Lock,
  MoreHorizontal,
  PanelRight,
  Paperclip,
  Pin,
  PinOff,
  Radio,
  Search,
  Send,
  ShieldAlert,
  SlidersHorizontal,
  X,
} from 'lucide-react';
import { CommandPalette } from './components/CommandPalette';
import { CreateRoomModal } from './components/CreateRoomModal';
import { DiagnosticsScreen } from './components/DiagnosticsScreen';
import { FirstRunScreen } from './components/FirstRunScreen';
import {
  JoinRoomModal,
  type JoinRoomP2pHint,
  type PendingHostVerification,
} from './components/JoinRoomModal';
import { LabModeScreen } from './components/LabModeScreen';
import { MessageLine } from './components/MessageLine';
import { MobileNav } from './components/MobileNav';
import { NavRail, type NavRailSection } from './components/NavRail';
import { PeerAvatar } from './components/PeerAvatar';
import { RightContextPanel } from './components/RightContextPanel';
import { RoomSettingsScreen } from './components/RoomSettingsScreen';
import { RoomSigil } from './components/RoomSigil';
import { RoomsSidebar } from './components/RoomsSidebar';
import { SettingsScreen } from './components/SettingsScreen';
import { ShortcutsDialog } from './components/ShortcutsDialog';
import { createClock, tickLocal } from './engine/clock';
import {
  computePublicKeyFingerprint,
  decryptRoomPayload,
  deriveAuthorId,
  encryptRoomPayload,
  formatPublicKeyFingerprint,
  generateIdentityKeypair,
  generateRoomKeyBase64,
  importEncryptedIdentityBackup,
  parseHostDevChatId,
  parsePublicKeyFingerprint,
  randomRoomId,
  sha256Hex,
  signPeerRelayEnvelope,
  validateLocalIdentityIntegrity,
  verifyPeerRelayEnvelope,
  type EncryptedIdentityBackup,
} from './engine/crypto';
import {
  isolateWorkspaceForRestoredIdentity,
  sanitizeSelfMemberInRoom,
} from './engine/identityIsolation';
import {
  GENESIS_MEMBER_LOG_HASH,
  MAX_MEMBER_LOG_SYNC_ENTRIES,
  computeMemberLogEntryHash,
  createSignedMemberLogEntry,
  mergeAndApplyMemberLog,
} from './engine/memberLog';
import {
  createHistorySharePacket,
  verifyAndDecryptHistorySharePacket,
} from './engine/historyShare';
import {
  PENDING_JOIN_TTL_MS,
  getDuePendingJoins,
  markPendingJoinOutcome,
  recordPendingJoinRetryAttempt,
  upsertPendingJoin,
} from './engine/pendingJoin';
import { normalizeRoomMemberSlots } from './engine/memberSlot';
import { deriveBlindedJoinCodeTag, generateJoinCode } from './engine/joinCode';
import { isValidEcP256PublicJwk, sameEcPublicKey } from './engine/keyExchange';
import { signMessage, verifyMessage } from './engine/messageAuth';
import {
  applyMessageAckToRoom,
  applySendOutcomeToRoom,
  buildMessageAckPacket,
  createOutboxMessage,
  getMessagesDueForRetry,
  getOutboxDueForRetry,
  loadOutbox,
  markMessageDeliveryPending,
  OUTBOX_STORAGE_KEY,
  prepareDataPacketForSend,
  DURABLE_ACK_INTENT_STORAGE_KEY,
  clearPerAccountOutboxStorage,
  pruneOutbox,
  removeAckedFromOutbox,
  rearmOutboxOnConnectivity,
  requeueUnackedMessagesOnReconnect,
  saveOutbox,
  updateOutboxAfterSend,
  verifyMessageAckPacket,
} from './engine/delivery';
import {
  BrowserLanMesh,
  MAX_HELLO_ROOMS,
  buildCollabEventPacket,
  buildDataPacket,
  isValidGitHubRepoUrl,
  type CombinedSendResult,
  type IncomingPacketMeta,
  type LanSendResult,
  type LanWireCollabEvent,
  type LanWirePacket,
  type P2pTargetResult,
  wireMessageToMessage,
} from './engine/lanChannel';
import {
  applyVerifiedCollabEventToRoom,
  computeCollabWants,
  createSignedCollabEvent,
  filterCollabEventsForSync,
  getRoomPinnedMessageIds,
  getRoomPinnedTasks,
  reconcileRoomCollaborationOnRestart,
  verifyAndDecryptIncomingCollabEvent,
} from './engine/collaborationSync';
import {
  HOST_APPROVAL_TTL_MS,
  JOIN_CHALLENGE_TTL_MS,
  applyKeyRotation,
  applySelfRemovalNotice,
  buildJoinAcceptPacket,
  buildJoinAuthPacket,
  buildJoinChallengePacket,
  buildJoinRejectPacket,
  buildKeyRotateAckPacket,
  buildMemberJoinedPacket,
  createAdminActionPacket,
  createAdminDelegationPacket,
  createHostJoinApproval,
  createJoinRequest,
  createRevokeAdminDelegationPacket,
  createSyncRequest,
  getCatchUpPacketsForPeer,
  getPendingRotationPacketsForRetry,
  markRotationAcked,
  unwrapDelegatedAdminSecret,
  verifyAndUnwrapJoinAccept,
  verifyJoinChallengePacket,
  verifyJoinRejectPacket,
  verifyKeyRotateAckPacket,
  verifyKeyRotation,
  verifyMemberJoined,
  verifyRoomDelegationAuthority,
  verifySelfRemovalNotice,
  verifyAdminDelegationPacket,
  verifyAdminActionPacket,
  type AdminActionPacket,
  type AdminDelegationPacket,
  type JoinAcceptPacket,
  type JoinRequestPacket,
} from './engine/keyExchangePackets';
import {
  executeEmergencyRekey,
  executeMemberRemoval,
  type MemberRemovalResult,
} from './engine/memberRemoval';
import {
  JOIN_RATE_LIMIT_COOLDOWN_MS,
  JOIN_RATE_LIMIT_MAX_FAILURES_PER_IDENTITY,
  JOIN_REPLAY_TTL_MS,
  JoinAttemptRateLimiter,
  authenticateIncomingJoinAccept,
  processIncomingJoinAuth,
  processIncomingJoinRequest,
  processIncomingJoinRequestV2,
} from './engine/joinSecurity';
import {
  AuthenticatedReplayCache,
  NetworkPacketGuard,
  extractSourceIp,
} from './engine/packetSecurity';
import {
  CHUNK_RETRY_TIMEOUT_MS,
  FileTransferManager,
  buildFileAcceptPacket,
  buildFileCancelPacket,
  buildFileChunkReqPacket,
  encryptAndSignFileChunk,
  quarantineVerifiedFileNative,
  runWithConcurrency,
  saveVerifiedFileWithPicker,
  validateIncomingFileOfferMetadata,
  validateOutgoingFileCandidate,
  verifyAndDecryptFileChunk,
  verifyFileControlPacket,
  type TransferProgressView,
  type ValidatedOutgoingFile,
} from './engine/fileTransfer';
import { canMemberManageInvites } from './engine/qrInvite';
import { formatBytes, nextDiscoveryStage, sanitizeWindowsFilename } from './engine/safety';
import {
  resolveReachableLanAddresses,
  sanitizePersistedListenAddr,
} from './engine/lanAddress';
import {
  DEFAULT_NOTIFICATION_PREFS,
  buildDesktopNotificationPayload,
} from './engine/notifications';
import {
  createInitialWorkspace,
  DISCOVERABLE_LAN_ROOMS,
  INITIAL_DIAGNOSTICS,
} from './engine/seed';
import {
  appendDiagnosticTimeline,
  applyDiagnosticDelta,
  deriveStunStatus,
  deriveTurnStatus,
  incrementDiagnostics,
  normalizeDiagnosticReason,
  recordRejectedReason,
  sanitizeDiagnosticsCounters,
  updateDiagnosticFields,
  type DiagnosticTimelineInput,
} from './engine/diagnostics';
import {
  ackNativeSpooledMessage,
  announceNativeRendezvous,
  checkNativeRendezvousHealth,
  clearNativeWorkspace,
  configureNativeP2pRelay,
  deleteNativeRoomFts,
  disconnectNativeP2pPeer,
  getNativePeerConnections,
  getNativeRuntimeInfo,
  indexNativeMessageFts,
  isAndroidTauriRuntime,
  isTauriRuntime,
  listNativeWindowsAdapters,
  loadNativeSpooledMessagesPage,
  loadNativeWorkspaceResult,
  lookupNativeRendezvousPeer,
  lookupNativeRendezvousAuthor,
  lookupNativeRendezvousRoom,
  markNativeVerifierSyncActive,
  notifyNativeNetworkChanged,
  cancelNativeP2pPunchSession,
  coordinateNativeP2pPunchSession,
  pruneExpiredNativeSpooledMessages,
  recordNativeVerifierSeenMessage,
  saveNativeWorkspaceResult,
  setNativeResourceProfile,
  subscribeCliFileOffers,
  subscribeNativeLifecycle,
  subscribeNativeNetworkChanged,
  subscribeNativeP2pStatus,
  syncNativePeerRelayMembers,
  syncNativeVerifierRooms,
  takeCliStagedFile,
  validateNativeLocalhostShare,
  evaluateNativePeerRelay,
  type NativeRuntimeInfo,
  type RelayConfig,
  type SignedPeerAnnouncement,
  type VerifiedRustMessage,
  type VerifierRoomSnapshot,
} from './engine/tauriBridge';
import {
  budgetForResourceProfile,
  computeEffectivePresenceTimeouts,
  type PeerTransportSnapshot,
  type ResourceProfile,
  type TransportPathKind,
} from './engine/transport';
import {
  buildSignedPunchCoordPacket,
  createPunchSessionId,
  handleInboundPunchCoord,
  PUNCH_COORD_DEFAULT_DELAY_MS,
  PUNCH_COORD_DEFAULT_DURATION_MS,
} from './engine/punchCoordination';
import { PendingControlQueue, type PendingControlState } from './engine/pendingControl';
import {
  PeerEndpointDirectory,
  RENDEZVOUS_DEFAULT_TTL_MS,
  buildRendezvousRoomTags,
  deriveBlindedRoomTag,
  getConfiguredDefaultRendezvousEndpoint,
  isJoinAcceptDelivered,
  sanitizeDirectSocketAddrs,
  selectHostAnnouncement,
  selectRoomsForRendezvousDiscovery,
  validateCustomCaPemInput,
  validateRendezvousServerHostPort,
} from './engine/rendezvous';
import {
  DEFAULT_SECRET_SCAN_PREFS,
  buildLabControlPacket,
  buildLocalhostShareRequest,
  buildLocalhostShareResponse,
  buildLocalhostShareRevoke,
  canManageLabAnnouncements,
  inspectGitDiffOrPatch,
  scanForSensitiveSecrets,
  validateLocalhostShareInputs,
  verifyAndApplyLabControlPacket,
  verifyLocalhostSharePacket,
  type GitPatchSummary,
  type LocalhostShareSession,
  type SecretScanResult,
} from './engine/standoutFeatures';
import {
  loadProtectedWorkspace,
  saveProtectedWorkspace,
  type WorkspaceLoadReason,
} from './engine/localStorageCrypto';
import {
  HEARTBEAT_INTERVAL_MS,
  PeerSyncCoordinator,
  buildHaveSummary,
  computeWants,
  createEmptyLogState,
  filterMessagesForSync,
  filterRoomMessagesByQuery,
  getActiveMemberCount,
  getAuthorsWithGaps,
  getConnectedPeerCount,
  getOrderedMessages,
  highestSeen,
  ingestMessage,
  logContains,
  reconcileWorkspaceOnRestart,
  recordDrop,
  recordSequence,
} from './engine/sync';
import {
  SPOOL_DEFER_MAX_AGE_MS,
  mergeAndDeduplicateDeferredSpool,
  recoverSpooledVerifiedRecords,
  sweepNativeSpoolPages,
  type PendingPersistAckItem,
  type SpoolSweepCursor,
  type SpooledRecordInput,
} from './engine/spoolRecovery';
import {
  applyVerifiedRosterSyncToRoom,
  createRosterSyncPacket,
  forwardMessages,
  verifyRosterSyncPacket,
  type ForwardingRequest,
} from './engine/syncHandler';
import {
  PeerRelayForwarder,
  buildRelayReceiptPacket,
  verifyRelayReceiptPacket,
  type RelayDisposition,
} from './engine/peerRelayForwarder';
import {
  FILE_CHUNK_CONCURRENCY,
  FILE_CHUNK_PIPELINE_LOW_WATER,
  FILE_CHUNK_WINDOW,
  MAX_FILE_BYTES,
  MAX_TEXT_MESSAGE_BYTES,
  type AuthorId,
  type DiagnosticsCounters,
  type DiscoveryStage,
  type DurableAckIntent,
  type Epoch,
  type OutboxMessage,
  type LocalIdentity,
  type Member,
  type Message,
  type MessageKind,
  type NetworkInterfaceCandidate,
  type NotificationPreferences,
  type PinnedTaskStatus,
  type ReplyReference,
  type RoomData,
  type RoomId,
  type SecretScanPreferences,
  type Sequence,
  type SharedCollaborationOp,
  type SimNetSettings,
  type SyncDotState,
  type AdminPermission,
} from './engine/types';

type ScreenKind =
  | 'room'
  | 'lab'
  | 'first-run'
  | 'create'
  | 'join'
  | 'room-settings'
  | 'diagnostics'
  | 'settings';

const STORAGE_KEY = 'devchat-workspace-v1';
/** Minimum gap between rendezvous refreshes for one peer's P2P hint. */
const PEER_HINT_REFRESH_INTERVAL_MS = 30_000;

interface PersistedWorkspace {
  theme: 'dark' | 'light';
  identity: LocalIdentity;
  rooms: Record<RoomId, RoomData>;
  activeRoomId: RoomId | null;
  diagnostics: DiagnosticsCounters;
  notificationPrefs?: NotificationPreferences;
  secretScanPrefs?: SecretScanPreferences;
  relayConfig?: RelayConfig;
  rendezvousServer?: string;
  rendezvousCustomCaPem?: string;
}

interface PeerEndpointHint {
  endpointId: string;
  relayUrl?: string;
  relayedAddr?: string;
  directAddrs?: string[];
}

function hasDialableP2pHint(hint: PeerEndpointHint | undefined): boolean {
  return Boolean(
    hint?.endpointId &&
      ((hint.directAddrs?.length ?? 0) > 0 || Boolean(hint.relayedAddr)),
  );
}

const CODE_LANGUAGES = [
  'rust',
  'typescript',
  'javascript',
  'tsx',
  'python',
  'go',
  'sql',
  'bash',
  'powershell',
  'json',
  'yaml',
  'toml',
  'diff',
  'plaintext',
];

export default function App() {
  const [ready, setReady] = useState(false);
  const [storageRecovery, setStorageRecovery] = useState<{
    reason: WorkspaceLoadReason;
    message: string;
    dataPreserved: boolean;
  } | null>(null);
  const [persistenceError, setPersistenceError] = useState<string | null>(null);
  const [confirmResetChecked, setConfirmResetChecked] = useState(false);
  const [recoveryPassphrase, setRecoveryPassphrase] = useState('');
  const [recoveryError, setRecoveryError] = useState<string | null>(null);
  const recoveryFileInputRef = useRef<HTMLInputElement>(null);
  const [theme, setTheme] = useState<'dark' | 'light'>('dark');
  const [notificationPrefs, setNotificationPrefs] = useState<NotificationPreferences>(
    DEFAULT_NOTIFICATION_PREFS,
  );
  const [secretScanPrefs, setSecretScanPrefs] = useState<SecretScanPreferences>(
    DEFAULT_SECRET_SCAN_PREFS,
  );
  const [screen, setScreen] = useState<ScreenKind>('room');
  const [identity, setIdentity] = useState<LocalIdentity | null>(null);
  const [rooms, setRooms] = useState<Record<RoomId, RoomData>>({});
  const [repoShortcut] = useState(() => {
    const saved = localStorage.getItem('devchat-repository-url-v1');
    return saved && isValidGitHubRepoUrl(saved) ? saved : 'https://github.com/Jaideep-00/dev';
  });


  type PinnedTask = {
    roomId: string;
    messageId: string;
    assignedTo: string;
    status: PinnedTaskStatus;
  };

  const collabPublishQueueRef = useRef<Map<RoomId, Promise<void>>>(new Map());
  const nextCollabSeqRef = useRef<Record<RoomId, number>>({});
  const pendingCollabWireRef = useRef<
    Record<RoomId, Array<{ senderId: AuthorId; wireEvent: LanWireCollabEvent }>>
  >({});

  const pinnedTasks = useMemo<PinnedTask[]>(
    () => Object.values(rooms).flatMap((room) => getRoomPinnedTasks(room)),
    [rooms],
  );

  const pinnedMessageIds = useMemo<Record<string, string[]>>(() => {
    const out: Record<string, string[]> = {};
    for (const room of Object.values(rooms)) {
      const ids = getRoomPinnedMessageIds(room);
      if (ids.length > 0) out[room.roomId] = ids;
    }
    return out;
  }, [rooms]);

  const [pinnedMessageIndex, setPinnedMessageIndex] = useState(0);

  function enqueueCollabPublish(roomId: RoomId, op: SharedCollaborationOp) {
    const prevQueue = collabPublishQueueRef.current.get(roomId) ?? Promise.resolve();
    const run = prevQueue
      .catch(() => {})
      .then(async () => {
        const me = stateRef.current.identity;
        const baseRoom = stateRef.current.rooms[roomId];
        if (!me || !baseRoom) return;
        if (removingRoomsRef.current.has(roomId)) {
          setComposerNotice('Key rotation is in progress; please try again.');
          return;
        }
        const seqFloor = Math.max(
          baseRoom.collabNextSeq ?? 1,
          nextCollabSeqRef.current[roomId] ?? 1,
        );
        const created = await createSignedCollabEvent({
          room: { ...baseRoom, collabNextSeq: seqFloor },
          senderIdentity: me,
          op,
        });
        if (!created.ok) {
          setComposerNotice(created.error);
          return;
        }
        nextCollabSeqRef.current[roomId] = Math.max(
          nextCollabSeqRef.current[roomId] ?? 1,
          created.event.sequence + 1,
        );

        setRooms((prev) => {
          const latest = prev[roomId];
          if (!latest) return prev;
          const applied = applyVerifiedCollabEventToRoom(
            latest,
            stateRef.current.diagnostics,
            created.event,
            true,
          );
          if (!applied.accepted) {
            return {
              ...prev,
              [roomId]: {
                ...latest,
                collabNextSeq: Math.max(latest.collabNextSeq ?? 1, created.event.sequence + 1),
              },
            };
          }
          return {
            ...prev,
            [roomId]: {
              ...applied.room,
              collabNextSeq: Math.max(latest.collabNextSeq ?? 1, created.event.sequence + 1),
            },
          };
        });
        setComposerNotice(null);

        if (!stateRef.current.allPeersOffline && meshRef.current) {
          const sendRes = await sendControlAndDataAcrossTransports(
            meshRef.current,
            baseRoom,
            me.authorId,
            created.packet,
          );
          const lanRes = sendRes.lan;
          if (!lanRes.ok && !sendRes.p2pAnyDelivered) {
            setComposerNotice(
              `Saved pin/task change locally, but LAN broadcast failed (${lanRes.error}); peers will catch up on reconnect.`,
            );
          } else if (getConnectedPeerCount(baseRoom, me.authorId) > 0) {
            pulseSync(roomId);
          }
        }
      });
    collabPublishQueueRef.current.set(roomId, run);
  }

  function togglePinnedTask(message: Message) {
    const room = stateRef.current.rooms[message.roomId];
    const me = stateRef.current.identity;
    if (!room || !me) return;
    const exists = Boolean(room.pinnedTasks?.[message.id]?.exists);
    if (exists) {
      enqueueCollabPublish(message.roomId, {
        kind: 'task',
        messageId: message.id,
        action: 'remove',
      });
      return;
    }
    const defaultAssignee =
      room.members[message.authorId]?.status === 'active' ? message.authorId : me.authorId;
    enqueueCollabPublish(message.roomId, {
      kind: 'task',
      messageId: message.id,
      action: 'create',
      assignedTo: defaultAssignee,
      status: 'To do',
    });
  }

  function updatePinnedTask(messageId: string, patch: Partial<PinnedTask>, roomId?: RoomId) {
    const targetRoomId = roomId ?? stateRef.current.activeRoomId;
    if (!targetRoomId) return;
    if (patch.assignedTo === undefined && patch.status === undefined) return;
    enqueueCollabPublish(targetRoomId, {
      kind: 'task',
      messageId,
      action: 'update',
      ...(patch.assignedTo !== undefined ? { assignedTo: patch.assignedTo } : {}),
      ...(patch.status !== undefined ? { status: patch.status } : {}),
    });
  }

  function removePinnedTask(messageId: string, roomId?: RoomId) {
    const targetRoomId = roomId ?? stateRef.current.activeRoomId;
    if (!targetRoomId) return;
    enqueueCollabPublish(targetRoomId, {
      kind: 'task',
      messageId,
      action: 'remove',
    });
  }

  const [activeRoomId, setActiveRoomId] = useState<RoomId | null>(null);
  const [diagnostics, setDiagnostics] = useState<DiagnosticsCounters>(INITIAL_DIAGNOSTICS);
  const [discoveryStage, setDiscoveryStage] = useState<DiscoveryStage>('mdns');
  const [simNet, setSimNet] = useState<SimNetSettings>({
    dropRatePercent: 0,
    partitioned: false,
    autoReplyEnabled: false,
  });
  const [allPeersOffline, setAllPeersOffline] = useState(false);
  const [syncingRooms, setSyncingRooms] = useState<Record<RoomId, boolean>>({});

  // UI overlays & composer state
  const [rightPanelOpen, setRightPanelOpen] = useState(true);
  const [rightPanelTab, setRightPanelTab] = useState<'info' | 'pins' | 'files'>('info');
  const [roomHeaderMenuOpen, setRoomHeaderMenuOpen] = useState(false);
  const [selectedFileId, setSelectedFileId] = useState<string | null>(null);
  const [windowWidth, setWindowWidth] = useState(() =>
    typeof window !== 'undefined' ? window.innerWidth : 1280,
  );
  // Phone layout state (viewport < 768px). The desktop multi-column layout is
  // untouched: these only drive the mobile room-list / drawer flow.
  const [mobileRoomListOpen, setMobileRoomListOpen] = useState(true);
  const [mobilePanelOpen, setMobilePanelOpen] = useState(false);
  const [commandPaletteOpen, setCommandPaletteOpen] = useState(false);
  const [shortcutsOpen, setShortcutsOpen] = useState(false);
  const [searchOpen, setSearchOpen] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
  const [draft, setDraft] = useState('');
  const [codeMode, setCodeMode] = useState(false);
  const [codeLanguage, setCodeLanguage] = useState('rust');
  const [copiedInvite, setCopiedInvite] = useState(false);
  const [composerNotice, setComposerNotice] = useState<string | null>(null);
  const [replyTargetByRoom, setReplyTargetByRoom] = useState<Record<RoomId, ReplyReference | null>>({});
  const [highlightedMessageId, setHighlightedMessageId] = useState<string | null>(null);
  const [dragActive, setDragActive] = useState(false);
  const [nowTick, setNowTick] = useState(() => Date.now());

  // Missing messages held by simulated peers for gap healing demonstration
  const heldGapMessagesRef = useRef<Record<RoomId, Message[]>>({});
  const failedJoinAttemptsRef = useRef<number>(0);
  const failedJoinCooldownUntilRef = useRef<number>(0);
  const joinRateLimiterRef = useRef<JoinAttemptRateLimiter>(new JoinAttemptRateLimiter());
  const authenticatedReplayCacheRef = useRef<AuthenticatedReplayCache>(
    new AuthenticatedReplayCache(),
  );
  const pendingJoinResolversRef = useRef<
    Map<
      string,
      (res: { ok: true; roomId: string } | { ok: false; kind: 'wrong-code'; message: string }) => void
    >
  >(new Map());
  // Join code & optional expected host fingerprint keyed by request id (never transmitted).
  const pendingJoinMetaRef = useRef<
    Map<
      string,
      {
        canonicalCode: string;
        expectedHostId: AuthorId | null;
        expectedHostFingerprint: string | null;
        cancelTimeout?: () => void;
        /** v2 SPAKE2 join state captured from the verified `join_challenge`. */
        pake?: {
          roomId: RoomId;
          epoch: Epoch;
          hostNonceHex: string;
          joinerShareHex: string;
          hostShareHex: string;
          joinerSharedPointHex: string;
        };
      }
    >
  >(new Map());
  // Host-side pending SPAKE2 challenges keyed `${joinerId}:${requestId}`.
  const pendingJoinChallengesRef = useRef<
    Map<
      string,
      {
        roomId: RoomId;
        epoch: Epoch;
        joinerId: AuthorId;
        request: JoinRequestPacket;
        hostNonceHex: string;
        hostSecretScalarHex: string;
        hostShareHex: string;
        joinerFingerprint: string;
        expiresAtMs: number;
        /** Host confirmation MAC to attach to the approved `join_accept`. */
        keyConfirmBHex?: string;
      }
    >
  >(new Map());
  // Consumed host approval request ids (enforces one-time approval consumption).
  const approvedJoinRequestIdsRef = useRef<Set<string>>(new Set());
  // Host-side queue of incoming verified PAKE requests awaiting explicit user approval.
  const [pendingJoinApprovals, setPendingJoinApprovals] = useState<
    Array<{
      requestId: string;
      roomId: RoomId;
      roomName: string;
      request: JoinRequestPacket;
      joinerFingerprint: string;
      receivedAtMs: number;
      expiresAtMs: number;
      /** True when the request arrived over P2P (cross-network), not LAN. */
      viaP2p?: boolean;
    }>
  >([]);
  // Joiner-side pending host public-key fingerprint confirmation prior to admitting keys.
  const [pendingHostVerification, setPendingHostVerification] = useState<
    (PendingHostVerification & { packet: JoinAcceptPacket; canonicalCode: string }) | null
  >(null);
  const pendingHostVerificationRef = useRef(pendingHostVerification);
  pendingHostVerificationRef.current = pendingHostVerification;
  const [selfFingerprint, setSelfFingerprint] = useState<string>('');
  const [activeRoomHostFingerprint, setActiveRoomHostFingerprint] = useState<string>('');
  // Bounded automatic retry counter for unacknowledged key rotations: `${roomId}:${epoch}` -> attempts.
  const rotationRetryCountRef = useRef<Map<string, number>>(new Map());
  // Tracks peer liveness timeouts and sync cooldowns without causing persistence churn.
  const syncCoordinatorRef = useRef<PeerSyncCoordinator>(new PeerSyncCoordinator());
  // In-flight per-message retry lock preventing duplicate concurrent send/retry attempts.
  const retryingMessagesRef = useRef<Set<string>>(new Set());
  // Per-room lock preventing concurrent member removals / key rotations.
  const removingRoomsRef = useRef<Set<RoomId>>(new Set());
  // Bounded relay-side forwarding queue: accepted encrypted frames awaiting a
  // reachable final recipient, with bounded retries. Never a message store.
  const relayForwarderRef = useRef<PeerRelayForwarder>(new PeerRelayForwarder());
  // Frames this peer originated via peer relay, for matching relay receipts.
  const relayedFramesRef = useRef<Map<string, { roomId: RoomId; targetId: AuthorId }>>(new Map());
  // Throttles coordinated hole-punch dials: one proactive hello per author per
  // discovery window.
  const proactiveDialAtByAuthorRef = useRef<Map<AuthorId, number>>(new Map());
  // Serializes async workspace encryption & persistence writes to prevent stale overwrites.
  const persistQueueRef = useRef<Promise<void>>(Promise.resolve());
  // Encrypted LAN file transfer session manager and UI snapshot state.
  const fileTransferManagerRef = useRef<FileTransferManager>(new FileTransferManager());
  const inFlightFileWindowsRef = useRef<
    Map<string, { roomId: RoomId; senderId: AuthorId; stallRetries: number }>
  >(new Map());
  const peerBulkTcpAddrsRef = useRef<Record<AuthorId, string>>({});
  const lastTransferUiSyncMsRef = useRef<Record<string, number>>({});
  const [pendingOutgoingFile, setPendingOutgoingFile] = useState<
    (ValidatedOutgoingFile & {
      roomId: RoomId;
      patchSummary?: GitPatchSummary;
      secretScan?: SecretScanResult;
    }) | null
  >(null);
  const [pendingSecretMessage, setPendingSecretMessage] = useState<{
    roomId: RoomId;
    kind: MessageKind;
    body: string;
    scan: SecretScanResult;
  } | null>(null);
  const [pendingLocalhostRequests, setPendingLocalhostRequests] = useState<LocalhostShareSession[]>([]);
  const [activeLocalhostShares, setActiveLocalhostShares] = useState<LocalhostShareSession[]>([]);
  const [composerLabKind, setComposerLabKind] = useState<'normal' | 'lab_announcement' | 'lab_submission'>('normal');
  const [labAnnouncementTitle, setLabAnnouncementTitle] = useState('');
  const [labAssignmentId, setLabAssignmentId] = useState('lab-1');
  const [transferViews, setTransferViews] = useState<Record<string, TransferProgressView>>({});
  const [nativeRuntimeInfo, setNativeRuntimeInfo] = useState<NativeRuntimeInfo | null>(null);
  const nativeBulkTcpPortRef = useRef<number | null>(null);
  nativeBulkTcpPortRef.current = nativeRuntimeInfo?.bulkTcpPort ?? null;
  const nativeEndpointIdRef = useRef<string | null>(null);
  nativeEndpointIdRef.current = nativeRuntimeInfo?.endpointId ?? null;
  const nativeRelayUrlRef = useRef<string | null>(null);
  nativeRelayUrlRef.current = nativeRuntimeInfo?.relayUrls?.[0] ?? null;
  const nativeDirectAddrsRef = useRef<string[]>([]);
  nativeDirectAddrsRef.current = nativeRuntimeInfo?.directAddrs ?? [];
  const peerP2pEndpointsRef = useRef<Record<AuthorId, PeerEndpointHint>>({});
  const peerEndpointDirectoryRef = useRef(new PeerEndpointDirectory());
  const pendingJoinEndpointHintsRef = useRef<Record<AuthorId, string>>({});
  const pendingControlQueueRef = useRef(new PendingControlQueue());
  const pendingControlFlushTimerRef = useRef<number | null>(null);
  const peerHintRefreshAtRef = useRef<Record<AuthorId, number>>({});
  const lastPeerHintDiscoveryAtRef = useRef(0);
  const requestPeerHintDiscoveryRef = useRef<() => void>(() => {});
  const [relayConfigState, setRelayConfigState] = useState<RelayConfig>({
    mode: 'default_public',
    customRelayUrls: [],
  });

  const [rendezvousServer, setRendezvousServer] = useState<string>('');
  const [rendezvousCustomCaPem, setRendezvousCustomCaPem] = useState<string>('');
  const [rendezvousStatus, setRendezvousStatus] = useState<string | null>(null);
  const lastRendezvousAnnounceAtRef = useRef<number>(0);
  const lastRendezvousSignatureRef = useRef<string>('');
  const lastRendezvousLookupAtRef = useRef<number>(0);
  const rendezvousRoomCursorRef = useRef<number>(0);
  const rendezvousCooldownUntilRef = useRef<number>(0);
  const lastNetworkTransitionAtRef = useRef<number>(0);
  const lastResumeAtRef = useRef<number>(0);
  const prevLanInterfaceSigRef = useRef<string>('');
  const [resourceProfile, setResourceProfile] = useState<ResourceProfile>('good_network');
  const [peerTransportSnapshots, setPeerTransportSnapshots] = useState<PeerTransportSnapshot[]>([]);
  const [consumedInviteTokens, setConsumedInviteTokens] = useState<Set<string>>(() => {
    try {
      const raw = typeof localStorage !== 'undefined' ? localStorage.getItem('devchat:consumed_qr_invites') : null;
      if (raw) {
        const parsed = JSON.parse(raw);
        if (Array.isArray(parsed)) {
          return new Set(parsed.filter((v): v is string => typeof v === 'string').slice(-256));
        }
      }
    } catch {
      // ignore storage failures
    }
    return new Set();
  });
  const consumedInviteTokensRef = useRef<Set<string>>(consumedInviteTokens);
  consumedInviteTokensRef.current = consumedInviteTokens;
  const markQrInviteConsumed = useCallback((token?: string | null) => {
    if (!token) return;
    setConsumedInviteTokens((prev) => {
      if (prev.has(token)) return prev;
      const next = new Set(Array.from(prev).slice(-255));
      next.add(token);
      consumedInviteTokensRef.current = next;
      try {
        localStorage.setItem('devchat:consumed_qr_invites', JSON.stringify(Array.from(next)));
      } catch {
        // ignore storage failures
      }
      return next;
    });
  }, []);
  const [nativeAdapters, setNativeAdapters] = useState<NetworkInterfaceCandidate[] | null>(null);
  const prevAllPeersOfflineRef = useRef<boolean>(false);
  const meshRef = useRef<BrowserLanMesh | null>(null);
  const pendingPersistAckRef = useRef<PendingPersistAckItem[]>([]);
  const deferredSpoolRef = useRef<SpooledRecordInput[]>([]);
  const deferredOverflowRef = useRef<boolean>(false);
  const spooledBootRecoveredRef = useRef<boolean>(false);
  const spooledBootPrunedRef = useRef<boolean>(false);
  const spooledBootInFlightRef = useRef<boolean>(false);
  const spooledBootCursorRef = useRef<SpoolSweepCursor>({ afterMs: null, afterSpoolId: null });
  const spooledRetryCountRef = useRef<number>(0);
  const [spoolRecoveryTick, setSpoolRecoveryTick] = useState<number>(0);

  /** Durable ACK intent constants. */
  const DURABLE_ACK_INTENT_KEY = DURABLE_ACK_INTENT_STORAGE_KEY;
  const DURABLE_ACK_MAX_ATTEMPTS = 10;
  const DURABLE_ACK_BASE_RETRY_MS = 5_000;
  const DURABLE_ACK_MAX_RETRY_MS = 60_000;
  const DURABLE_ACK_TTL_MS = 7 * 24 * 60 * 60 * 1000; // 7 days

  const [durableAckIntents, setDurableAckIntents] = useState<DurableAckIntent[]>(() => {
    try {
      const raw = typeof localStorage !== 'undefined' ? localStorage.getItem(DURABLE_ACK_INTENT_KEY) : null;
      if (raw) {
        const parsed = JSON.parse(raw);
        if (Array.isArray(parsed)) {
          return parsed.filter((v): v is DurableAckIntent =>
            v && typeof v.key === 'string' && typeof v.roomId === 'string' && typeof v.messageId === 'string'
          );
        }
      }
    } catch {
      // ignore storage failures
    }
    return [];
  });
  const durableAckIntentsRef = useRef<DurableAckIntent[]>(durableAckIntents);
  durableAckIntentsRef.current = durableAckIntents;

  /** Persistent outbox state. */
  const [outbox, setOutbox] = useState<OutboxMessage[]>(() => loadOutbox());
  const outboxRef = useRef<OutboxMessage[]>(outbox);
  outboxRef.current = outbox;

  /** Tracks last outbound send time per message for ACK latency telemetry. */
  const messageSentAtRef = useRef<Map<string, number>>(new Map());

  /** Save outbox to localStorage and refresh outbox health counters. */
  const persistOutbox = useCallback((newOutbox: OutboxMessage[]) => {
    outboxRef.current = newOutbox;
    setOutbox(newOutbox);
    saveOutbox(newOutbox);
    const now = Date.now();
    let pending = 0;
    let failed = 0;
    for (const msg of newOutbox) {
      if (msg.attempts >= msg.maxAttempts || now - msg.createdAtMs >= msg.ttlMs) failed += 1;
      else pending += 1;
    }
    setDiagnostics((d) => ({ ...d, outboxPending: pending, outboxFailed: failed }));
  }, []);

  /** Record a local send attempt timestamp for ACK latency telemetry. */
  const noteMessageSent = useCallback((messageId: string, atMs: number) => {
    const map = messageSentAtRef.current;
    map.set(messageId, atMs);
    if (map.size > 256) {
      const oldest = map.keys().next();
      if (!oldest.done) map.delete(oldest.value);
    }
  }, []);

  /**
   * Record a P2P dial result without exposing peer addresses or raw error text.
   * Counters track attempted/delivered/failed/timeout dials; the bounded
   * timeline gets one privacy-safe event with the normalized path/reason.
   */
  const recordP2pSendOutcome = useCallback(
    (
      peerId: string,
      res: { ok: boolean; error?: string; transports?: { nativeP2p?: string } },
      lane: string = 'control',
    ) => {
      const pathKind = res.ok ? res.transports?.nativeP2p : undefined;
      const reason = res.ok ? undefined : normalizeDiagnosticReason(res.error);
      const timedOut = !res.ok && /timeout|timed out|deadline/i.test(res.error ?? '');
      setDiagnostics((d) => {
        let next = incrementDiagnostics(
          d,
          res.ok
            ? { p2pDelivered: 1 }
            : { p2pFailed: 1, ...(timedOut ? { p2pTimeouts: 1 } : {}) },
        );
        if (!res.ok) {
          next = updateDiagnosticFields(next, { lastTransportErrorCode: res.error });
        }
        return appendDiagnosticTimeline(next, {
          stage: 'p2p_dial',
          direction: 'out',
          peerRef: peerId,
          lane,
          ...(pathKind ? { pathKind } : {}),
          ...(reason ? { reason } : {}),
        });
      });
    },
    [],
  );

  // Seed truthful outbox health counters from any outbox persisted across restart.
  useEffect(() => {
    const now = Date.now();
    const total = outboxRef.current.length;
    const failed = outboxRef.current.filter(
      (m) => m.attempts >= m.maxAttempts || now - m.createdAtMs >= m.ttlMs,
    ).length;
    if (total > 0) {
      setDiagnostics((d) => ({ ...d, outboxPending: total - failed, outboxFailed: failed }));
    }
  }, []);

  const logEndRef = useRef<HTMLDivElement>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const searchInputRef = useRef<HTMLInputElement>(null);

  // Refs for fresh state inside BroadcastChannel & timer callbacks
  const stateRef = useRef({
    identity,
    rooms,
    activeRoomId,
    screen,
    diagnostics,
    allPeersOffline,
    notificationPrefs,
    secretScanPrefs,
    relayConfigState,
    rendezvousServer,
    rendezvousCustomCaPem,
    resourceProfile,
  });
  stateRef.current = {
    identity,
    rooms,
    activeRoomId,
    screen,
    diagnostics,
    allPeersOffline,
    notificationPrefs,
    secretScanPrefs,
    relayConfigState,
    rendezvousServer,
    rendezvousCustomCaPem,
    resourceProfile,
  };

  // Apply theme to document root
  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
    document.documentElement.classList.toggle('dark', theme === 'dark');
  }, [theme]);

  // Responsive window tracking
  useEffect(() => {
    const onResize = () => setWindowWidth(window.innerWidth);
    window.addEventListener('resize', onResize);
    return () => window.removeEventListener('resize', onResize);
  }, []);

  // 1-second timer for Invite Mode countdown
  useEffect(() => {
    const id = window.setInterval(() => setNowTick(Date.now()), 1000);
    return () => window.clearInterval(id);
  }, []);

  // Derive local public-key fingerprint for host display and verification.
  useEffect(() => {
    if (!identity || !isValidEcP256PublicJwk(identity.publicKeyJwk)) {
      setSelfFingerprint('');
      return;
    }
    let cancelled = false;
    void computePublicKeyFingerprint(identity.publicKeyJwk).then((fp) => {
      if (!cancelled) setSelfFingerprint(fp);
    });
    return () => {
      cancelled = true;
    };
  }, [identity]);

  // Derive the active room owner's public-key fingerprint for RoomSettingsScreen.
  const currentActiveRoom = activeRoomId ? rooms[activeRoomId] : undefined;
  const activeOwnerPubJwk = currentActiveRoom?.members[currentActiveRoom.ownerId]?.publicKeyJwk;
  useEffect(() => {
    if (!currentActiveRoom) {
      setActiveRoomHostFingerprint('');
      return;
    }
    if (!activeOwnerPubJwk || !isValidEcP256PublicJwk(activeOwnerPubJwk)) {
      setActiveRoomHostFingerprint(
        currentActiveRoom.ownerId === identity?.authorId ? selfFingerprint : '',
      );
      return;
    }
    let cancelled = false;
    void computePublicKeyFingerprint(activeOwnerPubJwk).then((fp) => {
      if (!cancelled) setActiveRoomHostFingerprint(fp);
    });
    return () => {
      cancelled = true;
    };
  }, [currentActiveRoom, activeOwnerPubJwk, identity?.authorId, selfFingerprint]);

  const runWorkspaceBoot = useCallback(async (isCancelled?: () => boolean) => {
    try {
      const result = await loadProtectedWorkspace({
        isTauri: isTauriRuntime(),
        storageKey: STORAGE_KEY,
        storage: localStorage,
        loadNative: loadNativeWorkspaceResult,
        saveNative: saveNativeWorkspaceResult,
        verifyIdentity: true,
      });
      if (isCancelled?.()) return;

      if (result.status === 'ok') {
        const parsed = JSON.parse(result.workspaceJson) as PersistedWorkspace;
        if (parsed.identity && parsed.rooms) {
          const identityCheck = await validateLocalIdentityIntegrity(parsed.identity);
          if (isCancelled?.()) return;
          if (!identityCheck.ok) {
            setStorageRecovery({
              reason: 'identity_mismatch',
              message:
                'Your saved DevChat identity could not be verified. Your existing data has not been replaced. Restore your original identity or create a new account.',
              dataPreserved: true,
            });
            setIdentity(null);
            setReady(true);
            return;
          }
          const verifiedIdentity = identityCheck.identity;
          const reconciled = reconcileWorkspaceOnRestart(
            parsed,
            verifiedIdentity.authorId,
            Date.now(),
          );
          const reconciledRooms: Record<RoomId, RoomData> = {};
          for (const [rId, room] of Object.entries(reconciled.workspace.rooms)) {
            reconciledRooms[rId] = sanitizeSelfMemberInRoom(
              reconcileRoomCollaborationOnRestart(room, verifiedIdentity.authorId),
              verifiedIdentity,
            );
          }

          // One-time best-effort migration of any legacy local-only pins/tasks into signed room state,
          // then scrub legacy plaintext localStorage keys so pin/task data lives only in sealed storage.
          try {
            const legacyPinsRaw = localStorage.getItem('devchat-pinned-messages-v1');
            const legacyTasksRaw = localStorage.getItem('devchat-pinned-tasks-v1');
            if (legacyPinsRaw || legacyTasksRaw) {
              const legacyPins = legacyPinsRaw
                ? (JSON.parse(legacyPinsRaw) as Record<string, unknown>)
                : {};
              const legacyTasks = legacyTasksRaw
                ? (JSON.parse(legacyTasksRaw) as Array<{
                    roomId?: unknown;
                    messageId?: unknown;
                    assignedTo?: unknown;
                    status?: unknown;
                  }>)
                : [];
              for (const [rId, msgIds] of Object.entries(legacyPins)) {
                const room = reconciledRooms[rId];
                if (!room || !Array.isArray(msgIds)) continue;
                if (Object.keys(room.pinnedMessages ?? {}).length > 0) continue;
                for (const mId of msgIds) {
                  if (typeof mId === 'string' && room.messages[mId]) {
                    const res = await createSignedCollabEvent({
                      room: reconciledRooms[rId],
                      senderIdentity: reconciled.workspace.identity,
                      op: { kind: 'pin', messageId: mId, pinned: true },
                    });
                    if (res.ok) reconciledRooms[rId] = res.room;
                  }
                }
              }
              for (const t of Array.isArray(legacyTasks) ? legacyTasks : []) {
                if (
                  !t ||
                  typeof t.roomId !== 'string' ||
                  typeof t.messageId !== 'string' ||
                  typeof t.assignedTo !== 'string'
                ) {
                  continue;
                }
                const room = reconciledRooms[t.roomId];
                if (!room || !room.messages[t.messageId]) continue;
                if (room.pinnedTasks?.[t.messageId]) continue;
                const safeAssignee =
                  room.members[t.assignedTo]?.status === 'active'
                    ? t.assignedTo
                    : reconciled.workspace.identity.authorId;
                const safeStatus: PinnedTaskStatus =
                  t.status === 'Done' || t.status === 'In progress' ? t.status : 'To do';
                const res = await createSignedCollabEvent({
                  room: reconciledRooms[t.roomId],
                  senderIdentity: reconciled.workspace.identity,
                  op: {
                    kind: 'task',
                    messageId: t.messageId,
                    action: 'create',
                    assignedTo: safeAssignee,
                    status: safeStatus,
                  },
                });
                if (res.ok) reconciledRooms[t.roomId] = res.room;
              }
              localStorage.removeItem('devchat-pinned-messages-v1');
              localStorage.removeItem('devchat-pinned-tasks-v1');
            }
          } catch {
            localStorage.removeItem('devchat-pinned-messages-v1');
            localStorage.removeItem('devchat-pinned-tasks-v1');
          }

          setStorageRecovery(null);
          setPersistenceError(
            reconciled.warnings.length > 0 ? reconciled.warnings.join(' ') : null,
          );
          setConfirmResetChecked(false);
          setTheme(reconciled.workspace.theme ?? 'dark');
          setNotificationPrefs(
            reconciled.workspace.notificationPrefs ?? DEFAULT_NOTIFICATION_PREFS,
          );
          setSecretScanPrefs(
            reconciled.workspace.secretScanPrefs ?? DEFAULT_SECRET_SCAN_PREFS,
          );
          const restoredRelay: RelayConfig = reconciled.workspace.relayConfig ?? {
            mode: 'default_public',
            customRelayUrls: [],
          };
          setRelayConfigState(restoredRelay);
          if (isTauriRuntime() && restoredRelay.mode !== 'default_public') {
            void configureNativeP2pRelay(restoredRelay)
              .then((eid) => {
                setDiagnostics((d) => {
                  let next = updateDiagnosticFields(d, {
                    lastTransportErrorCode: eid ? null : 'config_invalid',
                  });
                  if (!eid) next = incrementDiagnostics(next, { relayConfigErrors: 1 });
                  return appendDiagnosticTimeline(next, {
                    stage: 'relay_config',
                    direction: 'local',
                    reason: eid ? 'configured' : 'relay_config_invalid',
                    relayUrlConfigured:
                      restoredRelay.mode === 'default_public' || restoredRelay.customRelayUrls.length > 0,
                  });
                });
              })
              .catch(() => {
                setDiagnostics((d) =>
                  appendDiagnosticTimeline(incrementDiagnostics(d, { relayConfigErrors: 1 }), {
                    stage: 'relay_config',
                    direction: 'local',
                    reason: 'config_invalid',
                  }),
                );
              });
          }
          const restoredRendezvous =
            validateRendezvousServerHostPort(reconciled.workspace.rendezvousServer ?? '') ??
            getConfiguredDefaultRendezvousEndpoint();
          setRendezvousServer(restoredRendezvous);
          const restoredCa = validateCustomCaPemInput(
            reconciled.workspace.rendezvousCustomCaPem ?? '',
          );
          setRendezvousCustomCaPem(restoredCa.ok ? restoredCa.pem : '');
          setIdentity({
            ...reconciled.workspace.identity,
            listenAddr: sanitizePersistedListenAddr(reconciled.workspace.identity.listenAddr),
          });
          setRooms(reconciledRooms);
          setActiveRoomId(
            reconciled.workspace.activeRoomId ??
              Object.keys(reconciledRooms)[0] ??
              null,
          );
          setDiagnostics({
            ...INITIAL_DIAGNOSTICS,
            ...sanitizeDiagnosticsCounters(reconciled.workspace.diagnostics),
          });
          if (reconciled.recoveredPendingCount > 0 || reconciled.preservedFailedCount > 0) {
            setComposerNotice(
              `Restored ${reconciled.recoveredPendingCount} pending (auto-retrying) and ${reconciled.preservedFailedCount} failed message(s) across restart.`,
            );
          }
          setReady(true);
          return;
        }
        setStorageRecovery({
          reason: 'corrupted_workspace',
          message:
            'Stored workspace data is missing required identity or room fields. Your existing data has been preserved.',
          dataPreserved: true,
        });
        setIdentity(null);
        setReady(true);
        return;
      }

      if (result.status === 'recovery_required') {
        setStorageRecovery({
          reason: result.reason,
          message: result.message,
          dataPreserved: result.dataPreserved,
        });
        setIdentity(null);
        setReady(true);
        return;
      }
    } catch (err) {
      if (isCancelled?.()) return;
      setStorageRecovery({
        reason: 'corrupted_workspace',
        message:
          err instanceof Error
            ? `Unable to load protected local workspace: ${err.message}`
            : 'Unable to load protected local workspace. Existing data has been preserved.',
        dataPreserved: true,
      });
      setIdentity(null);
      setReady(true);
      return;
    }

    // First launch (truly empty storage): wait for the user to choose a display name.
    if (!isCancelled?.()) {
      setStorageRecovery(null);
      setIdentity(null);
      setRooms({});
      setActiveRoomId(null);
      setDiagnostics(INITIAL_DIAGNOSTICS);
      setScreen('first-run');
      setReady(true);
    }
  }, []);

  // Load persisted workspace (Rust SQLite + Windows DPAPI in Tauri, or AES-GCM sealed storage in browser)
  useEffect(() => {
    let cancelled = false;
    void runWorkspaceBoot(() => cancelled);
    return () => {
      cancelled = true;
    };
  }, [runWorkspaceBoot]);

  const buildSelfHelloPacket = useCallback(
    (me: LocalIdentity, activeRooms: RoomData[]): LanWirePacket => {
      const directAddrs = sanitizeDirectSocketAddrs(nativeDirectAddrsRef.current);
      return {
        type: 'hello',
        senderId: me.authorId,
        displayName: me.displayName,
        roomIds: activeRooms.map((r) => r.roomId).slice(0, MAX_HELLO_ROOMS),
        publicKeyJwk: me.publicKeyJwk,
        ...(nativeBulkTcpPortRef.current ? { bulkTcpPort: nativeBulkTcpPortRef.current } : {}),
        ...(nativeEndpointIdRef.current ? { endpointId: nativeEndpointIdRef.current } : {}),
        ...(nativeRelayUrlRef.current ? { relayUrl: nativeRelayUrlRef.current } : {}),
        ...(directAddrs.length > 0 ? { directAddrs } : {}),
      };
    },
    [],
  );

  const getP2pHintForPeer = useCallback((authorId: AuthorId): PeerEndpointHint | undefined => {
    const cached = peerP2pEndpointsRef.current[authorId];
    const dirEntry = peerEndpointDirectoryRef.current.getCandidate(authorId);
    if (!cached && !dirEntry) return undefined;
    const endpointId = dirEntry?.endpointId ?? cached?.endpointId;
    if (!endpointId) return undefined;
    const relayUrl = dirEntry?.relayUrl ?? cached?.relayUrl;
    const relayedAddr = dirEntry?.relayedAddr ?? cached?.relayedAddr;
    const directAddrs = sanitizeDirectSocketAddrs([
      ...(dirEntry?.directAddrs ?? []),
      ...(cached?.directAddrs ?? []),
    ]);
    return {
      endpointId,
      ...(relayUrl ? { relayUrl } : {}),
      ...(relayedAddr ? { relayedAddr } : {}),
      ...(directAddrs.length > 0 ? { directAddrs } : {}),
    };
  }, []);

  // One rendezvous lookup per peer per interval fills in a hint that is missing
  // its reachable addresses; without it `connect_and_send` has nothing to dial.
  const refreshPeerP2pHint = useCallback(
    async (authorId: AuthorId): Promise<PeerEndpointHint | undefined> => {
      const current = getP2pHintForPeer(authorId);
      if (!isTauriRuntime() || !current?.endpointId) return current;
      if (sanitizeDirectSocketAddrs(current.directAddrs).length > 0 || current.relayedAddr) {
        return current;
      }
      const now = Date.now();
      if ((peerHintRefreshAtRef.current[authorId] ?? 0) + PEER_HINT_REFRESH_INTERVAL_MS > now) {
        return current;
      }
      peerHintRefreshAtRef.current[authorId] = now;
      const serverAddr = validateRendezvousServerHostPort(stateRef.current.rendezvousServer);
      if (!serverAddr) return current;
      const ann = await lookupNativeRendezvousPeer(
        serverAddr,
        current.endpointId,
        stateRef.current.rendezvousCustomCaPem,
      );
      if (
        !ann ||
        ann.authorId !== authorId ||
        ann.endpointId !== current.endpointId ||
        ann.expiresAtMs <= Date.now()
      ) {
        return current;
      }
      const upserted = peerEndpointDirectoryRef.current.upsertRendezvousAnnouncement({
        announcement: ann,
        expectedEndpointByAuthor: new Map([[authorId, current.endpointId]]),
        nowMs: Date.now(),
      });
      if (!upserted.accepted || !upserted.candidate) return current;
      peerP2pEndpointsRef.current[authorId] = {
        endpointId: upserted.candidate.endpointId,
        ...(upserted.candidate.relayUrl ? { relayUrl: upserted.candidate.relayUrl } : {}),
        ...(upserted.candidate.relayedAddr
          ? { relayedAddr: upserted.candidate.relayedAddr }
          : {}),
        ...(upserted.candidate.directAddrs.length > 0
          ? { directAddrs: upserted.candidate.directAddrs }
          : {}),
      };
      return getP2pHintForPeer(authorId);
    },
    [getP2pHintForPeer],
  );

  const schedulePendingControlFlushRef = useRef<(delayMs?: number) => void>(() => {});

  const flushPendingControl = useCallback(async (): Promise<number> => {
    const mesh = meshRef.current;
    if (!mesh || !isTauriRuntime() || stateRef.current.allPeersOffline) {
      // Keep the outbox bounded even while delivery is paused.
      pendingControlQueueRef.current.pruneExpired(Date.now());
      return 0;
    }
    const due = pendingControlQueueRef.current.due(Date.now());
    if (due.length === 0) {
      const nextDueAtMs = pendingControlQueueRef.current.nextDueAtMs();
      if (nextDueAtMs !== null) {
        schedulePendingControlFlushRef.current(Math.max(500, nextDueAtMs - Date.now()));
      }
      return 0;
    }

    let delivered = 0;
    let needsHintDiscovery = false;
    await Promise.all(
      due.map(async (entry) => {
        pendingControlQueueRef.current.markSending(entry.key);
        const hinted = await refreshPeerP2pHint(entry.targetId);
        const directAddrs = sanitizeDirectSocketAddrs(hinted?.directAddrs);
        if (!hinted?.endpointId || (directAddrs.length === 0 && !hinted.relayedAddr)) {
          needsHintDiscovery = true;
          // No hint/address means no dial was attempted; defer instead of
          // spending retry budget so a slow rendezvous reply still gets a
          // fair chance.
          pendingControlQueueRef.current.markWaitingForHint(entry.key);
          pendingControlQueueRef.current.setHintDiscoveryRequested(entry.key);
          return;
        }
        setDiagnostics((d) => incrementDiagnostics(d, { p2pDials: 1 }));
        const res = await mesh.sendP2p({
          authorId: entry.targetId,
          endpointId: hinted.endpointId,
          relayUrl: hinted.relayUrl ?? null,
          relayedAddr: hinted.relayedAddr ?? null,
          directAddrs,
          lane: 'control',
          packet: entry.packet,
        });
        recordP2pSendOutcome(entry.targetId, res, 'control');
        if (res.ok) {
          delivered += 1;
          pendingControlQueueRef.current.remove(entry.key);
        } else {
          pendingControlQueueRef.current.markAttempt(entry.key, Date.now(), res.error);
        }
      }),
    );

    if (needsHintDiscovery) {
      requestPeerHintDiscoveryRef.current();
    }
    const nextDueAtMs = pendingControlQueueRef.current.nextDueAtMs();
    if (nextDueAtMs !== null) {
      schedulePendingControlFlushRef.current(Math.max(500, nextDueAtMs - Date.now()));
    }
    return delivered;
  }, [recordP2pSendOutcome, refreshPeerP2pHint]);

  schedulePendingControlFlushRef.current = (delayMs = 2_000) => {
    if (pendingControlFlushTimerRef.current !== null) return;
    pendingControlFlushTimerRef.current = window.setTimeout(() => {
      pendingControlFlushTimerRef.current = null;
      void flushPendingControl();
    }, delayMs);
  };

  // Forward messages from one peer to another (peer-to-peer forwarding)
  const forwardMessagesBetweenPeers = useCallback(async (
    roomId: RoomId,
    sourcePeerId: AuthorId,
    targetPeerId: AuthorId,
    messageIds: string[],
  ): Promise<{ forwarded: number; failed: number }> => {
    const room = stateRef.current.rooms[roomId];
    if (!room) return { forwarded: 0, failed: messageIds.length };

    const mesh = meshRef.current;
    if (!mesh || !isTauriRuntime()) return { forwarded: 0, failed: messageIds.length };

    const request: ForwardingRequest = {
      sourcePeerId,
      targetPeerId,
      roomId,
      messageIds,
    };

    const result = await forwardMessages(room, request, async (targetId, packet) => {
      const hint = getP2pHintForPeer(targetId);
      if (!hint?.endpointId) {
        return { ok: false, reason: 'transport_error', error: 'no peer hint' };
      }
      const directAddrs = sanitizeDirectSocketAddrs(hint.directAddrs);
      if (directAddrs.length === 0 && !hint.relayedAddr) {
        return { ok: false, reason: 'transport_error', error: 'no dialable addrs' };
      }
      return mesh.sendP2p({
        authorId: targetId,
        endpointId: hint.endpointId,
        relayUrl: hint.relayUrl ?? null,
        relayedAddr: hint.relayedAddr ?? null,
        directAddrs,
        lane: 'control',
        packet,
      });
    });
    return result;
  }, [getP2pHintForPeer]);

  const queuePendingControl = useCallback((packet: LanWirePacket, targetId: AuthorId): boolean => {
    const entry = pendingControlQueueRef.current.enqueue(packet, targetId, Date.now());
    if (!entry) {
      setDiagnostics((d) =>
        appendDiagnosticTimeline(
          incrementDiagnostics(d, { p2pQueueFull: 1 }),
          {
            stage: 'control_queue_full',
            direction: 'out',
            peerRef: targetId,
            lane: 'control',
            reason: 'queue_full',
          },
        ),
      );
      return false;
    }
    setDiagnostics((d) =>
      appendDiagnosticTimeline(
        incrementDiagnostics(d, { p2pQueued: 1 }),
        {
          stage: 'p2p_queued',
          direction: 'out',
          peerRef: targetId,
          lane: 'control',
          reason: 'queued',
        },
      ),
    );
    schedulePendingControlFlushRef.current();
    return true;
  }, []);

  // Peer relay send: when direct P2P fails, try to send via an eligible relay peer
  const sendViaPeerRelay = useCallback(
    async (
      mesh: BrowserLanMesh,
      room: RoomData,
      senderId: AuthorId,
      targetId: AuthorId,
      packet: LanWirePacket,
    ): Promise<{ ok: boolean; relayPeerId?: string; error?: string }> => {
      if (!isTauriRuntime()) return { ok: false, error: 'Tauri runtime unavailable' };
      if (!identity) return { ok: false, error: 'Local identity unavailable' };
      
      // Find eligible relay peers: active desktop members in the same room (not sender, not target)
      const relayCandidates = Object.values(room.members).filter((m) => 
        m.id !== senderId && 
        m.id !== targetId && 
        m.status === 'active'
      );
      
      if (relayCandidates.length === 0) {
        return { ok: false, error: 'No eligible relay peers in room' };
      }
      
      // Try each relay candidate until one works
      for (const relayPeer of relayCandidates) {
        // Check if relay peer has a P2P hint
        const relayHint = getP2pHintForPeer(relayPeer.id);
        if (!relayHint?.endpointId) continue;

        const directAddrs = sanitizeDirectSocketAddrs(relayHint.directAddrs);
        if (directAddrs.length === 0 && !relayHint.relayedAddr) continue;

        const unsigned = {
          version: 1,
          roomId: room.roomId,
          senderId,
          targetId,
          relayPeerId: relayPeer.id,
          hopCount: 1,
          frameId: `${senderId}:${targetId}:${Date.now()}:${Math.random().toString(36).slice(2, 9)}`,
          opaquePayloadJson: JSON.stringify(packet),
          epoch: room.currentEpoch ?? 1,
        };

        try {
          // Sign the envelope with the sender's identity key so the relay can
          // authenticate the origin before forwarding it.
          const signatureHex = await signPeerRelayEnvelope(identity!.privateKeyJwk, unsigned);
          const relayPacket: LanWirePacket = {
            type: 'peer_relay',
            ...unsigned,
            signatureHex,
          };
          setDiagnostics((d) => incrementDiagnostics(d, { p2pDials: 1 }));
          const res = await mesh.sendP2p({
            authorId: relayPeer.id,
            endpointId: relayHint.endpointId,
            relayUrl: relayHint.relayUrl ?? null,
            relayedAddr: relayHint.relayedAddr ?? null,
            directAddrs,
            lane: 'control',
            packet: relayPacket,
          });
          recordP2pSendOutcome(relayPeer.id, res, 'relay');
          if (res.ok) {
            // Track the frame so the relay's signed receipt can be matched to
            // this origin. Acceptance is NOT delivery: the message stays in
            // 'sent' until the recipient's authenticated ACK arrives.
            relayedFramesRef.current.set(unsigned.frameId, {
              roomId: room.roomId,
              targetId,
            });
            if (relayedFramesRef.current.size > 128) {
              const oldest = relayedFramesRef.current.keys().next();
              if (!oldest.done) relayedFramesRef.current.delete(oldest.value);
            }
            return { ok: true, relayPeerId: relayPeer.id };
          }
        } catch {
          // Try the next relay candidate.
        }
      }
      
      return { ok: false, error: 'All relay candidates failed' };
    },
    [getP2pHintForPeer, identity, recordP2pSendOutcome],
  );

  const fanoutControlP2p = useCallback(
    async (
      mesh: BrowserLanMesh,
      targets: AuthorId[],
      packet: LanWirePacket,
      excludePeerId?: AuthorId,
    ): Promise<{
      attempted: number;
      delivered: number;
      pending: number;
      relayed: number;
      lastPathKind?: TransportPathKind;
      /** Per-target P2P results for truthful reporting. */
      targetResults: { targetId: string; ok: boolean; pathKind?: TransportPathKind; error?: string; queued: boolean }[];
    }> => {
      if (!isTauriRuntime() || stateRef.current.allPeersOffline) {
        return { attempted: 0, delivered: 0, pending: 0, relayed: 0, targetResults: [] };
      }
      const selfId = stateRef.current.identity?.authorId;
      if (!selfId) {
        return { attempted: 0, delivered: 0, pending: 0, relayed: 0, targetResults: [] };
      }
      const uniqueTargets = Array.from(new Set(targets)).filter(
        (id) => id !== excludePeerId && id !== selfId,
      );
      let attempted = 0;
      let delivered = 0;
      let pending = 0;
      let relayed = 0;
      let lastPathKind: TransportPathKind | undefined;
      // Without a rendezvous directory a missing hint can never be filled, so
      // hold-on-to-it queueing would only collect dead entries. LAN delivery
      // (the preferred path) still happens in that configuration.
      // Relay only through members of the room this packet belongs to. Control
      // packets such as `hello` carry no room, so fall back to a room with
      // active remote members.
      const packetRoomId =
        'roomId' in packet
          ? packet.roomId
          : 'summary' in packet && packet.summary && 'roomId' in packet.summary
            ? (packet.summary as { roomId?: string }).roomId
            : undefined;
      const activeRoom = packetRoomId
        ? stateRef.current.rooms[packetRoomId]
        : Object.values(stateRef.current.rooms).find(
            (r) => Object.values(r.members).some((m) => m.id !== selfId && m.status === 'active'),
          );
      
      // Check if rendezvous is configured for hint discovery.
      const canDiscoverHints = Boolean(
        validateRendezvousServerHostPort(stateRef.current.rendezvousServer),
      );
      
      const targetResults: { targetId: string; ok: boolean; pathKind?: TransportPathKind; error?: string; queued: boolean }[] = [];
      await Promise.all(
        uniqueTargets.map(async (peerId) => {
          let hint = getP2pHintForPeer(peerId);
          if (!hint?.endpointId) {
            // Never drop a control packet because the hint has not arrived yet:
            // keep it queued and ask discovery to fill in the gap.
            if (queuePendingControl(packet, peerId)) {
              pending += 1;
              targetResults.push({ targetId: peerId, ok: false, queued: true, error: 'no hint' });
              if (canDiscoverHints) {
                requestPeerHintDiscoveryRef.current();
              }
            }
            return;
          }
          if (
            sanitizeDirectSocketAddrs(hint.directAddrs).length === 0 &&
            !hint.relayedAddr
          ) {
            hint = (await refreshPeerP2pHint(peerId)) ?? hint;
          }
          const directAddrs = sanitizeDirectSocketAddrs(hint.directAddrs);
          if (directAddrs.length === 0 && !hint.relayedAddr) {
            // Endpoint known but nothing dialable yet: hold the packet instead
            // of letting the transport reject it immediately.
            if (queuePendingControl(packet, peerId)) {
              pending += 1;
              targetResults.push({ targetId: peerId, ok: false, queued: true, error: 'no dialable addrs' });
              if (canDiscoverHints) {
                requestPeerHintDiscoveryRef.current();
              }
            }
            return;
          }
          attempted += 1;
          setDiagnostics((d) => incrementDiagnostics(d, { p2pDials: 1 }));
          const res = await mesh.sendP2p({
            authorId: peerId,
            endpointId: hint.endpointId,
            relayUrl: hint.relayUrl ?? null,
            relayedAddr: hint.relayedAddr ?? null,
            directAddrs,
            lane: 'control',
            packet,
          });
          recordP2pSendOutcome(peerId, res, 'control');
          if (res.ok) {
            delivered += 1;
            if (res.transports.nativeP2p) {
              lastPathKind = res.transports.nativeP2p;
            }
            targetResults.push({ targetId: peerId, ok: true, pathKind: res.transports.nativeP2p, queued: false });
          } else {
            // Direct P2P failed - try peer relay as fallback
            if (activeRoom) {
              const relayResult = await sendViaPeerRelay(mesh, activeRoom, selfId, peerId, packet);
              if (relayResult.ok) {
                // Relay ACCEPTANCE is tracked separately from delivery:
                // only the recipient's authenticated ACK establishes delivery.
                relayed += 1;
                lastPathKind = 'peer_relay';
                targetResults.push({ targetId: peerId, ok: true, pathKind: 'peer_relay', queued: false });
              } else {
                if (queuePendingControl(packet, peerId)) {
                  pending += 1;
                  targetResults.push({ targetId: peerId, ok: false, queued: true, error: relayResult.error });
                }
              }
            } else {
              if (queuePendingControl(packet, peerId)) {
                pending += 1;
                targetResults.push({ targetId: peerId, ok: false, queued: true, error: 'no active room for relay' });
              }
            }
          }
        }),
      );
      if (pending > 0 && canDiscoverHints) {
        requestPeerHintDiscoveryRef.current();
      }
      return { attempted, delivered, pending, relayed, lastPathKind, targetResults };
    },
    [getP2pHintForPeer, queuePendingControl, recordP2pSendOutcome, refreshPeerP2pHint, sendViaPeerRelay],
  );

  const sendControlEverywhere = useCallback(
    async (
      mesh: BrowserLanMesh | null,
      packet: LanWirePacket,
      targetIds: AuthorId[],
      excludePeerId?: AuthorId,
    ): Promise<CombinedSendResult> => {
      if (!mesh) {
        const emptyResult: CombinedSendResult = {
          lan: { ok: false, reason: 'transport_error', error: 'Transport mesh is unavailable.' },
          p2pTargets: [],
          p2pAnyDelivered: false,
          p2pAnyPending: false,
        };
        return emptyResult;
      }
      const [lanRes, p2pRes] = await Promise.all([
        mesh.send(packet),
        fanoutControlP2p(mesh, targetIds, packet, excludePeerId),
      ]);
      const p2pTargets: P2pTargetResult[] = p2pRes.targetResults.map((tr) => ({
        targetId: tr.targetId,
        ok: tr.ok,
        pathKind: tr.pathKind,
        error: tr.error,
        queued: tr.queued,
      }));
      const p2pAnyDelivered = p2pTargets.some((tr) => tr.ok && !tr.queued);
      const p2pAnyPending = p2pTargets.some((tr) => tr.queued);
      const p2pPathKind = p2pTargets.find((tr) => tr.ok && !tr.queued && tr.pathKind)?.pathKind;
      // Return combined result with both LAN and per-target P2P results.
      // This prevents LAN local success from masking P2P failures.
      return {
        lan: lanRes,
        p2pTargets,
        p2pAnyDelivered,
        p2pAnyPending,
        p2pPathKind,
      };
    },
    [fanoutControlP2p],
  );

  const sendControlAndDataAcrossTransports = useCallback(
    async (
      mesh: BrowserLanMesh,
      room: RoomData,
      senderId: AuthorId,
      packet: LanWirePacket,
    ): Promise<CombinedSendResult> => {
      const targetIds = Object.values(room.members)
        .filter((m) => m.id !== senderId && m.status === 'active')
        .map((m) => m.id);
      
      return sendControlEverywhere(mesh, packet, targetIds);
    },
    [sendControlEverywhere],
  );

  const runRendezvousRoomDiscovery = useCallback(
    async (activeRooms: RoomData[], force: boolean = false) => {
      if (!isTauriRuntime()) return;
      const me = stateRef.current.identity;
      if (!me || stateRef.current.allPeersOffline || activeRooms.length === 0) return;
      const serverAddr = validateRendezvousServerHostPort(stateRef.current.rendezvousServer);
      if (!serverAddr) return;

      const now = Date.now();
      const expiredAuthors = peerEndpointDirectoryRef.current.pruneExpiredAuthors(now);
      for (const expiredId of expiredAuthors) {
        delete peerP2pEndpointsRef.current[expiredId];
      }
      if (!force && now < rendezvousCooldownUntilRef.current) return;

      const needsDiscovery =
        force ||
        activeRooms.some((room) =>
          Object.values(room.members).some(
            (m) =>
              m.id !== me.authorId &&
              m.status === 'active' &&
              (m.presence !== 'connected' ||
                peerEndpointDirectoryRef.current.needsRefresh(m.id, now)),
          ),
        );
      if (!needsDiscovery) return;
      if (!force && now - lastRendezvousLookupAtRef.current < 20_000) return;
      lastRendezvousLookupAtRef.current = now;

      const authorizedAuthors = new Set<string>();
      const expectedEndpointByAuthor = new Map<string, string>();
      for (const room of activeRooms) {
        for (const m of Object.values(room.members)) {
          if (m.id !== me.authorId && m.status === 'active') {
            authorizedAuthors.add(m.id);
            const knownHint = peerP2pEndpointsRef.current[m.id];
            if (knownHint?.endpointId) {
              expectedEndpointByAuthor.set(m.id, knownHint.endpointId);
            }
          }
        }
      }

      const customCaPem = stateRef.current.rendezvousCustomCaPem;
      const { batch, nextCursor } = selectRoomsForRendezvousDiscovery(
        activeRooms,
        stateRef.current.activeRoomId,
        rendezvousRoomCursorRef.current,
      );
      rendezvousRoomCursorRef.current = nextCursor;

      const roomTagToRoomId = new Map<string, string>();
      let proactiveDialsThisRound = 0;
      for (const room of batch) {
        const tag = await deriveBlindedRoomTag(room.roomId);
        roomTagToRoomId.set(tag, room.roomId);
        const lookupStartedAtMs = Date.now();
        setDiagnostics((d) => incrementDiagnostics(d, { rendezvousLookupAttempts: 1 }));
        let announcements: Awaited<ReturnType<typeof lookupNativeRendezvousRoom>> = [];
        try {
          announcements = await lookupNativeRendezvousRoom(serverAddr, tag, customCaPem);
        } catch {
          setDiagnostics((d) => {
            const next = incrementDiagnostics(d, { rendezvousLookupFailures: 1 });
            return appendDiagnosticTimeline(next, {
              stage: 'error',
              direction: 'local',
              roomRef: room.roomId,
              durationMs: Date.now() - lookupStartedAtMs,
              reason: 'rendezvous_failed',
            });
          });
          continue;
        }
        setDiagnostics((d) => {
          const next = incrementDiagnostics(d, {
            rendezvousLookupHits: announcements.length > 0 ? 1 : 0,
          });
          return appendDiagnosticTimeline(next, {
            stage: 'rendezvous_lookup',
            direction: 'local',
            roomRef: room.roomId,
            durationMs: Date.now() - lookupStartedAtMs,
            reason: announcements.length > 0 ? 'ready' : 'no_hint',
            count: announcements.length,
          });
        });
        for (const ann of announcements) {
          if (ann.authorId === me.authorId) continue;
          const upserted = peerEndpointDirectoryRef.current.upsertRendezvousAnnouncement({
            announcement: ann,
            authorizedAuthors,
            expectedEndpointByAuthor,
            roomTagToRoomId,
            nowMs: Date.now(),
          });
          if (upserted.accepted && upserted.candidate) {
            const isNewDiscovery =
              !peerP2pEndpointsRef.current[upserted.candidate.authorId];
            peerP2pEndpointsRef.current[upserted.candidate.authorId] = {
              endpointId: upserted.candidate.endpointId,
              ...(upserted.candidate.relayUrl ? { relayUrl: upserted.candidate.relayUrl } : {}),
              ...(upserted.candidate.relayedAddr
                ? { relayedAddr: upserted.candidate.relayedAddr }
                : {}),
              ...(upserted.candidate.directAddrs.length > 0
                ? { directAddrs: upserted.candidate.directAddrs }
                : {}),
            };
            // Coordinated hole punching: when a room peer is newly discovered
            // or their endpoint addresses changed (e.g. Wi-Fi <-> cellular switch),
            // dial them immediately with an authenticated hello. Their client
            // dials us the same way on their next discovery round, so both NAT
            // mappings form inside the same window instead of waiting for user
            // traffic. Bounded: at most four proactive dials per discovery pass.
            if ((isNewDiscovery || upserted.changed) && proactiveDialsThisRound < 4) {
              proactiveDialsThisRound += 1;
              const lastDial = proactiveDialAtByAuthorRef.current.get(
                upserted.candidate.authorId,
              );
              if (lastDial === undefined || Date.now() - lastDial > 30_000) {
                proactiveDialAtByAuthorRef.current.set(
                  upserted.candidate.authorId,
                  Date.now(),
                );
                if (proactiveDialAtByAuthorRef.current.size > 64) {
                  const oldest = proactiveDialAtByAuthorRef.current.keys().next();
                  if (!oldest.done) proactiveDialAtByAuthorRef.current.delete(oldest.value);
                }
                const dialTargets = activeRooms.some((r) =>
                  Object.values(r.members).some(
                    (m) => m.id === upserted.candidate!.authorId && m.status === 'active',
                  ),
                )
                  ? [upserted.candidate.authorId]
                  : [];
                if (dialTargets.length > 0) {
                  void sendControlEverywhere(
                    meshRef.current,
                    buildSelfHelloPacket(me, activeRooms),
                    dialTargets,
                  );
                  const peerPunchAddrs = sanitizeDirectSocketAddrs(
                    upserted.candidate.directAddrs,
                  );
                  const localPunchAddrs = sanitizeDirectSocketAddrs(
                    nativeDirectAddrsRef.current,
                  );
                  if (
                    isTauriRuntime() &&
                    nativeEndpointIdRef.current &&
                    peerPunchAddrs.length > 0 &&
                    localPunchAddrs.length > 0
                  ) {
                    const coordRoom = activeRooms.find(
                      (r) => r.members[upserted.candidate!.authorId]?.status === 'active',
                    );
                    const sessionId = createPunchSessionId('disc');
                    void coordinateNativeP2pPunchSession({
                      sessionId,
                      directAddrs: peerPunchAddrs,
                      startDelayMs: PUNCH_COORD_DEFAULT_DELAY_MS,
                      durationMs: PUNCH_COORD_DEFAULT_DURATION_MS,
                    });
                    void buildSignedPunchCoordPacket({
                      identity: me,
                      targetId: upserted.candidate.authorId,
                      roomId: coordRoom?.roomId,
                      sessionId,
                      phase: 'offer',
                      endpointId: nativeEndpointIdRef.current,
                      relayUrl: nativeRelayUrlRef.current,
                      directAddrs: localPunchAddrs,
                      startDelayMs: PUNCH_COORD_DEFAULT_DELAY_MS,
                      durationMs: PUNCH_COORD_DEFAULT_DURATION_MS,
                    })
                      .then((punchOffer) =>
                        sendControlEverywhere(meshRef.current, punchOffer, dialTargets),
                      )
                      .catch(() => {
                        void cancelNativeP2pPunchSession(sessionId);
                      });
                  }
                }
              }
            }
            void flushPendingControl();
          }
        }
      }
    },
    [flushPendingControl],
  );

  // Lets the pending-control flush ask for fresh peer announcements without a
  // direct reference cycle between the two callbacks. Forced discovery is
  // throttled so a permanently missing hint cannot hammer the directory.
  requestPeerHintDiscoveryRef.current = () => {
    const me = stateRef.current.identity;
    if (!me) return;
    const now = Date.now();
    if (now - lastPeerHintDiscoveryAtRef.current < PEER_HINT_REFRESH_INTERVAL_MS) return;
    lastPeerHintDiscoveryAtRef.current = now;
    const activeRooms = Object.values(stateRef.current.rooms).filter(
      (r) => r.members[me.authorId]?.status === 'active',
    );
    if (activeRooms.length === 0) return;
    void runRendezvousRoomDiscovery(activeRooms, true);
  };

  const runRendezvousAnnounce = useCallback(async (force: boolean = false) => {
    if (!isTauriRuntime()) return;
    const me = stateRef.current.identity;
    if (!me || stateRef.current.allPeersOffline) return;
    const serverAddr = validateRendezvousServerHostPort(stateRef.current.rendezvousServer);
    if (!serverAddr) return;
    const endpointId = nativeEndpointIdRef.current;
    if (!endpointId) return;

    const now = Date.now();
    if (!force && now < rendezvousCooldownUntilRef.current) return;

    const activeRooms = Object.values(stateRef.current.rooms).filter(
      (r) => r.members[me.authorId]?.status === 'active',
    );
    const roomTags = await buildRendezvousRoomTags({
      rooms: activeRooms,
      selfAuthorId: me.authorId,
      nowMs: now,
    });
    const directAddrs = sanitizeDirectSocketAddrs(nativeDirectAddrsRef.current);
    const relayUrl = nativeRelayUrlRef.current;
    const customCaPem = stateRef.current.rendezvousCustomCaPem;

    // Publishing an announcement with no reachable address only teaches peers an
    // unusable hint. Wait for the transport watcher (LAN interface or STUN
    // reflexive candidate) to report at least one dialable address.
    if (directAddrs.length === 0) {
      setRendezvousStatus('Waiting for a reachable P2P address before announcing.');
      return;
    }

    const signature = `${serverAddr}|${customCaPem.length}|${endpointId}|${relayUrl ?? ''}|${directAddrs.join(',')}|${roomTags.join(',')}`;

    if (
      !force &&
      signature === lastRendezvousSignatureRef.current &&
      now - lastRendezvousAnnounceAtRef.current < RENDEZVOUS_DEFAULT_TTL_MS - 45_000
    ) {
      return;
    }

    const announceStartedAtMs = Date.now();
    setDiagnostics((d) =>
      incrementDiagnostics(
        appendDiagnosticTimeline(d, {
          stage: 'rendezvous_announce',
          direction: 'local',
          reason: 'queued',
          count: directAddrs.length,
        }),
        { rendezvousAnnounceAttempts: 1 },
      ),
    );
    const res = await announceNativeRendezvous({
      serverAddr,
      authorId: me.authorId,
      directAddrs,
      roomTags,
      ttlMs: RENDEZVOUS_DEFAULT_TTL_MS,
      customCaPem,
    });
    setDiagnostics((d) => {
      let next = incrementDiagnostics(
        d,
        res.ok ? { rendezvousAnnounceSuccesses: 1 } : { rendezvousAnnounceFailures: 1 },
      );
      if (!res.ok) next = updateDiagnosticFields(next, { lastTransportErrorCode: res.error });
      return appendDiagnosticTimeline(next, {
        stage: res.ok ? 'rendezvous_announce' : 'error',
        direction: 'local',
        durationMs: Date.now() - announceStartedAtMs,
        reason: res.ok ? 'ready' : 'rendezvous_failed',
        ...(res.ok ? { count: res.announcement.directAddrs.length } : {}),
      });
    });
    if (res.ok) {
      lastRendezvousSignatureRef.current = signature;
      lastRendezvousAnnounceAtRef.current = Date.now();
      rendezvousCooldownUntilRef.current = 0;
      setRendezvousStatus(
        `Announced (${res.announcement.directAddrs.length} direct addr${res.announcement.directAddrs.length === 1 ? '' : 's'}) via ${serverAddr}`,
      );
    } else {
      rendezvousCooldownUntilRef.current = Date.now() + 20_000;
      setRendezvousStatus(
        `Rendezvous announce failed (${res.error}); LAN & cached paths remain active.`,
      );
    }
  }, []);

  const markAllRoomsForHandoff = useCallback((meId: AuthorId, nowMs: number) => {
    setRooms((prev) => {
      let changed = false;
      const next: Record<RoomId, RoomData> = {};
      for (const [id, room] of Object.entries(prev)) {
        const updated = syncCoordinatorRef.current.markConnectedPeersForHandoff(room, meId, nowMs);
        if (updated !== room) changed = true;
        next[id] = updated;
      }
      return changed ? next : prev;
    });
  }, []);

  // Live native LAN interface + UDP port polling (tracks Wi-Fi switches and IP changes without hardcoding)
  const refreshLanReachability = useCallback(async () => {
    if (!isTauriRuntime()) return;
    const [info, adapters] = await Promise.all([
      getNativeRuntimeInfo(),
      listNativeWindowsAdapters(),
    ]);
    if (info) {
      setNativeRuntimeInfo(info);
      if (!stateRef.current.rendezvousServer && info.defaultRendezvousServer) {
        const validated = validateRendezvousServerHostPort(info.defaultRendezvousServer);
        if (validated) {
          setRendezvousServer(validated);
        }
      }
    }
    if (adapters) {
      setNativeAdapters(adapters);
      const sig = `${info?.lanIp ?? ''}|${adapters.map((a) => `${a.name}:${a.ipv4}:${a.isUp}`).join(',')}`;
      const prevSig = prevLanInterfaceSigRef.current;
      prevLanInterfaceSigRef.current = sig;
      if (prevSig && prevSig !== sig) {
        const now = Date.now();
        lastNetworkTransitionAtRef.current = now;
        setDiagnostics((d) =>
          appendDiagnosticTimeline(
            updateDiagnosticFields(
              incrementDiagnostics(d, { networkPollDetectedChanges: 1 }),
              { lastNetworkTransitionAtMs: now },
            ),
            { stage: 'network_change', direction: 'local', reason: 'network_changed' },
          ),
        );
        const me = stateRef.current.identity;
        if (me) {
          markAllRoomsForHandoff(me.authorId, now);
        }
        void notifyNativeNetworkChanged();
      }
    }
  }, [markAllRoomsForHandoff]);

  const refreshLanAndPeerSnapshots = useCallback(async () => {
    await refreshLanReachability();
    if (isTauriRuntime()) {
      const snaps = await getNativePeerConnections();
      setPeerTransportSnapshots(snaps);
    }
  }, [refreshLanReachability]);

  useEffect(() => {
    if (!isTauriRuntime()) return;
    void refreshLanAndPeerSnapshots();
    const bootFollowup = window.setTimeout(() => void refreshLanAndPeerSnapshots(), 600);
    const pollIntervalMs = resourceProfile === 'good_network' ? 15_000 : 35_000;
    const interval = window.setInterval(() => {
      void refreshLanAndPeerSnapshots();
      // Periodic safety net: retry queued control messages even if no status
      // event fires (e.g. the peer hint arrives from a later rendezvous poll).
      void flushPendingControl();
    }, pollIntervalMs);
    const onNetworkChange = () => void refreshLanReachability();
    window.addEventListener('focus', onNetworkChange);
    window.addEventListener('online', onNetworkChange);
    window.addEventListener('offline', onNetworkChange);

    let unlistenP2pStatus: (() => void) | null = null;
    let unlistenNetChanged: (() => void) | null = null;
    let unlistenLifecycle: (() => void) | null = null;
    let cancelled = false;

    void subscribeNativeP2pStatus((status) => {
      if (cancelled) return;
      if (status.endpointId) nativeEndpointIdRef.current = status.endpointId;
      if (status.directAddrs) nativeDirectAddrsRef.current = status.directAddrs;
      // Clear a stale relay hint when the transport stops advertising one;
      // otherwise hello packets keep publishing an address nobody can dial.
      if (status.relayUrls !== undefined) {
        nativeRelayUrlRef.current = status.relayUrls[0] ?? null;
      }
      setNativeRuntimeInfo((prev) =>
        prev
          ? {
              ...prev,
              p2pReady: status.ready,
              ...(status.endpointId !== undefined ? { endpointId: status.endpointId } : {}),
              ...(status.directAddrs !== undefined ? { directAddrs: status.directAddrs } : {}),
              ...(status.relayUrls !== undefined ? { relayUrls: status.relayUrls } : {}),
              ...(status.error !== undefined ? { p2pError: status.error } : {}),
            }
          : prev,
      );
      setDiagnostics((d) =>
        updateDiagnosticFields(d, {
          turnStatus: deriveTurnStatus(
            stateRef.current.relayConfigState.mode,
            status.relayUrls,
            status.error ?? null,
          ),
          stunStatus: deriveStunStatus(status.directAddrs, status.error ?? null),
          ...(status.error ? { lastTransportErrorCode: status.error } : {}),
        }),
      );
      if (status.ready) {
        void runRendezvousAnnounce(false);
        // A ready endpoint (or a refreshed address list) can make queued
        // control messages deliverable.
        void flushPendingControl();
      }
    }).then((unlisten) => {
      if (cancelled) unlisten?.();
      else unlistenP2pStatus = unlisten;
    });

    void subscribeNativeNetworkChanged((payload) => {
      if (cancelled) return;
      const networkChangedAtMs = Date.now();
      lastNetworkTransitionAtRef.current = networkChangedAtMs;
      setDiagnostics((d) =>
        appendDiagnosticTimeline(
          updateDiagnosticFields(
            incrementDiagnostics(d, { networkChangeEvents: 1 }),
            { lastNetworkTransitionAtMs: networkChangedAtMs },
          ),
          {
            stage: 'network_change',
            direction: 'local',
            reason: 'network_changed',
            directAddrCount: payload.directAddrs?.length ?? 0,
            relayUrlConfigured: (payload.relayUrls?.length ?? 0) > 0,
          },
        ),
      );
      setNativeAdapters(payload.interfaces);
      if (payload.directAddrs) nativeDirectAddrsRef.current = payload.directAddrs;
      if (payload.relayUrls !== undefined) {
        nativeRelayUrlRef.current = payload.relayUrls[0] ?? null;
      }
      setNativeRuntimeInfo((prev) =>
        prev
          ? {
              ...prev,
              ...(payload.directAddrs !== undefined ? { directAddrs: payload.directAddrs } : {}),
              ...(payload.relayUrls !== undefined ? { relayUrls: payload.relayUrls } : {}),
            }
          : prev,
      );
      const me = stateRef.current.identity;
      if (me) {
        const activeRooms = Object.values(stateRef.current.rooms).filter(
          (r) => r.members[me.authorId]?.status === 'active',
        );
        // Addresses cached before the interface change are likely stale, so
        // allow an immediate hint refresh and rediscovery for every peer.
        peerHintRefreshAtRef.current = {};
        lastPeerHintDiscoveryAtRef.current = 0;
        void runRendezvousAnnounce(true);
        void runRendezvousRoomDiscovery(activeRooms, true);
        void flushPendingControl();
      }
    }).then((unlisten) => {
      if (cancelled) unlisten?.();
      else unlistenNetChanged = unlisten;
    });

    // Android lifecycle events (foreground/background)
    void subscribeNativeLifecycle((payload) => {
      if (cancelled) return;
      const state = payload.state;
      const now = Date.now();
      lastNetworkTransitionAtRef.current = now;
      if (state === 'foreground') {
        // App came to foreground - refresh everything
        const me = stateRef.current.identity;
        if (me) {
          const activeRooms = Object.values(stateRef.current.rooms).filter(
            (r) => r.members[me.authorId]?.status === 'active',
          );
          // Clear hint cache to force fresh discovery
          peerHintRefreshAtRef.current = {};
          lastPeerHintDiscoveryAtRef.current = 0;
          // Re-arm outbox on connectivity recovery
          if (outboxRef.current.length > 0) {
            persistOutbox(rearmOutboxOnConnectivity(outboxRef.current, now));
          }
          void runRendezvousAnnounce(true);
          void runRendezvousRoomDiscovery(activeRooms, true);
          void flushPendingControl();
        }
      } else if (state === 'background') {
        // App went to background - could pause non-essential work
        // but keep outbox and spool for recovery
      }
    }).then((unlisten) => {
      if (cancelled) unlisten?.();
      else unlistenLifecycle = unlisten;
    });

    return () => {
      cancelled = true;
      window.clearTimeout(bootFollowup);
      window.clearInterval(interval);
      window.removeEventListener('focus', onNetworkChange);
      window.removeEventListener('online', onNetworkChange);
      window.removeEventListener('offline', onNetworkChange);
      unlistenP2pStatus?.();
      unlistenNetChanged?.();
      unlistenLifecycle?.();
    };
  }, [
    refreshLanReachability,
    refreshLanAndPeerSnapshots,
    resourceProfile,
    runRendezvousAnnounce,
    runRendezvousRoomDiscovery,
    flushPendingControl,
  ]);

  // Announce immediately whenever endpoint becomes ready, directAddrs/relays change, or active rooms change.
  useEffect(() => {
    if (!ready || !identity || allPeersOffline || !isTauriRuntime()) return;
    if (!nativeRuntimeInfo?.endpointId || !rendezvousServer) return;
    void runRendezvousAnnounce(false);
  }, [
    ready,
    identity,
    allPeersOffline,
    rendezvousServer,
    nativeRuntimeInfo?.endpointId,
    nativeRuntimeInfo?.directAddrs,
    nativeRuntimeInfo?.relayUrls,
    rooms,
    runRendezvousAnnounce,
  ]);

  // Look up active room members immediately when opening or switching to a room.
  useEffect(() => {
    if (!ready || !identity || !activeRoomId || allPeersOffline || !isTauriRuntime()) return;
    if (!rendezvousServer) return;
    const active = stateRef.current.rooms[activeRoomId];
    if (!active || active.members[identity.authorId]?.status !== 'active') return;
    void runRendezvousRoomDiscovery([active], true);
  }, [ready, identity, activeRoomId, allPeersOffline, rendezvousServer, runRendezvousRoomDiscovery]);

  useEffect(() => {
    if (
      isTauriRuntime() &&
      (screen === 'create' || screen === 'room-settings' || screen === 'diagnostics')
    ) {
      void refreshLanReachability();
    }
  }, [screen, refreshLanReachability]);

  const lanReachability = useMemo(
    () =>
      resolveReachableLanAddresses({
        isTauri: isTauriRuntime(),
        runtimeInfo: nativeRuntimeInfo,
        adapters: nativeAdapters,
      }),
    [nativeRuntimeInfo, nativeAdapters],
  );

  // Keep identity.listenAddr synchronized with the real bound LAN interface and port
  useEffect(() => {
    if (!ready || !identity) return;
    const resolvedAddr = lanReachability.primaryAddr ?? '';
    const currentSanitized = sanitizePersistedListenAddr(identity.listenAddr);
    if (currentSanitized !== identity.listenAddr || currentSanitized !== resolvedAddr) {
      setIdentity((prev) => (prev ? { ...prev, listenAddr: resolvedAddr } : prev));
    }
  }, [ready, identity, lanReachability.primaryAddr]);

  /** Persist durable ACK intents to localStorage. */
  const persistDurableAckIntents = useCallback((intents: DurableAckIntent[]) => {
    try {
      localStorage.setItem(DURABLE_ACK_INTENT_KEY, JSON.stringify(intents));
    } catch {
      // ignore storage failures
    }
  }, []);

  /** Create durable ACK intent for a received message. */
  const createDurableAckIntent = useCallback((
    roomId: RoomId,
    targetId: AuthorId,
    messageId: string,
    epoch: Epoch,
    sequence: Sequence,
    spoolId?: string
  ): DurableAckIntent => {
    const key = `${roomId}:${messageId}`;
    const now = Date.now();
    return {
      key,
      roomId,
      messageId,
      targetId,
      epoch,
      sequence,
      spoolId,
      createdAtMs: now,
      attempts: 0,
      nextRetryAtMs: now,
      maxAttempts: DURABLE_ACK_MAX_ATTEMPTS,
    };
  }, []);

  /** Send ACK for a durable intent and update its retry state. */
  const sendDurableAck = useCallback(async (intent: DurableAckIntent, mesh: BrowserLanMesh, identity: LocalIdentity) => {
    try {
      const ack = await buildMessageAckPacket({
        roomId: intent.roomId,
        targetId: intent.targetId,
        messageId: intent.messageId,
        epoch: intent.epoch,
        sequence: intent.sequence,
        senderIdentity: identity,
      });
      const res = await sendControlEverywhere(mesh, ack, [intent.targetId]);
      const ok = res.lan.ok || res.p2pAnyDelivered;
      const ackAtMs = Date.now();
      setDiagnostics((d) => {
        let next = incrementDiagnostics(d, ok ? { ackSent: 1 } : { ackSendFailed: 1 });
        next = updateDiagnosticFields(next, {
          lastAckSentAtMs: ackAtMs,
          ...(ok ? {} : { lastTransportErrorCode: res.lan.ok ? 'transport_error' : res.lan.error }),
        });
        return appendDiagnosticTimeline(next, {
          stage: ok ? 'ack_sent' : 'ack_send_failed',
          direction: 'out',
          roomRef: intent.roomId,
          messageRef: intent.messageId,
          peerRef: intent.targetId,
          lane: 'ack',
          pathKind: res.lan.ok ? 'lan_ok' : res.p2pAnyDelivered ? 'p2p_ok' : 'transport_error',
          ...(ok ? { reason: 'ready' } : { reason: res.lan.ok ? 'transport_error' : res.lan.error }),
        });
      });
      return ok;
    } catch {
      setDiagnostics((d) =>
        appendDiagnosticTimeline(incrementDiagnostics(d, { ackSendFailed: 1 }), {
          stage: 'ack_send_failed',
          direction: 'out',
          roomRef: intent.roomId,
          messageRef: intent.messageId,
          peerRef: intent.targetId,
          lane: 'ack',
          reason: 'ack_failed',
        }),
      );
      return false;
    }
  }, [sendControlEverywhere]);

  // Persist workspace to Rust SQLite + DPAPI (Tauri) or sealed browser storage (never duplicate plaintext in localStorage)
  useEffect(() => {
    if (!ready || !identity || storageRecovery) return;
    try {
      const payload: PersistedWorkspace = {
        theme,
        identity,
        rooms,
        activeRoomId,
        diagnostics,
        notificationPrefs,
        secretScanPrefs,
        relayConfig: relayConfigState,
        ...(rendezvousServer ? { rendezvousServer } : {}),
        ...(rendezvousCustomCaPem ? { rendezvousCustomCaPem } : {}),
      };
      const serialized = JSON.stringify(payload);
      persistQueueRef.current = persistQueueRef.current
        .then(async () => {
          const res = await saveProtectedWorkspace(serialized, {
            isTauri: isTauriRuntime(),
            storageKey: STORAGE_KEY,
            storage: localStorage,
            loadNative: loadNativeWorkspaceResult,
            saveNative: saveNativeWorkspaceResult,
          });
          if (!res.ok) {
            const msg = res.error || 'Failed to save workspace securely.';
            setPersistenceError(msg);
            setComposerNotice(msg);
            // Critical durability rule: NEVER ACK or clear spool if durable persistence failed.
          } else {
            setPersistenceError(null);
            const ackBatch = pendingPersistAckRef.current.splice(0);
            const activeId = stateRef.current.identity;
            const currentMesh = meshRef.current;
            const offline = stateRef.current.allPeersOffline;
            const now = Date.now();
            const newIntents: DurableAckIntent[] = [];
            for (const item of ackBatch) {
              if (item.spoolId && isTauriRuntime()) {
                const spoolAckedOk = await ackNativeSpooledMessage(item.spoolId);
                if (spoolAckedOk) {
                  setDiagnostics((d) =>
                    appendDiagnosticTimeline(incrementDiagnostics(d, { spoolAcked: 1 }), {
                      stage: 'spool_ack_sent',
                      direction: 'local',
                      roomRef: item.roomId,
                      messageRef: item.messageId,
                      peerRef: item.targetId,
                      reason: 'acked',
                    }),
                  );
                }
              }
              if (
                activeId &&
                currentMesh &&
                !offline &&
                item.targetId !== activeId.authorId
              ) {
                // Create durable ACK intent for retry tracking
                const intent = createDurableAckIntent(
                  item.roomId,
                  item.targetId,
                  item.messageId,
                  item.epoch,
                  item.sequence,
                  item.spoolId
                );
                newIntents.push(intent);
                // Send immediately (fire-and-forget); retries handled by durable intent timer
                void sendDurableAck(intent, currentMesh, activeId);
              }
            }
            if (newIntents.length > 0) {
              const merged = [...durableAckIntentsRef.current, ...newIntents];
              durableAckIntentsRef.current = merged;
              setDurableAckIntents(merged);
              persistDurableAckIntents(merged);
              setDiagnostics((d) => ({ ...d, ackIntentsPending: merged.length }));
            }
          }
        })
        .catch((err) => {
          const detail =
            err instanceof Error
              ? `Local persistence failure: ${err.message}`
              : 'Local persistence failure.';
          setPersistenceError(detail);
          setComposerNotice(detail);
        });
    } catch (err) {
      const detail = `Unable to prepare workspace for saving: ${err instanceof Error ? err.message : String(err)}`;
      setPersistenceError(detail);
      setComposerNotice(detail);
    }
  }, [ready, storageRecovery, theme, identity, rooms, activeRoomId, diagnostics, notificationPrefs, secretScanPrefs, relayConfigState, rendezvousServer, createDurableAckIntent, sendDurableAck, persistDurableAckIntents]);

  const pulseSync = useCallback((roomId: RoomId) => {
    setSyncingRooms((prev) => ({ ...prev, [roomId]: true }));
    window.setTimeout(() => {
      setSyncingRooms((prev) => ({ ...prev, [roomId]: false }));
    }, 900);
  }, []);

  // Keep Rust in-process IncomingVerifier synchronized with active room keys and verified member log state.
  useEffect(() => {
    if (!ready || !isTauriRuntime()) return;
    const snapshots: VerifierRoomSnapshot[] = Object.values(rooms).map((r) => {
      const keys: Record<number, string> = {};
      for (const [epStr, rec] of Object.entries(r.keys)) {
        keys[Number(epStr)] = rec.keyBase64;
      }
      const members: VerifierRoomSnapshot['members'] = {};
      for (const [mId, m] of Object.entries(r.members)) {
        const jwk = m.publicKeyJwk;
        members[mId] = {
          id: m.id,
          displayName: m.displayName,
          status: m.status,
          joinedEpoch: m.joinedEpoch,
          removedEpoch: m.removedEpoch ?? null,
          publicKeyJwk:
            jwk && jwk.kty === 'EC' && jwk.crv === 'P-256' && typeof jwk.x === 'string' && typeof jwk.y === 'string'
              ? { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y }
              : null,
          highestSeq: r.logs[mId]?.highestContiguous ?? 0,
        };
      }
      return {
        roomId: r.roomId,
        currentEpoch: r.currentEpoch,
        keys,
        members,
      };
    });
    void syncNativeVerifierRooms(snapshots);
  }, [ready, rooms]);

  const applySpooledRecoveryPass = useCallback((records: SpooledRecordInput[]) => {
    if (records.length === 0) return;
    setRooms((prev) => {
      const beforeDiag = stateRef.current.diagnostics;
      const outcome = recoverSpooledVerifiedRecords({
        records,
        rooms: prev,
        diagnostics: beforeDiag,
      });
      const processedIds = new Set<string>();
      for (const item of outcome.ackableItems) {
        if (item.spoolId) processedIds.add(item.spoolId);
      }
      for (const badId of outcome.corruptSpoolIds) processedIds.add(badId);
      for (const oldId of outcome.expiredSpoolIds) processedIds.add(oldId);

      const merged = mergeAndDeduplicateDeferredSpool({
        existing: deferredSpoolRef.current,
        incoming: outcome.deferredRecords,
        excludeSpoolIds: processedIds,
      });
      deferredSpoolRef.current = merged.records;
      if (outcome.deferredOverflow || merged.overflowed) {
        deferredOverflowRef.current = true;
      }
      if (outcome.ackableItems.length > 0) {
        pendingPersistAckRef.current.push(...outcome.ackableItems);
      }
      if (outcome.corruptSpoolIds.length > 0 && isTauriRuntime()) {
        for (const badId of outcome.corruptSpoolIds) {
          void ackNativeSpooledMessage(badId);
        }
      }
      if ((outcome.expiredSpoolIds.length > 0 || merged.expiredSpoolIds.length > 0) && isTauriRuntime()) {
        for (const oldId of [...outcome.expiredSpoolIds, ...merged.expiredSpoolIds]) {
          void ackNativeSpooledMessage(oldId);
        }
      }
      const recoveredCount = outcome.ackableItems.length;
      const deferredCount = outcome.deferredRecords.length;
      const corruptCount = outcome.corruptSpoolIds.length;
      const overflowedSpool = outcome.deferredOverflow || merged.overflowed;
      if (
        recoveredCount > 0 ||
        deferredCount > 0 ||
        corruptCount > 0 ||
        overflowedSpool ||
        outcome.diagnostics !== beforeDiag
      ) {
        queueMicrotask(() => {
          setDiagnostics((latest) => {
            let next = applyDiagnosticDelta(latest, beforeDiag, outcome.diagnostics);
            next = incrementDiagnostics(next, {
              ...(recoveredCount > 0 ? { spoolRecovered: recoveredCount } : {}),
              ...(deferredCount > 0 ? { spoolDeferred: deferredCount } : {}),
              ...(overflowedSpool ? { spoolDeferredOverflow: 1 } : {}),
            });
            for (let i = 0; i < corruptCount; i += 1) {
              next = recordRejectedReason(next, 'spool_unreadable');
            }
            const events: DiagnosticTimelineInput[] = [];
            if (recoveredCount > 0) {
              events.push({
                stage: 'ingest_accepted',
                direction: 'local',
                reason: 'spool_recovered',
                count: recoveredCount,
              });
            }
            if (deferredCount > 0) {
              events.push({
                stage: 'spool_deferred',
                direction: 'local',
                reason: 'deferred',
                count: deferredCount,
              });
            }
            if (corruptCount > 0) {
              events.push({
                stage: 'spool_page_unreadable',
                direction: 'local',
                reason: 'spool_unreadable',
                count: corruptCount,
              });
            }
            if (overflowedSpool) {
              events.push({
                stage: 'spool_deferred_overflow',
                direction: 'local',
                reason: 'spool_overflow',
              });
            }
            return events.length > 0 ? appendDiagnosticTimeline(next, events) : next;
          });
        });
      }
      return outcome.rooms;
    });
  }, []);

  // Recover any Rust-verified messages spooled on disk before a previous crash/shutdown using bounded slices and retryable cursor pagination.
  useEffect(() => {
    if (!ready || !identity || !isTauriRuntime() || spooledBootRecoveredRef.current) return;
    let cancelled = false;
    let retryTimer: number | null = null;

    const runSlice = async () => {
      if (cancelled || spooledBootInFlightRef.current || spooledBootRecoveredRef.current) return;
      spooledBootInFlightRef.current = true;
      try {
        if (!spooledBootPrunedRef.current) {
          const pruneRes = await pruneExpiredNativeSpooledMessages(SPOOL_DEFER_MAX_AGE_MS);
          if (cancelled) return;
          if (!pruneRes.ok) {
            spooledRetryCountRef.current += 1;
            const delayMs = Math.min(30_000, 1000 * Math.pow(2, Math.min(spooledRetryCountRef.current - 1, 5)));
            setComposerNotice(`Local spool prune delayed; retrying automatically.`);
            retryTimer = window.setTimeout(() => void runSlice(), delayMs);
            return;
          }
          spooledBootPrunedRef.current = true;
        }

        const sweepRes = await sweepNativeSpoolPages({
          loadPage: loadNativeSpooledMessagesPage,
          initialCursor: spooledBootCursorRef.current,
          pageLimit: 128,
          maxPagesPerSlice: 8,
          isCancelled: () => cancelled,
          onPage: (page) => {
            if (page.unreadableSpoolIds.length > 0) {
              setDiagnostics((d) => {
                let next = incrementDiagnostics(d, {
                  spoolPageUnreadable: page.unreadableSpoolIds.length,
                });
                for (const badId of page.unreadableSpoolIds) {
                  next = recordDrop(next, 'invalid_signature');
                  next = recordRejectedReason(next, 'spool_unreadable');
                  void ackNativeSpooledMessage(badId);
                }
                return appendDiagnosticTimeline(next, {
                  stage: 'spool_page_unreadable',
                  direction: 'local',
                  reason: 'spool_unreadable',
                  count: page.unreadableSpoolIds.length,
                });
              });
            }
            if (page.records.length > 0) {
              applySpooledRecoveryPass(page.records);
            }
          },
        });
        spooledBootCursorRef.current = sweepRes.nextCursor;
        if (cancelled) return;

        if (sweepRes.error) {
          spooledRetryCountRef.current += 1;
          const delayMs = Math.min(30_000, 1000 * Math.pow(2, Math.min(spooledRetryCountRef.current - 1, 5)));
          setComposerNotice(`Recovered ${sweepRes.recordsProcessed} pending messages; retrying remaining recovery.`);
          retryTimer = window.setTimeout(() => void runSlice(), delayMs);
          return;
        }

        if (!sweepRes.completed) {
          // Yield back to UI event loop before continuing the next unbounded cursor slice.
          retryTimer = window.setTimeout(() => void runSlice(), 0);
          return;
        }

        spooledBootRecoveredRef.current = true;
        spooledRetryCountRef.current = 0;
        spooledBootCursorRef.current = { afterMs: null, afterSpoolId: null };
      } finally {
        spooledBootInFlightRef.current = false;
      }
    };

    void runSlice();
    return () => {
      cancelled = true;
      if (retryTimer !== null) {
        window.clearTimeout(retryTimer);
      }
    };
  }, [ready, identity, spoolRecoveryTick, applySpooledRecoveryPass]);

  // Retry deferred spooled entries whenever room membership or epoch keys update, and re-sweep SQLite if deferred cache had overflowed.
  useEffect(() => {
    if (!ready || !isTauriRuntime()) return;
    if (deferredSpoolRef.current.length > 0) {
      const pending = deferredSpoolRef.current.splice(0);
      applySpooledRecoveryPass(pending);
    }
    if (deferredOverflowRef.current && spooledBootRecoveredRef.current && !spooledBootInFlightRef.current) {
      deferredOverflowRef.current = false;
      spooledBootRecoveredRef.current = false;
      spooledBootCursorRef.current = { afterMs: null, afterSpoolId: null };
      setSpoolRecoveryTick((tick) => tick + 1);
    }
  }, [ready, rooms, applySpooledRecoveryPass]);

  // Real multi-tab LAN mesh over BroadcastChannel + Rust Verified Incoming Pipeline in Tauri
  useEffect(() => {
    if (!ready) return;

    const guard = new NetworkPacketGuard({ deferReplayCommit: true });
    const notePeerActivity = (roomId: RoomId, peerId: AuthorId) => {
      const me = stateRef.current.identity;
      const currentRoom = stateRef.current.rooms[roomId];
      const currentMesh = meshRef.current;
      if (!me || !currentRoom) return;
      const now = Date.now();
      const res = syncCoordinatorRef.current.recordPeerActivity(currentRoom, peerId, now);
      if (res.room !== currentRoom || res.reconnected) {
        setRooms((prev) => {
          const latest = prev[roomId];
          if (!latest) return prev;
          const latestRes = syncCoordinatorRef.current.recordPeerActivity(latest, peerId, now);
          const updatedRoom = res.reconnected
            ? requeueUnackedMessagesOnReconnect(latestRes.room, me.authorId, now).room
            : latestRes.room;
          return updatedRoom === latest ? prev : { ...prev, [roomId]: updatedRoom };
        });
      }
      if (
        res.reconnected &&
        currentMesh &&
        !stateRef.current.allPeersOffline &&
        syncCoordinatorRef.current.shouldSendSync(`recon:${roomId}:${peerId}`, now)
      ) {
        if (isTauriRuntime()) {
          void markNativeVerifierSyncActive(roomId);
        }
        void sendControlEverywhere(
          currentMesh,
          {
            type: 'have',
            senderId: me.authorId,
            summary: buildHaveSummary(res.room),
          },
          [peerId],
        );
        void sendControlEverywhere(
          currentMesh,
          createSyncRequest({
            senderId: me.authorId,
            targetId: peerId,
            roomId,
            currentEpoch: res.room.currentEpoch,
            memberLogVersion: res.room.memberLog?.length ?? 0,
          }),
          [peerId],
        );
        for (const unacked of Object.values(res.room.messages)
          .filter(
            (m) =>
              m.authorId === me.authorId &&
              m.epoch === res.room.currentEpoch &&
              (m.deliveryStatus === 'pending' ||
                m.deliveryStatus === 'failed' ||
                (m.deliveryStatus === 'sent' && !(m.ackedBy ?? []).includes(peerId))),
          )
          .sort((a, b) => a.sequence - b.sequence)
          .slice(0, 16)) {
          const prep = prepareDataPacketForSend(me.authorId, roomId, unacked);
          if (prep.ok) {
            void sendControlEverywhere(currentMesh, prep.packet, [peerId]);
          }
        }
        for (const fileId of fileTransferManagerRef.current.listInboundResumableForSender(
          roomId,
          peerId,
        )) {
          void requestMissingFileChunks(roomId, peerId, fileId);
        }
        pulseSync(roomId);
      }
    };
    const mesh = new BrowserLanMesh((pkt: LanWirePacket, meta?: IncomingPacketMeta) => {
      const { identity: me, rooms: currentRooms, activeRoomId: currentActive, screen: currentScreen } =
        stateRef.current;
      if (!me) return;
      if ('senderId' in pkt && pkt.senderId === me.authorId) return;

      if (pkt.type === 'hello') {
        void (async () => {
          let derivedId: string;
          try {
            derivedId = await deriveAuthorId(pkt.publicKeyJwk);
          } catch {
            return;
          }
          if (derivedId !== pkt.senderId) return;
          let verifiedMember = false;
          const verifiedRoomIds: string[] = [];
          for (const roomId of pkt.roomIds.slice(0, MAX_HELLO_ROOMS)) {
            const targetRoom = stateRef.current.rooms[roomId];
            const member = targetRoom?.members[pkt.senderId];
            if (!member || member.status !== 'active') continue;
            if (!sameEcPublicKey(member.publicKeyJwk, pkt.publicKeyJwk)) continue;
            verifiedMember = true;
            verifiedRoomIds.push(roomId);
            notePeerActivity(roomId, pkt.senderId);
          }
          if (verifiedMember && pkt.bulkTcpPort) {
            const sourceIp = extractSourceIp(meta?.sourceAddr);
            if (sourceIp && sourceIp !== '0.0.0.0') {
              peerBulkTcpAddrsRef.current[pkt.senderId] = sourceIp.includes(':')
                ? `[${sourceIp}]:${pkt.bulkTcpPort}`
                : `${sourceIp}:${pkt.bulkTcpPort}`;
            }
          }
          if (verifiedMember && (pkt.endpointId || meta?.endpointId)) {
            const endpointId = pkt.endpointId ?? meta?.endpointId;
            const rawDirectAddrs = [
              ...(pkt.directAddrs ?? []),
              ...(meta?.sourceAddr && !meta.sourceAddr.startsWith('p2p:') ? [meta.sourceAddr] : []),
            ];
            const upserted = peerEndpointDirectoryRef.current.upsertDirectPeer({
              authorId: pkt.senderId,
              endpointId,
              relayUrl: pkt.relayUrl,
              directAddrs: rawDirectAddrs,
              roomIds: verifiedRoomIds,
              source: 'hello',
              nowMs: Date.now(),
            });
            if (upserted) {
              peerP2pEndpointsRef.current[pkt.senderId] = {
                endpointId: upserted.endpointId,
                ...(upserted.relayUrl ? { relayUrl: upserted.relayUrl } : {}),
                ...(upserted.directAddrs.length > 0 ? { directAddrs: upserted.directAddrs } : {}),
              };
              // A fresh hello can make queued control messages deliverable.
              void flushPendingControl();
            }
          }
        })();
        return;
      }

      if (pkt.type === 'message_ack' && pkt.targetId === me.authorId) {
        const room = currentRooms[pkt.roomId];
        if (!room) return;
        const ackReceivedAtMs = Date.now();
        void (async () => {
          const valid = await verifyMessageAckPacket({ room, packet: pkt });
          if (!valid) {
            setDiagnostics((d) => {
              let next = incrementDiagnostics(d, { ackReceived: 1, ackRejected: 1 });
              next = recordDrop(next, 'invalid_signature');
              return appendDiagnosticTimeline(next, {
                stage: 'ack_rejected',
                direction: 'in',
                roomRef: pkt.roomId,
                messageRef: pkt.messageId,
                peerRef: pkt.senderId,
                lane: 'ack',
                reason: 'invalid_ack',
              });
            });
            return;
          }
          const sentAt = messageSentAtRef.current.get(pkt.messageId);
          messageSentAtRef.current.delete(pkt.messageId);
          const latencyMs = sentAt !== undefined ? Math.max(0, ackReceivedAtMs - sentAt) : undefined;
          setDiagnostics((d) => {
            let next = incrementDiagnostics(
              d,
              latencyMs !== undefined
                ? {
                    ackReceived: 1,
                    ackValidated: 1,
                    ackLatencySamples: 1,
                    ackLatencyTotalMs: latencyMs,
                  }
                : { ackReceived: 1, ackValidated: 1 },
            );
            if (latencyMs !== undefined) {
              next = updateDiagnosticFields(next, { ackLastLatencyMs: latencyMs });
            }
            return appendDiagnosticTimeline(next, {
              stage: 'ack_validated',
              direction: 'in',
              roomRef: pkt.roomId,
              messageRef: pkt.messageId,
              peerRef: pkt.senderId,
              lane: 'ack',
              ...(latencyMs !== undefined ? { durationMs: latencyMs } : {}),
            });
          });
          guard.commitReplay(pkt);
          notePeerActivity(pkt.roomId, pkt.senderId);
          setRooms((prev) => {
            const target = prev[pkt.roomId];
            if (!target) return prev;
            return {
              ...prev,
              [pkt.roomId]: applyMessageAckToRoom(target, pkt.senderId, pkt.messageId),
            };
          });
          // Remove acknowledged message from persistent outbox
          persistOutbox(removeAckedFromOutbox(outboxRef.current, pkt.messageId));
          pulseSync(pkt.roomId);
        })();
        return;
      }

      if (pkt.type === 'data') {
        const room = currentRooms[pkt.roomId];
        if (!room) return;
        const relaySender = room.members[pkt.senderId];
        if (!relaySender) {
          setDiagnostics((d) => recordDrop(d, 'unknown_author'));
          return;
        }
        if (relaySender.status !== 'active') {
          setDiagnostics((d) => recordDrop(d, 'removed_author'));
          return;
        }
        const member = room.members[pkt.message.authorId];
        if (!member) {
          setDiagnostics((d) => recordDrop(d, 'unknown_author'));
          const now = Date.now();
          if (
            relaySender.status === 'active' &&
            syncCoordinatorRef.current.shouldSendSync(
              `roster:${room.roomId}:${pkt.message.authorId}`,
              now,
              3_000,
            )
          ) {
            const srTargets = Array.from(new Set([pkt.senderId, room.ownerId])).filter(
              (id) => id !== me.authorId,
            );
            void sendControlEverywhere(
              mesh,
              createSyncRequest({
                senderId: me.authorId,
                targetId: pkt.senderId,
                roomId: room.roomId,
                currentEpoch: room.currentEpoch,
              }),
              srTargets,
            );
          }
          return;
        }
        if (
          member.status === 'removed' &&
          (member.removedEpoch === undefined || pkt.message.epoch >= member.removedEpoch)
        ) {
          setDiagnostics((d) => recordDrop(d, 'removed_author'));
          return;
        }
        if (!Number.isSafeInteger(pkt.message.epoch) || pkt.message.epoch <= 0 || pkt.message.epoch < room.currentEpoch) {
          setDiagnostics((d) => recordDrop(d, 'stale_epoch'));
          return;
        }
        if (pkt.message.epoch > room.currentEpoch && !room.keys[pkt.message.epoch]) {
          // Active peer is at a newer epoch; request catch-up rotations from the sender and owner.
          const now = Date.now();
          if (syncCoordinatorRef.current.shouldSendSync(`sr:${room.roomId}:${pkt.senderId}:${room.currentEpoch}`, now)) {
            void sendControlEverywhere(
              mesh,
              createSyncRequest({
                senderId: me.authorId,
                targetId: pkt.senderId,
                roomId: room.roomId,
                currentEpoch: room.currentEpoch,
              }),
              [pkt.senderId],
            );
          }
          if (
            room.ownerId !== pkt.senderId &&
            room.ownerId !== me.authorId &&
            syncCoordinatorRef.current.shouldSendSync(`sr:${room.roomId}:${room.ownerId}:${room.currentEpoch}`, now)
          ) {
            void sendControlEverywhere(
              mesh,
              createSyncRequest({
                senderId: me.authorId,
                targetId: room.ownerId,
                roomId: room.roomId,
                currentEpoch: room.currentEpoch,
              }),
              [room.ownerId],
            );
          }
          return;
        }
        const existingLog = room.logs[pkt.message.authorId];
        if (existingLog && logContains(existingLog, pkt.message.sequence)) {
          const existingStored = room.messages[pkt.message.id];
          if (
            existingStored &&
            existingStored.epoch === pkt.message.epoch &&
            existingStored.signatureHex === pkt.message.signatureHex &&
            pkt.message.authorId !== me.authorId &&
            member.publicKeyJwk &&
            !stateRef.current.allPeersOffline &&
            syncCoordinatorRef.current.shouldSendSync(`ack:${pkt.roomId}:${pkt.message.id}`, Date.now(), 2000)
          ) {
            void (async () => {
              const sigValid = await verifyMessage(
                member.publicKeyJwk!,
                pkt.message,
                pkt.message.signatureHex,
              );
              if (!sigValid) return;
              notePeerActivity(pkt.roomId, pkt.senderId);
              const ack = await buildMessageAckPacket({
                roomId: pkt.roomId,
                targetId: pkt.message.authorId,
                messageId: pkt.message.id,
                epoch: pkt.message.epoch,
                sequence: pkt.message.sequence,
                senderIdentity: me,
              });
              const ackRes = await sendControlEverywhere(mesh, ack, [pkt.message.authorId]);
              const ackOk = ackRes.lan.ok || ackRes.p2pAnyDelivered;
              const ackAtMs = Date.now();
              setDiagnostics((d) => {
                let next = incrementDiagnostics(d, ackOk ? { ackSent: 1 } : { ackSendFailed: 1 });
                next = updateDiagnosticFields(next, {
                  lastAckSentAtMs: ackAtMs,
                  ...(ackOk
                    ? {}
                    : { lastTransportErrorCode: ackRes.lan.ok ? 'transport_error' : ackRes.lan.error }),
                });
                return appendDiagnosticTimeline(next, {
                  stage: ackOk ? 'ack_sent' : 'ack_send_failed',
                  direction: 'out',
                  roomRef: pkt.roomId,
                  messageRef: pkt.message.id,
                  peerRef: pkt.message.authorId,
                  lane: 'ack',
                  pathKind: ackOk ? (ackRes.lan.ok ? 'lan_ok' : 'p2p_ok') : 'transport_error',
                  ...(ackOk
                    ? { reason: 'ready' }
                    : { reason: ackRes.lan.ok ? 'transport_error' : ackRes.lan.error }),
                });
              });
            })();
          }
          setDiagnostics((d) => recordDrop(d, 'duplicate'));
          return;
        }
        const epochKey = room.keys[pkt.message.epoch];
        if (!epochKey) return;
        const aad = `${pkt.message.roomId}:${pkt.message.epoch}:${pkt.message.authorId}:${pkt.message.sequence}`;

        void (async () => {
          const sigValid = member?.publicKeyJwk
            ? await verifyMessage(member.publicKeyJwk, pkt.message, pkt.message.signatureHex)
            : false;
          if (!sigValid) {
            setDiagnostics((d) => recordDrop(d, 'invalid_signature'));
            return;
          }

          let decryptedBody: string;
          try {
            decryptedBody = await decryptRoomPayload(epochKey.keyBase64, aad, pkt.message.ciphertextHex);
          } catch {
            setDiagnostics((d) => recordDrop(d, 'invalid_signature'));
            return;
          }

          guard.commitReplay(pkt);
          notePeerActivity(pkt.roomId, pkt.senderId);
          const isViewing =
            (currentScreen === 'room' || currentScreen === 'lab') && currentActive === pkt.roomId;
          const messageForIngest = wireMessageToMessage(pkt.message, decryptedBody);
          setRooms((prev) => {
            const target = prev[pkt.roomId];
            if (!target) return prev;
            const res = ingestMessage(
              target,
              stateRef.current.diagnostics,
              messageForIngest,
              true,
              isViewing,
            );
            if (!res.accepted) {
              if (res.dropReason) {
                const reason = res.dropReason;
                queueMicrotask(() => setDiagnostics((d) => recordDrop(d, reason)));
              }
              return prev;
            }
            if (isTauriRuntime()) {
              const indexBody =
                messageForIngest.kind.type === 'file_offer'
                  ? `${messageForIngest.body} ${messageForIngest.kind.name} ${messageForIngest.kind.rawName} ${messageForIngest.kind.mimeType ?? ''}`.trim()
                  : messageForIngest.body;
              void indexNativeMessageFts(
                messageForIngest.id,
                messageForIngest.roomId,
                messageForIngest.authorName,
                indexBody,
              );
            }
            const notif = buildDesktopNotificationPayload({
              msg: messageForIngest,
              room: target,
              localAuthorId: me.authorId,
              prefs: stateRef.current.notificationPrefs,
              isViewingRoom: isViewing,
              documentHidden: typeof document !== 'undefined' ? document.hidden : true,
            });
            if (
              notif &&
              typeof Notification !== 'undefined' &&
              Notification.permission === 'granted'
            ) {
              queueMicrotask(() => {
                try {
                  new Notification(notif.title, { body: notif.body, tag: notif.tag });
                } catch {
                  // Ignore OS notification denial or headless error.
                }
              });
            }
            return { ...prev, [pkt.roomId]: res.room };
          });
          if (pkt.message.authorId !== me.authorId && !stateRef.current.allPeersOffline) {
            try {
              const ack = await buildMessageAckPacket({
                roomId: pkt.roomId,
                targetId: pkt.message.authorId,
                messageId: pkt.message.id,
                epoch: pkt.message.epoch,
                sequence: pkt.message.sequence,
                senderIdentity: me,
              });
              const ackRes = await sendControlEverywhere(mesh, ack, [pkt.message.authorId]);
              const ackOk = ackRes.lan.ok || ackRes.p2pAnyDelivered;
              const ackAtMs = Date.now();
              setDiagnostics((d) => {
                let next = incrementDiagnostics(d, ackOk ? { ackSent: 1 } : { ackSendFailed: 1 });
                next = updateDiagnosticFields(next, {
                  lastAckSentAtMs: ackAtMs,
                  ...(ackOk
                    ? {}
                    : { lastTransportErrorCode: ackRes.lan.ok ? 'transport_error' : ackRes.lan.error }),
                });
                return appendDiagnosticTimeline(next, {
                  stage: ackOk ? 'ack_sent' : 'ack_send_failed',
                  direction: 'out',
                  roomRef: pkt.roomId,
                  messageRef: pkt.message.id,
                  peerRef: pkt.message.authorId,
                  lane: 'ack',
                  pathKind: ackOk ? (ackRes.lan.ok ? 'lan_ok' : 'p2p_ok') : 'transport_error',
                  ...(ackOk
                    ? { reason: 'ready' }
                    : { reason: ackRes.lan.ok ? 'transport_error' : ackRes.lan.error }),
                });
              });
            } catch {
              // Ack signing/sending failure does not block local ingestion.
              setDiagnostics((d) =>
                appendDiagnosticTimeline(incrementDiagnostics(d, { ackSendFailed: 1 }), {
                  stage: 'ack_send_failed',
                  direction: 'out',
                  roomRef: pkt.roomId,
                  messageRef: pkt.message.id,
                  peerRef: pkt.message.authorId,
                  lane: 'ack',
                  reason: 'ack_failed',
                }),
              );
            }
          }
          // Drain any verified-in-epoch pin/task events that arrived slightly ahead of this message.
          const bufferedCollab = pendingCollabWireRef.current[pkt.roomId];
          if (bufferedCollab && bufferedCollab.length > 0) {
            const roomWithMsg: RoomData = {
              ...room,
              messages: { ...room.messages, [messageForIngest.id]: messageForIngest },
            };
            const remaining: Array<{ senderId: AuthorId; wireEvent: LanWireCollabEvent }> = [];
            for (const item of bufferedCollab) {
              const reverified = await verifyAndDecryptIncomingCollabEvent({
                room: roomWithMsg,
                senderId: item.senderId,
                wireEvent: item.wireEvent,
              });
              if (!reverified.ok) continue;
              if (reverified.event.op.messageId !== messageForIngest.id) {
                remaining.push(item);
                continue;
              }
              setRooms((prev) => {
                const target = prev[pkt.roomId];
                if (!target) return prev;
                const res = applyVerifiedCollabEventToRoom(
                  target,
                  stateRef.current.diagnostics,
                  reverified.event,
                  true,
                );
                return res.accepted ? { ...prev, [pkt.roomId]: res.room } : prev;
              });
            }
            if (remaining.length > 0) {
              pendingCollabWireRef.current[pkt.roomId] = remaining;
            } else {
              delete pendingCollabWireRef.current[pkt.roomId];
            }
          }
          pulseSync(pkt.roomId);
        })();
        return;
      }

      if (pkt.type === 'collab_event') {
        const room = currentRooms[pkt.roomId];
        if (!room) return;
        if (pkt.event.epoch > room.currentEpoch && !room.keys[pkt.event.epoch]) {
          const now = Date.now();
          if (
            syncCoordinatorRef.current.shouldSendSync(
              `sr:${room.roomId}:${pkt.senderId}:${room.currentEpoch}`,
              now,
            )
          ) {
            mesh.send(
              createSyncRequest({
                senderId: me.authorId,
                targetId: pkt.senderId,
                roomId: room.roomId,
                currentEpoch: room.currentEpoch,
              }),
            );
          }
          return;
        }
        void (async () => {
          const verified = await verifyAndDecryptIncomingCollabEvent({
            room,
            senderId: pkt.senderId,
            wireEvent: pkt.event,
          });
          if (!verified.ok) {
            if (verified.reason !== 'future_epoch') {
              setDiagnostics((d) => recordDrop(d, verified.reason as Parameters<typeof recordDrop>[1]));
            }
            return;
          }

          notePeerActivity(pkt.roomId, pkt.senderId);
          setRooms((prev) => {
            const target = prev[pkt.roomId];
            if (!target) return prev;
            const res = applyVerifiedCollabEventToRoom(
              target,
              stateRef.current.diagnostics,
              verified.event,
              true,
            );
            if (!res.accepted) {
              const reason = res.dropReason;
              if (reason === 'unknown_message') {
                const msgAuthorId = verified.event.op.messageId.split(':')[0] ?? '';
                if (msgAuthorId && target.members[msgAuthorId]) {
                  const list = pendingCollabWireRef.current[pkt.roomId] ?? [];
                  if (!list.some((item) => item.wireEvent.id === pkt.event.id)) {
                    pendingCollabWireRef.current[pkt.roomId] = [
                      ...list,
                      { senderId: pkt.senderId, wireEvent: pkt.event },
                    ].slice(-64);
                  }
                  if (
                    !stateRef.current.allPeersOffline &&
                    syncCoordinatorRef.current.shouldSendSync(
                      `have-msg:${pkt.roomId}:${msgAuthorId}`,
                      Date.now(),
                    )
                  ) {
                    void sendControlEverywhere(
                      mesh,
                      {
                        type: 'have',
                        senderId: me.authorId,
                        summary: buildHaveSummary(target),
                      },
                      Object.keys(target.members),
                    );
                  }
                } else {
                  queueMicrotask(() => setDiagnostics((d) => recordDrop(d, 'unknown_message')));
                }
              } else if (reason) {
                queueMicrotask(() => setDiagnostics((d) => recordDrop(d, reason)));
              }
              return prev;
            }
            guard.commitReplay(pkt);
            queueMicrotask(() => pulseSync(pkt.roomId));
            return { ...prev, [pkt.roomId]: res.room };
          });
        })();
        return;
      }

      if (pkt.type === 'have') {
        const room = currentRooms[pkt.summary.roomId];
        if (!room) return;
        const sender = room.members[pkt.senderId];
        if (!sender || sender.status !== 'active') return;
        notePeerActivity(room.roomId, pkt.senderId);
        const now = Date.now();
        if (pkt.summary.currentEpoch !== undefined) {
          if (pkt.summary.currentEpoch > room.currentEpoch) {
            if (syncCoordinatorRef.current.shouldSendSync(`sr:${room.roomId}:${pkt.senderId}:${room.currentEpoch}`, now)) {
              void sendControlEverywhere(
                mesh,
                createSyncRequest({
                  senderId: me.authorId,
                  targetId: pkt.senderId,
                  roomId: room.roomId,
                  currentEpoch: room.currentEpoch,
                }),
                [pkt.senderId],
              );
            }
            return;
          }
          if (pkt.summary.currentEpoch < room.currentEpoch) {
            if (syncCoordinatorRef.current.shouldSendSync(`cu:${room.roomId}:${pkt.senderId}:${pkt.summary.currentEpoch}`, now)) {
              for (const catchUp of getCatchUpPacketsForPeer(
                room,
                pkt.senderId,
                pkt.summary.currentEpoch,
              )) {
                void sendControlEverywhere(mesh, catchUp, [pkt.senderId]);
              }
            }
          }
        }
        const hasUnknownAuthors = Object.keys(pkt.summary.authors ?? {}).some(
          (aid) => !room.members[aid],
        );
        if (
          hasUnknownAuthors &&
          syncCoordinatorRef.current.shouldSendSync(
            `roster_have:${room.roomId}:${pkt.senderId}`,
            now,
            3_000,
          )
        ) {
          const srTargets = Array.from(new Set([pkt.senderId, room.ownerId])).filter(
            (id) => id !== me.authorId,
          );
          void sendControlEverywhere(
            mesh,
            createSyncRequest({
              senderId: me.authorId,
              targetId: pkt.senderId,
              roomId: room.roomId,
              currentEpoch: room.currentEpoch,
            }),
            srTargets,
          );
        }
        const wants = computeWants(room.logs, pkt.summary, 32);
        const collabWants = computeCollabWants(room.collabLogs, pkt.summary, 32);
        if (
          (wants.length > 0 || collabWants.length > 0) &&
          syncCoordinatorRef.current.shouldSendSync(`want:${room.roomId}:${pkt.senderId}`, now)
        ) {
          if (isTauriRuntime()) {
            void markNativeVerifierSyncActive(room.roomId);
          }
          void sendControlEverywhere(
            mesh,
            {
              type: 'want',
              senderId: me.authorId,
              targetId: pkt.senderId,
              roomId: room.roomId,
              wants,
              ...(collabWants.length > 0 ? { collabWants } : {}),
            },
            [pkt.senderId],
          );
        }
        return;
      }

      if (pkt.type === 'want' && pkt.targetId === me.authorId) {
        const room = currentRooms[pkt.roomId];
        if (!room) return;
        // Removed members must not pull history or refresh their presence.
        const requester = room.members[pkt.senderId];
        if (!requester || requester.status !== 'active') return;
        notePeerActivity(room.roomId, pkt.senderId);
        const messages = filterMessagesForSync(room, pkt.senderId, pkt.wants, 64);
        const collabEvents = filterCollabEventsForSync(
          room,
          pkt.senderId,
          pkt.collabWants ?? [],
          64,
        );
        void (async () => {
          for (const msg of messages) {
            // Wire format: use dedicated LanWireMessage type (no plaintext body)
            const wirePacket = buildDataPacket(me.authorId, room.roomId, msg);
            const sendRes = await sendControlEverywhere(mesh, wirePacket, [pkt.senderId]);
            const lanRes = sendRes.lan;
            if (!lanRes.ok && !sendRes.p2pAnyDelivered) {
              setDiagnostics((d) =>
                recordDrop(
                  d,
                  lanRes.reason === 'oversized' ? 'oversized_body' : 'invalid_sequence',
                ),
              );
              setComposerNotice(`Sync retransmission failed: ${lanRes.error}`);
              break;
            }
            if (
              msg.authorId === me.authorId &&
              (msg.deliveryStatus === 'pending' || msg.deliveryStatus === 'failed')
            ) {
              setRooms((prev) => {
                const target = prev[pkt.roomId];
                if (!target) return prev;
                return {
                  ...prev,
                  [pkt.roomId]: applySendOutcomeToRoom(
                    target,
                    msg.id,
                    lanRes,
                    me.authorId,
                    stateRef.current.allPeersOffline,
                    { allowAutoRetry: true },
                  ),
                };
              });
            }
          }
          for (const ev of collabEvents) {
            const collabPacket = buildCollabEventPacket(me.authorId, room.roomId, ev);
            const sendRes = await sendControlEverywhere(mesh, collabPacket, [pkt.senderId]);
            const lanRes = sendRes.lan;
            if (!lanRes.ok && !sendRes.p2pAnyDelivered) {
              setComposerNotice(`Pin/task sync retransmission failed: ${lanRes.error}`);
              break;
            }
          }
        })();
        return;
      }

      if (pkt.type === 'join_request') {
        const sourceAddr = meta?.sourceAddr;
        const now = Date.now();
        const slot = joinRateLimiterRef.current.reserveSourceSlot(sourceAddr, now);
        if (!slot.allowed) return;

        // v2 requests carry no HMAC proof: answer with signed SPAKE2
        // challenges for every owned room with an open invite. The joiner's
        // `join_auth` then proves which code (and therefore room) it knows.
        if (pkt.proofHex === undefined) {
          void (async () => {
            const host = stateRef.current.identity;
            if (!host) return;
            const verdict = await processIncomingJoinRequestV2({
              rooms: stateRef.current.rooms,
              hostId: host.authorId,
              packet: pkt,
              sourceAddr,
              rateLimiter: joinRateLimiterRef.current,
              nowMs: now,
              sourceSlotReserved: true,
            });
            if (verdict.status !== 'ok' || verdict.rooms.length === 0) return;
            guard.commitReplay(pkt, now);
            const hintedEndpointId = meta?.endpointId ?? pkt.endpointId;
            if (hintedEndpointId) {
              pendingJoinEndpointHintsRef.current[pkt.senderId] = hintedEndpointId;
              const upserted = peerEndpointDirectoryRef.current.upsertDirectPeer({
                authorId: pkt.senderId,
                endpointId: hintedEndpointId,
                relayUrl: pkt.relayUrl,
                directAddrs: sanitizeDirectSocketAddrs(pkt.directAddrs ?? []),
                roomIds: verdict.rooms.map((r) => r.roomId),
                source: 'invite',
                nowMs: now,
              });
              if (upserted) {
                peerP2pEndpointsRef.current[pkt.senderId] = {
                  endpointId: upserted.endpointId,
                  ...(upserted.relayUrl ? { relayUrl: upserted.relayUrl } : {}),
                  ...(upserted.directAddrs.length > 0
                    ? { directAddrs: upserted.directAddrs }
                    : {}),
                };
              }
              if (isTauriRuntime() && upserted && upserted.directAddrs.length > 0) {
                const sessionId = createPunchSessionId('join');
                void coordinateNativeP2pPunchSession({
                  sessionId,
                  directAddrs: upserted.directAddrs,
                  startDelayMs: PUNCH_COORD_DEFAULT_DELAY_MS,
                  durationMs: PUNCH_COORD_DEFAULT_DURATION_MS,
                });
                const localPunchAddrs = sanitizeDirectSocketAddrs(
                  nativeDirectAddrsRef.current,
                );
                if (nativeEndpointIdRef.current && localPunchAddrs.length > 0) {
                  void buildSignedPunchCoordPacket({
                    identity: host,
                    targetId: pkt.senderId,
                    roomId: verdict.rooms[0]?.roomId,
                    sessionId,
                    phase: 'offer',
                    endpointId: nativeEndpointIdRef.current,
                    relayUrl: nativeRelayUrlRef.current,
                    directAddrs: localPunchAddrs,
                    startDelayMs: PUNCH_COORD_DEFAULT_DELAY_MS,
                    durationMs: PUNCH_COORD_DEFAULT_DURATION_MS,
                    nowMs: now,
                  })
                    .then((punchOffer) =>
                      sendControlEverywhere(mesh, punchOffer, [pkt.senderId]),
                    )
                    .catch(() => {
                      void cancelNativeP2pPunchSession(sessionId);
                    });
                }
              }
            }
            for (const room of verdict.rooms) {
              const challengeKey = `${verdict.requesterId}:${pkt.requestId}`;
              if (pendingJoinChallengesRef.current.has(challengeKey)) continue;
              try {
                const { packet: challenge, hostSecretScalarHex } = await buildJoinChallengePacket({
                  room,
                  hostIdentity: host,
                  request: pkt,
                  nowMs: now,
                });
                pendingJoinChallengesRef.current.set(challengeKey, {
                  roomId: room.roomId,
                  epoch: room.currentEpoch,
                  joinerId: verdict.requesterId,
                  request: pkt,
                  hostNonceHex: challenge.hostNonceHex,
                  hostSecretScalarHex,
                  hostShareHex: challenge.pakeShareBHex,
                  joinerFingerprint: verdict.fingerprint,
                  expiresAtMs: now + JOIN_CHALLENGE_TTL_MS,
                });
                void sendControlEverywhere(mesh, challenge, [pkt.senderId]);
              } catch {
                // Skip this room; other candidate challenges still go out.
              }
            }
            // Bound the pending challenge table.
            const challengeNow = Date.now();
            for (const [key, value] of pendingJoinChallengesRef.current) {
              if (value.expiresAtMs <= challengeNow) {
                pendingJoinChallengesRef.current.delete(key);
              }
            }
            if (pendingJoinChallengesRef.current.size > 64) {
              const oldest = pendingJoinChallengesRef.current
                .keys()
                .next();
              if (!oldest.done) pendingJoinChallengesRef.current.delete(oldest.value);
            }
          })();
          return;
        }

        void (async () => {
          const host = stateRef.current.identity;
          if (!host) return;
          const verdict = await processIncomingJoinRequest({
            rooms: stateRef.current.rooms,
            hostId: host.authorId,
            packet: pkt,
            sourceAddr,
            rateLimiter: joinRateLimiterRef.current,
            replayCache: authenticatedReplayCacheRef.current,
            nowMs: now,
            sourceSlotReserved: true,
          });
          if (
            verdict.status !== 'ok' &&
            verdict.status !== 'closed' &&
            verdict.status !== 'full' &&
            verdict.status !== 'removed'
          ) {
            return;
          }

          guard.commitReplay(pkt, now);
          // Prefer the transport-authenticated endpoint id from an inbound P2P
          // stream; fall back to the requester-supplied hint when the request
          // arrived over LAN. This lets the host reply across networks.
          const hintedEndpointId = meta?.endpointId ?? pkt.endpointId;
          const isRemoteRequest = Boolean(meta?.endpointId);
          const hintedRelayUrl = pkt.relayUrl;
          const hintedAddrs = sanitizeDirectSocketAddrs(pkt.directAddrs ?? []);

          // Remember how to reach this requester before replying, so both the
          // approval and the decline can be routed over P2P when they are not
          // on the host's LAN.
          if (hintedEndpointId) {
            pendingJoinEndpointHintsRef.current[pkt.senderId] = hintedEndpointId;
            const upserted = peerEndpointDirectoryRef.current.upsertDirectPeer({
              authorId: pkt.senderId,
              endpointId: hintedEndpointId,
              relayUrl: hintedRelayUrl,
              directAddrs: hintedAddrs,
              roomIds: [verdict.room.roomId],
              source: 'invite',
              nowMs: now,
            });
            if (upserted) {
              peerP2pEndpointsRef.current[pkt.senderId] = {
                endpointId: upserted.endpointId,
                ...(upserted.relayUrl ? { relayUrl: upserted.relayUrl } : {}),
                ...(upserted.directAddrs.length > 0
                  ? { directAddrs: upserted.directAddrs }
                  : {}),
              };
            }
            if (
              verdict.status === 'ok' &&
              isTauriRuntime() &&
              upserted &&
              upserted.directAddrs.length > 0
            ) {
              const sessionId = createPunchSessionId('join');
              void coordinateNativeP2pPunchSession({
                sessionId,
                directAddrs: upserted.directAddrs,
                startDelayMs: PUNCH_COORD_DEFAULT_DELAY_MS,
                durationMs: PUNCH_COORD_DEFAULT_DURATION_MS,
              });
              const localPunchAddrs = sanitizeDirectSocketAddrs(
                nativeDirectAddrsRef.current,
              );
              if (nativeEndpointIdRef.current && localPunchAddrs.length > 0) {
                void buildSignedPunchCoordPacket({
                  identity: host,
                  targetId: pkt.senderId,
                  roomId: verdict.room.roomId,
                  sessionId,
                  phase: 'offer',
                  endpointId: nativeEndpointIdRef.current,
                  relayUrl: nativeRelayUrlRef.current,
                  directAddrs: localPunchAddrs,
                  startDelayMs: PUNCH_COORD_DEFAULT_DELAY_MS,
                  durationMs: PUNCH_COORD_DEFAULT_DURATION_MS,
                  nowMs: now,
                })
                  .then((punchOffer) =>
                    sendControlEverywhere(mesh, punchOffer, [pkt.senderId]),
                  )
                  .catch(() => {
                    void cancelNativeP2pPunchSession(sessionId);
                  });
              }
            }
          } else {
            // Either a LAN request or a P2P frame without a reported endpoint:
            // ask the directory for this author's announcement so the reply is
            // not stranded when the requester is on another network.
            requestPeerHintDiscoveryRef.current();
          }

          if (verdict.status !== 'ok') {
            const reason =
              verdict.status === 'removed'
                ? 'You were removed from this room.'
                : verdict.status === 'full'
                  ? 'This room is full.'
                  : 'Invite mode is closed for this room.';
            const reject = await buildJoinRejectPacket({
              room: verdict.room,
              senderId: host.authorId,
              targetId: verdict.requesterId,
              requestId: pkt.requestId,
              reason,
              attemptsRemaining: 0,
            });
            mesh.send(reject);
            // Route the decline over P2P as well; fanout keeps it queued when
            // the requester's endpoint hint has not arrived yet.
            void fanoutControlP2p(mesh, [verdict.requesterId], reject);
            return;
          }
          const receivedAtMs = Date.now();
          const expiresAtMs = receivedAtMs + HOST_APPROVAL_TTL_MS;
          setPendingJoinApprovals((prev) => {
            const pruned = prev.filter((item) => item.expiresAtMs > receivedAtMs);
            if (pruned.some((item) => item.requestId === pkt.requestId)) {
              return pruned;
            }
            const withoutSamePeer = pruned.filter(
              (item) =>
                !(
                  item.roomId === verdict.room.roomId &&
                  item.request.senderId === verdict.requesterId
                ),
            );
            const next = [
              ...withoutSamePeer,
              {
                requestId: pkt.requestId,
                roomId: verdict.room.roomId,
                roomName: verdict.room.name,
                request: pkt,
                joinerFingerprint: verdict.fingerprint,
                receivedAtMs,
                expiresAtMs,
                ...(isRemoteRequest ? { viaP2p: true } : {}),
              },
            ];
            return next.slice(-32);
          });
          setComposerNotice(
            `Join request from ${pkt.displayName} for ${verdict.room.name} - verify fingerprint and approve or decline above.`,
          );
        })();
        return;
      }

      if (pkt.type === 'punch_coord' && pkt.targetId === me.authorId) {
        const currentRoom = pkt.roomId ? currentRooms[pkt.roomId] : undefined;
        const knownMember = currentRoom?.members[pkt.senderId];
        if (currentRoom && knownMember?.status === 'removed') {
          setDiagnostics((d) => recordDrop(d, 'removed_author'));
          return;
        }
        void handleInboundPunchCoord({
          packet: pkt,
          identity: me,
          knownMemberKeyJwk: knownMember?.publicKeyJwk,
          replayCache: authenticatedReplayCacheRef.current,
          nowMs: Date.now(),
          localEndpointId: nativeEndpointIdRef.current,
          localRelayUrl: nativeRelayUrlRef.current,
          localDirectAddrs: nativeDirectAddrsRef.current,
          onUpsertEndpoint: (info) => {
            const upserted = peerEndpointDirectoryRef.current.upsertDirectPeer({
              authorId: info.authorId,
              endpointId: info.endpointId,
              relayUrl: info.relayUrl,
              directAddrs: info.directAddrs,
              roomIds: info.roomId ? [info.roomId] : [],
              source: 'hello',
              nowMs: Date.now(),
            });
            if (upserted) {
              peerP2pEndpointsRef.current[info.authorId] = {
                endpointId: upserted.endpointId,
                ...(upserted.relayUrl ? { relayUrl: upserted.relayUrl } : {}),
                ...(upserted.directAddrs.length > 0
                  ? { directAddrs: upserted.directAddrs }
                  : {}),
              };
            }
          },
          onStartPunch: (opts) => coordinateNativeP2pPunchSession(opts),
          onSendReady: (readyPacket) =>
            sendControlEverywhere(mesh, readyPacket, [pkt.senderId]).then(() => undefined),
        }).then((verdict) => {
          if (verdict.ok) {
            guard.commitReplay(pkt);
          } else if (verdict.reason !== 'replay') {
            setDiagnostics((d) =>
              recordDrop(
                d,
                verdict.reason === 'invalid_signature' || verdict.reason === 'identity_mismatch'
                  ? 'invalid_signature'
                  : 'stale_epoch',
              ),
            );
          }
        });
        return;
      }

      if (pkt.type === 'join_challenge' && pkt.targetId === me.authorId) {
        // Joiner side, step 2: verify the signed challenge, then answer with a
        // `join_auth` carrying the SPAKE2 share and confirmation MAC. Only a
        // challenge for a request this tab actually made is processed.
        const pending = pendingJoinMetaRef.current.get(pkt.requestId);
        if (!pending) return;
        void (async () => {
          const verdict = await verifyJoinChallengePacket({
            packet: pkt,
            expectedJoinerId: me.authorId,
          });
          if (!verdict.ok) {
            setDiagnostics((d) =>
              recordDrop(d, verdict.reason === 'invalid_signature' ? 'invalid_signature' : 'stale_epoch'),
            );
            return;
          }
          if (
            pending.expectedHostId &&
            verdict.ownerId !== pending.expectedHostId
          ) {
            setDiagnostics((d) => recordDrop(d, 'invalid_signature'));
            return;
          }
          if (
            pending.expectedHostFingerprint &&
            pending.expectedHostFingerprint !== verdict.ownerFingerprint
          ) {
            // The pinned host (QR owner fingerprint) does not match the challenger or delegation owner.
            setDiagnostics((d) => recordDrop(d, 'invalid_signature'));
            return;
          }
          if (pendingJoinMetaRef.current.get(pkt.requestId) !== pending) return;
          guard.commitReplay(pkt);
          if (!pending.pake) {
            pending.pake = {
              roomId: verdict.roomId,
              epoch: verdict.epoch,
              hostNonceHex: pkt.hostNonceHex,
              joinerShareHex: '',
              hostShareHex: pkt.pakeShareBHex,
              joinerSharedPointHex: '',
            };
          }
          const auth = await buildJoinAuthPacket({
            identity: me,
            canonicalCode: pending.canonicalCode,
            challenge: pkt,
          });
          pending.pake.joinerShareHex = auth.packet.pakeShareAHex;
          pending.pake.joinerSharedPointHex = auth.sharedPointHex;
          void sendControlEverywhere(mesh, auth.packet, [pkt.senderId]);
        })();
        return;
      }

      if (pkt.type === 'join_auth' && pkt.targetId === me.authorId) {
        // Host side, step 3: verify the SPAKE2 confirmation against the pending
        // challenge, then queue the request for explicit user approval.
        void (async () => {
          const verdict = await processIncomingJoinAuth({
            packet: pkt,
            rooms: stateRef.current.rooms,
            hostId: me.authorId,
            sourceAddr: meta?.sourceAddr,
            rateLimiter: joinRateLimiterRef.current,
            replayCache: authenticatedReplayCacheRef.current,
            pendingChallenges: pendingJoinChallengesRef.current,
          });
          if (verdict.status !== 'ok') return;
          const challengeKey = `${verdict.requesterId}:${pkt.requestId}`;
          const challenge = pendingJoinChallengesRef.current.get(challengeKey);
          if (!challenge || challenge.roomId !== verdict.room.roomId) return;
          guard.commitReplay(pkt);
          challenge.keyConfirmBHex = verdict.keyConfirmBHex;

          const receivedAtMs = Date.now();
          const expiresAtMs = receivedAtMs + HOST_APPROVAL_TTL_MS;
          setPendingJoinApprovals((prev) => {
            const pruned = prev.filter((item) => item.expiresAtMs > receivedAtMs);
            if (pruned.some((item) => item.requestId === pkt.requestId)) {
              return pruned;
            }
            const withoutSamePeer = pruned.filter(
              (item) =>
                !(item.roomId === verdict.room.roomId && item.request.senderId === verdict.requesterId),
            );
            const next = [
              ...withoutSamePeer,
              {
                requestId: pkt.requestId,
                roomId: verdict.room.roomId,
                roomName: verdict.room.name,
                request: challenge.request,
                joinerFingerprint: challenge.joinerFingerprint,
                receivedAtMs,
                expiresAtMs,
                ...(meta?.endpointId ? { viaP2p: true } : {}),
              },
            ];
            return next.slice(-32);
          });
          setComposerNotice(
            `Join request from ${challenge.request.displayName} for ${verdict.room.name} - verify fingerprint and approve or decline above.`,
          );
        })();
        return;
      }

      if (pkt.type === 'join_accept' && pkt.targetId === me.authorId) {
        const pending = pendingJoinMetaRef.current.get(pkt.requestId);
        // Only accept an accept for a request this tab actually made.
        if (!pending) return;
        void (async () => {
          const auth = await authenticateIncomingJoinAccept({
            identity: me,
            packet: pkt,
            pending,
            isPendingStillActive: () =>
              pendingJoinMetaRef.current.get(pkt.requestId) === pending,
            replayCache: authenticatedReplayCacheRef.current,
          });
          if (!auth.ok) {
            if (auth.reason === 'wrong_host_id' || auth.reason === 'wrong_host_fingerprint') {
              pending.cancelTimeout?.();
              pendingJoinMetaRef.current.delete(pkt.requestId);
              markPendingJoinOutcome(me.authorId, pkt.requestId, 'rejected', {
                error:
                  auth.reason === 'wrong_host_id'
                    ? 'Host DevChat ID mismatch'
                    : 'Host fingerprint mismatch',
              });
              const resolver = pendingJoinResolversRef.current.get(pkt.requestId);
              pendingJoinResolversRef.current.delete(pkt.requestId);
              resolver?.({
                ok: false,
                kind: 'wrong-code',
                message:
                  auth.reason === 'wrong_host_id'
                    ? 'Host DevChat ID mismatch: responder identity does not match the requested Host DevChat ID.'
                    : 'Host public-key fingerprint mismatch: responder does not match pinned host identity.',
              });
              return;
            }
            // Unauthenticated / invalid / wrong-room / wrong-peer / replayed accept:
            // never cancel timeouts, poison replay state, or disturb pending join state.
            return;
          }

          guard.commitReplay(pkt);
          pending.cancelTimeout?.();
          if (meta?.endpointId) {
            pendingJoinEndpointHintsRef.current[pkt.senderId] = meta.endpointId;
          }

          if (pending.expectedHostFingerprint) {
            try {
              await completeVerifiedJoinAccept({
                me,
                packet: pkt,
                canonicalCode: pending.canonicalCode,
                expectedHostFingerprint: pending.expectedHostFingerprint,
              });
            } catch {
              // Keep safe generic failure path.
            }
            return;
          }

          setPendingHostVerification({
            requestId: pkt.requestId,
            roomId: auth.roomId,
            roomName: pkt.roomMeta.name,
            hostId: pkt.roomMeta.ownerId,
            hostDisplayName:
              pkt.senderId !== pkt.roomMeta.ownerId
                ? `${pkt.roomMeta.members[pkt.roomMeta.ownerId]?.displayName ?? 'Room host'} (Admin ${pkt.roomMeta.members[pkt.senderId]?.displayName ?? 'Admin'})`
                : (pkt.roomMeta.members[pkt.roomMeta.ownerId]?.displayName ?? 'Room host'),
            hostFingerprint: auth.hostFingerprint,
            packet: pkt,
            canonicalCode: pending.canonicalCode,
          });
        })();
        return;
      }

      if (pkt.type === 'join_reject' && pkt.targetId === me.authorId) {
        const pending = pendingJoinMetaRef.current.get(pkt.requestId);
        if (!pending) return;
        void (async () => {
          // Only a host that knows the join code can produce a valid rejection.
          const valid = await verifyJoinRejectPacket({
            packet: pkt,
            localJoinCode: pending.canonicalCode,
          });
          if (!valid) return;
          if (pendingJoinMetaRef.current.get(pkt.requestId) !== pending) return;
          const rejectKey = `jrj:${pkt.senderId}:${me.authorId}:${pkt.requestId}`;
          if (!authenticatedReplayCacheRef.current.commit(rejectKey, JOIN_REPLAY_TTL_MS)) {
            return;
          }
          guard.commitReplay(pkt);
          markPendingJoinOutcome(me.authorId, pkt.requestId, 'rejected', {
            error: pkt.reason || 'Join request declined.',
            nowMs: Date.now(),
          });
          const resolver = pendingJoinResolversRef.current.get(pkt.requestId);
          if (!resolver) return;
          pending.cancelTimeout?.();
          pendingJoinResolversRef.current.delete(pkt.requestId);
          pendingJoinMetaRef.current.delete(pkt.requestId);
          failedJoinAttemptsRef.current += 1;
          const remaining = Math.max(
            0,
            JOIN_RATE_LIMIT_MAX_FAILURES_PER_IDENTITY - failedJoinAttemptsRef.current,
          );
          if (remaining === 0) {
            failedJoinCooldownUntilRef.current = Date.now() + JOIN_RATE_LIMIT_COOLDOWN_MS;
          }
          resolver({
            ok: false,
            kind: 'wrong-code',
            message:
              remaining === 0
                ? 'Rate limited: too many failed join attempts. Wait 60 seconds before retrying or confirm the code with your teammate.'
                : `${pkt.reason} (${remaining} tries remaining).`,
          });
        })();
        return;
      }

      if (pkt.type === 'member_joined') {
        const room = currentRooms[pkt.roomId];
        if (!room) return;
        if (room.members[pkt.member.id]) return;
        void (async () => {
          try {
            const member = await verifyMemberJoined({ room, packet: pkt });
            guard.commitReplay(pkt);
            setRooms((prev) => {
              const target = prev[pkt.roomId];
              if (!target) return prev;
              if (target.members[member.id]) return prev;
              return {
                ...prev,
                [pkt.roomId]: normalizeRoomMemberSlots({
                  ...target,
                  members: {
                    ...target.members,
                    [member.id]: { ...member, presence: 'connected' },
                  },
                  logs: {
                    ...target.logs,
                    [member.id]: target.logs[member.id] ?? createEmptyLogState(),
                  },
                  memberAnnouncements: {
                    ...(target.memberAnnouncements ?? {}),
                    [member.id]: pkt,
                  },
                }),
              };
            });
            const srTargets = Array.from(new Set([pkt.senderId, room.ownerId])).filter(
              (id) => id !== me.authorId,
            );
            if (srTargets.length > 0) {
              void sendControlEverywhere(
                mesh,
                createSyncRequest({
                  senderId: me.authorId,
                  targetId: srTargets[0],
                  roomId: room.roomId,
                  currentEpoch: room.currentEpoch,
                }),
                srTargets,
              );
            }
          } catch {
            // Ignore unauthenticated member announcements.
          }
        })();
        return;
      }

      if (pkt.type === 'key_rotate') {
        const room = currentRooms[pkt.roomId];
        if (!room) return;
        const ackTargets = Array.from(new Set([pkt.senderId, room.ownerId]));
        if (pkt.newEpoch <= room.currentEpoch) {
          if (room.rotationHistory?.[pkt.newEpoch]?.signatureHex === pkt.signatureHex) {
            // Duplicate retry of an already-applied rotation: re-acknowledge idempotently if active.
            if (
              pkt.removedMemberId !== me.authorId &&
              room.members[me.authorId]?.status === 'active'
            ) {
              void buildKeyRotateAckPacket({
                roomId: room.roomId,
                targetId: pkt.senderId,
                epoch: pkt.newEpoch,
                senderIdentity: me,
              }).then((ack) => sendControlEverywhere(mesh, ack, ackTargets));
            }
            return;
          }
          setDiagnostics((d) => recordDrop(d, 'stale_epoch'));
          return;
        }
        if (pkt.newEpoch > room.currentEpoch + 1) {
          // Missed one or more earlier rotations while offline; ask for ordered catch-up.
          void sendControlEverywhere(
            mesh,
            createSyncRequest({
              senderId: me.authorId,
              targetId: pkt.senderId,
              roomId: room.roomId,
              currentEpoch: room.currentEpoch,
            }),
            ackTargets,
          );
          return;
        }
        if (pkt.removedMemberId === me.authorId) {
          void (async () => {
            try {
              const notice = await verifySelfRemovalNotice({ room, packet: pkt, identity: me });
              guard.commitReplay(pkt);
              setRooms((prev) => {
                const target = prev[pkt.roomId];
                if (!target) return prev;
                return { ...prev, [pkt.roomId]: applySelfRemovalNotice(target, notice) };
              });
            } catch {
              setDiagnostics((d) => recordDrop(d, 'invalid_signature'));
            }
          })();
          return;
        }
        void (async () => {
          try {
            const rotation = await verifyKeyRotation({ room, packet: pkt, identity: me });
            guard.commitReplay(pkt);
            setRooms((prev) => {
              const target = prev[pkt.roomId];
              if (!target) return prev;
              if (target.currentEpoch !== rotation.fromEpoch) return prev;
              return {
                ...prev,
                [pkt.roomId]: applyKeyRotation(target, rotation, Date.now(), { packet: pkt }),
              };
            });
            const ack = await buildKeyRotateAckPacket({
              roomId: room.roomId,
              targetId: pkt.senderId,
              epoch: rotation.newEpoch,
              senderIdentity: me,
            });
            void sendControlEverywhere(mesh, ack, ackTargets);
            void sendControlEverywhere(
              mesh,
              createSyncRequest({
                senderId: me.authorId,
                targetId: pkt.senderId,
                roomId: room.roomId,
                currentEpoch: rotation.newEpoch,
              }),
              ackTargets,
            );
            pulseSync(pkt.roomId);
          } catch {
            setDiagnostics((d) => recordDrop(d, 'invalid_signature'));
          }
        })();
        return;
      }

      if (pkt.type === 'key_rotate_ack' && pkt.targetId === me.authorId) {
        const room = currentRooms[pkt.roomId];
        if (!room) return;
        void (async () => {
          const valid = await verifyKeyRotateAckPacket({ room, packet: pkt });
          if (!valid) return;
          guard.commitReplay(pkt);
          setRooms((prev) => {
            const target = prev[pkt.roomId];
            if (!target) return prev;
            return { ...prev, [pkt.roomId]: markRotationAcked(target, pkt.senderId, pkt.epoch) };
          });
        })();
        return;
      }

      if (pkt.type === 'sync_request' && pkt.targetId === me.authorId) {
        const room = currentRooms[pkt.roomId];
        if (!room) return;
        const sender = room.members[pkt.senderId];
        if (!sender || sender.status !== 'active') return;
        const requesterEpoch = pkt.currentEpoch ?? room.currentEpoch;
        if (requesterEpoch && requesterEpoch > 0) {
          for (const catchUp of getCatchUpPacketsForPeer(room, pkt.senderId, requesterEpoch)) {
            void sendControlEverywhere(mesh, catchUp, [pkt.senderId]);
          }
        }
        const fromLogVer = Math.max(1, (pkt.memberLogVersion ?? 0) + 1);
        const missingLogEntries = (room.memberLog ?? [])
          .filter((entry) => entry.entryVersion >= fromLogVer)
          .slice(0, MAX_MEMBER_LOG_SYNC_ENTRIES);
        if (missingLogEntries.length > 0) {
          void sendControlEverywhere(
            mesh,
            {
              type: 'member_log_sync',
              senderId: me.authorId,
              targetId: pkt.senderId,
              roomId: room.roomId,
              fromVersion: fromLogVer,
              entries: missingLogEntries,
            },
            [pkt.senderId],
          );
        }
        void (async () => {
          try {
            const roster = await createRosterSyncPacket({
              senderIdentity: me,
              room,
            });
            void sendControlEverywhere(mesh, roster, [pkt.senderId]);
          } catch {
            // Skip roster sync if signing fails; have/announcements still proceed.
          }
        })();
        void sendControlEverywhere(
          mesh,
          {
            type: 'have',
            senderId: me.authorId,
            summary: buildHaveSummary(room),
          },
          [pkt.senderId],
        );
        return;
      }

      if (pkt.type === 'file_accept' && pkt.targetId === me.authorId) {
        const room = currentRooms[pkt.roomId];
        if (!room) return;
        void (async () => {
          const valid = await verifyFileControlPacket({
            room,
            localAuthorId: me.authorId,
            packet: pkt,
          });
          if (!valid) {
            setDiagnostics((d) => recordDrop(d, 'invalid_signature'));
            return;
          }
          notePeerActivity(pkt.roomId, pkt.senderId);
          fileTransferManagerRef.current.handleIncomingAccept(
            pkt.fileId,
            pkt.roomId,
            pkt.senderId,
          );
          if (meta?.transport === 'tcp') {
            fileTransferManagerRef.current.setTransportMode(pkt.fileId, 'tcp');
          }
          syncTransferView(pkt.fileId, true);
        })();
        return;
      }

      if (pkt.type === 'file_chunk_req' && pkt.targetId === me.authorId) {
        const room = currentRooms[pkt.roomId];
        if (!room) return;
        void (async () => {
          const valid = await verifyFileControlPacket({
            room,
            localAuthorId: me.authorId,
            packet: pkt,
          });
          if (!valid) {
            setDiagnostics((d) => recordDrop(d, 'invalid_signature'));
            return;
          }
          notePeerActivity(pkt.roomId, pkt.senderId);
          const bundle = fileTransferManagerRef.current.getOutgoingChunkSlices({
            fileId: pkt.fileId,
            roomId: pkt.roomId,
            requesterId: pkt.senderId,
            chunkIndices: pkt.chunkIndices,
          });
          if (!bundle) return;

          const latestRoom = stateRef.current.rooms[pkt.roomId];
          const latestIdentity = stateRef.current.identity;
          if (!latestRoom || !latestIdentity || latestRoom.currentEpoch !== pkt.epoch) return;

          await runWithConcurrency(bundle.slices, FILE_CHUNK_CONCURRENCY, async (slice) => {
            if (stateRef.current.allPeersOffline) return;
            try {
              const chunkPkt = await encryptAndSignFileChunk({
                room: latestRoom,
                senderIdentity: latestIdentity,
                recipientId: pkt.senderId,
                fileId: bundle.entry.fileId,
                fileHashHex: bundle.entry.hashHex,
                fileSize: bundle.entry.size,
                totalChunks: bundle.entry.totalChunks,
                chunkIndex: slice.chunkIndex,
                plaintextChunk: slice.bytes,
              });
              await sendBulkFilePacket(pkt.senderId, bundle.entry.fileId, chunkPkt);
            } catch {
              // Cancellation, removal, or offline transition aborts cleanly.
            }
          });
          syncTransferView(pkt.fileId);
          pulseSync(pkt.roomId);
        })();
        return;
      }

      if (pkt.type === 'file_chunk' && pkt.targetId === me.authorId) {
        const room = currentRooms[pkt.roomId];
        if (!room) return;
        const metaInfo = fileTransferManagerRef.current.getInboundMetadata(pkt.fileId);
        if (!metaInfo || metaInfo.roomId !== pkt.roomId) return;

        void (async () => {
          let plainBytes: Uint8Array;
          try {
            plainBytes = await verifyAndDecryptFileChunk({
              room,
              localIdentity: me,
              expectedFileHashHex: metaInfo.hashHex,
              expectedFileSize: metaInfo.size,
              expectedTotalChunks: metaInfo.totalChunks,
              expectedChunkSize: metaInfo.chunkSize,
              expectedSenderId: metaInfo.senderId,
              packet: pkt,
            });
          } catch {
            setDiagnostics((d) => recordDrop(d, 'invalid_signature'));
            return;
          }

          if (meta?.transport === 'tcp') {
            fileTransferManagerRef.current.setTransportMode(pkt.fileId, 'tcp');
          } else {
            fileTransferManagerRef.current.setTransportMode(pkt.fileId, 'lan_mesh');
          }
          notePeerActivity(pkt.roomId, pkt.senderId);

          const outcome = await fileTransferManagerRef.current.receiveVerifiedChunk({
            fileId: pkt.fileId,
            chunkIndex: pkt.chunkIndex,
            chunkBytes: plainBytes,
          });
          const tracker = inFlightFileWindowsRef.current.get(pkt.fileId);
          if (tracker) tracker.stallRetries = 0;

          if (outcome.status === 'progress') {
            syncTransferView(pkt.fileId);
            void requestMissingFileChunks(pkt.roomId, metaInfo.senderId, pkt.fileId);
            pulseSync(pkt.roomId);
          } else if (outcome.status === 'completed') {
            inFlightFileWindowsRef.current.delete(pkt.fileId);
            if (isTauriRuntime()) {
              try {
                await quarantineVerifiedFileNative({
                  fileId: pkt.fileId,
                  sha256Hex: outcome.sha256Hex,
                  sanitizedFileName: outcome.sanitizedName,
                  bytes: outcome.bytes,
                });
              } catch (qErr) {
                fileTransferManagerRef.current.cancelTransfer(pkt.fileId);
                syncTransferView(pkt.fileId, true);
                updateFileOfferMessageState(pkt.roomId, pkt.fileId, 'offered');
                setComposerNotice(
                  qErr instanceof Error ? qErr.message : 'File blocked by quarantine policy.',
                );
                return;
              }
            }
            syncTransferView(pkt.fileId, true);
            updateFileOfferMessageState(pkt.roomId, pkt.fileId, 'stored');
            setComposerNotice(
              `File "${outcome.sanitizedName}" verified (SHA-256 matched) & quarantined. Click Save… to export.`,
            );
            pulseSync(pkt.roomId);
          } else if (outcome.status === 'failed') {
            inFlightFileWindowsRef.current.delete(pkt.fileId);
            syncTransferView(pkt.fileId, true);
            updateFileOfferMessageState(pkt.roomId, pkt.fileId, 'offered');
            setComposerNotice(`File integrity check failed: ${outcome.error}`);
          }
        })();
        return;
      }

      if (pkt.type === 'file_cancel' && pkt.targetId === me.authorId) {
        const room = currentRooms[pkt.roomId];
        if (!room) return;
        void (async () => {
          const valid = await verifyFileControlPacket({
            room,
            localAuthorId: me.authorId,
            packet: pkt,
          });
          if (!valid) {
            setDiagnostics((d) => recordDrop(d, 'invalid_signature'));
            return;
          }
          fileTransferManagerRef.current.cancelTransfer(pkt.fileId, pkt.senderId, pkt.reason);
          inFlightFileWindowsRef.current.delete(pkt.fileId);
          syncTransferView(pkt.fileId);
          updateFileOfferMessageState(pkt.roomId, pkt.fileId, 'offered');
        })();
        return;
      }

      if (pkt.type === 'localhost_share_request' && pkt.targetId === me.authorId) {
        const room = currentRooms[pkt.roomId];
        if (!room) return;
        void (async () => {
          const valid = await verifyLocalhostSharePacket({
            room,
            localAuthorId: me.authorId,
            packet: pkt,
          });
          const bounds = validateLocalhostShareInputs({
            port: pkt.port,
            durationMinutes: pkt.durationMinutes,
            label: pkt.label,
          });
          if (!valid || !bounds.ok) {
            setDiagnostics((d) => recordDrop(d, 'invalid_signature'));
            return;
          }
          guard.commitReplay(pkt);
          const now = Date.now();
          const session: LocalhostShareSession = {
            shareId: pkt.shareId,
            roomId: pkt.roomId,
            hostId: pkt.senderId,
            peerId: me.authorId,
            port: pkt.port,
            durationMinutes: pkt.durationMinutes,
            scope: pkt.scope,
            label: bounds.label,
            bindAddress: '127.0.0.1',
            status: 'pending_approval',
            createdAtMs: now,
            expiresAtMs: now + pkt.durationMinutes * 60_000,
          };
          setPendingLocalhostRequests((prev) =>
            prev.some((s) => s.shareId === session.shareId)
              ? prev
              : [...prev, session].slice(-8),
          );
          setComposerNotice(
            `Peer requested scoped localhost share (${bounds.label} · 127.0.0.1:${pkt.port} for ${pkt.durationMinutes} min). Review approval banner.`,
          );
        })();
        return;
      }

      if (pkt.type === 'localhost_share_response' && pkt.targetId === me.authorId) {
        const room = currentRooms[pkt.roomId];
        if (!room) return;
        void (async () => {
          const valid = await verifyLocalhostSharePacket({
            room,
            localAuthorId: me.authorId,
            packet: pkt,
          });
          if (!valid) {
            setDiagnostics((d) => recordDrop(d, 'invalid_signature'));
            return;
          }
          guard.commitReplay(pkt);
          const now = Date.now();
          if (pkt.approved) {
            setActiveLocalhostShares((prev) => {
              const existing = prev.find((s) => s.shareId === pkt.shareId);
              if (existing) {
                return prev.map((s) =>
                  s.shareId === pkt.shareId
                    ? { ...s, status: 'active', expiresAtMs: now + pkt.durationMinutes * 60_000 }
                    : s,
                );
              }
              return [
                ...prev,
                {
                  shareId: pkt.shareId,
                  roomId: pkt.roomId,
                  hostId: me.authorId,
                  peerId: pkt.senderId,
                  port: pkt.port,
                  durationMinutes: pkt.durationMinutes,
                  scope: pkt.scope,
                  label: `Local service :${pkt.port}`,
                  bindAddress: '127.0.0.1',
                  status: 'active',
                  createdAtMs: now,
                  expiresAtMs: now + pkt.durationMinutes * 60_000,
                },
              ];
            });
            setComposerNotice(
              `Localhost share approved for 127.0.0.1:${pkt.port} (${pkt.durationMinutes} min). Use Stop / Revoke anytime.`,
            );
          } else {
            setActiveLocalhostShares((prev) => prev.filter((s) => s.shareId !== pkt.shareId));
            setComposerNotice(`Peer declined localhost share request for port ${pkt.port}.`);
          }
        })();
        return;
      }

      if (pkt.type === 'localhost_share_revoke' && pkt.targetId === me.authorId) {
        const room = currentRooms[pkt.roomId];
        if (!room) return;
        void (async () => {
          const valid = await verifyLocalhostSharePacket({
            room,
            localAuthorId: me.authorId,
            packet: pkt,
          });
          if (!valid) {
            setDiagnostics((d) => recordDrop(d, 'invalid_signature'));
            return;
          }
          guard.commitReplay(pkt);
          setPendingLocalhostRequests((prev) => prev.filter((s) => s.shareId !== pkt.shareId));
          setActiveLocalhostShares((prev) => prev.filter((s) => s.shareId !== pkt.shareId));
          setComposerNotice(pkt.reason || 'Peer stopped/revoked the scoped localhost share.');
        })();
        return;
      }

      if (pkt.type === 'lab_control') {
        const room = currentRooms[pkt.roomId];
        if (!room) return;
        void (async () => {
          const applied = await verifyAndApplyLabControlPacket({ room, packet: pkt });
          if (!applied.ok) {
            setDiagnostics((d) => recordDrop(d, 'invalid_signature'));
            return;
          }
          guard.commitReplay(pkt);
          setRooms((prev) => {
            const latest = prev[pkt.roomId];
            if (!latest || latest.currentEpoch !== room.currentEpoch) return prev;
            return { ...prev, [pkt.roomId]: applied.room };
          });
          pulseSync(pkt.roomId);
        })();
        return;
      }

      if (pkt.type === 'admin_delegation') {
        const room = currentRooms[pkt.roomId];
        if (!room) return;
        if (pkt.senderId !== room.ownerId) {
          setDiagnostics((d) => recordDrop(d, 'invalid_signature'));
          return;
        }
        void (async () => {
          try {
            const delegation = await verifyAdminDelegationPacket({ room, packet: pkt });
            guard.commitReplay(pkt);
            const isRevoke = delegation.status === 'revoked' || delegation.permissions.length === 0;
            const unwrappedAdminSecret =
              !isRevoke && pkt.adminId === me.authorId
                ? await unwrapDelegatedAdminSecret({ identity: me, packet: pkt }).catch(() => null)
                : null;
            setRooms((prev) => {
              const target = prev[pkt.roomId];
              if (!target || target.currentEpoch !== pkt.epoch) return prev;
              const existingMember = target.members[pkt.adminId];
              const nextDelegations = { ...(target.adminDelegations ?? {}) };
              if (isRevoke) {
                delete nextDelegations[pkt.adminId];
              } else {
                nextDelegations[pkt.adminId] = delegation;
              }
              const nextSecret =
                isRevoke && pkt.adminId === me.authorId
                  ? undefined
                  : unwrappedAdminSecret ?? target.adminSecretBase64;
              return {
                ...prev,
                [pkt.roomId]: {
                  ...target,
                  adminSecretBase64: nextSecret,
                  adminDelegations: nextDelegations,
                  revokedDelegationVersions: {
                    ...(target.revokedDelegationVersions ?? {}),
                    ...(isRevoke ? { [pkt.adminId]: delegation.version ?? pkt.version ?? 1 } : {}),
                  },
                  members: existingMember
                    ? {
                        ...target.members,
                        [pkt.adminId]: {
                          ...existingMember,
                          role: isRevoke ? 'member' : 'admin',
                        },
                      }
                    : target.members,
                },
              };
            });
            setComposerNotice(
              isRevoke
                ? `Revoked admin permissions from ${room.members[pkt.adminId]?.displayName ?? pkt.adminId.slice(0, 16)}.`
                : `Granted admin permissions to ${room.members[pkt.adminId]?.displayName ?? pkt.adminId.slice(0, 16)}.`,
            );
          } catch (err) {
            setDiagnostics((d) => recordDrop(d, 'invalid_signature'));
            setComposerNotice(`Invalid admin delegation: ${err instanceof Error ? err.message : String(err)}`);
          }
        })();
        return;
      }

      if (pkt.type === 'admin_action') {
        const room = currentRooms[pkt.roomId];
        if (!room) return;
        void (async () => {
          try {
            const { target } = await verifyAdminActionPacket({ room, packet: pkt });
            guard.commitReplay(pkt);
            await applyVerifiedRemoteAdminAction(room, pkt, target);
          } catch (err) {
            setDiagnostics((d) => recordDrop(d, 'invalid_signature'));
            setComposerNotice(`Invalid admin action: ${err instanceof Error ? err.message : String(err)}`);
          }
        })();
        return;
      }

      if (pkt.type === 'peer_relay') {
        // Only process if we are the intended relay peer
        if (pkt.relayPeerId !== me.authorId) return;
        // Only process relay packets for rooms we're in
        const room = currentRooms[pkt.roomId];
        if (!room) return;
        const senderMember = room.members[pkt.senderId];
        if (!senderMember?.publicKeyJwk) {
          setDiagnostics((d) => recordDrop(d, 'invalid_signature'));
          return;
        }
        const envelope = {
          version: 1,
          roomId: pkt.roomId,
          senderId: pkt.senderId,
          targetId: pkt.targetId,
          relayPeerId: pkt.relayPeerId,
          hopCount: pkt.hopCount,
          frameId: pkt.frameId,
          opaquePayloadJson: pkt.opaquePayloadJson,
          epoch: pkt.epoch,
          signatureHex: pkt.signatureHex,
        };
        // Authenticate the claimed sender before spending bandwidth on the
        // forward. The relayed payload stays opaque; only the envelope metadata
        // is covered by this signature.
        void (async () => {
          const signatureValid = await verifyPeerRelayEnvelope(
            senderMember.publicKeyJwk as JsonWebKey,
            envelope,
          );
          if (!signatureValid) {
            setDiagnostics((d) => recordDrop(d, 'invalid_signature'));
            return;
          }
          // Evaluate and forward the relay envelope
          const innerJson = await evaluateNativePeerRelay(
            JSON.stringify(envelope),
            me.authorId,
            stateRef.current.resourceProfile ?? 'good_network',
          );
          if (!innerJson) return; // Rejected by relay policy
          // Parse the inner packet
          let innerPkt: LanWirePacket;
          try {
            innerPkt = JSON.parse(innerJson) as LanWirePacket;
          } catch {
            return; // Drop malformed inner packet
          }
          // Register the accepted frame in the bounded forwarding queue
          // BEFORE attempting delivery, then try the recipient once
          // immediately. Acceptance is not delivery: the queue retries with
          // backoff while the recipient is unreachable and fails honestly
          // when the TTL expires. Every outcome gets a signed receipt.
          const admission = relayForwarderRef.current.enqueue({
            frameId: pkt.frameId,
            roomId: pkt.roomId,
            epoch: pkt.epoch,
            innerPacketJson: innerJson,
            targetId: pkt.targetId,
            originalSenderId: pkt.senderId,
          });
          if (admission === 'duplicate') {
            // Already queued/forwarded for this frame id: replay attempt.
            return;
          }
          if (admission === 'rejected') {
            void (async () => {
              try {
                const receipt = await buildRelayReceiptPacket({
                  relayIdentity: { authorId: me.authorId, privateKeyJwk: me.privateKeyJwk },
                  roomId: pkt.roomId,
                  frameId: pkt.frameId,
                  originalSenderId: pkt.senderId,
                  frameTargetId: pkt.targetId,
                  disposition: 'failed',
                  reason: 'relay forwarding queue is full',
                });
                void sendControlEverywhere(mesh, receipt, [pkt.senderId]);
              } catch {
                // Receipt failures must not break the packet loop.
              }
            })();
            return;
          }
          void (async () => {
            let hint = getP2pHintForPeer(pkt.targetId);
            let deliveredNow = false;
            if (hint?.endpointId) {
              const directAddrs = sanitizeDirectSocketAddrs(hint.directAddrs);
              if (directAddrs.length > 0 || hint.relayedAddr) {
                try {
                  const sendRes = await mesh.sendP2p({
                    authorId: pkt.targetId,
                    endpointId: hint.endpointId,
                    relayUrl: hint.relayUrl ?? null,
                    relayedAddr: hint.relayedAddr ?? null,
                    directAddrs,
                    lane: 'control',
                    packet: innerPkt,
                  });
                  deliveredNow = sendRes.ok;
                } catch {
                  deliveredNow = false;
                }
              }
            }
            const nowMs = Date.now();
            const outcome = relayForwarderRef.current.recordAttempt(
              pkt.frameId,
              deliveredNow,
              nowMs,
            );
            let disposition: RelayDisposition;
            let reason: string | undefined;
            if (outcome.status === 'forwarded') {
              disposition = 'forwarded';
            } else if (outcome.status === 'retry') {
              disposition = 'queued';
              reason = 'recipient unreachable; queued with bounded retries';
              requestPeerHintDiscoveryRef.current();
            } else if (outcome.status === 'failed') {
              disposition = 'failed';
              reason = outcome.reason;
            } else {
              return;
            }
            try {
              const receipt = await buildRelayReceiptPacket({
                relayIdentity: { authorId: me.authorId, privateKeyJwk: me.privateKeyJwk },
                roomId: pkt.roomId,
                frameId: pkt.frameId,
                originalSenderId: pkt.senderId,
                frameTargetId: pkt.targetId,
                disposition,
                reason,
                nowMs,
              });
              void sendControlEverywhere(mesh, receipt, [pkt.senderId]);
            } catch {
              // Receipt failures must not crash the packet loop.
            }
          })();
          return;
        })();
        return;
      }

      if (pkt.type === 'relay_receipt' && pkt.targetId === me.authorId) {
        // Sender side: a relay reports what it actually did with our frame.
        // This updates diagnostics only; the recipient's authenticated ACK
        // remains the sole proof of delivery.
        void (async () => {
          const room = currentRooms[pkt.roomId];
          const relayMember = room?.members[pkt.senderId];
          if (!room || !relayMember?.publicKeyJwk) {
            setDiagnostics((d) => recordDrop(d, 'invalid_signature'));
            return;
          }
          const expected = relayedFramesRef.current.get(pkt.frameId);
          const verdict = await verifyRelayReceiptPacket({
            packet: pkt,
            relayPublicKeyJwk: relayMember.publicKeyJwk as JsonWebKey,
            expectedRelayId: pkt.senderId,
            expectedFrameId: pkt.frameId,
            expectedOriginalSenderId: me.authorId,
          });
          if (!verdict.ok) {
            setDiagnostics((d) =>
              recordDrop(
                d,
                verdict.reason === 'invalid_signature' ? 'invalid_signature' : 'duplicate',
              ),
            );
            return;
          }
          if (expected && expected.roomId !== pkt.roomId) {
            setDiagnostics((d) => recordDrop(d, 'wrong_room'));
            return;
          }
          guard.commitReplay(pkt);
          if (pkt.disposition === 'forwarded') {
            relayedFramesRef.current.delete(pkt.frameId);
          }
          setDiagnostics((d) => ({
            ...d,
            relayReceiptsForwarded:
              (d.relayReceiptsForwarded ?? 0) + (pkt.disposition === 'forwarded' ? 1 : 0),
            relayReceiptsQueued:
              (d.relayReceiptsQueued ?? 0) + (pkt.disposition === 'queued' ? 1 : 0),
            relayReceiptsFailed:
              (d.relayReceiptsFailed ?? 0) + (pkt.disposition === 'failed' ? 1 : 0),
          }));
        })();
        return;
      }

      if (pkt.type === 'member_log_sync') {
        const room = currentRooms[pkt.roomId];
        if (!room) return;
        const sender = room.members[pkt.senderId];
        if (!sender || sender.status !== 'active') {
          setDiagnostics((d) => recordDrop(d, 'unknown_author'));
          return;
        }
        void (async () => {
          const merged = await mergeAndApplyMemberLog({
            room,
            incomingEntries: pkt.entries,
          });
          if (merged.rejectedCount > 0 && merged.appliedCount === 0) {
            setDiagnostics((d) => recordDrop(d, 'invalid_signature'));
            return;
          }
          if (merged.appliedCount > 0) {
            guard.commitReplay(pkt);
            setRooms((prev) => {
              const target = prev[pkt.roomId];
              if (!target) return prev;
              return { ...prev, [pkt.roomId]: merged.room };
            });
            pulseSync(pkt.roomId);
          }
        })();
        return;
      }

      if (pkt.type === 'history_share' && pkt.targetId === me.authorId) {
        const room = currentRooms[pkt.roomId];
        if (!room) return;
        void (async () => {
          try {
            const { verifiedMessages, rejectedCount } = await verifyAndDecryptHistorySharePacket({
              room,
              packet: pkt,
              recipientIdentity: me,
            });
            guard.commitReplay(pkt);
            if (verifiedMessages.length > 0) {
              setRooms((prev) => {
                const target = prev[pkt.roomId];
                if (!target) return prev;
                let updated = target;
                for (const m of verifiedMessages) {
                  if (updated.messages[m.id]) continue;
                  const nextLogs = { ...updated.logs };
                  const authLog = nextLogs[m.authorId] ?? createEmptyLogState();
                  const rec = recordSequence(authLog, m.sequence);
                  nextLogs[m.authorId] = rec.next;
                  updated = {
                    ...updated,
                    logs: nextLogs,
                    messages: {
                      ...updated.messages,
                      [m.id]: m,
                    },
                  };
                  if (isTauriRuntime()) {
                    void indexNativeMessageFts(m.id, m.roomId, m.authorName, m.body);
                    void recordNativeVerifierSeenMessage(m.roomId, m.authorId, m.id);
                  }
                }
                if (rejectedCount > 0) {
                  setDiagnostics((d) => ({
                    ...d,
                    droppedInvalidSignature: d.droppedInvalidSignature + rejectedCount,
                  }));
                }
                return { ...prev, [pkt.roomId]: updated };
              });
              setComposerNotice(
                `Received ${verifiedMessages.length} signed historical message(s) in ${room.name}.`,
              );
              pulseSync(pkt.roomId);
            }
          } catch {
            setDiagnostics((d) => recordDrop(d, 'invalid_signature'));
          }
        })();
        return;
      }

      if (pkt.type === 'roster_sync') {
        const room = currentRooms[pkt.roomId];
        if (!room) return;
        void (async () => {
          try {
            const verified = await verifyRosterSyncPacket({ room, packet: pkt });
            guard.commitReplay(pkt);
            let newlyAddedIds: AuthorId[] = [];
            setRooms((prev) => {
              const target = prev[pkt.roomId];
              if (!target) return prev;
              const applied = applyVerifiedRosterSyncToRoom(target, verified, me.authorId);
              if (!applied.changed) return prev;
              newlyAddedIds = applied.addedMemberIds;
              return { ...prev, [pkt.roomId]: applied.room };
            });
            if (newlyAddedIds.length > 0) {
              setComposerNotice(`Synchronized ${newlyAddedIds.length} member(s) in ${room.name}.`);
              void sendControlEverywhere(
                mesh,
                createSyncRequest({
                  senderId: me.authorId,
                  targetId: pkt.senderId,
                  roomId: room.roomId,
                  currentEpoch: room.currentEpoch,
                }),
                Array.from(new Set([pkt.senderId, room.ownerId])).filter((id) => id !== me.authorId),
              );
            }
            pulseSync(pkt.roomId);
          } catch (err) {
            setDiagnostics((d) => recordDrop(d, 'invalid_signature'));
            setComposerNotice(`Invalid roster sync: ${err instanceof Error ? err.message : String(err)}`);
          }
        })();
        return;
      }
    }, {
      onVerifiedMessage: (vm) => {
        const { identity: me, rooms: currentRooms, activeRoomId: currentActive, screen: currentScreen } =
          stateRef.current;
        setDiagnostics((d) =>
          appendDiagnosticTimeline(
            updateDiagnosticFields(d, { lastVerifiedMessageAtMs: Date.now() }),
            {
              stage: 'rust_verified',
              direction: 'in',
              roomRef: vm.roomId,
              messageRef: vm.messageId,
              peerRef: vm.authorId,
              count: 1,
            },
          ),
        );
        if (!me) {
          // Identity not ready yet — defer to deferred spool for recovery when identity loads.
          const merged = mergeAndDeduplicateDeferredSpool({
            existing: deferredSpoolRef.current,
            incoming: [
              {
                spoolId: vm.spoolId,
                roomId: vm.roomId,
                messageId: vm.messageId,
                authorId: vm.authorId,
                verifiedJson: JSON.stringify(vm),
                receivedAtMs: Date.now(),
              },
            ],
          });
          deferredSpoolRef.current = merged.records;
          if (merged.overflowed) deferredOverflowRef.current = true;
          setDiagnostics((d) => {
            let next = incrementDiagnostics(d, {
              droppedOther: 1,
              spoolDeferred: 1,
              ...(merged.overflowed ? { spoolDeferredOverflow: 1 } : {}),
            });
            next = recordRejectedReason(next, 'deferred');
            return appendDiagnosticTimeline(next, {
              stage: merged.overflowed ? 'spool_deferred_overflow' : 'spool_deferred',
              direction: 'in',
              roomRef: vm.roomId,
              messageRef: vm.messageId,
              peerRef: vm.authorId,
              reason: merged.overflowed ? 'spool_overflow' : 'deferred',
            });
          });
          return;
        }
        const room = currentRooms[vm.roomId];
        if (!room) {
          // Room not yet in React state — defer to deferred spool for recovery when room appears.
          const merged = mergeAndDeduplicateDeferredSpool({
            existing: deferredSpoolRef.current,
            incoming: [
              {
                spoolId: vm.spoolId,
                roomId: vm.roomId,
                messageId: vm.messageId,
                authorId: vm.authorId,
                verifiedJson: JSON.stringify(vm),
                receivedAtMs: Date.now(),
              },
            ],
          });
          deferredSpoolRef.current = merged.records;
          if (merged.overflowed) deferredOverflowRef.current = true;
          setDiagnostics((d) => {
            let next = incrementDiagnostics(d, {
              droppedOther: 1,
              spoolDeferred: 1,
              ...(merged.overflowed ? { spoolDeferredOverflow: 1 } : {}),
            });
            next = recordRejectedReason(next, 'deferred');
            return appendDiagnosticTimeline(next, {
              stage: merged.overflowed ? 'spool_deferred_overflow' : 'spool_deferred',
              direction: 'in',
              roomRef: vm.roomId,
              messageRef: vm.messageId,
              peerRef: vm.authorId,
              reason: merged.overflowed ? 'spool_overflow' : 'deferred',
            });
          });
          return;
        }
        let parsedKind: Message['kind'];
        try {
          parsedKind = JSON.parse(vm.kindJson) as Message['kind'];
        } catch {
          setDiagnostics((d) => recordDrop(d, 'invalid_sequence'));
          return;
        }
        if (vm.senderEndpointId && vm.authorId !== me.authorId) {
          const upserted = peerEndpointDirectoryRef.current.upsertDirectPeer({
            authorId: vm.authorId,
            endpointId: vm.senderEndpointId,
            roomIds: [vm.roomId],
            source: 'hello',
            nowMs: Date.now(),
          });
          if (upserted) {
            peerP2pEndpointsRef.current[vm.authorId] = {
              endpointId: upserted.endpointId,
              ...(upserted.relayUrl ? { relayUrl: upserted.relayUrl } : {}),
              ...(upserted.directAddrs.length > 0 ? { directAddrs: upserted.directAddrs } : {}),
            };
          }
        }
        notePeerActivity(vm.roomId, vm.authorId);
        const isViewing =
          (currentScreen === 'room' || currentScreen === 'lab') && currentActive === vm.roomId;
        let parsedReplyTo: ReplyReference | undefined;
        if (vm.replyToJson) {
          try {
            const candidate = JSON.parse(vm.replyToJson) as ReplyReference;
            if (
              candidate &&
              typeof candidate.messageId === 'string' &&
              typeof candidate.preview === 'string'
            ) {
              parsedReplyTo = candidate;
            }
          } catch {
            // ignore malformed reply hint
          }
        }
        const messageForIngest: Message = {
          id: vm.messageId,
          roomId: vm.roomId,
          epoch: vm.epoch,
          authorId: vm.authorId,
          authorName: vm.authorName,
          sequence: vm.sequence,
          hlc: vm.hlc,
          kind: parsedKind,
          body: vm.plaintextBody,
          ...(parsedReplyTo ? { replyTo: parsedReplyTo } : {}),
          ciphertextHex: vm.ciphertextHex,
          signatureHex: vm.signatureHex,
          verified: true,
          deliveredTo: 1,
        };
        setRooms((prev) => {
          const target = prev[vm.roomId];
          if (!target || !target.keys[vm.epoch]) {
            const merged = mergeAndDeduplicateDeferredSpool({
              existing: deferredSpoolRef.current,
              incoming: [
                {
                  spoolId: vm.spoolId,
                  roomId: vm.roomId,
                  messageId: vm.messageId,
                  authorId: vm.authorId,
                  verifiedJson: JSON.stringify(vm),
                  receivedAtMs: Date.now(),
                },
              ],
            });
            deferredSpoolRef.current = merged.records;
            if (merged.overflowed) deferredOverflowRef.current = true;
            queueMicrotask(() =>
              setDiagnostics((d) => {
                const next = incrementDiagnostics(d, {
                  spoolDeferred: 1,
                  ...(merged.overflowed ? { spoolDeferredOverflow: 1 } : {}),
                });
                return appendDiagnosticTimeline(next, {
                  stage: merged.overflowed ? 'spool_deferred_overflow' : 'spool_deferred',
                  direction: 'in',
                  roomRef: vm.roomId,
                  messageRef: vm.messageId,
                  peerRef: vm.authorId,
                  reason: merged.overflowed ? 'spool_overflow' : 'deferred',
                });
              }),
            );
            return prev;
          }
          const res = ingestMessage(
            target,
            stateRef.current.diagnostics,
            messageForIngest,
            true,
            isViewing,
          );
          if (!res.accepted) {
            if (res.dropReason) {
              const reason = res.dropReason;
              queueMicrotask(() =>
                setDiagnostics((d) => {
                  const next = recordDrop(d, reason);
                  return appendDiagnosticTimeline(next, {
                    stage: 'ingest_dropped',
                    direction: 'in',
                    roomRef: vm.roomId,
                    messageRef: vm.messageId,
                    peerRef: vm.authorId,
                    reason,
                  });
                }),
              );
            }
            if (res.dropReason === 'stale_epoch' || res.dropReason === 'unknown_author') {
              const merged = mergeAndDeduplicateDeferredSpool({
                existing: deferredSpoolRef.current,
                incoming: [
                  {
                    spoolId: vm.spoolId,
                    roomId: vm.roomId,
                    messageId: vm.messageId,
                    authorId: vm.authorId,
                    verifiedJson: JSON.stringify(vm),
                    receivedAtMs: Date.now(),
                  },
                ],
              });
              deferredSpoolRef.current = merged.records;
              if (merged.overflowed) deferredOverflowRef.current = true;
            } else if (res.dropReason === 'duplicate' && vm.authorId !== me.authorId) {
              pendingPersistAckRef.current.push({
                spoolId: vm.spoolId,
                roomId: vm.roomId,
                targetId: vm.authorId,
                messageId: vm.messageId,
                epoch: vm.epoch,
                sequence: vm.sequence,
              });
            }
            return prev;
          }
          if (vm.authorId !== me.authorId) {
            pendingPersistAckRef.current.push({
              spoolId: vm.spoolId,
              roomId: vm.roomId,
              targetId: vm.authorId,
              messageId: vm.messageId,
              epoch: vm.epoch,
              sequence: vm.sequence,
            });
          }
          if (isTauriRuntime()) {
            const indexBody =
              messageForIngest.kind.type === 'file_offer'
                ? `${messageForIngest.body} ${messageForIngest.kind.name} ${messageForIngest.kind.rawName} ${messageForIngest.kind.mimeType ?? ''}`.trim()
                : messageForIngest.body;
            void indexNativeMessageFts(
              messageForIngest.id,
              messageForIngest.roomId,
              messageForIngest.authorName,
              indexBody,
            );
          }
          queueMicrotask(() =>
            setDiagnostics((d) =>
              appendDiagnosticTimeline(d, {
                stage: 'ingest_accepted',
                direction: 'in',
                roomRef: vm.roomId,
                messageRef: vm.messageId,
                peerRef: vm.authorId,
              }),
            ),
          );
          return { ...prev, [vm.roomId]: res.room };
        });
        pulseSync(vm.roomId);
      },
      onUnknownSenderNeedsLogSync: (roomId, _senderId) => {
        setDiagnostics((d) => {
          const next = recordDrop(d, 'unknown_author');
          return appendDiagnosticTimeline(next, {
            stage: 'unknown_sender_needs_log_sync',
            direction: 'in',
            roomRef: roomId,
            peerRef: _senderId,
            reason: 'unknown_author',
          });
        });
        const me = stateRef.current.identity;
        const room = stateRef.current.rooms[roomId];
        const currentMesh = meshRef.current;
        if (!me || !room || !currentMesh) return;
        const now = Date.now();
        if (syncCoordinatorRef.current.shouldSendSync(`unklog:${roomId}`, now, 2500)) {
          const targets = Object.values(room.members)
            .filter((m) => m.id !== me.authorId && m.status === 'active')
            .map((m) => m.id);
          if (targets.length > 0) {
            if (isTauriRuntime()) {
              void markNativeVerifierSyncActive(roomId);
            }
            void sendControlEverywhere(
              currentMesh,
              createSyncRequest({
                senderId: me.authorId,
                targetId: room.ownerId !== me.authorId ? room.ownerId : targets[0],
                roomId,
                currentEpoch: room.currentEpoch,
                memberLogVersion: room.memberLog?.length ?? 0,
              }),
              targets,
            );
          }
        }
      },
      onRustRejected: (reason) => {
        const held = reason === 'room_snapshot_pending';
        setDiagnostics((d) => {
          let next = d;
          if (reason === 'oversized_packet' || reason === 'invalid_payload_schema') {
            next = recordDrop(next, 'oversized_body');
          } else if (reason === 'duplicate_message') {
            next = recordDrop(next, 'duplicate');
          } else if (reason === 'removed_author' || reason === 'missing_room_key') {
            next = recordDrop(next, 'removed_author');
          } else if (reason === 'unknown_author') {
            next = recordDrop(next, 'unknown_author');
          } else if (reason === 'invalid_signature' || reason === 'decryption_failed') {
            next = recordDrop(next, 'invalid_signature');
          } else if (held) {
            // Packet held pending room snapshot sync — not a terminal rejection.
            // The native verifier will re-verify when sync_rooms completes.
            next = incrementDiagnostics(next, { droppedOther: 1 });
          } else {
            next = recordDrop(next, 'invalid_sequence');
          }
          if (!held) next = recordRejectedReason(next, reason);
          return appendDiagnosticTimeline(next, {
            stage: held ? 'rust_held' : 'rust_rejected',
            direction: 'in',
            reason,
          });
        });
      },
      guard,
      onRejected: (reason) => {
        setDiagnostics((d) => {
          let next = d;
          if (reason === 'oversized') {
            next = recordDrop(next, 'oversized_body');
          } else if (reason === 'replay') {
            next = recordDrop(next, 'duplicate');
          } else {
            next = recordDrop(next, 'invalid_sequence');
          }
          next = recordRejectedReason(next, reason);
          return appendDiagnosticTimeline(next, {
            stage: 'ingest_dropped',
            direction: 'in',
            reason,
          });
        });
      },
    });

    meshRef.current = mesh;
    return () => {
      mesh.close();
      meshRef.current = null;
    };
  }, [ready, pulseSync]);

  // Bounded retries (rotations & messages), peer heartbeat/timeout detection, sleep/resume recovery, and rendezvous sync.
  useEffect(() => {
    if (!ready || !identity) return;
    const wasOffline = prevAllPeersOfflineRef.current;
    prevAllPeersOfflineRef.current = allPeersOffline;

    const triggerOnlineRecovery = (reason: 'reconnect' | 'online_event' | 'resume') => {
      const currentMesh = meshRef.current;
      const me = stateRef.current.identity;
      if (!currentMesh || !me || stateRef.current.allPeersOffline) return;

      rotationRetryCountRef.current.clear();
      const activeRooms = Object.values(stateRef.current.rooms).filter(
        (r) => r.members[me.authorId]?.status === 'active',
      );
      const allRemoteMemberIds = Array.from(
        new Set(
          activeRooms.flatMap((r) =>
            Object.values(r.members)
              .filter((m) => m.id !== me.authorId && m.status === 'active')
              .map((m) => m.id),
          ),
        ),
      );
      if (activeRooms.length > 0) {
        void sendControlEverywhere(
          currentMesh,
          buildSelfHelloPacket(me, activeRooms),
          allRemoteMemberIds,
        );
      }

      void runRendezvousAnnounce(true);
      void runRendezvousRoomDiscovery(activeRooms, true);

      const now = Date.now();
      setRooms((prev) => {
        let anyChanged = false;
        const next: Record<string, RoomData> = {};
        for (const [id, r] of Object.entries(prev)) {
          const req = requeueUnackedMessagesOnReconnect(r, me.authorId, now);
          next[id] = req.room;
          if (req.requeuedIds.length > 0) anyChanged = true;
        }
        return anyChanged ? next : prev;
      });
      for (const room of activeRooms) {
        const roomTargets = Object.values(room.members)
          .filter((m) => m.id !== me.authorId && m.status === 'active')
          .map((m) => m.id);
        if (room.ownerId === me.authorId) {
          for (const rot of getPendingRotationPacketsForRetry(room)) {
            void sendControlEverywhere(currentMesh, rot, roomTargets);
          }
        }
        if (
          roomTargets.length > 0 &&
          syncCoordinatorRef.current.shouldSendSync(
            `${reason}:sr:${room.roomId}:${room.currentEpoch}`,
            now,
          )
        ) {
          const primaryTarget = room.ownerId !== me.authorId ? room.ownerId : roomTargets[0];
          void sendControlEverywhere(
            currentMesh,
            createSyncRequest({
              senderId: me.authorId,
              targetId: primaryTarget,
              roomId: room.roomId,
              currentEpoch: room.currentEpoch,
              memberLogVersion: room.memberLog?.length ?? 0,
            }),
            room.ownerId !== me.authorId ? [room.ownerId, ...roomTargets] : roomTargets,
          );
        }
        if (syncCoordinatorRef.current.shouldSendSync(`${reason}:have:${room.roomId}`, now)) {
          void sendControlEverywhere(
            currentMesh,
            {
              type: 'have',
              senderId: me.authorId,
              summary: buildHaveSummary(room),
            },
            roomTargets,
          );
        }
        for (const pendingMsg of getMessagesDueForRetry(room, me.authorId, now + 60_000)) {
          void attemptSendStoredMessage(room.roomId, pendingMsg.id, { allowAutoRetry: true });
        }
      }
      // Re-arm persistent outbox on connectivity recovery
      if (outboxRef.current.length > 0) {
        persistOutbox(rearmOutboxOnConnectivity(outboxRef.current, now));
      }
    };

    const onBrowserOnline = () => {
      setComposerNotice(null);
      const now = Date.now();
      lastNetworkTransitionAtRef.current = now;
      const me = stateRef.current.identity;
      if (me) {
        markAllRoomsForHandoff(me.authorId, now);
      }
      if (isTauriRuntime()) {
        void notifyNativeNetworkChanged();
      }
      triggerOnlineRecovery('online_event');
    };
    const onBrowserOffline = () => {
      setComposerNotice('Network offline detected. Outgoing messages remain queued locally.');
    };
    window.addEventListener('online', onBrowserOnline);
    window.addEventListener('offline', onBrowserOffline);

    let lastTickAt = Date.now();
    const handleResumeIfNeeded = (now: number): boolean => {
      const gapMs = now - lastTickAt;
      lastTickAt = now;
      if (gapMs <= 15_000) return false;
      lastResumeAtRef.current = now;
      const me = stateRef.current.identity;
      if (me) {
        markAllRoomsForHandoff(me.authorId, now);
      }
      if (isTauriRuntime()) {
        void notifyNativeNetworkChanged();
      }
      triggerOnlineRecovery('resume');
      return true;
    };

    const onVisibilityChange = () => {
      if (document.visibilityState === 'visible') {
        handleResumeIfNeeded(Date.now());
      }
    };
    document.addEventListener('visibilitychange', onVisibilityChange);

    if (allPeersOffline) {
      return () => {
        window.removeEventListener('online', onBrowserOnline);
        window.removeEventListener('offline', onBrowserOffline);
        document.removeEventListener('visibilitychange', onVisibilityChange);
      };
    }

    if (wasOffline) {
      triggerOnlineRecovery('reconnect');
    }

    const timer = window.setInterval(() => {
      const now = Date.now();
      if (handleResumeIfNeeded(now)) return;

      const currentMesh = meshRef.current;
      const me = stateRef.current.identity;
      if (!currentMesh || !me || stateRef.current.allPeersOffline) return;

      // Relay-side drain: retry queued frames whose backoff elapsed and fail
      // frames whose TTL expired, each producing a signed receipt for the
      // original sender. Acceptance still never equals delivery.
      const forwarder = relayForwarderRef.current;
      if (forwarder.size > 0) {
        for (const expired of forwarder.expiredEntries(now)) {
          forwarder.removeExpired(expired.frameId);
          void (async () => {
            try {
              const receipt = await buildRelayReceiptPacket({
                relayIdentity: { authorId: me.authorId, privateKeyJwk: me.privateKeyJwk },
                roomId: expired.roomId,
                frameId: expired.frameId,
                originalSenderId: expired.originalSenderId,
                frameTargetId: expired.targetId,
                disposition: 'failed',
                reason: 'relay forwarding window expired',
                nowMs: now,
              });
              void sendControlEverywhere(currentMesh, receipt, [expired.originalSenderId]);
            } catch {
              // Never crash the timer on receipt construction.
            }
          })();
        }
        for (const entry of forwarder.dueEntries(now)) {
          void (async () => {
            const hint = getP2pHintForPeer(entry.targetId);
            let ok = false;
            if (hint?.endpointId) {
              const directAddrs = sanitizeDirectSocketAddrs(hint.directAddrs);
              if (directAddrs.length > 0 || hint.relayedAddr) {
                try {
                  const innerPkt = JSON.parse(entry.innerPacketJson) as LanWirePacket;
                  const sendRes = await currentMesh.sendP2p({
                    authorId: entry.targetId,
                    endpointId: hint.endpointId,
                    relayUrl: hint.relayUrl ?? null,
                    relayedAddr: hint.relayedAddr ?? null,
                    directAddrs,
                    lane: 'control',
                    packet: innerPkt,
                  });
                  ok = sendRes.ok;
                } catch {
                  ok = false;
                }
              }
            }
            const outcome = forwarder.recordAttempt(entry.frameId, ok, now);
            if (outcome.status === 'unknown') return;
            const disposition: RelayDisposition =
              outcome.status === 'forwarded'
                ? 'forwarded'
                : outcome.status === 'retry'
                  ? 'queued'
                  : 'failed';
            if (disposition === 'queued') {
              requestPeerHintDiscoveryRef.current();
            }
            try {
              const receipt = await buildRelayReceiptPacket({
                relayIdentity: { authorId: me.authorId, privateKeyJwk: me.privateKeyJwk },
                roomId: entry.roomId,
                frameId: entry.frameId,
                originalSenderId: entry.originalSenderId,
                frameTargetId: entry.targetId,
                disposition,
                reason:
                  outcome.status === 'failed'
                    ? outcome.reason
                    : outcome.status === 'retry'
                      ? 'recipient unreachable; queued with bounded retries'
                      : undefined,
                nowMs: now,
              });
              void sendControlEverywhere(currentMesh, receipt, [entry.originalSenderId]);
            } catch {
              // Receipt failures must not break the retry loop.
            }
          })();
        }
      }

      const dueJoins = getDuePendingJoins({
        authorId: me.authorId,
        joinedRoomIds: new Set(Object.keys(stateRef.current.rooms)),
        nowMs: now,
      });
      for (const pendingEntry of dueJoins.slice(0, 2)) {
        recordPendingJoinRetryAttempt(me.authorId, pendingEntry.requestId, now);
        void (async () => {
          try {
            const req = await createJoinRequest({
              identity: me,
              canonicalCode: pendingEntry.canonicalCode,
              requestId: pendingEntry.requestId,
              timestampMs: now,
              targetHostId: pendingEntry.expectedHostId ?? null,
              endpointId: nativeEndpointIdRef.current,
              relayUrl: nativeRelayUrlRef.current,
              directAddrs: sanitizeDirectSocketAddrs(nativeDirectAddrsRef.current),
            });
            pendingJoinMetaRef.current.set(pendingEntry.requestId, {
              canonicalCode: pendingEntry.canonicalCode,
              expectedHostId: pendingEntry.expectedHostId ?? null,
              expectedHostFingerprint: pendingEntry.expectedHostFingerprint,
            });
            if (pendingEntry.manualAddr && isTauriRuntime()) {
              void currentMesh.sendUnicast(pendingEntry.manualAddr, req);
            }
            if (pendingEntry.p2pHint?.endpointId && isTauriRuntime()) {
              void currentMesh.sendP2p({
                authorId: pendingEntry.expectedHostId ?? 'join-host',
                endpointId: pendingEntry.p2pHint.endpointId,
                relayUrl: pendingEntry.p2pHint.relayUrl ?? null,
                relayedAddr: null,
                directAddrs: [],
                lane: 'control',
                packet: req,
              });
            } else if (pendingEntry.expectedHostId && isTauriRuntime()) {
              const serverAddr = validateRendezvousServerHostPort(
                pendingEntry.p2pHint?.rendezvousServer ?? stateRef.current.rendezvousServer,
              );
              if (serverAddr) {
                void lookupNativeRendezvousAuthor(
                  serverAddr,
                  pendingEntry.expectedHostId,
                  stateRef.current.rendezvousCustomCaPem,
                ).then((ann) => {
                  if (!ann || ann.authorId !== pendingEntry.expectedHostId || ann.expiresAtMs <= Date.now()) {
                    return;
                  }
                  const cleanAddrs = sanitizeDirectSocketAddrs(ann.directAddrs);
                  return currentMesh.sendP2p({
                    authorId: ann.authorId,
                    endpointId: ann.endpointId,
                    relayUrl: ann.relayUrl ?? null,
                    relayedAddr: ann.relayedAddr ?? null,
                    directAddrs: cleanAddrs,
                    lane: 'control',
                    packet: req,
                  });
                });
              }
            }
            currentMesh.send(req);
          } catch {
            // Bounded retry caps expired attempts cleanly.
          }
        })();
      }

      const budget = budgetForResourceProfile(stateRef.current.resourceProfile);
      const activeHeartbeatMs = Math.max(HEARTBEAT_INTERVAL_MS, budget.heartbeatIntervalMs);
      const timeouts = computeEffectivePresenceTimeouts(budget, {
        nowMs: now,
        lastNetworkTransitionAtMs: lastNetworkTransitionAtRef.current,
        lastResumeAtMs: lastResumeAtRef.current,
      });
      const activeRooms = Object.values(stateRef.current.rooms).filter(
        (r) => r.members[me.authorId]?.status === 'active',
      );
      const allRemoteMemberIds = Array.from(
        new Set(
          activeRooms.flatMap((r) =>
            Object.values(r.members)
              .filter((m) => m.id !== me.authorId && m.status === 'active')
              .map((m) => m.id),
          ),
        ),
      );

      // Adaptive authenticated hello heartbeat across LAN & P2P with direct address hints.
      if (
        activeRooms.length > 0 &&
        syncCoordinatorRef.current.shouldSendSync('hello:heartbeat', now, activeHeartbeatMs)
      ) {
        void sendControlEverywhere(
          currentMesh,
          buildSelfHelloPacket(me, activeRooms),
          allRemoteMemberIds,
        );
      }

      if (activeRooms.length > 0) {
        void runRendezvousAnnounce(false);
        void runRendezvousRoomDiscovery(activeRooms, false);
      }

      for (const room of activeRooms) {
        // Detect peers entering 'reconnecting' state before full offline timeout using active profile timeout.
        const reconnecting = syncCoordinatorRef.current.findReconnectingPeers(
          room,
          me.authorId,
          now,
          timeouts.reconnectingTimeoutMs,
          timeouts.offlineTimeoutMs,
        );
        if (reconnecting.length > 0) {
          setRooms((prev) => {
            const latest = prev[room.roomId];
            if (!latest) return prev;
            const next = syncCoordinatorRef.current.applyPeersPresence(
              latest,
              reconnecting,
              'reconnecting',
            );
            return next === latest ? prev : { ...prev, [room.roomId]: next };
          });
        }

        // Detect peers whose heartbeat timed out cleanly.
        const timedOut = syncCoordinatorRef.current.findTimedOutPeers(
          room,
          me.authorId,
          now,
          timeouts.offlineTimeoutMs,
        );
        if (timedOut.length > 0) {
          setRooms((prev) => {
            const latest = prev[room.roomId];
            if (!latest) return prev;
            const next = syncCoordinatorRef.current.applyPeersOffline(latest, timedOut);
            return next === latest ? prev : { ...prev, [room.roomId]: next };
          });
          for (const timedOutPeerId of timedOut) {
            for (const fid of fileTransferManagerRef.current.listInboundResumableForSender(
              room.roomId,
              timedOutPeerId,
            )) {
              fileTransferManagerRef.current.pauseInboundTransfer(
                fid,
                'Sender disconnected; waiting for reconnect to resume…',
              );
              syncTransferView(fid);
            }
          }
        }

        // Bounded automatic retries for queued/transiently failed outbound messages.
        for (const dueMsg of getMessagesDueForRetry(room, me.authorId, now)) {
          void attemptSendStoredMessage(room.roomId, dueMsg.id, { allowAutoRetry: true });
        }

        // Bounded automatic retries for unacknowledged key rotations.
        if (room.ownerId === me.authorId) {
          const roomTargets = Object.values(room.members)
            .filter((m) => m.id !== me.authorId && m.status === 'active')
            .map((m) => m.id);
          for (const rot of getPendingRotationPacketsForRetry(room)) {
            const retryKey = `${room.roomId}:${rot.newEpoch}`;
            const count = rotationRetryCountRef.current.get(retryKey) ?? 0;
            if (count >= 12) continue;
            rotationRetryCountRef.current.set(retryKey, count + 1);
            void sendControlEverywhere(currentMesh, rot, roomTargets);
          }
        }
      }

      // Durable ACK intent retry: resend ACKs for messages whose spool entry still exists
      // (meaning the sender hasn't received our ACK yet). Clean up intents for messages
      // that have been acknowledged (spool entry removed) or exceeded max attempts/TTL.
      if (isTauriRuntime() && durableAckIntentsRef.current.length > 0) {
        const currentMesh = meshRef.current;
        const activeId = stateRef.current.identity;
        if (currentMesh && activeId) {
          void (async () => {
            const updatedIntents: DurableAckIntent[] = [];
            for (const intent of durableAckIntentsRef.current) {
              // Check TTL
              if (now - intent.createdAtMs >= DURABLE_ACK_TTL_MS) {
                setDiagnostics((d) => ({ ...d, ackIntentsFailed: (d.ackIntentsFailed ?? 0) + 1 }));
                continue;
              }
              // Check if spool entry still exists (our ACK hasn't been processed yet)
              let spoolExists = false;
              if (intent.spoolId) {
                try {
                  const page = await loadNativeSpooledMessagesPage({ limit: 1 });
                  if (page.ok && page.page.records.some((r) => r.spoolId === intent.spoolId)) {
                    spoolExists = true;
                  }
                } catch {
                  // Assume spool exists if we can't check
                  spoolExists = true;
                }
              } else {
                // No spoolId - assume we need to retry
                spoolExists = true;
              }
              if (!spoolExists) {
                // Spool entry gone - ACK was processed, clean up intent
                continue;
              }
              // Retry if due
              if (now >= intent.nextRetryAtMs && intent.attempts < intent.maxAttempts) {
                const sent = await sendDurableAck(intent, currentMesh, activeId);
                if (sent) {
                  updatedIntents.push({
                    ...intent,
                    attempts: intent.attempts + 1,
                    nextRetryAtMs: now + Math.min(DURABLE_ACK_MAX_RETRY_MS, DURABLE_ACK_BASE_RETRY_MS * 2 ** intent.attempts),
                  });
                } else {
                  updatedIntents.push({
                    ...intent,
                    nextRetryAtMs: now + DURABLE_ACK_BASE_RETRY_MS,
                  });
                }
              } else if (intent.attempts >= intent.maxAttempts) {
                setDiagnostics((d) => ({ ...d, ackIntentsFailed: (d.ackIntentsFailed ?? 0) + 1 }));
              } else {
                updatedIntents.push(intent);
              }
            }
            if (updatedIntents.length !== durableAckIntentsRef.current.length) {
              durableAckIntentsRef.current = updatedIntents;
              setDurableAckIntents(updatedIntents);
              persistDurableAckIntents(updatedIntents);
              setDiagnostics((d) => ({ ...d, ackIntentsPending: updatedIntents.length }));
            }
          })();
        }
      }

      // Persistent outbox retry: process messages due for retry with connectivity-aware logic.
      if (outboxRef.current.length > 0) {
        const currentMesh = meshRef.current;
        const activeId = stateRef.current.identity;
        if (currentMesh && activeId) {
          void (async () => {
            const dueOutbox = getOutboxDueForRetry(outboxRef.current, now);
            if (dueOutbox.length > 0) {
              setDiagnostics((d) =>
                appendDiagnosticTimeline(d, {
                  stage: 'outbox_retry',
                  direction: 'out',
                  count: dueOutbox.length,
                }),
              );
            }
            for (const entry of dueOutbox) {
              // Check if targets have hints
              const hasHint = entry.targetIds.some((tid) => {
                const hint = peerP2pEndpointsRef.current[tid];
                return hint?.endpointId && ((hint.directAddrs?.length ?? 0) > 0 || Boolean(hint.relayedAddr));
              });
              // Re-arm if we now have a hint but didn't before
              if (hasHint && !entry.hasHint) {
                const reArmed = rearmOutboxOnConnectivity([entry], now)[0];
                if (reArmed.nextRetryAtMs <= now) {
                  entry.hasHint = true;
                  entry.nextRetryAtMs = now;
                }
              }
              if (!hasHint) {
                // No hint - skip this cycle, will retry when hint arrives
                continue;
              }
              // Send the message
              const packet = JSON.parse(entry.packetJson) as LanWirePacket;
              const room = stateRef.current.rooms[entry.roomId];
              if (!room) continue;
              const outboxAttemptAtMs = Date.now();
              noteMessageSent(entry.messageId, outboxAttemptAtMs);
              setDiagnostics((d) =>
                appendDiagnosticTimeline(incrementDiagnostics(d, { sendAttempts: 1 }), {
                  stage: 'send_attempt',
                  direction: 'out',
                  roomRef: entry.roomId,
                  messageRef: entry.messageId,
                }),
              );
              const sendRes = await sendControlAndDataAcrossTransports(currentMesh, room, activeId.authorId, packet);
              const lanRes = sendRes.lan;
              const success = lanRes.ok || sendRes.p2pAnyDelivered;
              const transportResult = lanRes.ok ? 'lan_ok' : (sendRes.p2pAnyDelivered ? 'p2p_ok' : 'transport_error');
              const error = lanRes.ok ? undefined : lanRes.error;
              const outboxFinishedAtMs = Date.now();
              setDiagnostics((d) => {
                let next = success ? d : incrementDiagnostics(d, { sendTransportErrors: 1 });
                if (!success && error) next = updateDiagnosticFields(next, { lastTransportErrorCode: error });
                return appendDiagnosticTimeline(next, {
                  stage: 'send_result',
                  direction: 'out',
                  roomRef: entry.roomId,
                  messageRef: entry.messageId,
                  pathKind: transportResult,
                  durationMs: outboxFinishedAtMs - outboxAttemptAtMs,
                  reason: error ?? 'ready',
                });
              });
              persistOutbox(updateOutboxAfterSend(outboxRef.current, entry.key, success, transportResult, error, now));
              if (success) {
                // Also update room message state
                setRooms((prev) => {
                  const target = prev[entry.roomId];
                  if (!target) return prev;
                  return {
                    ...prev,
                    [entry.roomId]: applySendOutcomeToRoom(target, entry.messageId, lanRes, activeId.authorId, stateRef.current.allPeersOffline, { nowMs: now, allowAutoRetry: true }),
                  };
                });
              }
            }
            // Prune expired
            const pruned = pruneOutbox(outboxRef.current, now);
            if (pruned.length !== outboxRef.current.length) {
              persistOutbox(pruned);
            }
          })();
        }
      }

      // Expire idle abandoned file transfers cleanly.
      const expiredFiles = fileTransferManagerRef.current.expireAbandonedTransfers(now);
      for (const expiredId of expiredFiles) {
        inFlightFileWindowsRef.current.delete(expiredId);
        syncTransferView(expiredId, true);
      }
      setPendingLocalhostRequests((prev) =>
        prev.some((s) => s.expiresAtMs <= now) ? prev.filter((s) => s.expiresAtMs > now) : prev,
      );
      setActiveLocalhostShares((prev) =>
        prev.some((s) => s.expiresAtMs <= now) ? prev.filter((s) => s.expiresAtMs > now) : prev,
      );
    }, 1500);

    // Lightweight high-frequency stall recovery timer (only does work while an inbound file transfer is active).
    const fileStallTimer = window.setInterval(() => {
      if (inFlightFileWindowsRef.current.size === 0) return;
      const currentMesh = meshRef.current;
      const me = stateRef.current.identity;
      if (!currentMesh || !me || stateRef.current.allPeersOffline) return;

      const now = Date.now();
      for (const [fid, tracker] of inFlightFileWindowsRef.current.entries()) {
        const timedOut = fileTransferManagerRef.current.getTimedOutInFlightChunks(
          fid,
          now,
          CHUNK_RETRY_TIMEOUT_MS,
          FILE_CHUNK_WINDOW,
        );
        if (timedOut.length === 0) continue;

        tracker.stallRetries += 1;
        if (tracker.stallRetries > 10) {
          inFlightFileWindowsRef.current.delete(fid);
          fileTransferManagerRef.current.pauseInboundTransfer(
            fid,
            'Transfer timed out waiting for peer chunks. Click Resume when peer is reachable.',
          );
          syncTransferView(fid, true);
          continue;
        }
        const targetRoom = stateRef.current.rooms[tracker.roomId];
        if (!targetRoom) continue;
        void buildFileChunkReqPacket({
          roomId: tracker.roomId,
          targetId: tracker.senderId,
          fileId: fid,
          epoch: targetRoom.currentEpoch,
          chunkIndices: timedOut,
          senderIdentity: me,
        })
          .then((reqPkt) => sendBulkFilePacket(tracker.senderId, fid, reqPkt))
          .catch(() => {});
      }
    }, 350);

    return () => {
      window.removeEventListener('online', onBrowserOnline);
      window.removeEventListener('offline', onBrowserOffline);
      document.removeEventListener('visibilitychange', onVisibilityChange);
      window.clearInterval(timer);
      window.clearInterval(fileStallTimer);
    };
  }, [
    ready,
    identity,
    allPeersOffline,
    buildSelfHelloPacket,
    sendControlEverywhere,
    runRendezvousAnnounce,
    runRendezvousRoomDiscovery,
  ]);

  // Listen for files staged by the authenticated loopback devchat-cli desktop bridge.
  useEffect(() => {
    if (!ready || !identity || !isTauriRuntime()) return;
    let active = true;
    let unlisten: (() => void) | null = null;

    void subscribeCliFileOffers((offer) => {
      if (!active) return;
      void (async () => {
        const stagedPayload = await takeCliStagedFile(offer.requestId);
        if (!stagedPayload || !active) return;
        const me = stateRef.current.identity;
        if (!me) return;
        const needle = stagedPayload.room.trim().toLowerCase();
        const targetRoom = Object.values(stateRef.current.rooms).find(
          (r) =>
            r.members[me.authorId]?.status === 'active' &&
            (r.roomId.toLowerCase() === needle || r.name.toLowerCase() === needle),
        );
        if (!targetRoom) {
          setComposerNotice(
            `CLI staged "${stagedPayload.sanitizedName}", but no active room matched "${stagedPayload.room}".`,
          );
          return;
        }
        const bin = atob(stagedPayload.bytesBase64);
        const bytes = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
        const validated = await validateOutgoingFileCandidate({
          rawName: stagedPayload.sanitizedName,
          size: bytes.byteLength,
          mimeType: 'application/octet-stream',
          bytes,
        });
        const patchSummary = inspectGitDiffOrPatch(validated.sanitizedName, bytes);
        const fileTextSample = new TextDecoder('utf-8', { fatal: false }).decode(
          bytes.subarray(0, Math.min(bytes.byteLength, 256 * 1024)),
        );
        const secretScan = scanForSensitiveSecrets({
          filename: validated.sanitizedName,
          fileTextSample,
          prefs: stateRef.current.secretScanPrefs,
        });
        setActiveRoomId(targetRoom.roomId);
        setScreen('room');
        setMobileRoomListOpen(false);
        setPendingOutgoingFile({
          ...validated,
          roomId: targetRoom.roomId,
          patchSummary,
          secretScan,
        });
        setComposerNotice(
          `CLI queued "${validated.sanitizedName}" for ${targetRoom.name}. Review and confirm before sharing.`,
        );
      })();
    }).then((fn) => {
      unlisten = fn;
    });

    return () => {
      active = false;
      if (unlisten) unlisten();
    };
  }, [ready, identity]);

  // Global keyboard shortcuts (Ctrl+K, Ctrl+/, Ctrl+F, Escape)
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setCommandPaletteOpen((v) => !v);
      } else if ((e.ctrlKey || e.metaKey) && e.key === '/') {
        e.preventDefault();
        setShortcutsOpen((v) => !v);
      } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'f') {
        if (screen === 'room' && activeRoomId) {
          e.preventDefault();
          setSearchOpen(true);
          setTimeout(() => searchInputRef.current?.focus(), 10);
        }
      } else if (e.key === 'Escape') {
        if (searchOpen) {
          setSearchOpen(false);
          setSearchQuery('');
        }
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [screen, activeRoomId, searchOpen]);

  // Store pinned rooms locally.
  const [pinnedRoomIds, setPinnedRoomIds] = useState<string[]>(() => {
    try {
      return JSON.parse(localStorage.getItem('devchat-pinned-rooms-v1') || '[]');
    } catch {
      return [];
    }
  });

  useEffect(() => {
    localStorage.setItem(
      'devchat-pinned-rooms-v1',
      JSON.stringify(pinnedRoomIds)
    );
  }, [pinnedRoomIds]);

  const roomList = useMemo(
    () => Object.values(rooms).sort((a, b) => a.joinedAtMs - b.joinedAtMs),
    [rooms],
  );

  // WhatsApp-style ordering: pinned rooms first.
  const sortedRoomList = useMemo(() => {
    const pinned = new Set(pinnedRoomIds);

    return [...roomList].sort((a, b) => {
      const aPinned = pinned.has(a.roomId);
      const bPinned = pinned.has(b.roomId);

      if (aPinned !== bPinned) {
        return aPinned ? -1 : 1;
      }

      return a.joinedAtMs - b.joinedAtMs;
    });
  }, [roomList, pinnedRoomIds]);

  const pinnedRoomCount = sortedRoomList.filter(
    (room) => pinnedRoomIds.includes(room.roomId)
  ).length;

  const activeRoom = activeRoomId ? rooms[activeRoomId] ?? null : null;
  const orderedMessages = useMemo(
    () => (activeRoom ? getOrderedMessages(activeRoom) : []),
    [activeRoom],
  );
  const activePinnedMessages = activeRoom
    ? orderedMessages.filter((message) =>
        (pinnedMessageIds[activeRoom.roomId] || []).includes(message.id)
      )
    : [];

  const currentPinnedMessage =
    activePinnedMessages.length > 0
      ? activePinnedMessages[
          pinnedMessageIndex % activePinnedMessages.length
        ]
      : null;

  const filteredMessages = useMemo(() => {
    if (!searchOpen || !searchQuery.trim()) return orderedMessages;
    return filterRoomMessagesByQuery(orderedMessages, searchQuery);
  }, [orderedMessages, searchOpen, searchQuery]);

  // Scroll to bottom when active room messages grow
  useEffect(() => {
    if (screen === 'room' && !searchOpen) {
      logEndRef.current?.scrollIntoView({ behavior: 'smooth', block: 'end' });
    }
  }, [orderedMessages.length, activeRoomId, screen, searchOpen]);

  function getRoomSyncState(room: RoomData): SyncDotState {
    if (!identity) return 'offline';
    if (syncingRooms[room.roomId]) return 'syncing';
    if (allPeersOffline) return 'offline';
    const connected = getConnectedPeerCount(room, identity.authorId);
    const activeTotal = getActiveMemberCount(room);
    if (activeTotal <= 1) return 'connected';
    return connected > 0 ? 'connected' : 'offline';
  }

  function selectRoom(roomId: RoomId) {
    setActiveRoomId(roomId);
    setScreen('room');
    setMobileRoomListOpen(false);
    setMobilePanelOpen(false);
    setSearchOpen(false);
    setSearchQuery('');
    setRoomHeaderMenuOpen(false);
    setSelectedFileId(null);
    setRooms((prev) => {
      const target = prev[roomId];
      if (!target || target.unreadCount === 0) return prev;
      return {
        ...prev,
        [roomId]: { ...target, unreadCount: 0, lastReadHlc: target.clock },
      };
    });
  }

  function togglePinRoom(roomId: RoomId) {
    setPinnedRoomIds((current) =>
      current.includes(roomId)
        ? current.filter((id) => id !== roomId)
        : [...current, roomId],
    );
  }

  function togglePinnedMessage(messageId: string, roomId?: RoomId) {
    const targetRoomId = roomId ?? stateRef.current.activeRoomId;
    if (!targetRoomId) return;
    const room = stateRef.current.rooms[targetRoomId];
    if (!room) return;
    const currentlyPinned = Boolean(room.pinnedMessages?.[messageId]?.pinned);
    enqueueCollabPublish(targetRoomId, {
      kind: 'pin',
      messageId,
      pinned: !currentlyPinned,
    });
    setPinnedMessageIndex(0);
  }

  function jumpToPinnedMessage(messageId: string) {
    document
      .getElementById(`message-${messageId}`)
      ?.scrollIntoView({ behavior: 'smooth', block: 'center' });
  }

  function exportActiveRoom(format: 'json' | 'txt') {
    if (!activeRoom) return;
    const messages = getOrderedMessages(activeRoom);
    const payload = format === 'json'
      ? JSON.stringify({
          app: 'DevChat',
          room: { id: activeRoom.roomId, name: activeRoom.name },
          exportedAt: new Date().toISOString(),
          messages: messages.map((m) => ({
            id: m.id, author: m.authorName, authorId: m.authorId,
            time: new Date(m.hlc.physicalMs).toISOString(),
            kind: m.kind.type, body: m.body,
          })),
        }, null, 2)
      : messages.map((m) =>
          `[${new Date(m.hlc.physicalMs).toLocaleString()}] ${m.authorName}: ${m.body || (m.kind.type === 'file_offer' ? `[File: ${m.kind.name}]` : `[${m.kind.type}]`)}`
        ).join('\n');
    const blob = new Blob([payload], { type: format === 'json' ? 'application/json' : 'text/plain' });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = `devchat-${sanitizeWindowsFilename(activeRoom.name)}-${Date.now()}.${format}`;
    anchor.click();
    URL.revokeObjectURL(url);
  }

  async function handleCreateRoom(
    name: string,
    githubRepoUrl: string,
  ): Promise<{ roomId: string; joinCode: string }> {
    if (!identity) throw new Error('Identity not initialized');
    const roomId = randomRoomId();
    const joinCode = generateJoinCode();
    const roomKey = generateRoomKeyBase64();
    const now = Date.now();

    const ownerMember: Member = {
      id: identity.authorId,
      displayName: identity.displayName,
      role: 'owner',
      slot: 'host',
      status: 'active',
      joinedEpoch: 1,
      presence: 'connected',
      lanIp: lanReachability.primaryAddr ?? identity.listenAddr,
      publicKeyJwk: identity.publicKeyJwk,
    };

    const newRoom: RoomData = {
      roomId,
      name,
      ...(githubRepoUrl ? { githubRepoUrl } : {}),
      ownerId: identity.authorId,
      currentEpoch: 1,
      nextMemberSlot: 1,
      joinCode,
      adminSecretBase64: generateRoomKeyBase64(),
      allowHistoryOnJoin: false,
      inviteActive: true,
      inviteExpiresAtMs: now + 5 * 60_000,
      muted: false,
      createdAtMs: now,
      joinedAtMs: now,
      lastReadHlc: createClock(now),
      unreadCount: 0,
      keys: {
        1: { epoch: 1, keyBase64: roomKey, createdAtMs: now },
      },
      members: { [ownerMember.id]: ownerMember },
      memberLog: [],
      memberLogHeadHash: GENESIS_MEMBER_LOG_HASH,
      logs: {},
      messages: {},
      clock: createClock(now),
      localNextSeq: 1,
    };

    setRooms((prev) => ({ ...prev, [roomId]: newRoom }));
    return { roomId, joinCode };
  }

  async function completeVerifiedJoinAccept(params: {
    me: LocalIdentity;
    packet: JoinAcceptPacket;
    canonicalCode: string;
    expectedHostFingerprint: string;
  }) {
    const { me, packet, canonicalCode, expectedHostFingerprint } = params;
    const joinedRoom = await verifyAndUnwrapJoinAccept({
      identity: me,
      packet,
      localJoinCode: canonicalCode,
      expectedHostFingerprint,
      expectedRequestId: packet.requestId,
    });
    pendingJoinMetaRef.current.delete(packet.requestId);
    markPendingJoinOutcome(me.authorId, packet.requestId, 'accepted', {
      roomId: joinedRoom.roomId,
    });
    setPendingHostVerification(null);
    setRooms((prev) => {
      const existing = prev[joinedRoom.roomId];
      if (!existing) return { ...prev, [joinedRoom.roomId]: joinedRoom };
      // Never downgrade an already-installed newer epoch.
      if (joinedRoom.currentEpoch < existing.currentEpoch) return prev;
      return {
        ...prev,
        [joinedRoom.roomId]: normalizeRoomMemberSlots({
          ...existing,
          name: joinedRoom.name,
          ownerId: joinedRoom.ownerId,
          currentEpoch: joinedRoom.currentEpoch,
          ...(joinedRoom.nextMemberSlot ? { nextMemberSlot: joinedRoom.nextMemberSlot } : {}),
          joinCode: joinedRoom.joinCode,
          keys: { ...existing.keys, ...joinedRoom.keys },
          members: { ...existing.members, ...joinedRoom.members },
          adminDelegations: {
            ...(existing.adminDelegations ?? {}),
            ...(joinedRoom.adminDelegations ?? {}),
          },
          revokedDelegationVersions: {
            ...(existing.revokedDelegationVersions ?? {}),
            ...(joinedRoom.revokedDelegationVersions ?? {}),
          },
        }),
      };
    });
    setActiveRoomId(joinedRoom.roomId);
    setScreen('room');
    setMobileRoomListOpen(false);
    pulseSync(joinedRoom.roomId);
    const resolver = pendingJoinResolversRef.current.get(packet.requestId);
    pendingJoinResolversRef.current.delete(packet.requestId);
    failedJoinAttemptsRef.current = 0;
    failedJoinCooldownUntilRef.current = 0;
    resolver?.({ ok: true, roomId: joinedRoom.roomId });

    const hostEndpointId = pendingJoinEndpointHintsRef.current[packet.senderId];
    if (hostEndpointId) {
      delete pendingJoinEndpointHintsRef.current[packet.senderId];
      const upserted = peerEndpointDirectoryRef.current.upsertDirectPeer({
        authorId: packet.senderId,
        endpointId: hostEndpointId,
        roomIds: [joinedRoom.roomId],
        source: 'invite',
        nowMs: Date.now(),
      });
      if (upserted) {
        peerP2pEndpointsRef.current[packet.senderId] = {
          endpointId: upserted.endpointId,
          ...(upserted.relayUrl ? { relayUrl: upserted.relayUrl } : {}),
          ...(upserted.directAddrs.length > 0 ? { directAddrs: upserted.directAddrs } : {}),
        };
      }
    }

    // Ask the host for its have summary once the room state is installed.
    window.setTimeout(() => {
      void sendControlEverywhere(
        meshRef.current,
        createSyncRequest({
          senderId: me.authorId,
          targetId: packet.senderId,
          roomId: joinedRoom.roomId,
          currentEpoch: joinedRoom.currentEpoch,
          memberLogVersion: joinedRoom.memberLog?.length ?? 0,
        }),
        [packet.senderId],
      );
    }, 50);
  }

  async function handleConfirmHostVerification(requestId: string) {
    const pending = pendingHostVerificationRef.current;
    const me = stateRef.current.identity;
    if (!pending || !me || pending.requestId !== requestId) return;
    try {
      await completeVerifiedJoinAccept({
        me,
        packet: pending.packet,
        canonicalCode: pending.canonicalCode,
        expectedHostFingerprint: pending.hostFingerprint,
      });
    } catch {
      pendingJoinMetaRef.current.delete(requestId);
      setPendingHostVerification(null);
      const resolver = pendingJoinResolversRef.current.get(requestId);
      pendingJoinResolversRef.current.delete(requestId);
      resolver?.({
        ok: false,
        kind: 'wrong-code',
        message: 'Join acceptance failed cryptographic verification (invalid key, code, or signature).',
      });
    }
  }

  function handleRejectHostVerification(requestId: string) {
    const pending = pendingHostVerificationRef.current;
    if (!pending || pending.requestId !== requestId) return;
    pendingJoinMetaRef.current.delete(requestId);
    setPendingHostVerification(null);
    const resolver = pendingJoinResolversRef.current.get(requestId);
    pendingJoinResolversRef.current.delete(requestId);
    resolver?.({
      ok: false,
      kind: 'wrong-code',
      message: 'Host public-key fingerprint rejected. No room keys were admitted.',
    });
  }

  function handleCancelJoinModal() {
    for (const [reqId, meta] of pendingJoinMetaRef.current.entries()) {
      meta.cancelTimeout?.();
      pendingJoinMetaRef.current.delete(reqId);
      const resolver = pendingJoinResolversRef.current.get(reqId);
      pendingJoinResolversRef.current.delete(reqId);
      resolver?.({
        ok: false,
        kind: 'wrong-code',
        message: 'Join attempt cancelled.',
      });
    }
    setPendingHostVerification(null);
    setScreen('room');
    setMobileRoomListOpen(true);
  }

  async function handleApproveJoinRequest(requestId: string) {
    const item = pendingJoinApprovals.find((p) => p.requestId === requestId);
    setPendingJoinApprovals((prev) => prev.filter((p) => p.requestId !== requestId));
    if (!item) return;

    const host = stateRef.current.identity;
    const room = stateRef.current.rooms[item.roomId];
    if (!host || !room) {
      setComposerNotice('Cannot approve join request: room is no longer available.');
      return;
    }
    const auth = await verifyRoomDelegationAuthority({
      room,
      actorId: host.authorId,
      requiredPermission: 'manage_join_requests',
    });
    if (!auth.ok) {
      setComposerNotice('Only the room owner or an authorized admin can approve join requests.');
      return;
    }
    if (Date.now() > item.expiresAtMs) {
      setComposerNotice('Join request expired before approval. Ask the peer to re-request.');
      return;
    }

    try {
      // v2 joins must carry the SPAKE2 host confirmation; refuse to approve a
      // request whose challenge round never completed (no shared secret).
      const challengeKey = `${item.request.senderId}:${requestId}`;
      const challenge = pendingJoinChallengesRef.current.get(challengeKey);
      const keyConfirmBHex = challenge?.keyConfirmBHex;
      if (!keyConfirmBHex) {
        setComposerNotice(
          'Cannot approve join request: the SPAKE2 handshake did not complete. Ask the peer to re-request.',
        );
        return;
      }
      pendingJoinChallengesRef.current.delete(challengeKey);

      const approval = await createHostJoinApproval({
        room,
        hostIdentity: host,
        request: item.request,
      });
      const accept = await buildJoinAcceptPacket({
        room,
        senderIdentity: host,
        request: item.request,
        approval,
        consumedRequestIds: approvedJoinRequestIdsRef.current,
        keyConfirmBHex,
      });

      const joiner = accept.roomMeta.members[item.request.senderId];
      const existingHint = getP2pHintForPeer(joiner.id);
      const joinerEndpointId =
        pendingJoinEndpointHintsRef.current[joiner.id] ?? existingHint?.endpointId;
      delete pendingJoinEndpointHintsRef.current[joiner.id];
      if (joinerEndpointId) {
        const upserted = peerEndpointDirectoryRef.current.upsertDirectPeer({
          authorId: joiner.id,
          endpointId: joinerEndpointId,
          relayUrl: existingHint?.relayUrl,
          directAddrs: existingHint?.directAddrs,
          roomIds: [item.roomId],
          source: 'invite',
          nowMs: Date.now(),
        });
        if (upserted) {
          peerP2pEndpointsRef.current[joiner.id] = {
            endpointId: upserted.endpointId,
            ...(upserted.relayUrl ? { relayUrl: upserted.relayUrl } : {}),
            ...(upserted.directAddrs.length > 0 ? { directAddrs: upserted.directAddrs } : {}),
          };
        }
      }

      // Deliver the accept over LAN and, for cross-network joiners, P2P. Track
      // the result so a failed remote reply is surfaced instead of silently lost.
      const isRemoteJoin = Boolean(item.viaP2p);
      const lanAccept = meshRef.current ? await meshRef.current.send(accept) : null;
      const p2pAccept = meshRef.current
        ? await fanoutControlP2p(meshRef.current, [joiner.id], accept)
        : { attempted: 0, delivered: 0, pending: 0 };
      const acceptDelivered = isJoinAcceptDelivered({
        isRemote: isRemoteJoin,
        lanOk: Boolean(lanAccept?.ok),
        p2pDelivered: p2pAccept.delivered,
      });

      const announcement = await buildMemberJoinedPacket({
        room,
        senderIdentity: host,
        member: joiner,
      });
      const addLogEntry = await createSignedMemberLogEntry({
        room,
        actorIdentity: host,
        operation: 'add_member',
        targetMemberId: joiner.id,
        targetDisplayName: joiner.displayName,
        targetSlot: joiner.slot,
        targetPublicKeyJwk: joiner.publicKeyJwk,
      });
      setRooms((prev) => {
        const target = prev[item.roomId];
        if (!target) return prev;
        if (target.members[item.request.senderId]?.status === 'active') return prev;
        if (target.members[item.request.senderId]?.status === 'removed') return prev;
        const nextLogChain = [...(target.memberLog ?? []), addLogEntry];
        return {
          ...prev,
          [item.roomId]: normalizeRoomMemberSlots({
            ...target,
            ...(accept.roomMeta.nextMemberSlot
              ? { nextMemberSlot: accept.roomMeta.nextMemberSlot }
              : {}),
            members: { ...target.members, [joiner.id]: joiner },
            memberLog: nextLogChain,
            memberLogHeadHash: computeMemberLogEntryHash(addLogEntry),
            logs: {
              ...target.logs,
              [joiner.id]: target.logs[joiner.id] ?? createEmptyLogState(),
            },
            memberAnnouncements: {
              ...(target.memberAnnouncements ?? {}),
              [joiner.id]: announcement,
            },
          }),
        };
      });

      const allRoomTargets = Array.from(
        new Set([...Object.keys(room.members), joiner.id]),
      );
      void sendControlEverywhere(meshRef.current, announcement, allRoomTargets);
      void sendControlEverywhere(
        meshRef.current,
        {
          type: 'member_log_sync',
          senderId: host.authorId,
          roomId: room.roomId,
          fromVersion: addLogEntry.entryVersion,
          entries: [addLogEntry],
        },
        allRoomTargets.filter((id) => id !== host.authorId),
      );
      void sendControlEverywhere(
        meshRef.current,
        {
          type: 'have',
          senderId: host.authorId,
          summary: buildHaveSummary(room),
        },
        [joiner.id],
      );
      if (room.allowHistoryOnJoin && meshRef.current) {
        const roomWithJoiner: RoomData = {
          ...room,
          members: { ...room.members, [joiner.id]: joiner },
        };
        void createHistorySharePacket({
          room: roomWithJoiner,
          senderIdentity: host,
          targetId: joiner.id,
        }).then((histPkt) => {
          if (histPkt && meshRef.current) {
            void sendControlEverywhere(meshRef.current, histPkt, [joiner.id]);
          }
        });
      }
      if (acceptDelivered) {
        setComposerNotice(
          `Approved ${item.request.displayName} (${formatPublicKeyFingerprint(item.joinerFingerprint).slice(0, 23)}…) to join ${room.name}.`,
        );
      } else if (p2pAccept.pending > 0) {
        // The encrypted accept is queued with bounded retries; say so instead of
        // reporting a hard failure that the retry loop may still resolve.
        setComposerNotice(
          `Approved ${item.request.displayName}. The encrypted join reply is queued over P2P and will be retried in the background while their endpoint is discovered.`,
        );
      } else {
        setComposerNotice(
          `Approved ${item.request.displayName}, but the encrypted join reply could not be delivered${
            isRemoteJoin ? ' over P2P' : ''
          }. Ask them to retry the join.`,
        );
      }
    } catch (err) {
      setComposerNotice(
        `Unable to approve join request: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  }

  async function handleRejectJoinRequest(requestId: string) {
    const item = pendingJoinApprovals.find((p) => p.requestId === requestId);
    setPendingJoinApprovals((prev) => prev.filter((p) => p.requestId !== requestId));
    if (!item) return;

    const host = stateRef.current.identity;
    const room = stateRef.current.rooms[item.roomId];
    if (!host || !room) return;
    const auth = await verifyRoomDelegationAuthority({
      room,
      actorId: host.authorId,
      requiredPermission: 'manage_join_requests',
    });
    if (!auth.ok) {
      setComposerNotice('Only the room owner or an authorized admin can reject join requests.');
      return;
    }
    // Drop any lingering SPAKE2 challenge state for this request.
    pendingJoinChallengesRef.current.delete(`${item.request.senderId}:${requestId}`);
    try {
      const reject = await buildJoinRejectPacket({
        room,
        senderId: host.authorId,
        targetId: item.request.senderId,
        requestId: item.request.requestId,
        reason: 'Join request declined by the room owner.',
        attemptsRemaining: 3,
      });
      meshRef.current?.send(reject);
      // Queue the P2P decline instead of dropping it when the hint is missing;
      // the bounded retry reports failure through the normal delivery paths.
      if (meshRef.current) {
        void fanoutControlP2p(meshRef.current, [item.request.senderId], reject);
      }
      delete pendingJoinEndpointHintsRef.current[item.request.senderId];
      setComposerNotice(`Declined join request from ${item.request.displayName}.`);
    } catch {
      // Best-effort rejection notice.
    }
  }

  async function handleSetAdminDelegation(
    roomId: RoomId,
    adminId: AuthorId,
    permissions: AdminPermission[],
    revoke: boolean,
  ) {
    const owner = stateRef.current.identity;
    const room = stateRef.current.rooms[roomId];
    if (!owner || !room || room.ownerId !== owner.authorId) {
      setComposerNotice('Only the room owner can appoint or revoke Admins.');
      return;
    }
    const targetMember = room.members[adminId];
    if (!targetMember || targetMember.status !== 'active' || adminId === room.ownerId) {
      setComposerNotice('Invalid target member for Admin delegation.');
      return;
    }
    try {
      const pkt: AdminDelegationPacket = revoke
        ? await createRevokeAdminDelegationPacket({
            senderIdentity: owner,
            room,
            adminId,
          })
        : await createAdminDelegationPacket({
            senderIdentity: owner,
            room,
            adminId,
            permissions,
          });
      const verified = await verifyAdminDelegationPacket({ room, packet: pkt });
      const adminLogEntry = await createSignedMemberLogEntry({
        room,
        actorIdentity: owner,
        operation: revoke || verified.status === 'revoked' ? 'remove_admin' : 'add_admin',
        targetMemberId: adminId,
        permissions: verified.permissions,
        delegationVersion: verified.version ?? pkt.version ?? 1,
        delegationExpiresAtMs: verified.expiresAtMs,
        timestampMs: verified.issuedAtMs,
      });
      setRooms((prev) => {
        const target = prev[roomId];
        if (!target || target.currentEpoch !== pkt.epoch) return prev;
        const nextDelegations = { ...(target.adminDelegations ?? {}) };
        if (revoke || verified.status === 'revoked') {
          delete nextDelegations[adminId];
        } else {
          nextDelegations[adminId] = verified;
        }
        return {
          ...prev,
          [roomId]: {
            ...target,
            adminDelegations: nextDelegations,
            revokedDelegationVersions: {
              ...(target.revokedDelegationVersions ?? {}),
              ...(revoke || verified.status === 'revoked'
                ? { [adminId]: verified.version ?? pkt.version ?? 1 }
                : {}),
            },
            memberLog: [...(target.memberLog ?? []), adminLogEntry],
            memberLogHeadHash: computeMemberLogEntryHash(adminLogEntry),
            members: {
              ...target.members,
              [adminId]: {
                ...target.members[adminId],
                role: revoke || verified.status === 'revoked' ? 'member' : 'admin',
              },
            },
          },
        };
      });
      const activeTargets = Object.values(room.members)
        .filter((m) => m.status === 'active' && m.id !== owner.authorId)
        .map((m) => m.id);
      if (meshRef.current && activeTargets.length > 0) {
        void sendControlEverywhere(meshRef.current, pkt, activeTargets);
        void sendControlEverywhere(
          meshRef.current,
          {
            type: 'member_log_sync',
            senderId: owner.authorId,
            roomId,
            fromVersion: adminLogEntry.entryVersion,
            entries: [adminLogEntry],
          },
          activeTargets,
        );
      }
      setComposerNotice(
        revoke
          ? `Revoked Admin role from ${targetMember.displayName}.`
          : `Appointed ${targetMember.displayName} as Admin (${verified.permissions.join(', ')}).`,
      );
    } catch (err) {
      setComposerNotice(
        `Failed to update Admin delegation: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  }

  async function applyVerifiedRemoteAdminAction(
    room: RoomData,
    pkt: AdminActionPacket,
    target: Member,
  ) {
    if (pkt.action === 'demote_admin' && target.id !== room.ownerId) {
      setRooms((prev) => {
        const targetRoom = prev[pkt.roomId];
        if (!targetRoom) return prev;
        const prevVersion = targetRoom.adminDelegations?.[target.id]?.version ?? 0;
        const { [target.id]: _, ...restDelegations } = targetRoom.adminDelegations ?? {};
        return {
          ...prev,
          [pkt.roomId]: {
            ...targetRoom,
            members: {
              ...targetRoom.members,
              [target.id]: {
                ...targetRoom.members[target.id],
                role: 'member',
              },
            },
            adminDelegations: restDelegations,
            revokedDelegationVersions: {
              ...(targetRoom.revokedDelegationVersions ?? {}),
              ...(prevVersion > 0 ? { [target.id]: prevVersion } : {}),
            },
          },
        };
      });
      setComposerNotice(`Admin ${target.displayName} was demoted to member.`);
    } else if (pkt.action === 'promote_member') {
      // Only Host-signed AdminDelegationPacket grants verifiable Admin authority.
      setComposerNotice(
        `Received admin promotion notice for ${target.displayName}; awaiting Host-signed delegation.`,
      );
    }
    pulseSync(pkt.roomId);
  }

  async function handleJoinRoom(
    canonicalCode: string,
    expectedHostId: string | null = null,
    manualAddr: string | null = null,
    expectedHostFingerprint: string | null = null,
    p2pHint: JoinRoomP2pHint | null = null,
  ): Promise<
    | { ok: true; roomId: string }
    | { ok: false; kind: 'wrong-code' | 'not-found'; message: string; attemptsRemaining?: number }
  > {
    if (!identity) {
      return { ok: false, kind: 'not-found', message: 'Local identity is not initialized.' };
    }
    if (p2pHint?.inviteToken && consumedInviteTokensRef.current.has(p2pHint.inviteToken)) {
      return {
        ok: false,
        kind: 'wrong-code',
        message: 'This QR invitation has already been redeemed (replay rejected).',
      };
    }
    if (p2pHint?.roomId && stateRef.current.rooms[p2pHint.roomId]) {
      return {
        ok: false,
        kind: 'wrong-code',
        message: 'You are already a member of this room.',
      };
    }

    const nowMs = Date.now();
    if (failedJoinCooldownUntilRef.current > nowMs) {
      const waitSec = Math.max(1, Math.ceil((failedJoinCooldownUntilRef.current - nowMs) / 1000));
      return {
        ok: false,
        kind: 'wrong-code',
        attemptsRemaining: 0,
        message: `Rate limited: too many failed join attempts. Wait ${waitSec}s before retrying.`,
      };
    }
    if (failedJoinCooldownUntilRef.current > 0) {
      failedJoinCooldownUntilRef.current = 0;
      failedJoinAttemptsRef.current = 0;
    }

    let normalizedExpectedFp: string | null = null;
    if (expectedHostFingerprint && expectedHostFingerprint.trim()) {
      normalizedExpectedFp = parsePublicKeyFingerprint(expectedHostFingerprint);
      if (!normalizedExpectedFp) {
        return {
          ok: false,
          kind: 'wrong-code',
          message: 'Host public-key fingerprint must be a 64-character SHA-256 hex digest.',
        };
      }
    }

    let cleanExpectedHostId: AuthorId | null = null;
    const rawHostId = expectedHostId?.trim() || p2pHint?.hostId?.trim() || '';
    if (rawHostId) {
      const parsedHostId = parseHostDevChatId(rawHostId);
      if (!parsedHostId.ok) {
        return {
          ok: false,
          kind: 'wrong-code',
          message: parsedHostId.error,
        };
      }
      if (parsedHostId.authorId === identity.authorId) {
        return {
          ok: false,
          kind: 'wrong-code',
          message: 'That Host DevChat ID belongs to your own device.',
        };
      }
      if (normalizedExpectedFp && normalizedExpectedFp.slice(0, 32) !== parsedHostId.authorId) {
        return {
          ok: false,
          kind: 'wrong-code',
          message: 'Host DevChat ID does not match the pinned host public-key fingerprint.',
        };
      }
      cleanExpectedHostId = parsedHostId.authorId;
    }

    const demoMatch = DISCOVERABLE_LAN_ROOMS.find(
      (r) => r.joinCode.replace(/-/g, '').toUpperCase() === canonicalCode.toUpperCase(),
    );

    // 1. Check live multi-tab / LAN peers first
    if (meshRef.current) {
      const requestId = randomRoomId();
      const reqStartMs = Date.now();
      let request: JoinRequestPacket;
      try {
        request = await createJoinRequest({
          identity,
          canonicalCode,
          requestId,
          timestampMs: reqStartMs,
          targetHostId: cleanExpectedHostId,
          endpointId: nativeEndpointIdRef.current,
          relayUrl: nativeRelayUrlRef.current,
          directAddrs: sanitizeDirectSocketAddrs(nativeDirectAddrsRef.current),
        });
      } catch (err) {
        return {
          ok: false,
          kind: 'wrong-code',
          message: err instanceof Error ? err.message : 'Invalid join code.',
        };
      }
      upsertPendingJoin(
        identity.authorId,
        {
          requestId,
          ...(p2pHint?.roomId ? { roomIdHint: p2pHint.roomId } : {}),
          canonicalCode,
          expectedHostId: cleanExpectedHostId,
          expectedHostFingerprint: normalizedExpectedFp,
          manualAddr,
          p2pHint,
          createdAtMs: reqStartMs,
          expiresAtMs: reqStartMs + PENDING_JOIN_TTL_MS,
          attemptCount: 0,
          nextRetryAtMs: reqStartMs + 3_000,
          status: 'pending',
        },
        reqStartMs,
      );

      const waitMs = demoMatch ? 1500 : HOST_APPROVAL_TTL_MS;
      const tabResult = await new Promise<
        { ok: true; roomId: string } | { ok: false; kind: 'wrong-code'; message: string } | null
      >((resolve) => {
        let settled = false;
        const timeout = window.setTimeout(() => {
          if (settled) return;
          settled = true;
          pendingJoinResolversRef.current.delete(requestId);
          pendingJoinMetaRef.current.delete(requestId);
          setPendingHostVerification((curr) => (curr?.requestId === requestId ? null : curr));
          resolve(null);
        }, waitMs);

        pendingJoinMetaRef.current.set(requestId, {
          canonicalCode,
          expectedHostId: cleanExpectedHostId,
          expectedHostFingerprint: normalizedExpectedFp,
          cancelTimeout: () => window.clearTimeout(timeout),
        });

        pendingJoinResolversRef.current.set(requestId, (res) => {
          if (settled) return;
          settled = true;
          window.clearTimeout(timeout);
          resolve(res);
        });

        const tryPunchWithHost = (
          hostAuthorId: AuthorId,
          hostEndpointId: string,
          hostRelayUrl: string | null,
          hostDirectAddrs: string[],
        ) => {
          const localPunchAddrs = sanitizeDirectSocketAddrs(nativeDirectAddrsRef.current);
          if (
            hostDirectAddrs.length > 0 &&
            localPunchAddrs.length > 0 &&
            isTauriRuntime()
          ) {
            const sessionId = createPunchSessionId('join');
            void coordinateNativeP2pPunchSession({
              sessionId,
              directAddrs: hostDirectAddrs,
              startDelayMs: PUNCH_COORD_DEFAULT_DELAY_MS,
              durationMs: PUNCH_COORD_DEFAULT_DURATION_MS,
            });
            void buildSignedPunchCoordPacket({
              identity,
              targetId: hostAuthorId,
              sessionId,
              endpointId: nativeEndpointIdRef.current ?? '',
              directAddrs: localPunchAddrs,
              phase: 'offer',
            })
              .then((coordPkt) =>
                meshRef.current?.sendP2p({
                  authorId: hostAuthorId,
                  endpointId: hostEndpointId,
                  relayUrl: hostRelayUrl,
                  directAddrs: hostDirectAddrs,
                  lane: 'control',
                  packet: coordPkt,
                }),
              )
              .catch(() => {});
          }
        };

        // v2 joins send no password-derived material: the host replies with a
        // signed SPAKE2 challenge and the code never leaves this device.
        const lanTargetAddr = manualAddr ?? p2pHint?.hostAddr ?? null;
        if (lanTargetAddr && isTauriRuntime()) {
          void meshRef.current?.sendUnicast(lanTargetAddr, request);
        }
        if (p2pHint?.endpointId && isTauriRuntime()) {
          const targetEndpointId = p2pHint.endpointId;
          const initialRelayUrl = p2pHint.relayUrl ?? null;
          const lanFallbackAddrs = lanTargetAddr ? sanitizeDirectSocketAddrs([lanTargetAddr]) : [];
          const serverAddr = validateRendezvousServerHostPort(
            p2pHint.rendezvousServer ?? stateRef.current.rendezvousServer,
          );
          if (serverAddr) {
            void lookupNativeRendezvousPeer(
              serverAddr,
              targetEndpointId,
              stateRef.current.rendezvousCustomCaPem,
            )
              .then((ann) => {
                const nowMs = Date.now();
                const usable =
                  ann &&
                  ann.endpointId === targetEndpointId &&
                  ann.expiresAtMs > nowMs &&
                  (!cleanExpectedHostId || ann.authorId === cleanExpectedHostId)
                    ? ann
                    : null;
                if (ann && cleanExpectedHostId && ann.authorId !== cleanExpectedHostId) {
                  return;
                }
                const discoveredAddrs = usable ? sanitizeDirectSocketAddrs(usable.directAddrs) : [];
                const directAddrs = Array.from(new Set([...lanFallbackAddrs, ...discoveredAddrs]));
                const relayUrl = usable?.relayUrl ?? initialRelayUrl;
                const relayedAddr = usable?.relayedAddr ?? null;
                const resolvedAuthor = usable?.authorId ?? cleanExpectedHostId ?? 'join-host';
                if (usable && cleanExpectedHostId) {
                  tryPunchWithHost(usable.authorId, targetEndpointId, relayUrl, directAddrs);
                }
                return meshRef.current?.sendP2p({
                  authorId: resolvedAuthor,
                  endpointId: targetEndpointId,
                  relayUrl,
                  relayedAddr,
                  directAddrs,
                  lane: 'control',
                  packet: request,
                });
              })
              .catch(() => {
                void meshRef.current?.sendP2p({
                  authorId: cleanExpectedHostId ?? 'join-host',
                  endpointId: targetEndpointId,
                  relayUrl: initialRelayUrl,
                  relayedAddr: null,
                  directAddrs: lanFallbackAddrs,
                  lane: 'control',
                  packet: request,
                });
              });
          } else {
            void meshRef.current?.sendP2p({
              authorId: cleanExpectedHostId ?? 'join-host',
              endpointId: targetEndpointId,
              relayUrl: initialRelayUrl,
              relayedAddr: null,
              directAddrs: lanFallbackAddrs,
              lane: 'control',
              packet: request,
            });
          }
        }
        // Host DevChat ID (or typed code) cross-network lookup via rendezvous:
        // prefer direct /v1/author/<hostId> lookup, falling back to blinded join-code tag lookup.
        if (!p2pHint?.endpointId && isTauriRuntime()) {
          const serverAddr = validateRendezvousServerHostPort(
            p2pHint?.rendezvousServer ?? stateRef.current.rendezvousServer,
          );
          if (serverAddr) {
            void (async () => {
              let host: SignedPeerAnnouncement | null = null;
              if (cleanExpectedHostId) {
                const byAuthor = await lookupNativeRendezvousAuthor(
                  serverAddr,
                  cleanExpectedHostId,
                  stateRef.current.rendezvousCustomCaPem,
                );
                if (
                  byAuthor &&
                  byAuthor.authorId === cleanExpectedHostId &&
                  byAuthor.expiresAtMs > Date.now()
                ) {
                  host = byAuthor;
                }
              }
              if (!host) {
                const codeTag = await deriveBlindedJoinCodeTag(canonicalCode);
                const announcements = await lookupNativeRendezvousRoom(
                  serverAddr,
                  codeTag,
                  stateRef.current.rendezvousCustomCaPem,
                );
                const filtered = cleanExpectedHostId
                  ? announcements.filter((a) => a.authorId === cleanExpectedHostId)
                  : announcements;
                host = selectHostAnnouncement({
                  announcements: filtered,
                  selfAuthorId: identity.authorId,
                });
              }
              if (!host) return;
              const cleanAddrs = sanitizeDirectSocketAddrs(host.directAddrs);
              peerP2pEndpointsRef.current[host.authorId] = {
                endpointId: host.endpointId,
                ...(host.relayUrl ? { relayUrl: host.relayUrl } : {}),
                ...(host.relayedAddr ? { relayedAddr: host.relayedAddr } : {}),
                ...(cleanAddrs.length > 0 ? { directAddrs: cleanAddrs } : {}),
              };
              tryPunchWithHost(host.authorId, host.endpointId, host.relayUrl ?? null, cleanAddrs);
              await meshRef.current?.sendP2p({
                authorId: host.authorId,
                endpointId: host.endpointId,
                relayUrl: host.relayUrl ?? null,
                relayedAddr: host.relayedAddr ?? null,
                directAddrs: cleanAddrs,
                lane: 'control',
                packet: request,
              });
            })().catch(() => {
              // Rendezvous lookup is best-effort; the LAN broadcast still runs.
            });
          }
        }
        meshRef.current?.send(request);
      });

      if (tabResult) {
        if (tabResult.ok) {
          markQrInviteConsumed(p2pHint?.inviteToken);
        }
        return tabResult;
      }
    }

    // 2. Check discoverable simulated LAN rooms
    const match = demoMatch;

    if (match) {
      if (rooms[match.roomId]) {
        selectRoom(match.roomId);
        return { ok: true, roomId: match.roomId };
      }

      const hostKey = await generateIdentityKeypair(match.hostName, match.hostAddr);
      if (normalizedExpectedFp) {
        const simHostFp = await computePublicKeyFingerprint(hostKey.publicKeyJwk);
        if (simHostFp !== normalizedExpectedFp) {
          return {
            ok: false,
            kind: 'wrong-code',
            message: 'Host public-key fingerprint mismatch. Rejected unverified host.',
          };
        }
      }
      const roomKey = generateRoomKeyBase64();
      const now = Date.now();

      const hostMember: Member = {
        id: hostKey.authorId,
        displayName: match.hostName,
        role: 'owner',
        status: 'active',
        joinedEpoch: 1,
        presence: allPeersOffline ? 'offline' : 'connected',
        lanIp: manualAddr ?? match.hostAddr,
        publicKeyJwk: hostKey.publicKeyJwk,
      };
      const selfMember: Member = {
        id: identity.authorId,
        displayName: identity.displayName,
        role: 'member',
        status: 'active',
        joinedEpoch: 1,
        presence: 'connected',
        lanIp: identity.listenAddr,
        publicKeyJwk: identity.publicKeyJwk,
      };

      const joinedRoom: RoomData = {
        roomId: match.roomId,
        name: match.name,
        ownerId: hostMember.id,
        currentEpoch: 1,
        joinCode: match.joinCode,
        inviteActive: false,
        inviteExpiresAtMs: null,
        muted: false,
        createdAtMs: now - 15 * 60_000,
        joinedAtMs: now,
        lastReadHlc: createClock(now),
        unreadCount: 0,
        keys: { 1: { epoch: 1, keyBase64: roomKey, createdAtMs: now } },
        members: { [hostMember.id]: hostMember, [selfMember.id]: selfMember },
        logs: {},
        messages: {},
        clock: createClock(now - 5 * 60_000),
        localNextSeq: 1,
      };

      let seq = 1;
      for (const pm of match.previewMessages) {
        const hlc = tickLocal(joinedRoom.clock, now - (3 - seq) * 60_000);
        joinedRoom.clock = hlc;
        const aad = `${joinedRoom.roomId}:1:${hostMember.id}:${seq}`;
        const ct = await encryptRoomPayload(roomKey, aad, pm.body);
        const msg: Message = {
          id: `${hostMember.id}:${seq}`,
          roomId: joinedRoom.roomId,
          epoch: 1,
          authorId: hostMember.id,
          authorName: pm.authorName,
          sequence: seq,
          hlc,
          kind: pm.kind,
          body: pm.body,
          ciphertextHex: ct,
          signatureHex: '',
          verified: true,
          deliveredTo: 2,
        };
        msg.signatureHex = await signMessage(hostKey.privateKeyJwk, msg);
        joinedRoom.messages[msg.id] = msg;
        const prevLog = joinedRoom.logs[hostMember.id] ?? createEmptyLogState();
        joinedRoom.logs[hostMember.id] = recordSequence(prevLog, seq).next;
        seq += 1;
      }

      // System join notice
      const joinHlc = tickLocal(joinedRoom.clock, now);
      joinedRoom.clock = joinHlc;
      const joinSeq = seq;
      const joinBody = `${identity.displayName} joined via PAKE handshake (${manualAddr ? `manual ${manualAddr}` : 'mDNS LAN'}).`;
      const aad = `${joinedRoom.roomId}:1:${hostMember.id}:${joinSeq}`;
      const ct = await encryptRoomPayload(roomKey, aad, joinBody);
      const joinMsg: Message = {
        id: `${hostMember.id}:${joinSeq}`,
        roomId: joinedRoom.roomId,
        epoch: 1,
        authorId: hostMember.id,
        authorName: 'system',
        sequence: joinSeq,
        hlc: joinHlc,
        kind: { type: 'system_join', memberName: identity.displayName },
        body: joinBody,
        ciphertextHex: ct,
        signatureHex: '',
        verified: true,
        deliveredTo: 2,
      };
      joinMsg.signatureHex = await signMessage(hostKey.privateKeyJwk, joinMsg);
      joinedRoom.messages[joinMsg.id] = joinMsg;
      joinedRoom.logs[hostMember.id] = recordSequence(
        joinedRoom.logs[hostMember.id] ?? createEmptyLogState(),
        joinSeq,
      ).next;

      failedJoinAttemptsRef.current = 0;
      setRooms((prev) => ({ ...prev, [joinedRoom.roomId]: joinedRoom }));
      setActiveRoomId(joinedRoom.roomId);
      setScreen('room');
      setMobileRoomListOpen(false);
      pulseSync(joinedRoom.roomId);
      return { ok: true, roomId: joinedRoom.roomId };
    }

    failedJoinAttemptsRef.current += 1;
    const remaining = Math.max(0, 5 - failedJoinAttemptsRef.current);
    if (remaining === 0) {
      return {
        ok: false,
        kind: 'wrong-code',
        attemptsRemaining: 0,
        message: 'Rate limited: 5 failed PAKE attempts reached. Wait before retrying or confirm the code with your teammate.',
      };
    }

    if (manualAddr) {
      return {
        ok: false,
        kind: 'wrong-code',
        attemptsRemaining: remaining,
        message: `Wrong join code for ${manualAddr} (${remaining} tries remaining before rate limit).`,
      };
    }

    return {
      ok: false,
      kind: 'not-found',
      attemptsRemaining: remaining,
      message: `No LAN peer matched that code (${remaining} tries remaining). Ensure Invite Mode is open on the host machine or try one of the nearby invites listed below.`,
    };
  }

  async function appendLocalMessage(
    roomId: RoomId,
    kind: MessageKind,
    body: string,
    replyTo?: ReplyReference | null,
  ): Promise<{ acceptedLocal: boolean; transmitted: boolean }> {
    if (!identity) return { acceptedLocal: false, transmitted: false };
    if (removingRoomsRef.current.has(roomId)) {
      setComposerNotice('Key rotation is in progress; please try again.');
      return { acceptedLocal: false, transmitted: false };
    }
    const room = stateRef.current.rooms[roomId];
    if (!room) return { acceptedLocal: false, transmitted: false };
    const selfMember = room.members[identity.authorId];
    if (!selfMember || selfMember.status !== 'active') {
      setComposerNotice('You were removed from this room and cannot send messages.');
      return { acceptedLocal: false, transmitted: false };
    }
    const epochKey = room.keys[room.currentEpoch];
    if (!epochKey) {
      setComposerNotice('Missing encryption key for the current epoch.');
      return { acceptedLocal: false, transmitted: false };
    }

    const byteLen = new TextEncoder().encode(body).length;
    if (byteLen > MAX_TEXT_MESSAGE_BYTES) {
      setDiagnostics((d) => recordDrop(d, 'oversized_body'));
      setComposerNotice(
        `Message (${byteLen.toLocaleString()} bytes) exceeds the ${MAX_TEXT_MESSAGE_BYTES.toLocaleString()}-byte (28 KB) plaintext limit and was blocked.`,
      );
      return { acceptedLocal: false, transmitted: false };
    }

    const seq = room.localNextSeq;
    const hlc = tickLocal(room.clock, Date.now());
    const aad = `${room.roomId}:${room.currentEpoch}:${identity.authorId}:${seq}`;
    const roomKey = epochKey.keyBase64;
    const ciphertextHex = await encryptRoomPayload(roomKey, aad, body);

    const msg: Message = {
      id: `${identity.authorId}:${seq}`,
      roomId: room.roomId,
      epoch: room.currentEpoch,
      authorId: identity.authorId,
      authorName: identity.displayName,
      sequence: seq,
      hlc,
      kind,
      body,
      ...(replyTo ? { replyTo } : {}),
      ciphertextHex,
      signatureHex: '',
      verified: true,
      deliveredTo: 0,
      deliveryStatus: allPeersOffline ? 'pending' : 'sending',
    };
    msg.signatureHex = await signMessage(identity.privateKeyJwk, msg);

    const prep = prepareDataPacketForSend(identity.authorId, roomId, msg);
    if (!prep.ok) {
      setDiagnostics((d) => recordDrop(d, 'oversized_body'));
      setComposerNotice(prep.error);
      return { acceptedLocal: false, transmitted: false };
    }

    // Create outbox entry for persistent retry
    const targetIds = Object.values(room.members)
      .filter((m) => m.id !== identity.authorId && m.status === 'active')
      .map((m) => m.id);
    const hasHint = targetIds.some((tid) => {
      const hint = peerP2pEndpointsRef.current[tid];
      return hint?.endpointId && ((hint.directAddrs?.length ?? 0) > 0 || Boolean(hint.relayedAddr));
    });
    const outboxEntry = createOutboxMessage(
      roomId,
      msg.id,
      identity.authorId,
      room.currentEpoch,
      seq,
      JSON.stringify(prep.packet),
      prep.serializedBytes,
      targetIds,
      hasHint,
      Date.now(),
    );
    persistOutbox([...outboxRef.current, outboxEntry]);

    setRooms((prev) => {
      const target = prev[roomId];
      if (!target) return prev;
      const prevLog = target.logs[identity.authorId] ?? createEmptyLogState();
      const { next: nextLog } = recordSequence(prevLog, seq);
      return {
        ...prev,
        [roomId]: {
          ...target,
          clock: hlc,
          localNextSeq: Math.max(target.localNextSeq, seq + 1),
          logs: { ...target.logs, [identity.authorId]: nextLog },
          messages: { ...target.messages, [msg.id]: msg },
        },
      };
    });
    setComposerNotice(null);

    if (isTauriRuntime()) {
      void indexNativeMessageFts(msg.id, msg.roomId, msg.authorName, msg.body);
    }

    if (allPeersOffline || !meshRef.current) {
      return { acceptedLocal: true, transmitted: false };
    }

    // Deliver over local LAN mesh AND encrypted cross-network P2P links for verified remote endpoints.
    const nowMs = Date.now();
    noteMessageSent(msg.id, nowMs);
    setDiagnostics((d) =>
      appendDiagnosticTimeline(incrementDiagnostics(d, { sendAttempts: 1 }), {
        stage: 'send_attempt',
        direction: 'out',
        roomRef: roomId,
        messageRef: msg.id,
      }),
    );
    const sendRes = await sendControlAndDataAcrossTransports(
      meshRef.current,
      room,
      identity.authorId,
      prep.packet,
    );
    const lanRes = sendRes.lan;
    const success = lanRes.ok || sendRes.p2pAnyDelivered;
    const transportResult = lanRes.ok ? 'lan_ok' : (sendRes.p2pAnyDelivered ? 'p2p_ok' : 'transport_error');
    const error = lanRes.ok ? undefined : lanRes.error;
    const sendFinishedAtMs = Date.now();
    setDiagnostics((d) => {
      let next = success ? d : incrementDiagnostics(d, { sendTransportErrors: 1 });
      if (!success && error) next = updateDiagnosticFields(next, { lastTransportErrorCode: error });
      return appendDiagnosticTimeline(next, {
        stage: 'send_result',
        direction: 'out',
        roomRef: roomId,
        messageRef: msg.id,
        pathKind: transportResult,
        durationMs: sendFinishedAtMs - nowMs,
        reason: error ?? 'ready',
      });
    });
    persistOutbox(updateOutboxAfterSend(outboxRef.current, outboxEntry.key, success, transportResult, error, nowMs));
    
    setRooms((prev) => {
      const target = prev[roomId];
      if (!target) return prev;
      return {
        ...prev,
        [roomId]: applySendOutcomeToRoom(
          target,
          msg.id,
          lanRes,
          identity.authorId,
          stateRef.current.allPeersOffline,
          { nowMs, allowAutoRetry: true },
        ),
      };
    });

    if (!lanRes.ok && !sendRes.p2pAnyDelivered) {
      setDiagnostics((d) =>
        recordDrop(d, lanRes.reason === 'oversized' ? 'oversized_body' : 'invalid_sequence'),
      );
      setComposerNotice(
        `Failed to send message over LAN (${lanRes.error}); queued for automatic retry.`,
      );
      return { acceptedLocal: true, transmitted: false };
    }

    if (getConnectedPeerCount(room, identity.authorId) > 0) {
      pulseSync(roomId);
    }

    return { acceptedLocal: true, transmitted: true };
  }

  async function attemptSendStoredMessage(
    roomId: RoomId,
    msgId: string,
    options: { resetRetries?: boolean; allowAutoRetry?: boolean } = {},
  ): Promise<boolean> {
    const me = stateRef.current.identity;
    if (!me) return false;
    if (stateRef.current.allPeersOffline) {
      return false;
    }
    const mesh = meshRef.current;
    if (!mesh) {
      return false;
    }
    const room = stateRef.current.rooms[roomId];
    if (!room) return false;
    const selfMember = room.members[me.authorId];
    if (!selfMember || selfMember.status !== 'active') {
      return false;
    }
    const existing = room.messages[msgId];
    if (!existing) return false;
    if (retryingMessagesRef.current.has(msgId)) return false;

    const prep = prepareDataPacketForSend(me.authorId, roomId, existing);
    if (!prep.ok) {
      setDiagnostics((d) => recordDrop(d, 'oversized_body'));
      setComposerNotice(prep.error);
      return false;
    }

    retryingMessagesRef.current.add(msgId);
    const nowMs = Date.now();
    try {
      setRooms((prev) => {
        const target = prev[roomId];
        if (!target) return prev;
        return {
          ...prev,
          [roomId]: markMessageDeliveryPending(target, msgId, {
            status: 'sending',
            resetRetries: options.resetRetries,
            // An unacknowledged `sent` message is being retried, so consume
            // one attempt from the bounded retry budget.
            bumpRetry: existing.deliveryStatus === 'sent',
            nowMs,
          }),
        };
      });

      noteMessageSent(msgId, nowMs);
      setDiagnostics((d) =>
        appendDiagnosticTimeline(incrementDiagnostics(d, { sendAttempts: 1 }), {
          stage: 'send_attempt',
          direction: 'out',
          roomRef: roomId,
          messageRef: msgId,
        }),
      );
      const sendRes = await sendControlAndDataAcrossTransports(
        mesh,
        room,
        me.authorId,
        prep.packet,
      );
      const lanRes = sendRes.lan;
      const completedAtMs = Date.now();
      const retrySuccess = lanRes.ok || sendRes.p2pAnyDelivered;
      const retryTransportResult = lanRes.ok
        ? 'lan_ok'
        : sendRes.p2pAnyDelivered
          ? 'p2p_ok'
          : 'transport_error';
      const retryError = lanRes.ok ? undefined : lanRes.error;
      setDiagnostics((d) => {
        let next = retrySuccess ? d : incrementDiagnostics(d, { sendTransportErrors: 1 });
        if (!retrySuccess && retryError) {
          next = updateDiagnosticFields(next, { lastTransportErrorCode: retryError });
        }
        return appendDiagnosticTimeline(next, {
          stage: 'send_result',
          direction: 'out',
          roomRef: roomId,
          messageRef: msgId,
          pathKind: retryTransportResult,
          durationMs: completedAtMs - nowMs,
          reason: retryError ?? 'ready',
        });
      });
      setRooms((prev) => {
        const target = prev[roomId];
        if (!target) return prev;
        return {
          ...prev,
          [roomId]: applySendOutcomeToRoom(
            target,
            msgId,
            lanRes,
            me.authorId,
            stateRef.current.allPeersOffline,
            {
              nowMs: completedAtMs,
              allowAutoRetry: options.allowAutoRetry,
              attemptAlreadyCounted: existing.deliveryStatus === 'sent',
            },
          ),
        };
      });

      if (!lanRes.ok && !sendRes.p2pAnyDelivered) {
        setDiagnostics((d) =>
          recordDrop(d, lanRes.reason === 'oversized' ? 'oversized_body' : 'invalid_sequence'),
        );
        setComposerNotice(`Retry failed: ${lanRes.error}`);
        return false;
      }

      setComposerNotice(null);
      if (getConnectedPeerCount(room, me.authorId) > 0) {
        pulseSync(roomId);
      }
      return true;
    } finally {
      retryingMessagesRef.current.delete(msgId);
    }
  }

  async function handleRetryMessage(roomId: RoomId, msgId: string): Promise<boolean> {
    if (!identity) return false;
    if (stateRef.current.allPeersOffline) {
      setComposerNotice('Go back online to retry sending pending or failed messages.');
      return false;
    }
    if (!meshRef.current) {
      setComposerNotice('LAN mesh is not ready yet.');
      return false;
    }
    const room = stateRef.current.rooms[roomId];
    if (!room) return false;
    const selfMember = room.members[identity.authorId];
    if (!selfMember || selfMember.status !== 'active') {
      setComposerNotice('You were removed from this room and cannot retry messages.');
      return false;
    }
    return attemptSendStoredMessage(roomId, msgId, {
      resetRetries: true,
      allowAutoRetry: true,
    });
  }

  async function deliverSimulatedPeerMessage(
    roomId: RoomId,
    peer: Member,
    kind: MessageKind,
    body: string,
    skipSequenceCount: number = 0,
  ) {
    const currentRoom = stateRef.current.rooms[roomId];
    const me = stateRef.current.identity;
    if (!currentRoom || !me || stateRef.current.allPeersOffline) return;

    const currentMember = currentRoom.members[peer.id];
    if (!currentMember || currentMember.status !== 'active') return;

    const prevLog = currentRoom.logs[peer.id] ?? createEmptyLogState();
    const baseSeq = highestSeen(prevLog) + 1;
    const roomKey = currentRoom.keys[currentRoom.currentEpoch].keyBase64;
    const activeCount = getActiveMemberCount(currentRoom);

    // If skipping sequences, build and hold missing messages for Have/Want recovery
    if (skipSequenceCount > 0) {
      const held: Message[] = heldGapMessagesRef.current[roomId] ?? [];
      for (let i = 0; i < skipSequenceCount; i++) {
        const missingSeq = baseSeq + i;
        const missingHlc = tickLocal(currentRoom.clock, Date.now() - 2000 + i * 200);
        const missingBody = `[Recovered via Want seq #${missingSeq}] Earlier message from ${peer.displayName} that arrived after WiFi reconnect.`;
        const aad = `${roomId}:${currentRoom.currentEpoch}:${peer.id}:${missingSeq}`;
        const ct = await encryptRoomPayload(roomKey, aad, missingBody);
        const heldMsg: Message = {
          id: `${peer.id}:${missingSeq}`,
          roomId,
          epoch: currentRoom.currentEpoch,
          authorId: peer.id,
          authorName: peer.displayName,
          sequence: missingSeq,
          hlc: missingHlc,
          kind: { type: 'text' },
          body: missingBody,
          ciphertextHex: ct,
          signatureHex: '',
          verified: true,
          deliveredTo: activeCount,
        };
        heldMsg.signatureHex = await signMessage(me.privateKeyJwk, heldMsg);
        held.push(heldMsg);
      }
      heldGapMessagesRef.current[roomId] = held;
    }

    const deliveredSeq = baseSeq + skipSequenceCount;
    const hlc = tickLocal(currentRoom.clock, Date.now());
    const aad = `${roomId}:${currentRoom.currentEpoch}:${peer.id}:${deliveredSeq}`;
    const ct = await encryptRoomPayload(roomKey, aad, body);

    const msg: Message = {
      id: `${peer.id}:${deliveredSeq}`,
      roomId,
      epoch: currentRoom.currentEpoch,
      authorId: peer.id,
      authorName: peer.displayName,
      sequence: deliveredSeq,
      hlc,
      kind,
      body,
      ciphertextHex: ct,
      signatureHex: '',
      verified: true,
      deliveredTo: activeCount,
    };
    msg.signatureHex = await signMessage(me.privateKeyJwk, msg);

    const isViewing =
      (stateRef.current.screen === 'room' || stateRef.current.screen === 'lab') &&
      stateRef.current.activeRoomId === roomId;

    setRooms((prev) => {
      const latest = prev[roomId];
      if (!latest) return prev;
      const ingestBefore = stateRef.current.diagnostics;
      const res = ingestMessage(latest, ingestBefore, msg, true, isViewing);
      setDiagnostics((current) => applyDiagnosticDelta(current, ingestBefore, res.diagnostics));
      if (!res.accepted) return prev;
      return { ...prev, [roomId]: res.room };
    });
    pulseSync(roomId);
  }

  function handleStartReply(msg: Message) {
    const rawPreview =
      msg.kind.type === 'file_offer'
        ? `[File: ${msg.kind.name}]`
        : msg.body.replace(/\s+/g, ' ').trim();
    const preview = rawPreview.length > 140 ? `${rawPreview.slice(0, 140)}…` : rawPreview;
    setReplyTargetByRoom((prev) => ({
      ...prev,
      [msg.roomId]: {
        messageId: msg.id,
        preview: preview || '(message)',
        authorName: msg.authorName,
        timestampMs: msg.hlc.physicalMs,
      },
    }));
  }

  function handleJumpToReply(replyTo: ReplyReference) {
    const room = activeRoom;
    if (!room) return;
    const existsInRoom = Boolean(room.messages[replyTo.messageId]);
    const el =
      typeof document !== 'undefined' ? document.getElementById(`message-${replyTo.messageId}`) : null;
    if (existsInRoom && el) {
      el.scrollIntoView({ behavior: 'smooth', block: 'center' });
      setHighlightedMessageId(replyTo.messageId);
      window.setTimeout(() => {
        setHighlightedMessageId((cur) => (cur === replyTo.messageId ? null : cur));
      }, 1800);
      return;
    }
    setComposerNotice(
      `Referenced message (${replyTo.authorName ? `${replyTo.authorName}: ` : ''}"${replyTo.preview.slice(0, 48)}") is unavailable on this device.`,
    );
  }

  async function finalizeSendComposerMessage(roomId: RoomId, kind: MessageKind, body: string) {
    const replyTo = replyTargetByRoom[roomId] ?? null;
    const result = await appendLocalMessage(roomId, kind, body, replyTo);
    if (result.acceptedLocal) {
      setDraft('');
      setCodeMode(false);
      setComposerLabKind('normal');
      setLabAnnouncementTitle('');
      if (replyTo) {
        setReplyTargetByRoom((prev) => ({ ...prev, [roomId]: null }));
      }
    }
  }

  async function handleSendComposer() {
    const trimmed = draft.trim();
    if (!trimmed || !activeRoom || !identity) return;

    let kind: MessageKind;
    if (composerLabKind === 'lab_announcement') {
      if (!activeRoom.labModeEnabled || !canManageLabAnnouncements(activeRoom, identity.authorId)) {
        setComposerNotice('Only room owners or teachers can post Lab Mode announcements.');
        return;
      }
      kind = {
        type: 'lab_announcement',
        title: labAnnouncementTitle.trim() || 'Lab announcement',
        assignmentId: labAssignmentId.trim() || 'lab-1',
      };
    } else if (composerLabKind === 'lab_submission') {
      if (!activeRoom.labModeEnabled) {
        setComposerNotice('Enable Lab Mode before sending lab submissions.');
        return;
      }
      kind = {
        type: 'lab_submission',
        assignmentId: labAssignmentId.trim() || 'lab-1',
        status: 'submitted',
      };
    } else {
      kind = codeMode ? { type: 'code', language: codeLanguage } : { type: 'text' };
    }

    const scan = scanForSensitiveSecrets({
      text: draft,
      prefs: secretScanPrefs,
    });
    if (scan.hasWarnings) {
      setPendingSecretMessage({
        roomId: activeRoom.roomId,
        kind,
        body: draft,
        scan,
      });
      return;
    }

    await finalizeSendComposerMessage(activeRoom.roomId, kind, draft);
  }

  async function handleConfirmPendingSecretMessage() {
    if (!pendingSecretMessage) return;
    const queued = pendingSecretMessage;
    setPendingSecretMessage(null);
    await finalizeSendComposerMessage(queued.roomId, queued.kind, queued.body);
  }

  async function handleToggleLabMode(roomId: RoomId, enabled: boolean) {
    const room = stateRef.current.rooms[roomId];
    const me = stateRef.current.identity;
    if (!room || !me || me.authorId !== room.ownerId) return;
    try {
      const pkt = await buildLabControlPacket({
        room,
        senderIdentity: me,
        action: 'toggle_lab',
        enabled,
      });
      const applied = await verifyAndApplyLabControlPacket({ room, packet: pkt });
      if (!applied.ok) {
        setComposerNotice(applied.error);
        return;
      }
      setRooms((prev) => ({ ...prev, [roomId]: applied.room }));
      if (!allPeersOffline && meshRef.current) {
        await sendControlAndDataAcrossTransports(meshRef.current, applied.room, me.authorId, pkt);
      }
      pulseSync(roomId);
      setComposerNotice(`Lab Mode ${enabled ? 'enabled' : 'disabled'} for ${room.name}.`);
    } catch (err) {
      setComposerNotice(err instanceof Error ? err.message : 'Unable to update Lab Mode.');
    }
  }

  async function handleSetLabMemberRole(
    roomId: RoomId,
    memberId: AuthorId,
    role: 'teacher' | 'member',
  ) {
    const room = stateRef.current.rooms[roomId];
    const me = stateRef.current.identity;
    if (!room || !me || me.authorId !== room.ownerId) return;
    try {
      const pkt = await buildLabControlPacket({
        room,
        senderIdentity: me,
        action: 'set_role',
        targetMemberId: memberId,
        targetRole: role,
      });
      const applied = await verifyAndApplyLabControlPacket({ room, packet: pkt });
      if (!applied.ok) {
        setComposerNotice(applied.error);
        return;
      }
      setRooms((prev) => ({ ...prev, [roomId]: applied.room }));
      if (!allPeersOffline && meshRef.current) {
        await sendControlAndDataAcrossTransports(meshRef.current, applied.room, me.authorId, pkt);
      }
      pulseSync(roomId);
    } catch (err) {
      setComposerNotice(err instanceof Error ? err.message : 'Unable to update member role.');
    }
  }

  async function handleReviewLabSubmission(msg: Message) {
    const room = stateRef.current.rooms[msg.roomId];
    const me = stateRef.current.identity;
    if (!room || !me || msg.kind.type !== 'lab_submission') return;
    if (!canManageLabAnnouncements(room, me.authorId)) {
      setComposerNotice('Only room owners or teachers can review lab submissions.');
      return;
    }
    try {
      const pkt = await buildLabControlPacket({
        room,
        senderIdentity: me,
        action: 'review_submission',
        submissionMsgId: msg.id,
        status: 'reviewed',
      });
      const applied = await verifyAndApplyLabControlPacket({ room, packet: pkt });
      if (!applied.ok) {
        setComposerNotice(applied.error);
        return;
      }
      setRooms((prev) => ({ ...prev, [room.roomId]: applied.room }));
      if (!allPeersOffline && meshRef.current) {
        await sendControlAndDataAcrossTransports(meshRef.current, applied.room, me.authorId, pkt);
      }
      pulseSync(room.roomId);
    } catch (err) {
      setComposerNotice(err instanceof Error ? err.message : 'Unable to mark submission reviewed.');
    }
  }

  async function handleRequestLocalhostShare(
    roomId: RoomId,
    params: { targetId: AuthorId; port: number; durationMinutes: number; label: string },
  ) {
    const room = stateRef.current.rooms[roomId];
    const me = stateRef.current.identity;
    if (!room || !me) return;
    const nativeCheck = await validateNativeLocalhostShare({
      port: params.port,
      durationMinutes: params.durationMinutes,
      bindAllInterfaces: false,
      approved: true,
    });
    if (!nativeCheck.ok) {
      setComposerNotice(nativeCheck.error);
      return;
    }
    try {
      const reqPkt = await buildLocalhostShareRequest({
        room,
        senderIdentity: me,
        targetId: params.targetId,
        port: params.port,
        durationMinutes: params.durationMinutes,
        scope: 'selected_peer',
        label: params.label,
      });
      const now = Date.now();
      setActiveLocalhostShares((prev) => [
        ...prev,
        {
          shareId: reqPkt.shareId,
          roomId,
          hostId: me.authorId,
          peerId: params.targetId,
          port: params.port,
          durationMinutes: params.durationMinutes,
          scope: 'selected_peer',
          label: reqPkt.label,
          bindAddress: '127.0.0.1',
          status: 'pending_approval',
          createdAtMs: now,
          expiresAtMs: now + params.durationMinutes * 60_000,
        },
      ]);
      if (!allPeersOffline && meshRef.current) {
        await sendControlEverywhere(meshRef.current, reqPkt, [params.targetId]);
      }
      setComposerNotice(
        `Sent scoped localhost share request (${reqPkt.label} · 127.0.0.1:${reqPkt.port}) awaiting peer approval.`,
      );
    } catch (err) {
      setComposerNotice(err instanceof Error ? err.message : 'Invalid localhost share configuration.');
    }
  }

  async function handleRespondLocalhostShare(session: LocalhostShareSession, approved: boolean) {
    const room = stateRef.current.rooms[session.roomId];
    const me = stateRef.current.identity;
    setPendingLocalhostRequests((prev) => prev.filter((s) => s.shareId !== session.shareId));
    if (!room || !me) return;

    if (approved) {
      const nativeCheck = await validateNativeLocalhostShare({
        port: session.port,
        durationMinutes: session.durationMinutes,
        bindAllInterfaces: false,
        approved: true,
      });
      if (!nativeCheck.ok) {
        setComposerNotice(nativeCheck.error);
        return;
      }
      const now = Date.now();
      setActiveLocalhostShares((prev) => [
        ...prev,
        {
          ...session,
          status: 'active',
          createdAtMs: now,
          expiresAtMs: now + session.durationMinutes * 60_000,
        },
      ]);
    }

    try {
      const resp = await buildLocalhostShareResponse({
        room,
        senderIdentity: me,
        request: {
          senderId: session.hostId,
          shareId: session.shareId,
          port: session.port,
          durationMinutes: session.durationMinutes,
          scope: session.scope,
        },
        approved,
      });
      if (!allPeersOffline && meshRef.current) {
        await sendControlEverywhere(meshRef.current, resp, [session.hostId]);
      }
    } catch (err) {
      setComposerNotice(err instanceof Error ? err.message : 'Unable to send localhost share response.');
    }
  }

  async function handleRevokeLocalhostShare(session: LocalhostShareSession) {
    const room = stateRef.current.rooms[session.roomId];
    const me = stateRef.current.identity;
    setActiveLocalhostShares((prev) => prev.filter((s) => s.shareId !== session.shareId));
    if (!room || !me) return;
    const targetId = session.hostId === me.authorId ? session.peerId : session.hostId;
    try {
      const revokePkt = await buildLocalhostShareRevoke({
        room,
        senderIdentity: me,
        targetId,
        shareId: session.shareId,
        reason: 'Stopped by participant.',
      });
      if (!allPeersOffline && meshRef.current) {
        await sendControlEverywhere(meshRef.current, revokePkt, [targetId]);
      }
      setComposerNotice(`Stopped localhost share "${session.label}" (127.0.0.1:${session.port}).`);
    } catch (err) {
      setComposerNotice(err instanceof Error ? err.message : 'Unable to notify peer of localhost revocation.');
    }
  }

  function syncTransferView(fileId: string, immediate: boolean = false) {
    const view = fileTransferManagerRef.current.getProgress(fileId);
    const now = Date.now();
    const lastMs = lastTransferUiSyncMsRef.current[fileId] ?? 0;
    if (!immediate && view?.status === 'transferring' && now - lastMs < 90) {
      return;
    }
    lastTransferUiSyncMsRef.current[fileId] = now;
    setTransferViews((prev) => {
      if (!view) {
        if (!(fileId in prev)) return prev;
        const next = { ...prev };
        delete next[fileId];
        return next;
      }
      return { ...prev, [fileId]: view };
    });
  }

  async function sendBulkFilePacket(
    targetPeerId: AuthorId,
    fileId: string,
    packet: LanWirePacket,
  ) {
    const mesh = meshRef.current;
    if (!mesh) {
      return { ok: false as const, reason: 'transport_error' as const, error: 'Mesh offline' };
    }
    const tcpAddr = isTauriRuntime() ? peerBulkTcpAddrsRef.current[targetPeerId] : undefined;
    if (tcpAddr) {
      const tcpRes = await mesh.sendBulkTcp(tcpAddr, packet);
      if (tcpRes.ok) {
        fileTransferManagerRef.current.setTransportMode(fileId, 'tcp');
        return tcpRes;
      }
      // Clear unreachable TCP endpoint so remaining chunks fall over cleanly
      // until the peer's next verified hello refreshes its TCP endpoint.
      delete peerBulkTcpAddrsRef.current[targetPeerId];
    }
    let p2pTarget = isTauriRuntime() ? getP2pHintForPeer(targetPeerId) : undefined;
    if (
      p2pTarget &&
      sanitizeDirectSocketAddrs(p2pTarget.directAddrs).length === 0 &&
      !p2pTarget.relayedAddr
    ) {
      p2pTarget = (await refreshPeerP2pHint(targetPeerId)) ?? p2pTarget;
    }
    if (p2pTarget) {
      const p2pRes = await mesh.sendP2p({
        authorId: targetPeerId,
        endpointId: p2pTarget.endpointId,
        relayUrl: p2pTarget.relayUrl ?? null,
        relayedAddr: p2pTarget.relayedAddr ?? null,
        directAddrs: sanitizeDirectSocketAddrs(p2pTarget.directAddrs),
        lane: 'bulk',
        packet,
      });
      if (p2pRes.ok) {
        fileTransferManagerRef.current.setTransportMode(fileId, 'tcp');
        return p2pRes;
      }
    }
    fileTransferManagerRef.current.setTransportMode(fileId, 'lan_mesh');
    return mesh.send(packet);
  }

  function updateFileOfferMessageState(
    roomId: RoomId,
    fileId: string,
    nextState: 'offered' | 'fetching' | 'stored',
  ) {
    setRooms((prev) => {
      const room = prev[roomId];
      if (!room) return prev;
      let updatedMessages: Record<string, Message> | null = null;
      for (const [id, m] of Object.entries(room.messages)) {
        if (m.kind.type === 'file_offer' && m.kind.fileId === fileId && m.kind.state !== nextState) {
          if (!updatedMessages) updatedMessages = { ...room.messages };
          updatedMessages[id] = {
            ...m,
            kind: { ...m.kind, state: nextState },
          };
        }
      }
      if (!updatedMessages) return prev;
      return { ...prev, [roomId]: { ...room, messages: updatedMessages } };
    });
  }

  async function requestMissingFileChunks(
    roomId: RoomId,
    senderId: AuthorId,
    fileId: string,
    forceImmediate: boolean = false,
  ): Promise<void> {
    const me = stateRef.current.identity;
    const room = stateRef.current.rooms[roomId];
    const mesh = meshRef.current;
    if (!me || !room || !mesh || stateRef.current.allPeersOffline) return;

    const batch = fileTransferManagerRef.current.getNextPipelineBatch(
      fileId,
      FILE_CHUNK_WINDOW,
      forceImmediate ? FILE_CHUNK_WINDOW : FILE_CHUNK_PIPELINE_LOW_WATER,
    );
    if (batch.length === 0) return;

    const existing = inFlightFileWindowsRef.current.get(fileId);
    inFlightFileWindowsRef.current.set(fileId, {
      roomId,
      senderId,
      stallRetries: existing?.stallRetries ?? 0,
    });

    try {
      const reqPkt = await buildFileChunkReqPacket({
        roomId,
        targetId: senderId,
        fileId,
        epoch: room.currentEpoch,
        chunkIndices: batch,
        senderIdentity: me,
      });
      await sendBulkFilePacket(senderId, fileId, reqPkt);
      syncTransferView(fileId);
    } catch (err) {
      inFlightFileWindowsRef.current.delete(fileId);
      fileTransferManagerRef.current.clearInFlightChunks(fileId);
      setComposerNotice(
        `Unable to request file chunks: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  }

  async function handleFileOffer(file: File) {
    const room = activeRoom;
    if (!room || !identity) {
      setComposerNotice('Select a room before offering a file.');
      return;
    }
    if (file.size <= 0 || file.size > MAX_FILE_BYTES) {
      setComposerNotice(
        `File size must be between 1 byte and ${(MAX_FILE_BYTES / (1024 * 1024)).toFixed(0)} MB.`,
      );
      return;
    }

    try {
      const bytes = new Uint8Array(await file.arrayBuffer());
      const validated = await validateOutgoingFileCandidate({
        rawName: file.name,
        size: file.size,
        mimeType: file.type,
        bytes,
      });
      const patchSummary = inspectGitDiffOrPatch(validated.sanitizedName, bytes);
      const fileTextSample = new TextDecoder('utf-8', { fatal: false }).decode(
        bytes.subarray(0, Math.min(bytes.byteLength, 256 * 1024)),
      );
      const secretScan = scanForSensitiveSecrets({
        filename: validated.sanitizedName,
        fileTextSample,
        prefs: secretScanPrefs,
      });
      setPendingOutgoingFile({
        ...validated,
        roomId: room.roomId,
        patchSummary,
        secretScan,
      });
      setComposerNotice(null);
    } catch (err) {
      setComposerNotice(
        err instanceof Error ? err.message : 'Unable to prepare file offer.',
      );
    }
  }

  async function handleConfirmSendFileOffer() {
    const staged = pendingOutgoingFile;
    if (!staged || !identity) return;
    setPendingOutgoingFile(null);

    try {
      fileTransferManagerRef.current.registerOutgoingOffer(
        staged.roomId,
        identity.authorId,
        staged,
      );
      syncTransferView(staged.fileId);

      await appendLocalMessage(
        staged.roomId,
        {
          type: 'file_offer',
          fileId: staged.fileId,
          hash: staged.hashHex,
          name: staged.sanitizedName,
          rawName: staged.rawName,
          size: staged.size,
          mimeType: staged.mimeType,
          totalChunks: staged.totalChunks,
          chunkSize: staged.chunkSize,
          state: 'offered',
          ...(staged.patchSummary?.isPatch ? { isPatch: true } : {}),
        },
        `Shared encrypted file ${staged.sanitizedName} (${formatBytes(staged.size)})`,
      );
    } catch (err) {
      fileTransferManagerRef.current.cancelTransfer(staged.fileId);
      syncTransferView(staged.fileId);
      setComposerNotice(
        err instanceof Error ? err.message : 'Unable to send file offer.',
      );
    }
  }

  async function handleFetchFile(msg: Message) {
    if (!identity || msg.kind.type !== 'file_offer') return;
    const room = stateRef.current.rooms[msg.roomId];
    if (!room) return;

    let offerMeta;
    try {
      offerMeta = validateIncomingFileOfferMetadata(msg.kind);
    } catch (err) {
      setComposerNotice(
        err instanceof Error ? err.message : 'Blocked malformed file offer metadata.',
      );
      return;
    }

    const verified = fileTransferManagerRef.current.getVerifiedFile(offerMeta.fileId);
    if (msg.kind.state === 'stored' && verified) {
      try {
        const res = await saveVerifiedFileWithPicker({
          fileId: offerMeta.fileId,
          bytes: verified.bytes,
          sanitizedFileName: verified.sanitizedName,
          mimeType: verified.mimeType,
        });
        if (res.saved) {
          setComposerNotice(`Saved "${res.fileName}" via destination picker (never auto-opened).`);
        } else if (res.error) {
          setComposerNotice(`Could not save "${res.fileName}": ${res.error}`);
        }
      } catch (err) {
        setComposerNotice(
          `Failed to save file: ${err instanceof Error ? err.message : String(err)}`,
        );
      }
      return;
    }

    if (msg.authorId === identity.authorId) {
      setComposerNotice('You cannot download your own outgoing file offer.');
      return;
    }
    if (stateRef.current.allPeersOffline || !meshRef.current) {
      setComposerNotice('Go back online to accept and download this encrypted file.');
      return;
    }

    try {
      fileTransferManagerRef.current.startIncomingTransfer(room.roomId, msg.authorId, offerMeta);
      updateFileOfferMessageState(room.roomId, offerMeta.fileId, 'fetching');
      syncTransferView(offerMeta.fileId, true);

      const acceptPkt = await buildFileAcceptPacket({
        roomId: room.roomId,
        targetId: msg.authorId,
        fileId: offerMeta.fileId,
        epoch: room.currentEpoch,
        senderIdentity: identity,
      });
      await sendBulkFilePacket(msg.authorId, offerMeta.fileId, acceptPkt);
      await requestMissingFileChunks(room.roomId, msg.authorId, offerMeta.fileId, true);
    } catch (err) {
      updateFileOfferMessageState(room.roomId, offerMeta.fileId, 'offered');
      syncTransferView(offerMeta.fileId, true);
      setComposerNotice(
        err instanceof Error ? err.message : 'Unable to start file transfer.',
      );
    }
  }

  async function handleCancelFileTransfer(msg: Message) {
    if (!identity || msg.kind.type !== 'file_offer' || !msg.kind.fileId) return;
    const room = stateRef.current.rooms[msg.roomId];
    const fileId = msg.kind.fileId;
    inFlightFileWindowsRef.current.delete(fileId);

    const peerTarget =
      msg.authorId !== identity.authorId ? msg.authorId : undefined;
    fileTransferManagerRef.current.cancelTransfer(
      fileId,
      peerTarget,
      'Cancelled by user',
    );
    syncTransferView(fileId, true);
    if (msg.kind.state === 'fetching') {
      updateFileOfferMessageState(msg.roomId, fileId, 'offered');
    }

    if (room && peerTarget && meshRef.current && !stateRef.current.allPeersOffline) {
      try {
        const cancelPkt = await buildFileCancelPacket({
          roomId: room.roomId,
          targetId: peerTarget,
          fileId,
          epoch: room.currentEpoch,
          reason: 'Cancelled by recipient',
          senderIdentity: identity,
        });
        await sendBulkFilePacket(peerTarget, fileId, cancelPkt);
      } catch {
        // Ignore network errors while cancelling.
      }
    }
  }

  async function handleResumeFileTransfer(msg: Message) {
    if (!identity || msg.kind.type !== 'file_offer' || !msg.kind.fileId) return;
    const fileId = msg.kind.fileId;
    if (stateRef.current.allPeersOffline || !meshRef.current) {
      setComposerNotice('Go back online to resume downloading this file.');
      return;
    }
    const missing = fileTransferManagerRef.current.resumeInboundTransfer(fileId);
    syncTransferView(fileId, true);
    if (missing.length > 0) {
      await requestMissingFileChunks(msg.roomId, msg.authorId, fileId, true);
    } else {
      await handleFetchFile(msg);
    }
  }

  function handleToggleInvite(roomId: RoomId) {
    const room = stateRef.current.rooms[roomId];
    if (!room) return;
    const me = stateRef.current.identity;
    if (!me || !canMemberManageInvites(room, me.authorId)) return;
    const nextActive = !room.inviteActive;
    const inviteExpiresAtMs = nextActive ? Date.now() + 5 * 60_000 : null;
    const committed = commitRoomMutation(roomId, (r) => ({
      ...r,
      inviteActive: nextActive,
      inviteExpiresAtMs,
    }));
    if (committed && nextActive) {
      void runRendezvousAnnounce(true);
    }
  }

  async function handleResetJoinCode(roomId: RoomId) {
    if (!identity) return;
    if (removingRoomsRef.current.has(roomId)) {
      setComposerNotice('Key rotation is in progress; please try again.');
      return;
    }
    const room = stateRef.current.rooms[roomId];
    if (!room || !canMemberManageInvites(room, identity.authorId)) return;

    const newCode = generateJoinCode();
    const hlc = tickLocal(room.clock, Date.now());
    const seq = room.localNextSeq;
    const body = `Join code reset by room owner. Previous code is now invalid.`;
    const aad = `${room.roomId}:${room.currentEpoch}:${identity.authorId}:${seq}`;
    const ct = await encryptRoomPayload(room.keys[room.currentEpoch].keyBase64, aad, body);

    const sysMsg: Message = {
      id: `${identity.authorId}:${seq}`,
      roomId: room.roomId,
      epoch: room.currentEpoch,
      authorId: identity.authorId,
      authorName: 'system',
      sequence: seq,
      hlc,
      kind: { type: 'system_code_reset', epoch: room.currentEpoch },
      body,
      ciphertextHex: ct,
      signatureHex: '',
      verified: true,
      deliveredTo: getActiveMemberCount(room),
    };
    sysMsg.signatureHex = await signMessage(identity.privateKeyJwk, sysMsg);

    const nextLog = recordSequence(room.logs[identity.authorId] ?? createEmptyLogState(), seq).next;

    const inviteExpiresAtMs = Date.now() + 5 * 60_000;
    const committed = commitRoomMutation(roomId, (latest) => ({
      ...latest,
      joinCode: newCode,
      inviteActive: true,
      inviteExpiresAtMs,
      clock: hlc,
      localNextSeq: seq + 1,
      logs: { ...latest.logs, [identity.authorId]: nextLog },
      messages: { ...latest.messages, [sysMsg.id]: sysMsg },
    }));
    // stateRef is advanced synchronously, so the announce sees the new code tag.
    if (committed) void runRendezvousAnnounce(true);
  }

  function commitRoomMutation(
    roomId: RoomId,
    validateAndBuild: (latest: RoomData) => RoomData | null,
  ): boolean {
    const current = stateRef.current.rooms[roomId];
    if (!current) return false;
    const nextRoom = validateAndBuild(current);
    if (!nextRoom) return false;

    // Synchronously advance stateRef so back-to-back calls see the committed
    // epoch and sequence immediately before React schedules the next render.
    stateRef.current = {
      ...stateRef.current,
      rooms: { ...stateRef.current.rooms, [roomId]: nextRoom },
    };
    setRooms((prev) => {
      const prevCurrent = prev[roomId];
      if (!prevCurrent) return prev;
      const built = validateAndBuild(prevCurrent);
      return built ? { ...prev, [roomId]: built } : prev;
    });
    return true;
  }

  function publishRotationOutcome(roomId: RoomId, result: MemberRemovalResult) {
    if (!result.ok || !result.rotationPacket || !result.systemMessage) {
      if (result.error) setComposerNotice(result.error);
      return;
    }

    const activeIdentity = stateRef.current.identity;
    if (!activeIdentity) return;

    if (isTauriRuntime()) {
      void indexNativeMessageFts(
        result.systemMessage.id,
        result.systemMessage.roomId,
        result.systemMessage.authorName,
        result.systemMessage.body,
      );
    }

    // Rotation and system message are broadcast over LAN and P2P only after the local state
    // transition has committed successfully.
    const latestRoom = stateRef.current.rooms[roomId];
    const targetIds = latestRoom
      ? Object.keys(latestRoom.members)
      : [];
    void sendControlEverywhere(meshRef.current, result.rotationPacket, targetIds);
    if (result.memberLogEntry) {
      void sendControlEverywhere(
        meshRef.current,
        {
          type: 'member_log_sync',
          senderId: activeIdentity.authorId,
          roomId,
          fromVersion: result.memberLogEntry.entryVersion,
          entries: [result.memberLogEntry],
        },
        targetIds.filter((id) => id !== activeIdentity.authorId),
      );
    }
    void sendControlEverywhere(
      meshRef.current,
      buildDataPacket(activeIdentity.authorId, roomId, result.systemMessage),
      targetIds,
    );
  }

  async function handleRemoveMember(roomId: RoomId, targetId: AuthorId) {
    const result = await executeMemberRemoval({
      roomId,
      targetId,
      inFlightRooms: removingRoomsRef.current,
      getIdentity: () => stateRef.current.identity,
      getRoom: (id) => stateRef.current.rooms[id],
      commitRoom: commitRoomMutation,
    });
    if (result.ok && isTauriRuntime()) {
      const hint = peerP2pEndpointsRef.current[targetId];
      if (hint?.endpointId) {
        void disconnectNativeP2pPeer(hint.endpointId, targetId);
      }
      peerEndpointDirectoryRef.current.delete(targetId);
      delete peerP2pEndpointsRef.current[targetId];
      delete peerBulkTcpAddrsRef.current[targetId];
      pendingControlQueueRef.current.removeForTarget(targetId);
      const latestRoom = stateRef.current.rooms[roomId];
      if (latestRoom) {
        const activeIds = Object.values(latestRoom.members)
          .filter((m) => m.status === 'active')
          .map((m) => m.id);
        void syncNativePeerRelayMembers(roomId, activeIds);
      }
    }
    publishRotationOutcome(roomId, result);
  }

  async function handleEmergencyRekey(roomId: RoomId) {
    const result = await executeEmergencyRekey({
      roomId,
      inFlightRooms: removingRoomsRef.current,
      getIdentity: () => stateRef.current.identity,
      getRoom: (id) => stateRef.current.rooms[id],
      commitRoom: commitRoomMutation,
    });
    publishRotationOutcome(roomId, result);
    if (result.ok && result.rotationPacket) {
      setComposerNotice(
        `Emergency re-key complete: Epoch ${result.rotationPacket.newEpoch} active and join code reset.`,
      );
    }
  }

  function handleRequestEpochCatchUp(roomId: RoomId) {
    const activeIdentity = stateRef.current.identity;
    const room = stateRef.current.rooms[roomId];
    if (!activeIdentity || !room) return;
    void sendControlEverywhere(
      meshRef.current,
      createSyncRequest({
        senderId: activeIdentity.authorId,
        targetId: room.ownerId,
        roomId: room.roomId,
        currentEpoch: room.currentEpoch,
      }),
      [room.ownerId],
    );
    setComposerNotice(
      `Requested ordered epoch catch-up from host starting after Epoch ${room.currentEpoch}.`,
    );
  }

  function handleLeaveRoom(roomId: RoomId, eraseHistory: boolean) {
    if (eraseHistory) {
      if (isTauriRuntime()) {
        void deleteNativeRoomFts(roomId);
      }
      delete pendingCollabWireRef.current[roomId];
      delete nextCollabSeqRef.current[roomId];
    }
    setRooms((prev) => {
      const next = { ...prev };
      delete next[roomId];
      return next;
    });
    const remaining = Object.keys(rooms).filter((id) => id !== roomId);
    setActiveRoomId(remaining[0] ?? null);
    setScreen('room');
    setMobileRoomListOpen(remaining.length === 0);
  }

  function handleToggleMute(roomId: RoomId) {
    setRooms((prev) => {
      const r = prev[roomId];
      if (!r) return prev;
      return { ...prev, [roomId]: { ...r, muted: !r.muted } };
    });
  }

  function handleToggleAllowHistoryOnJoin(roomId: RoomId, enabled: boolean) {
    const me = stateRef.current.identity;
    if (!me) return;
    commitRoomMutation(roomId, (r) => {
      if (r.ownerId !== me.authorId) return null;
      return { ...r, allowHistoryOnJoin: enabled };
    });
  }

  function handleInjectGap() {
    if (!activeRoom || !identity) return;
    const remote = Object.values(activeRoom.members).find(
      (m) => m.id !== identity.authorId && m.status === 'active',
    );
    if (!remote) return;
    void deliverSimulatedPeerMessage(
      activeRoom.roomId,
      remote,
      { type: 'text' },
      'Latest status update from LAN peer — an earlier packet was dropped over WiFi, creating a sequence gap.',
      1,
    );
  }

  function handleRunHaveWantSync() {
    if (!activeRoom || !identity) return;
    const selfMember = activeRoom.members[identity.authorId];
    if (!selfMember || selfMember.status !== 'active') return;
    rotationRetryCountRef.current.clear();
    const activeMemberIds = Object.values(activeRoom.members)
      .filter((m) => m.id !== identity.authorId && m.status === 'active')
      .map((m) => m.id);
    if (activeRoom.ownerId === identity.authorId) {
      for (const rot of getPendingRotationPacketsForRetry(activeRoom)) {
        void sendControlEverywhere(meshRef.current, rot, activeMemberIds);
      }
    } else {
      void sendControlEverywhere(
        meshRef.current,
        createSyncRequest({
          senderId: identity.authorId,
          targetId: activeRoom.ownerId,
          roomId: activeRoom.roomId,
          currentEpoch: activeRoom.currentEpoch,
        }),
        [activeRoom.ownerId],
      );
    }
    // Broadcast real Have summary over LAN & P2P
    void sendControlEverywhere(
      meshRef.current,
      {
        type: 'have',
        senderId: identity.authorId,
        summary: buildHaveSummary(activeRoom),
      },
      activeMemberIds,
    );

    // Heal any held simulated gap messages using computeWants
    const held = heldGapMessagesRef.current[activeRoom.roomId] ?? [];
    if (held.length > 0) {
      const remoteHave = {
        roomId: activeRoom.roomId,
        authors: {} as Record<AuthorId, number>,
      };
      for (const m of held) {
        remoteHave.authors[m.authorId] = Math.max(remoteHave.authors[m.authorId] ?? 0, m.sequence);
      }
      const wants = computeWants(activeRoom.logs, remoteHave, 32);
      const toDeliver = held.filter((m) =>
        wants.some((w) => w.authorId === m.authorId && m.sequence >= w.start && m.sequence <= w.end),
      );

      setRooms((prev) => {
        let updated = prev[activeRoom.roomId];
        if (!updated) return prev;
        const ingestBefore = stateRef.current.diagnostics;
        let diag = ingestBefore;
        for (const msg of toDeliver) {
          const res = ingestMessage(updated, diag, msg, true, true);
          updated = res.room;
          diag = res.diagnostics;
        }
        setDiagnostics((latest) => applyDiagnosticDelta(latest, ingestBefore, diag));
        return { ...prev, [activeRoom.roomId]: updated };
      });
      heldGapMessagesRef.current[activeRoom.roomId] = [];
    }
    pulseSync(activeRoom.roomId);
  }

  function handleSimulateSecurityTest(
    kind: 'forged_sig' | 'duplicate_replay' | 'oversized' | 'removed_peer',
  ) {
    if (!activeRoom || !identity) return;
    if (kind === 'forged_sig') {
      const fakeMsg: Message = {
        id: `${identity.authorId}:99999`,
        roomId: activeRoom.roomId,
        epoch: activeRoom.currentEpoch,
        authorId: identity.authorId,
        authorName: identity.displayName,
        sequence: 99999,
        hlc: tickLocal(activeRoom.clock),
        kind: { type: 'text' },
        body: 'forged payload',
        ciphertextHex: 'deadbeef',
        signatureHex: '0000',
        verified: false,
        deliveredTo: 0,
      };
      const res = ingestMessage(activeRoom, diagnostics, fakeMsg, false, true);
      setDiagnostics((latest) => applyDiagnosticDelta(latest, diagnostics, res.diagnostics));
      return;
    }

    if (kind === 'duplicate_replay') {
      const existing = Object.values(activeRoom.messages)[0];
      if (existing) {
        const res = ingestMessage(activeRoom, diagnostics, existing, true, true);
        setDiagnostics((latest) => applyDiagnosticDelta(latest, diagnostics, res.diagnostics));
      } else {
        setDiagnostics((d) => recordDrop(d, 'duplicate'));
      }
      return;
    }

    if (kind === 'oversized') {
      const bigMsg: Message = {
        id: `${identity.authorId}:88888`,
        roomId: activeRoom.roomId,
        epoch: activeRoom.currentEpoch,
        authorId: identity.authorId,
        authorName: identity.displayName,
        sequence: 88888,
        hlc: tickLocal(activeRoom.clock),
        kind: { type: 'text' },
        body: 'X'.repeat(MAX_TEXT_MESSAGE_BYTES + 128),
        ciphertextHex: '',
        signatureHex: '',
        verified: false,
        deliveredTo: 0,
      };
      const res = ingestMessage(activeRoom, diagnostics, bigMsg, true, true);
      setDiagnostics((latest) => applyDiagnosticDelta(latest, diagnostics, res.diagnostics));
      return;
    }

    if (kind === 'removed_peer') {
      const removed = Object.values(activeRoom.members).find((m) => m.status === 'removed');
      if (removed) {
        const bannedMsg: Message = {
          id: `${removed.id}:77777`,
          roomId: activeRoom.roomId,
          epoch: activeRoom.currentEpoch,
          authorId: removed.id,
          authorName: removed.displayName,
          sequence: 77777,
          hlc: tickLocal(activeRoom.clock),
          kind: { type: 'text' },
          body: 'post-removal message attempt',
          ciphertextHex: '',
          signatureHex: '',
          verified: false,
          deliveredTo: 0,
        };
        const res = ingestMessage(activeRoom, diagnostics, bannedMsg, true, true);
        setDiagnostics((latest) => applyDiagnosticDelta(latest, diagnostics, res.diagnostics));
      } else {
        setDiagnostics((d) => recordDrop(d, 'removed_author'));
      }
    }
  }

  function handleUpdateDisplayName(newName: string) {
    if (!identity) return;
    setIdentity({ ...identity, displayName: newName });
    setRooms((prev) => {
      const next: Record<RoomId, RoomData> = {};
      for (const [id, r] of Object.entries(prev)) {
        const selfMember = r.members[identity.authorId];
        next[id] = selfMember
          ? {
              ...r,
              members: {
                ...r.members,
                [identity.authorId]: { ...selfMember, displayName: newName },
              },
            }
          : r;
      }
      return next;
    });
  }

  async function clearPerAccountRuntimeState() {
    await persistQueueRef.current;
    localStorage.removeItem(STORAGE_KEY);
    localStorage.removeItem('devchat-pinned-messages-v1');
    localStorage.removeItem('devchat-pinned-tasks-v1');
    localStorage.removeItem('devchat-pinned-rooms-v1');
    localStorage.removeItem('devchat:consumed_qr_invites');
    clearPerAccountOutboxStorage(localStorage);
    outboxRef.current = [];
    setOutbox([]);
    messageSentAtRef.current.clear();
    durableAckIntentsRef.current = [];
    setDurableAckIntents([]);
    setPinnedRoomIds([]);
    setConsumedInviteTokens(new Set());
    consumedInviteTokensRef.current = new Set();
    heldGapMessagesRef.current = {};
    pendingCollabWireRef.current = {};
    nextCollabSeqRef.current = {};
    collabPublishQueueRef.current.clear();
    retryingMessagesRef.current.clear();
    removingRoomsRef.current.clear();
    rotationRetryCountRef.current.clear();
    pendingJoinResolversRef.current.clear();
    for (const meta of pendingJoinMetaRef.current.values()) {
      meta.cancelTimeout?.();
    }
    pendingJoinMetaRef.current.clear();
    pendingJoinChallengesRef.current.clear();
    approvedJoinRequestIdsRef.current.clear();
    setPendingJoinApprovals([]);
    setPendingHostVerification(null);
    peerP2pEndpointsRef.current = {};
    peerBulkTcpAddrsRef.current = {};
    pendingJoinEndpointHintsRef.current = {};
    peerEndpointDirectoryRef.current = new PeerEndpointDirectory();
    pendingControlQueueRef.current = new PendingControlQueue();
    relayedFramesRef.current.clear();
    proactiveDialAtByAuthorRef.current.clear();
    peerHintRefreshAtRef.current = {};
    relayForwarderRef.current = new PeerRelayForwarder();
    syncCoordinatorRef.current = new PeerSyncCoordinator();
    fileTransferManagerRef.current = new FileTransferManager();
    failedJoinAttemptsRef.current = 0;
    failedJoinCooldownUntilRef.current = 0;
    joinRateLimiterRef.current = new JoinAttemptRateLimiter();
    authenticatedReplayCacheRef.current = new AuthenticatedReplayCache();
    deferredSpoolRef.current = [];
    deferredOverflowRef.current = false;
    spooledBootRecoveredRef.current = false;
    spooledBootPrunedRef.current = false;
    spooledBootInFlightRef.current = false;
    spooledBootCursorRef.current = { afterMs: null, afterSpoolId: null };
    spooledRetryCountRef.current = 0;
  }

  async function handleFirstRunComplete(newName: string) {
    if (storageRecovery) {
      throw new Error(
        'Cannot create a new workspace while existing local storage is awaiting recovery or reset.',
      );
    }
    if (stateRef.current.identity) {
      if (isTauriRuntime()) {
        await clearNativeWorkspace();
      }
      await clearPerAccountRuntimeState();
    }
    const fresh = await createInitialWorkspace(newName, lanReachability.primaryAddr ?? '');
    const initialPayload: PersistedWorkspace = {
      theme,
      identity: fresh.identity,
      rooms: fresh.rooms,
      activeRoomId: fresh.activeRoomId,
      diagnostics: INITIAL_DIAGNOSTICS,
    };
    const saveRes = await saveProtectedWorkspace(JSON.stringify(initialPayload), {
      isTauri: isTauriRuntime(),
      storageKey: STORAGE_KEY,
      storage: localStorage,
      loadNative: loadNativeWorkspaceResult,
      saveNative: saveNativeWorkspaceResult,
    });
    if (!saveRes.ok) {
      throw new Error(
        saveRes.error ?? 'Secure local storage could not be initialized.',
      );
    }
    setIdentity(fresh.identity);
    setRooms(fresh.rooms);
    setActiveRoomId(fresh.activeRoomId);
    setDiagnostics(INITIAL_DIAGNOSTICS);
    setReady(true);
    setScreen('room');
    setMobileRoomListOpen(true);
  }

  async function handleRestoreIdentity(restored: LocalIdentity) {
    const isolated = await isolateWorkspaceForRestoredIdentity({
      previousIdentity: stateRef.current.identity,
      previousRooms: stateRef.current.rooms,
      previousActiveRoomId: stateRef.current.activeRoomId,
      restoredIdentity: restored,
    });
    if (isolated.switchedAccount) {
      if (isTauriRuntime()) {
        await clearNativeWorkspace();
      }
      await clearPerAccountRuntimeState();
      const nextPayload: PersistedWorkspace = {
        theme,
        identity: isolated.identity,
        rooms: isolated.rooms,
        activeRoomId: isolated.activeRoomId,
        diagnostics: INITIAL_DIAGNOSTICS,
        notificationPrefs,
        secretScanPrefs,
        relayConfig: relayConfigState,
      };
      const saveRes = await saveProtectedWorkspace(JSON.stringify(nextPayload), {
        isTauri: isTauriRuntime(),
        storageKey: STORAGE_KEY,
        storage: localStorage,
        loadNative: loadNativeWorkspaceResult,
        saveNative: saveNativeWorkspaceResult,
      });
      if (!saveRes.ok) {
        throw new Error(saveRes.error ?? 'Failed to save restored identity securely.');
      }
      setDiagnostics(INITIAL_DIAGNOSTICS);
      setAllPeersOffline(false);
    }
    setStorageRecovery(null);
    setConfirmResetChecked(false);
    setRecoveryError(null);
    setRecoveryPassphrase('');
    setRooms(isolated.rooms);
    setActiveRoomId(isolated.activeRoomId);
    setIdentity(isolated.identity);
    setScreen('room');
    setReady(true);
  }

  async function handleRecoveryBackupImport(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    if (!recoveryPassphrase) {
      setRecoveryError('Enter the backup passphrase before selecting your backup file.');
      e.target.value = '';
      return;
    }
    try {
      const text = await file.text();
      const parsed = JSON.parse(text) as EncryptedIdentityBackup;
      const restored = await importEncryptedIdentityBackup(parsed, recoveryPassphrase);
      let recoveredRooms: Record<RoomId, RoomData> = {};
      let recoveredActiveRoomId: RoomId | null = null;
      if (storageRecovery?.reason === 'identity_mismatch') {
        const nativeRes = isTauriRuntime() ? await loadNativeWorkspaceResult() : { ok: true as const, data: null };
        const candidateJson = nativeRes.ok ? nativeRes.data : null;
        if (candidateJson) {
          try {
            const rawWs = JSON.parse(candidateJson) as Partial<PersistedWorkspace>;
            if (rawWs.identity?.authorId === restored.authorId && rawWs.rooms) {
              recoveredRooms = Object.fromEntries(
                Object.entries(rawWs.rooms).map(([roomId, room]) => [
                  roomId,
                  sanitizeSelfMemberInRoom(room, restored),
                ]),
              ) as Record<RoomId, RoomData>;
              recoveredActiveRoomId =
                rawWs.activeRoomId && recoveredRooms[rawWs.activeRoomId]
                  ? rawWs.activeRoomId
                  : Object.keys(recoveredRooms)[0] ?? null;
            }
          } catch {
            // Preserve clean room isolation if stored JSON is unreadable
          }
        }
      }
      if (Object.keys(recoveredRooms).length > 0) {
        const nextPayload: PersistedWorkspace = {
          theme,
          identity: restored,
          rooms: recoveredRooms,
          activeRoomId: recoveredActiveRoomId,
          diagnostics,
          notificationPrefs,
          secretScanPrefs,
          relayConfig: relayConfigState,
        };
        const saveRes = await saveProtectedWorkspace(JSON.stringify(nextPayload), {
          isTauri: isTauriRuntime(),
          storageKey: STORAGE_KEY,
          storage: localStorage,
          loadNative: loadNativeWorkspaceResult,
          saveNative: saveNativeWorkspaceResult,
        });
        if (!saveRes.ok) {
          throw new Error(saveRes.error ?? 'Failed to persist recovered identity.');
        }
        setStorageRecovery(null);
        setRecoveryError(null);
        setRecoveryPassphrase('');
        setRooms(recoveredRooms);
        setActiveRoomId(recoveredActiveRoomId);
        setIdentity(restored);
        setScreen('room');
        setReady(true);
      } else {
        await handleRestoreIdentity(restored);
      }
    } catch (err) {
      setRecoveryError(
        err instanceof Error
          ? `${err.message} Your existing local data has not been replaced.`
          : 'Could not decrypt identity backup. Your existing local data has not been replaced.',
      );
    } finally {
      e.target.value = '';
    }
  }

  async function handleDestructiveRecoveryReset() {
    if (!confirmResetChecked) return;
    try {
      if (isTauriRuntime()) {
        await clearNativeWorkspace();
      }
      await clearPerAccountRuntimeState();
      setStorageRecovery(null);
      setConfirmResetChecked(false);
      setRecoveryError(null);
      setRecoveryPassphrase('');
      setIdentity(null);
      setRooms({});
      setActiveRoomId(null);
      setDiagnostics(INITIAL_DIAGNOSTICS);
      setScreen('first-run');
      setReady(true);
    } catch (err) {
      setRecoveryError(
        err instanceof Error
          ? err.message
          : 'Failed to wipe local account storage completely. Reset aborted cleanly.',
      );
    }
  }

  async function handleResetWorkspace() {
    try {
      if (isTauriRuntime()) {
        await clearNativeWorkspace();
      }
      await clearPerAccountRuntimeState();
      setStorageRecovery(null);
      setConfirmResetChecked(false);
      setIdentity(null);
      setRooms({});
      setActiveRoomId(null);
      setDiagnostics(INITIAL_DIAGNOSTICS);
      setAllPeersOffline(false);
      setScreen('first-run');
      setReady(true);
    } catch (err) {
      setComposerNotice(
        err instanceof Error
          ? err.message
          : 'Failed to clear local workspace storage completely.',
      );
    }
  }

  if (ready && storageRecovery) {
    return (
      <div className="h-dvh overflow-y-auto overscroll-contain px-4 py-8 flex items-start justify-center" style={{ backgroundColor: 'var(--bg)' }}>
        <div
          role="alert"
          className="max-w-[560px] w-full p-6 rounded-[6px] border space-y-5"
          style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--danger)' }}
        >
          <div className="space-y-1.5">
            <h1 className="text-[20px] font-semibold m-0" style={{ color: 'var(--danger)' }}>
              Protected local storage recovery required
            </h1>
            <p className="text-sm m-0" style={{ color: 'var(--text)' }}>
              {storageRecovery.message}
            </p>
            <p className="text-xs m-0" style={{ color: 'var(--muted)' }}>
              Reason code: <code className="font-mono">{storageRecovery.reason}</code> · Normal workspace creation and overwriting are blocked to prevent data loss.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => void runWorkspaceBoot()}
              className="px-4 py-2 text-xs font-semibold rounded-[4px] cursor-pointer"
              style={{ backgroundColor: 'var(--accent-fill)', color: 'var(--accent-on-fill)' }}
            >
              Retry recovery
            </button>
          </div>

          <div
            className="p-4 rounded-[4px] border space-y-3"
            style={{ backgroundColor: 'var(--bg)', borderColor: 'var(--border)' }}
          >
            <h2 className="text-sm font-semibold m-0" style={{ color: 'var(--text)' }}>
              Restore identity from backup (.devchat-key.json)
            </h2>
            <p className="text-xs m-0" style={{ color: 'var(--muted)' }}>
              Enter the passphrase for your exported encrypted backup file to verify and restore your identity cleanly.
            </p>
            <div className="flex flex-wrap items-center gap-2">
              <input
                type="password"
                value={recoveryPassphrase}
                onChange={(e) => setRecoveryPassphrase(e.target.value)}
                placeholder="Backup passphrase"
                className="flex-1 min-w-[180px] h-9 px-3 rounded-[4px] border text-xs"
                style={{
                  backgroundColor: 'var(--surface)',
                  borderColor: 'var(--border)',
                  color: 'var(--text)',
                }}
              />
              <input
                ref={recoveryFileInputRef}
                type="file"
                accept=".json"
                onChange={(e) => void handleRecoveryBackupImport(e)}
                className="hidden"
              />
              <button
                type="button"
                onClick={() => recoveryFileInputRef.current?.click()}
                className="px-3.5 h-9 text-xs font-semibold rounded-[4px] border cursor-pointer"
                style={{ borderColor: 'var(--accent-fill)', color: 'var(--accent-text)' }}
              >
                Restore backup file
              </button>
            </div>
            {recoveryError && (
              <p role="alert" className="text-xs m-0" style={{ color: 'var(--danger)' }}>
                {recoveryError}
              </p>
            )}
          </div>

          <div
            className="p-4 rounded-[4px] border space-y-3"
            style={{ backgroundColor: 'var(--bg)', borderColor: 'var(--border)' }}
          >
            <h2 className="text-sm font-semibold m-0" style={{ color: 'var(--danger)' }}>
              Destructive reset (only if recovery is impossible)
            </h2>
            <p className="text-xs m-0" style={{ color: 'var(--muted)' }}>
              Resetting will permanently erase the preserved local workspace data on this device. Any rooms, keys, and local message history that were not backed up will become inaccessible.
            </p>
            <label className="flex items-start gap-2 text-xs cursor-pointer" style={{ color: 'var(--text)' }}>
              <input
                type="checkbox"
                checked={confirmResetChecked}
                onChange={(e) => setConfirmResetChecked(e.target.checked)}
              />
              <span>
                I understand that erasing local storage will permanently destroy my existing inaccessible workspace data on this device.
              </span>
            </label>
            <button
              type="button"
              disabled={!confirmResetChecked}
              onClick={() => void handleDestructiveRecoveryReset()}
              className="px-3.5 py-2 text-xs font-semibold rounded-[4px] border cursor-pointer disabled:opacity-45"
              style={{ borderColor: 'var(--danger)', color: 'var(--danger)' }}
            >
              Erase local data &amp; start fresh
            </button>
          </div>
        </div>
      </div>
    );
  }

  if (ready && !identity && screen === 'first-run') {
    return (
      <div className="h-dvh w-full overflow-y-auto overscroll-contain">
        <FirstRunScreen onComplete={handleFirstRunComplete} />
      </div>
    );
  }

  if (!ready || !identity) {
    return (
      <div className="h-dvh flex items-center justify-center text-sm" style={{ color: 'var(--muted)' }}>
        Initializing local cryptographic workspace…
      </div>
    );
  }

  /**
   * Phone breakpoint. Below 768px the fixed 64px nav rail + 264px rooms column
   * cannot coexist with the content pane, so the app switches to a single-pane
   * layout with a bottom navigation bar. At >= 768px the desktop layout is
   * rendered exactly as before.
   */
  const isMobile = windowWidth < 768 || (isAndroidTauriRuntime() && windowWidth < 960);
  const showRoomsSidebar =
    screen === 'room' ||
    screen === 'create' ||
    screen === 'join' ||
    screen === 'room-settings';
  const showRightPanel =
    !isMobile && rightPanelOpen && windowWidth >= 960 && screen === 'room' && activeRoom !== null;
  const showMobilePanel = isMobile && mobilePanelOpen && screen === 'room' && activeRoom !== null;
  const mobileRoomListVisible = isMobile && screen === 'room' && mobileRoomListOpen;
  const activeMembers = activeRoom ? Object.values(activeRoom.members) : [];
  const activeCount = activeRoom ? getActiveMemberCount(activeRoom) : 0;
  const connectedPeers = activeRoom
    ? allPeersOffline
      ? 0
      : getConnectedPeerCount(activeRoom, identity.authorId)
    : 0;
  const isAllOfflineInRoom = activeRoom !== null && activeCount > 1 && connectedPeers === 0;
  const gapAuthors = activeRoom ? getAuthorsWithGaps(activeRoom) : [];
  const lastSelfMessageId = [...orderedMessages]
    .reverse()
    .find((m) => m.authorId === identity.authorId)?.id;

  const inviteSecondsRemaining =
    activeRoom?.inviteActive && activeRoom.inviteExpiresAtMs
      ? Math.max(0, Math.floor((activeRoom.inviteExpiresAtMs - nowTick) / 1000))
      : 0;

  const totalUnread = roomList.reduce((acc, r) => acc + (r.unreadCount || 0), 0);
  const labRooms = sortedRoomList.filter((r) => Boolean(r.labModeEnabled));
  const securityAlertCount =
    diagnostics.droppedInvalidSignature + diagnostics.droppedRemovedAuthor;
  const activeNavSection: NavRailSection =
    screen === 'lab'
      ? 'lab'
      : screen === 'diagnostics'
        ? 'security'
        : screen === 'settings' || screen === 'first-run'
          ? 'settings'
          : 'rooms';

  const handleSelectNavSection = (section: NavRailSection) => {
    setRoomHeaderMenuOpen(false);
    if (isMobile) {
      setMobilePanelOpen(false);
      if (section === 'rooms') {
        // On phones the Rooms tab always returns to the full-width room list.
        setMobileRoomListOpen(true);
        setScreen('room');
        return;
      }
    }
    if (section === 'rooms') setScreen('room');
    else if (section === 'lab') setScreen('lab');
    else if (section === 'security') setScreen('diagnostics');
    else setScreen('settings');
  };

  return (
    <div
      className="flex h-dvh w-full overflow-hidden flex-col md:flex-row safe-top"
      style={{ backgroundColor: 'var(--bg)' }}
    >
      {/* Column 1: Compact Left Navigation Rail (desktop only) */}
      {!isMobile && (
        <NavRail
          activeSection={activeNavSection}
          totalUnread={totalUnread}
          labRoomCount={labRooms.length}
          securityAlertCount={securityAlertCount}
          lanConnected={!allPeersOffline}
          identityName={identity.displayName}
          identityId={identity.authorId}
          onSelectSection={handleSelectNavSection}
        />
      )}

      {/* Column 2: Rooms & Conversations Sidebar (desktop only) */}
      {!isMobile && showRoomsSidebar && (
        <RoomsSidebar
          rooms={sortedRoomList}
          pinnedRoomIds={pinnedRoomIds}
          pinnedRoomCount={pinnedRoomCount}
          activeRoomId={activeRoomId}
          isRoomScreen={screen === 'room'}
          selfId={identity.authorId}
          allPeersOffline={allPeersOffline}
          getRoomSyncState={getRoomSyncState}
          onSelectRoom={selectRoom}
          onOpenCommandPalette={() => setCommandPaletteOpen(true)}
          onCreateRoom={() => setScreen('create')}
          onJoinRoom={() => setScreen('join')}
        />
      )}

      {/* Main Content Pane */}
      <main
        className="flex-1 min-w-0 min-h-0 flex flex-col overflow-hidden"
        style={{ backgroundColor: 'var(--bg)' }}
        onDragOver={(e) => {
          if (screen === 'room' && activeRoom) {
            e.preventDefault();
            setDragActive(true);
          }
        }}
        onDragLeave={() => setDragActive(false)}
        onDrop={(e) => {
          e.preventDefault();
          setDragActive(false);
          const file = e.dataTransfer.files?.[0];
          if (file && screen === 'room' && activeRoom) {
            void handleFileOffer(file);
          }
        }}
      >
        {/* Phone room list: full-width single pane (replaces the desktop sidebar) */}
        {mobileRoomListVisible && (
          <RoomsSidebar
            variant="mobile"
            rooms={sortedRoomList}
            pinnedRoomIds={pinnedRoomIds}
            pinnedRoomCount={pinnedRoomCount}
            activeRoomId={activeRoomId}
            isRoomScreen={screen === 'room'}
            selfId={identity.authorId}
            allPeersOffline={allPeersOffline}
            getRoomSyncState={getRoomSyncState}
            onSelectRoom={(roomId) => {
              selectRoom(roomId);
              setMobileRoomListOpen(false);
            }}
            onOpenCommandPalette={() => setCommandPaletteOpen(true)}
            onCreateRoom={() => setScreen('create')}
            onJoinRoom={() => setScreen('join')}
            identityName={identity.displayName}
            identityId={identity.authorId}
            onOpenProfile={() => setScreen('settings')}
          />
        )}

        {persistenceError && (
          <div
            role="alert"
            className="px-4 py-2 border-b flex items-center justify-between gap-3 text-xs shrink-0"
            style={{
              backgroundColor: 'var(--surface)',
              borderColor: 'var(--danger)',
              color: 'var(--danger)',
            }}
          >
            <span className="font-medium">
              Storage warning: {persistenceError}
            </span>
            <button
              type="button"
              onClick={() => setPersistenceError(null)}
              className="px-2 py-0.5 rounded border text-[11px] font-semibold cursor-pointer shrink-0"
              style={{ borderColor: 'var(--danger)', color: 'var(--danger)' }}
            >
              Dismiss
            </button>
          </div>
        )}

        {pendingLocalhostRequests.length > 0 && (
          <div
            role="region"
            aria-label="Pending localhost share approvals"
            className="px-4 py-2.5 border-b space-y-2 shrink-0"
            style={{
              backgroundColor: 'var(--surface)',
              borderColor: 'var(--warning)',
            }}
          >
            <div className="text-xs font-semibold" style={{ color: 'var(--warning)' }}>
              Pending localhost share requests ({pendingLocalhostRequests.length})
            </div>
            <div className="space-y-1.5">
              {pendingLocalhostRequests.map((req) => (
                <div
                  key={req.shareId}
                  className="p-2.5 rounded-[4px] border flex flex-wrap items-center justify-between gap-2 text-xs"
                  style={{ backgroundColor: 'var(--bg)', borderColor: 'var(--border)' }}
                >
                  <div className="min-w-0">
                    <div>
                      <span className="font-semibold">{req.label}</span>
                      <span style={{ color: 'var(--muted)' }}>
                        {' '}
                        · {req.bindAddress}:{req.port} · {req.durationMinutes} min · scope {req.scope}
                      </span>
                    </div>
                    <div className="font-mono text-[11px]" style={{ color: 'var(--muted)' }}>
                      Requester {req.hostId} · never exposed to 0.0.0.0 without explicit opt-in
                    </div>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <button
                      type="button"
                      onClick={() => void handleRespondLocalhostShare(req, true)}
                      className="px-2.5 py-1 rounded-[4px] font-semibold cursor-pointer"
                      style={{
                        backgroundColor: 'var(--accent-fill)',
                        color: 'var(--accent-on-fill)',
                      }}
                    >
                      Approve
                    </button>
                    <button
                      type="button"
                      onClick={() => void handleRespondLocalhostShare(req, false)}
                      className="px-2.5 py-1 rounded-[4px] border font-semibold cursor-pointer"
                      style={{ borderColor: 'var(--danger)', color: 'var(--danger)' }}
                    >
                      Decline
                    </button>
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}

        {activeLocalhostShares.length > 0 && (
          <div
            role="region"
            aria-label="Active localhost share sessions"
            className="px-5 py-2 border-b space-y-1.5 shrink-0"
            style={{
              backgroundColor: 'var(--surface)',
              borderColor: 'var(--border)',
            }}
          >
            {activeLocalhostShares.map((share) => {
              const targetMemberId =
                share.hostId === identity.authorId ? share.peerId : share.hostId;
              const targetName =
                rooms[share.roomId]?.members[targetMemberId]?.displayName ??
                targetMemberId.slice(0, 8);
              return (
                <div
                  key={share.shareId}
                  className="flex flex-wrap items-center justify-between gap-2 text-xs"
                >
                  <div className="inline-flex items-center gap-2 min-w-0">
                    <Radio className="w-3.5 h-3.5 shrink-0" style={{ color: 'var(--accent-text)' }} />
                    <span className="truncate">
                      Sharing{' '}
                      <span className="font-mono">
                        {share.bindAddress}:{share.port}
                      </span>{' '}
                      with <strong style={{ color: 'var(--text)' }}>{targetName}</strong> ·{' '}
                      {share.status === 'pending_approval'
                        ? `${share.label} (awaiting approval)`
                        : `${share.durationMinutes} min`}
                    </span>
                  </div>
                  <button
                    type="button"
                    onClick={() => void handleRevokeLocalhostShare(share)}
                    className="h-7 px-3 rounded-[7px] border text-xs font-semibold cursor-pointer shrink-0"
                    style={{
                      borderColor: 'var(--danger)',
                      color: 'var(--danger)',
                      backgroundColor: 'var(--bg)',
                    }}
                  >
                    Stop sharing
                  </button>
                </div>
              );
            })}
          </div>
        )}

        {pendingJoinApprovals.some(
          (item) => screen !== 'room-settings' || item.roomId !== activeRoom?.roomId,
        ) && (
          <div
            role="region"
            aria-label="Pending room join approvals"
            className="px-4 py-2.5 border-b space-y-2 shrink-0"
            style={{
              backgroundColor: 'var(--surface)',
              borderColor: 'var(--warning)',
            }}
          >
            <div className="text-xs font-semibold" style={{ color: 'var(--warning)' }}>
              Pending room join approvals (
              {
                pendingJoinApprovals.filter(
                  (item) => screen !== 'room-settings' || item.roomId !== activeRoom?.roomId,
                ).length
              }
              )
            </div>
            <div className="space-y-1.5">
              {pendingJoinApprovals
                .filter(
                  (item) => screen !== 'room-settings' || item.roomId !== activeRoom?.roomId,
                )
                .map((item) => (
                <div
                  key={item.requestId}
                  className="p-2.5 rounded-[4px] border flex flex-wrap items-center justify-between gap-2 text-xs"
                  style={{ backgroundColor: 'var(--bg)', borderColor: 'var(--border)' }}
                >
                  <div className="min-w-0">
                    <div>
                      <span className="font-semibold">{item.request.displayName}</span>
                      <span style={{ color: 'var(--muted)' }}>
                        {' '}
                        wants to join <strong style={{ color: 'var(--text)' }}>{item.roomName}</strong> · ID{' '}
                      </span>
                      <span className="font-mono">{item.request.senderId}</span>
                    </div>
                    <div
                      className="font-mono text-[11px] break-all mt-0.5"
                      style={{ color: 'var(--accent-text)' }}
                    >
                      Fingerprint: {formatPublicKeyFingerprint(item.joinerFingerprint)}
                    </div>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <button
                      type="button"
                      onClick={() => void handleRejectJoinRequest(item.requestId)}
                      className="px-2.5 py-1 text-xs font-semibold rounded-[4px] border cursor-pointer"
                      style={{ borderColor: 'var(--danger)', color: 'var(--danger)' }}
                    >
                      Decline
                    </button>
                    <button
                      type="button"
                      onClick={() => void handleApproveJoinRequest(item.requestId)}
                      className="px-3 py-1 text-xs font-semibold rounded-[4px] cursor-pointer"
                      style={{
                        backgroundColor: 'var(--accent-fill)',
                        color: 'var(--accent-on-fill)',
                      }}
                    >
                      Approve join
                    </button>
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}

        {screen === 'first-run' && (
          <div className="flex-1 min-h-0 overflow-y-auto overscroll-contain px-0 md:px-4">
            <FirstRunScreen
              initialName=""
              onComplete={handleFirstRunComplete}
              onCancel={() => setScreen('room')}
            />
          </div>
        )}

        {screen === 'create' && (
          <div className="flex-1 min-h-0 overflow-y-auto overscroll-contain px-0 md:px-4">
            <CreateRoomModal
              listenAddr={lanReachability.primaryAddr ?? ''}
              alternateAddrs={lanReachability.allAddrs.slice(1)}
              listenAddrStatus={lanReachability.statusMessage}
              onCreate={handleCreateRoom}
              onCancel={() => setScreen('room')}
              onEnterRoom={(roomId) => selectRoom(roomId)}
            />
          </div>
        )}

        {screen === 'join' && (
          <div className="flex-1 min-h-0 overflow-y-auto overscroll-contain px-0 md:px-4">
            <JoinRoomModal
              existingRoomIds={Object.keys(rooms)}
              consumedInviteTokens={consumedInviteTokens}
              pendingHostVerification={pendingHostVerification}
              onConfirmHostVerification={(reqId) => void handleConfirmHostVerification(reqId)}
              onRejectHostVerification={handleRejectHostVerification}
              onJoin={handleJoinRoom}
              onCancel={handleCancelJoinModal}
            />
          </div>
        )}

        {screen === 'room-settings' && activeRoom && (
          <div className="flex-1 min-h-0 flex flex-col overflow-hidden">
            <RoomSettingsScreen
              room={activeRoom}
              selfId={identity.authorId}
              selfIdentity={identity}
              hostFingerprint={activeRoomHostFingerprint}
              hostListenAddr={lanReachability.primaryAddr ?? ''}
              hostAlternateAddrs={lanReachability.allAddrs.slice(1)}
              hostEndpointId={nativeRuntimeInfo?.endpointId ?? null}
              hostRelayUrl={nativeRuntimeInfo?.relayUrls?.[0] ?? null}
              hostRendezvousServer={rendezvousServer || null}
              hostListenStatus={lanReachability.statusMessage}
              isPinned={pinnedRoomIds.includes(activeRoom.roomId)}
              inviteSecondsRemaining={inviteSecondsRemaining}
              pendingApprovals={pendingJoinApprovals}
              onApproveJoinRequest={(reqId) => void handleApproveJoinRequest(reqId)}
              onRejectJoinRequest={(reqId) => void handleRejectJoinRequest(reqId)}
              onTogglePin={() => togglePinRoom(activeRoom.roomId)}
              onExportHistory={(format) => exportActiveRoom(format)}
              onBack={() => setScreen('room')}
              onToggleInvite={() => handleToggleInvite(activeRoom.roomId)}
              onResetJoinCode={() => void handleResetJoinCode(activeRoom.roomId)}
              onEmergencyRekey={() => void handleEmergencyRekey(activeRoom.roomId)}
              onRequestEpochCatchUp={() => handleRequestEpochCatchUp(activeRoom.roomId)}
              onRemoveMember={(id) => void handleRemoveMember(activeRoom.roomId, id)}
              onSetAdminDelegation={(adminId, permissions, revoke) =>
                void handleSetAdminDelegation(activeRoom.roomId, adminId, permissions, revoke)
              }
              onToggleMute={() => handleToggleMute(activeRoom.roomId)}
              onToggleAllowHistoryOnJoin={(enabled) =>
                handleToggleAllowHistoryOnJoin(activeRoom.roomId, enabled)
              }
              onLeaveRoom={(erase) => handleLeaveRoom(activeRoom.roomId, erase)}
              onToggleLabMode={(enabled) => void handleToggleLabMode(activeRoom.roomId, enabled)}
              onSetMemberRole={(memberId, role) =>
                void handleSetLabMemberRole(activeRoom.roomId, memberId, role)
              }
              onRequestLocalhostShare={(params) =>
                void handleRequestLocalhostShare(activeRoom.roomId, params)
              }
            />
          </div>
        )}

        {screen === 'diagnostics' && (
          <div className="flex-1 min-h-0 flex flex-col overflow-hidden">
            <DiagnosticsScreen
              identity={identity}
              rooms={roomList}
              activeRoom={activeRoom}
              diagnostics={diagnostics}
              discoveryStage={discoveryStage}
              simNet={simNet}
              allPeersOffline={allPeersOffline}
              resourceProfile={resourceProfile}
              peerSnapshots={peerTransportSnapshots}
              relayConfig={relayConfigState}
              rendezvousServer={rendezvousServer}
              rendezvousCustomCaPem={rendezvousCustomCaPem}
              rendezvousStatus={rendezvousStatus}
              onCheckRendezvousHealth={async (serverHostPort: string, customCaPem?: string) => {
                const validated = validateRendezvousServerHostPort(serverHostPort);
                if (!validated) {
                  return {
                    ok: false,
                    error: 'Invalid TLS rendezvous host:port. Use https://host[:port] or host:port.',
                  };
                }
                const caToUse = customCaPem !== undefined ? customCaPem : stateRef.current.rendezvousCustomCaPem;
                const res = await checkNativeRendezvousHealth(validated, caToUse);
                if (res.ok) {
                  setRendezvousStatus(`TLS 1.2/1.3 verified (${validated})`);
                } else {
                  setRendezvousStatus(`TLS health check failed (${res.error})`);
                }
                return res;
              }}
              onChangeResourceProfile={(nextProfile) => {
                setResourceProfile(nextProfile);
                if (isTauriRuntime()) {
                  void setNativeResourceProfile(nextProfile);
                }
              }}
              onConfigureRelay={async (cfg: RelayConfig) => {
                setRelayConfigState(cfg);
                const eid = await configureNativeP2pRelay(cfg);
                setDiagnostics((d) => {
                  let next = updateDiagnosticFields(d, {
                    lastTransportErrorCode: eid ? null : 'config_invalid',
                    turnStatus:
                      cfg.mode === 'disabled'
                        ? ('disabled' as const)
                        : eid
                          ? ('configured' as const)
                          : ('failed' as const),
                  });
                  if (!eid) next = incrementDiagnostics(next, { relayConfigErrors: 1 });
                  return appendDiagnosticTimeline(next, {
                    stage: 'relay_config',
                    direction: 'local',
                    reason: eid ? 'configured' : 'relay_config_invalid',
                    relayUrlConfigured:
                      cfg.mode === 'default_public' || cfg.customRelayUrls.length > 0,
                  });
                });
                await refreshLanAndPeerSnapshots();
                void runRendezvousAnnounce(true);
                return eid;
              }}
              onConfigureRendezvous={async (serverHostPort: string, customCaPem?: string) => {
                const trimmed = serverHostPort.trim();
                const caCheck = validateCustomCaPemInput(
                  customCaPem !== undefined ? customCaPem : stateRef.current.rendezvousCustomCaPem,
                );
                if (!caCheck.ok) {
                  return { ok: false, error: caCheck.error };
                }
                setRendezvousCustomCaPem(caCheck.pem);
                if (!trimmed) {
                  setRendezvousServer('');
                  setRendezvousStatus('Rendezvous disabled (LAN & direct P2P still active).');
                  lastRendezvousSignatureRef.current = '';
                  return { ok: true };
                }
                const validated = validateRendezvousServerHostPort(trimmed);
                if (!validated) {
                  return {
                    ok: false,
                    error: 'Invalid TLS rendezvous endpoint. Use https://host[:port] or host:port (no http:// or paths).',
                  };
                }
                setRendezvousServer(validated);
                lastRendezvousSignatureRef.current = '';
                rendezvousCooldownUntilRef.current = 0;
                const me = stateRef.current.identity;
                if (isTauriRuntime() && me) {
                  const activeRooms = Object.values(stateRef.current.rooms).filter(
                    (r) => r.members[me.authorId]?.status === 'active',
                  );
                  const roomTags = await buildRendezvousRoomTags({
                    rooms: activeRooms,
                    selfAuthorId: me.authorId,
                  });
                  const res = await announceNativeRendezvous({
                    serverAddr: validated,
                    authorId: me.authorId,
                    directAddrs: sanitizeDirectSocketAddrs(nativeDirectAddrsRef.current),
                    roomTags,
                    ttlMs: RENDEZVOUS_DEFAULT_TTL_MS,
                    customCaPem: caCheck.pem,
                  });
                  if (res.ok) {
                    lastRendezvousAnnounceAtRef.current = Date.now();
                    setRendezvousStatus(
                      `Announced (${res.announcement.directAddrs.length} direct addr${res.announcement.directAddrs.length === 1 ? '' : 's'}) via ${validated}`,
                    );
                    void runRendezvousRoomDiscovery(activeRooms, true);
                    return { ok: true };
                  }
                  setRendezvousStatus(`Configured ${validated} (announce failed: ${res.error})`);
                  return { ok: false, error: res.error };
                }
                setRendezvousStatus(`Configured rendezvous server: ${validated}`);
                return { ok: true };
              }}
              onBack={() => setScreen('room')}
              onRestoreIdentity={(restored) => handleRestoreIdentity(restored)}
              onCycleDiscoveryStage={() =>
                setDiscoveryStage((curr) =>
                  curr === 'manual' ? 'mdns' : nextDiscoveryStage(curr, 10, 0),
                )
              }
              onToggleAllPeersOffline={() => setAllPeersOffline((v) => !v)}
              onUpdateSimNet={(patch) => setSimNet((prev) => ({ ...prev, ...patch }))}
              onInjectGap={handleInjectGap}
              onRunHaveWantSync={handleRunHaveWantSync}
              onSimulateSecurityTest={handleSimulateSecurityTest}
            />
          </div>
        )}

        {screen === 'settings' && (
          <div className="flex-1 min-h-0 flex flex-col overflow-hidden">
            <SettingsScreen
              identity={identity}
              theme={theme}
              notificationPrefs={notificationPrefs}
              secretScanPrefs={secretScanPrefs}
              onBack={() => setScreen('room')}
              onUpdateDisplayName={handleUpdateDisplayName}
              onChangeTheme={setTheme}
              onChangeNotificationPrefs={setNotificationPrefs}
              onChangeSecretScanPrefs={setSecretScanPrefs}
              onRestoreIdentity={(restored) => handleRestoreIdentity(restored)}
              onOpenFirstRun={() => setScreen('first-run')}
              onOpenShortcuts={() => setShortcutsOpen(true)}
              onResetWorkspace={() => void handleResetWorkspace()}
            />
          </div>
        )}

        {screen === 'lab' && (
          <div className="flex-1 min-h-0 flex flex-col overflow-hidden">
            <LabModeScreen
              labRooms={labRooms}
              fallbackActiveRoom={activeRoom}
              selfId={identity.authorId}
              allPeersOffline={allPeersOffline}
              transferViews={transferViews}
              pinnedMessageIds={pinnedMessageIds}
              pinnedTasks={pinnedTasks}
              onSelectRoom={(roomId) => {
                setActiveRoomId(roomId);
                setSearchOpen(false);
                setSearchQuery('');
                setRoomHeaderMenuOpen(false);
                setSelectedFileId(null);
                setRooms((prev) => {
                  const target = prev[roomId];
                  if (!target || target.unreadCount === 0) return prev;
                  return {
                    ...prev,
                    [roomId]: { ...target, unreadCount: 0, lastReadHlc: target.clock },
                  };
                });
              }}
              onOpenRoomSettings={(roomId) => {
                setActiveRoomId(roomId);
                setScreen('room-settings');
              }}
              onToggleLabMode={(roomId, enabled) => void handleToggleLabMode(roomId, enabled)}
              onSetMemberRole={(roomId, memberId, role) =>
                void handleSetLabMemberRole(roomId, memberId, role)
              }
              onReviewLabSubmission={(msg) => void handleReviewLabSubmission(msg)}
              onSendLabMessage={async (roomId, kind, body) => {
                const scan = scanForSensitiveSecrets({
                  text: body,
                  prefs: secretScanPrefs,
                });
                if (scan.hasWarnings) {
                  setActiveRoomId(roomId);
                  setPendingSecretMessage({ roomId, kind, body, scan });
                  setScreen('room');
                  setMobileRoomListOpen(false);
                  return false;
                }
                const result = await appendLocalMessage(roomId, kind, body);
                return result.acceptedLocal;
              }}
              onAttachFile={(file) => {
                setScreen('room');
                setMobileRoomListOpen(false);
                void handleFileOffer(file);
              }}
              onFetchFile={(msg) => void handleFetchFile(msg)}
              onCancelFile={(msg) => void handleCancelFileTransfer(msg)}
              onResumeFile={(msg) => void handleResumeFileTransfer(msg)}
              onRetryMessage={(roomId, msgId) => void handleRetryMessage(roomId, msgId)}
              onTogglePinnedMessage={(roomId, msgId) => togglePinnedMessage(msgId, roomId)}
              onTogglePinnedTask={(msg) => togglePinnedTask(msg)}
            />
          </div>
        )}

        {screen === 'room' && activeRoom && !mobileRoomListVisible && (
          <>
            {/* Room Header */}
            <header
              className="h-[58px] px-3 md:px-5 border-b flex items-center justify-between gap-2 md:gap-3 shrink-0 relative"
              style={{ borderColor: 'var(--border)', backgroundColor: 'var(--bg)' }}
            >
              <div className="flex items-center gap-2 md:gap-3 min-w-0">
                {isMobile && (
                  <button
                    type="button"
                    onClick={() => setMobileRoomListOpen(true)}
                    title="Back to rooms"
                    aria-label="Back to rooms"
                    className="w-8 h-8 -ml-1 rounded-[7px] inline-flex items-center justify-center cursor-pointer shrink-0"
                    style={{ color: 'var(--muted)' }}
                  >
                    <ChevronLeft className="w-5 h-5" />
                  </button>
                )}
                <RoomSigil roomId={activeRoom.roomId} name={activeRoom.name} size="md" />
                <div className="min-w-0">
                  <h1 className="text-[16px] font-semibold m-0 leading-tight truncate">
                    {activeRoom.name}
                  </h1>
                  <div
                    className="flex flex-wrap items-center gap-x-2 gap-y-0 text-[11px] mt-0.5"
                    style={{ color: 'var(--muted)' }}
                  >
                    <span className="inline-flex items-center gap-1 shrink-0">
                      <span
                        className="w-1.5 h-1.5 rounded-full shrink-0"
                        style={{
                          backgroundColor: syncingRooms[activeRoom.roomId]
                            ? 'var(--warning)'
                            : isAllOfflineInRoom
                              ? 'var(--warning)'
                              : 'var(--success)',
                        }}
                      />
                      <span>
                        {syncingRooms[activeRoom.roomId]
                          ? 'Syncing'
                          : isAllOfflineInRoom
                            ? 'Offline (local queue)'
                            : `${connectedPeers} peer${connectedPeers === 1 ? '' : 's'} connected`}
                      </span>
                    </span>
                    <span className="hidden sm:inline">·</span>
                    <span className="hidden sm:inline tabular-nums">{activeCount} member{activeCount === 1 ? '' : 's'}</span>
                    <span className="hidden sm:inline">·</span>
                    <span className="hidden sm:inline-flex items-center gap-1">
                      <Lock className="w-3 h-3" />
                      <span>Encrypted, epoch {activeRoom.currentEpoch}</span>
                    </span>
                  </div>
                </div>
              </div>

              <div className="flex items-center gap-2 shrink-0">
                {/* Overlapping Member Avatars */}
                <button
                  type="button"
                  onClick={() => {
                    setRightPanelOpen(true);
                    setRightPanelTab('info');
                  }}
                  title="Show room members & info"
                  className="hidden md:flex items-center -space-x-2 mr-1 cursor-pointer bg-transparent border-0 p-0"
                >
                  {activeMembers
                    .filter((m) => m.status === 'active')
                    .slice(0, 4)
                    .map((member) => (
                      <span
                        key={member.id}
                        className="rounded-full ring-2"
                        style={{ '--tw-ring-color': 'var(--bg)' } as React.CSSProperties}
                      >
                        <PeerAvatar id={member.id} name={member.displayName} size="sm" />
                      </span>
                    ))}
                </button>

                <button
                  type="button"
                  onClick={() => {
                    setSearchOpen((v) => !v);
                    if (!searchOpen) setTimeout(() => searchInputRef.current?.focus(), 10);
                    else setSearchQuery('');
                  }}
                  title="Search room history (Ctrl+F)"
                  aria-label="Search room history"
                  className="w-8 h-8 rounded-[7px] inline-flex items-center justify-center cursor-pointer transition-colors hover:bg-[var(--hover)]"
                  style={{
                    backgroundColor: searchOpen ? 'var(--raised)' : 'transparent',
                    color: searchOpen ? 'var(--accent-text)' : 'var(--muted)',
                  }}
                >
                  <Search className="w-4 h-4" />
                </button>

                <button
                  type="button"
                  onClick={() => handleToggleMute(activeRoom.roomId)}
                  title={activeRoom.muted ? 'Unmute room' : 'Mute room notifications'}
                  aria-label={activeRoom.muted ? 'Unmute room' : 'Mute room'}
                  className="hidden sm:inline-flex w-8 h-8 rounded-[7px] items-center justify-center cursor-pointer transition-colors hover:bg-[var(--hover)]"
                  style={{ color: activeRoom.muted ? 'var(--warning)' : 'var(--muted)' }}
                >
                  {activeRoom.muted ? <BellOff className="w-4 h-4" /> : <Bell className="w-4 h-4" />}
                </button>

                <div className="relative">
                  <button
                    type="button"
                    onClick={() => setRoomHeaderMenuOpen((v) => !v)}
                    title="Room management & exports"
                    aria-label="Room actions"
                    aria-expanded={roomHeaderMenuOpen}
                    className="w-8 h-8 rounded-[7px] inline-flex items-center justify-center cursor-pointer transition-colors hover:bg-[var(--hover)]"
                    style={{
                      backgroundColor: roomHeaderMenuOpen ? 'var(--raised)' : 'transparent',
                      color: 'var(--muted)',
                    }}
                  >
                    <MoreHorizontal className="w-4 h-4" />
                  </button>

                  {roomHeaderMenuOpen && (
                    <div
                      role="menu"
                      className="absolute right-0 mt-1.5 w-52 rounded-[10px] border p-1.5 z-30 space-y-0.5 text-xs"
                      style={{
                        backgroundColor: 'var(--raised)',
                        borderColor: 'var(--border)',
                        boxShadow: 'var(--shadow-raised)',
                      }}
                    >
                      <button
                        type="button"
                        role="menuitem"
                        onClick={() => {
                          setRoomHeaderMenuOpen(false);
                          setScreen('room-settings');
                        }}
                        className="w-full px-2.5 py-2 rounded-[6px] flex items-center gap-2 text-left cursor-pointer hover:bg-[var(--hover)]"
                        style={{ color: 'var(--text)' }}
                      >
                        <SlidersHorizontal className="w-3.5 h-3.5" style={{ color: 'var(--muted)' }} />
                        <span>Room management</span>
                      </button>

                      <button
                        type="button"
                        role="menuitem"
                        onClick={() => {
                          togglePinRoom(activeRoom.roomId);
                          setRoomHeaderMenuOpen(false);
                        }}
                        className="w-full px-2.5 py-2 rounded-[6px] flex items-center gap-2 text-left cursor-pointer hover:bg-[var(--hover)]"
                        style={{ color: 'var(--text)' }}
                      >
                        <Pin className="w-3.5 h-3.5" style={{ color: 'var(--muted)' }} />
                        <span>
                          {pinnedRoomIds.includes(activeRoom.roomId) ? 'Unpin room' : 'Pin room'}
                        </span>
                      </button>

                      <button
                        type="button"
                        role="menuitem"
                        onClick={() => {
                          setRoomHeaderMenuOpen(false);
                          const targetUrl = activeRoom.githubRepoUrl || repoShortcut;
                          if (!isValidGitHubRepoUrl(targetUrl)) {
                            setComposerNotice(
                              'Blocked unsafe or invalid repository URL (only https://github.com/<owner>/<repo> links are permitted).',
                            );
                            return;
                          }
                          void openUrl(targetUrl).catch((err) => {
                            setComposerNotice(
                              `Unable to open external link: ${err instanceof Error ? err.message : String(err)}`,
                            );
                          });
                        }}
                        className="w-full px-2.5 py-2 rounded-[6px] flex items-center gap-2 text-left cursor-pointer hover:bg-[var(--hover)]"
                        style={{ color: 'var(--text)' }}
                      >
                        <ExternalLink className="w-3.5 h-3.5" style={{ color: 'var(--muted)' }} />
                        <span>Open GitHub repo</span>
                      </button>

                      <div className="my-1 border-t" style={{ borderColor: 'var(--border)' }} />

                      <button
                        type="button"
                        role="menuitem"
                        onClick={() => {
                          setRoomHeaderMenuOpen(false);
                          exportActiveRoom('txt');
                        }}
                        className="w-full px-2.5 py-2 rounded-[6px] flex items-center gap-2 text-left cursor-pointer hover:bg-[var(--hover)]"
                        style={{ color: 'var(--muted)' }}
                      >
                        <FileText className="w-3.5 h-3.5" />
                        <span>Export history (TXT)</span>
                      </button>

                      <button
                        type="button"
                        role="menuitem"
                        onClick={() => {
                          setRoomHeaderMenuOpen(false);
                          exportActiveRoom('json');
                        }}
                        className="w-full px-2.5 py-2 rounded-[6px] flex items-center gap-2 text-left cursor-pointer hover:bg-[var(--hover)]"
                        style={{ color: 'var(--muted)' }}
                      >
                        <FileText className="w-3.5 h-3.5" />
                        <span>Export history (JSON)</span>
                      </button>
                    </div>
                  )}
                </div>

                <button
                  type="button"
                  onClick={() => {
                    if (isMobile) setMobilePanelOpen(true);
                    else setRightPanelOpen((v) => !v);
                  }}
                  title={showRightPanel || showMobilePanel ? 'Hide room panel' : 'Show room panel'}
                  aria-label="Room info, pins and files"
                  className="w-8 h-8 rounded-[7px] border inline-flex items-center justify-center cursor-pointer transition-colors hover:bg-[var(--hover)] shrink-0"
                  style={{
                    backgroundColor: showRightPanel || showMobilePanel ? 'var(--raised)' : 'transparent',
                    borderColor: showRightPanel || showMobilePanel ? 'var(--accent-fill)' : 'var(--border)',
                    color: showRightPanel || showMobilePanel ? 'var(--accent-text)' : 'var(--muted)',
                  }}
                >
                  <PanelRight className="w-4 h-4" />
                </button>
              </div>
            </header>

            {/* Pinned Messages Banner */}
            {currentPinnedMessage && (
              <div
                className="px-5 py-2 border-b flex items-center gap-3 shrink-0"
                style={{
                  backgroundColor: 'var(--surface)',
                  borderColor: 'var(--border)',
                }}
              >
                <span
                  className="w-0.5 h-7 rounded-full shrink-0"
                  style={{ backgroundColor: 'var(--accent-fill)' }}
                />
                <button
                  type="button"
                  onClick={() => jumpToPinnedMessage(currentPinnedMessage.id)}
                  className="flex-1 min-w-0 text-left cursor-pointer bg-transparent border-0 p-0"
                  title="Jump to pinned message"
                >
                  <div
                    className="text-[11px] font-semibold"
                    style={{ color: 'var(--accent-text)' }}
                  >
                    Pinned message · {pinnedMessageIndex + 1} of {activePinnedMessages.length}
                  </div>
                  <div
                    className="text-xs truncate"
                    style={{ color: 'var(--text)' }}
                  >
                    {currentPinnedMessage.authorName}: {currentPinnedMessage.body || `[${currentPinnedMessage.kind.type}]`}
                  </div>
                </button>

                {activePinnedMessages.length > 1 && (
                  <div className="flex items-center gap-1 shrink-0">
                    <button
                      type="button"
                      onClick={() =>
                        setPinnedMessageIndex((i) =>
                          (i - 1 + activePinnedMessages.length) %
                          activePinnedMessages.length
                        )
                      }
                      title="Previous pinned message"
                      className="p-1 rounded-[5px] hover:bg-[var(--hover)] cursor-pointer bg-transparent border-0"
                      style={{ color: 'var(--muted)' }}
                    >
                      <ChevronUp className="w-3.5 h-3.5" />
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        setPinnedMessageIndex((i) =>
                          (i + 1) % activePinnedMessages.length
                        )
                      }
                      title="Next pinned message"
                      className="p-1 rounded-[5px] hover:bg-[var(--hover)] cursor-pointer bg-transparent border-0"
                      style={{ color: 'var(--muted)' }}
                    >
                      <ChevronDown className="w-3.5 h-3.5" />
                    </button>
                  </div>
                )}

                <button
                  type="button"
                  onClick={() => togglePinnedMessage(currentPinnedMessage.id)}
                  title="Unpin message"
                  aria-label="Unpin message"
                  className="p-1 rounded-[5px] hover:bg-[var(--hover)] cursor-pointer bg-transparent border-0"
                  style={{ color: 'var(--muted)' }}
                >
                  <PinOff className="w-3.5 h-3.5" />
                </button>
              </div>
            )}

            {/* Offline Banner */}
            {isAllOfflineInRoom && (
              <div
                role="status"
                className="px-4 py-2 border-b text-xs flex items-center justify-between gap-3 shrink-0"
                style={{
                  backgroundColor: 'var(--surface)',
                  borderColor: 'var(--border)',
                  color: 'var(--warning)',
                }}
              >
                <span>
                  You are not connected to any peer in this room. Messages are signed and queued locally until a peer returns.
                </span>
                <button
                  type="button"
                  onClick={() => setAllPeersOffline(false)}
                  className="px-2.5 py-1 text-xs font-semibold rounded-[4px] border cursor-pointer shrink-0"
                  style={{ borderColor: 'var(--warning)', color: 'var(--warning)' }}
                >
                  Reconnect LAN
                </button>
              </div>
            )}

            {/* Gap Reconciliation Banner */}
            {gapAuthors.length > 0 && (
              <div
                role="status"
                className="px-4 py-2 border-b text-xs flex items-center justify-between gap-3 shrink-0"
                style={{
                  backgroundColor: 'var(--surface)',
                  borderColor: 'var(--border)',
                  color: 'var(--warning)',
                }}
              >
                <span>
                  Sequence gap detected for {gapAuthors.length} author
                  {gapAuthors.length === 1 ? '' : 's'}. Missing earlier messages will fill automatically on next sync.
                </span>
                <button
                  type="button"
                  onClick={handleRunHaveWantSync}
                  className="px-2.5 py-1 text-xs font-semibold rounded-[4px] border cursor-pointer shrink-0"
                  style={{ borderColor: 'var(--accent-fill)', color: 'var(--accent-text)' }}
                >
                  Sync missing ranges now
                </button>
              </div>
            )}

            {/* Inline FTS5-style Search Bar */}
            {searchOpen && (
              <div
                className="px-4 py-2 border-b flex items-center gap-3 shrink-0"
                style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border)' }}
              >
                <Search className="w-4 h-4 shrink-0" style={{ color: 'var(--muted)' }} />
                <input
                  ref={searchInputRef}
                  type="text"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder={`Search messages and code in ${activeRoom.name}…`}
                  className="flex-1 h-8 px-2.5 rounded-[4px] border text-sm"
                  style={{
                    backgroundColor: 'var(--bg)',
                    borderColor: 'var(--border)',
                    color: 'var(--text)',
                  }}
                />
                <span className="text-xs font-mono tabular-nums shrink-0" style={{ color: 'var(--muted)' }}>
                  {filteredMessages.length} match{filteredMessages.length === 1 ? '' : 'es'}
                </span>
                <button
                  type="button"
                  onClick={() => {
                    setSearchOpen(false);
                    setSearchQuery('');
                  }}
                  aria-label="Close search"
                  className="p-1 rounded-[4px] hover:bg-[var(--raised)] cursor-pointer"
                  style={{ color: 'var(--muted)' }}
                >
                  <X className="w-4 h-4" />
                </button>
              </div>
            )}

            {/* Message Log */}
            <section
              aria-label="Message history"
              aria-live="polite"
              className="flex-1 min-h-0 overflow-y-auto overscroll-contain py-2 relative"
            >
              {dragActive && (
                <div
                  className="absolute inset-3 z-20 rounded-[6px] border-2 border-dashed flex items-center justify-center text-sm font-semibold pointer-events-none"
                  style={{
                    backgroundColor: 'rgba(18, 17, 16, 0.85)',
                    borderColor: 'var(--accent-fill)',
                    color: 'var(--accent-text)',
                  }}
                >
                  Drop file to offer encrypted LAN transfer (up to 100 MB, filename auto-sanitized)
                </div>
              )}

              {filteredMessages.length === 0 ? (
                <div className="px-6 py-10 text-sm" style={{ color: 'var(--muted)' }}>
                  {searchOpen && searchQuery.trim()
                    ? `No messages in ${activeRoom.name} matched "${searchQuery}".`
                    : 'No messages yet. Type below, press Ctrl+Shift+V for a code block, or drop a file here.'}
                </div>
              ) : (
                filteredMessages.map((msg) => {
                  const authorLog = activeRoom.logs[msg.authorId];
                  const hasGapBefore =
                    authorLog !== undefined &&
                    authorLog.outOfOrder.length > 0 &&
                    authorLog.outOfOrder[0] === msg.sequence;
                  return (
                    <MessageLine
                      key={msg.id}
                      msg={msg}
                      isSelf={msg.authorId === identity.authorId}
                      showDelivery={msg.id === lastSelfMessageId}
                      totalActive={activeCount}
                      hasGapBefore={hasGapBefore}
                      highlightQuery={searchOpen ? searchQuery : undefined}
                      authorRole={activeRoom.members[msg.authorId]?.role}
                      authorSlot={activeRoom.members[msg.authorId]?.slot}
                      authorPublicKeyJwk={activeRoom.members[msg.authorId]?.publicKeyJwk}
                      selectedFileId={selectedFileId}
                      onSelectFile={(m) => {
                        if (m.kind.type === 'file_offer') {
                          setSelectedFileId(m.kind.fileId ?? m.id);
                          setRightPanelOpen(true);
                          setRightPanelTab('files');
                        }
                      }}
                      transferProgress={
                        msg.kind.type === 'file_offer' && msg.kind.fileId
                          ? transferViews[msg.kind.fileId] ?? null
                          : null
                      }
                      onFetchFile={(m) => void handleFetchFile(m)}
                      onCancelFile={(m) => void handleCancelFileTransfer(m)}
                      onResumeFile={(m) => void handleResumeFileTransfer(m)}
                      onRetryMessage={(m) => void handleRetryMessage(activeRoom.roomId, m.id)}
                      onReplyMessage={(m) => handleStartReply(m)}
                      onJumpToReply={(ref) => handleJumpToReply(ref)}
                      isReplyTargetHighlighted={highlightedMessageId === msg.id}
                      canReviewLab={canManageLabAnnouncements(activeRoom, identity.authorId)}
                      labSubmissionStatus={activeRoom.labSubmissions?.[msg.id]?.status}
                      onReviewLabSubmission={(m) => void handleReviewLabSubmission(m)}
                      isPinnedMessage={(pinnedMessageIds[activeRoom.roomId] || []).includes(msg.id)}
                      onTogglePinnedMessage={() => togglePinnedMessage(msg.id)}
                      isPinnedTask={pinnedTasks.some((task) => task.messageId === msg.id)}
                      onTogglePinnedTask={() => togglePinnedTask(msg)}
                    />
                  );
                })
              )}
              <div ref={logEndRef} />
            </section>

            {/* Composer */}
            <footer
              className="px-4 py-3 border-t shrink-0 space-y-2"
              style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border)' }}
            >
              {pendingSecretMessage && pendingSecretMessage.roomId === activeRoom.roomId && (
                <div
                  role="region"
                  aria-label="Possible secret detected"
                  className="px-3.5 py-2.5 rounded-[10px] border flex flex-wrap items-center justify-between gap-3 text-xs"
                  style={{
                    backgroundColor: 'rgba(224, 90, 90, 0.08)',
                    borderColor: 'rgba(224, 90, 90, 0.55)',
                  }}
                >
                  <div className="flex items-start gap-2.5 min-w-0">
                    <ShieldAlert
                      className="w-4 h-4 shrink-0 mt-0.5"
                      style={{ color: 'var(--danger)' }}
                    />
                    <div className="min-w-0 space-y-0.5">
                      <div className="font-semibold" style={{ color: 'var(--text)' }}>
                        Check before sending sensitive content
                      </div>
                      <div className="font-mono text-[11px]" style={{ color: 'var(--danger)' }}>
                        {pendingSecretMessage.scan.findings
                          .map((f) => `${f.label} (${f.sampleRedacted})`)
                          .join(' · ')}
                      </div>
                      <div className="text-[11px]" style={{ color: 'var(--muted)' }}>
                        {pendingSecretMessage.scan.disclaimer}
                      </div>
                    </div>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <button
                      type="button"
                      onClick={() => setPendingSecretMessage(null)}
                      className="h-8 px-3 text-xs font-semibold rounded-[7px] border cursor-pointer"
                      style={{
                        backgroundColor: 'var(--bg)',
                        borderColor: 'var(--border)',
                        color: 'var(--text)',
                      }}
                    >
                      Cancel
                    </button>
                    <button
                      type="button"
                      onClick={() => void handleConfirmPendingSecretMessage()}
                      className="h-8 px-3 text-xs font-semibold rounded-[7px] border cursor-pointer"
                      style={{
                        backgroundColor: 'rgba(224, 90, 90, 0.16)',
                        borderColor: 'var(--danger)',
                        color: 'var(--text)',
                      }}
                    >
                      Send anyway
                    </button>
                  </div>
                </div>
              )}

              {pendingOutgoingFile && pendingOutgoingFile.roomId === activeRoom.roomId && (
                <div
                  role="region"
                  aria-label="Confirm encrypted file offer"
                  className="p-3 rounded-[10px] border space-y-2.5 text-xs"
                  style={{
                    backgroundColor: pendingOutgoingFile.secretScan?.hasWarnings
                      ? 'rgba(224, 90, 90, 0.08)'
                      : 'var(--bg)',
                    borderColor: pendingOutgoingFile.secretScan?.hasWarnings
                      ? 'rgba(224, 90, 90, 0.55)'
                      : 'var(--accent-fill)',
                  }}
                >
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div className="flex items-start gap-2.5 min-w-0">
                      <ShieldAlert
                        className="w-4 h-4 shrink-0 mt-0.5"
                        style={{
                          color: pendingOutgoingFile.secretScan?.hasWarnings
                            ? 'var(--danger)'
                            : 'var(--accent-text)',
                        }}
                      />
                      <div className="min-w-0 space-y-0.5">
                        <div className="font-mono font-semibold truncate">
                          {pendingOutgoingFile.secretScan?.hasWarnings
                            ? `Check before sharing ${pendingOutgoingFile.sanitizedName}`
                            : `Offer file: ${pendingOutgoingFile.sanitizedName} (${formatBytes(pendingOutgoingFile.size)})`}
                        </div>
                        <div style={{ color: 'var(--muted)' }}>
                          {pendingOutgoingFile.mimeType} · {pendingOutgoingFile.totalChunks} encrypted chunks · SHA-256{' '}
                          {pendingOutgoingFile.hashHex.slice(0, 12)}…
                        </div>
                        {pendingOutgoingFile.warning && (
                          <div style={{ color: 'var(--warning)' }}>{pendingOutgoingFile.warning}</div>
                        )}
                      </div>
                    </div>
                    <div className="flex items-center gap-2 shrink-0">
                      <button
                        type="button"
                        onClick={() => setPendingOutgoingFile(null)}
                        className="h-8 px-3 text-xs font-semibold rounded-[7px] border cursor-pointer"
                        style={{
                          backgroundColor: 'var(--bg)',
                          borderColor: 'var(--border)',
                          color: 'var(--text)',
                        }}
                      >
                        Cancel
                      </button>
                      <button
                        type="button"
                        onClick={() => void handleConfirmSendFileOffer()}
                        className="h-8 px-3.5 text-xs font-semibold rounded-[7px] cursor-pointer"
                        style={{
                          backgroundColor: pendingOutgoingFile.secretScan?.hasWarnings
                            ? 'rgba(224, 90, 90, 0.16)'
                            : 'var(--accent-fill)',
                          border: pendingOutgoingFile.secretScan?.hasWarnings
                            ? '1px solid var(--danger)'
                            : 'none',
                          color: pendingOutgoingFile.secretScan?.hasWarnings
                            ? 'var(--text)'
                            : 'var(--accent-on-fill)',
                        }}
                      >
                        {pendingOutgoingFile.secretScan?.hasWarnings
                          ? 'Send anyway'
                          : 'Send file offer'}
                      </button>
                    </div>
                  </div>

                  {pendingOutgoingFile.patchSummary?.isPatch && (
                    <div
                      className="p-2.5 rounded-[8px] border space-y-1 text-[11px]"
                      style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border)' }}
                    >
                      <div className="font-semibold">
                        Git diff / patch preview (transferred verbatim · never auto-executed)
                      </div>
                      <div className="font-mono" style={{ color: 'var(--muted)' }}>
                        {pendingOutgoingFile.patchSummary.changedFiles.length} file(s) ·{' '}
                        <span style={{ color: 'var(--success)' }}>
                          +{pendingOutgoingFile.patchSummary.additions}
                        </span>{' '}
                        /{' '}
                        <span style={{ color: 'var(--danger)' }}>
                          -{pendingOutgoingFile.patchSummary.deletions}
                        </span>{' '}
                        · {pendingOutgoingFile.patchSummary.hunks} hunk(s)
                      </div>
                      {pendingOutgoingFile.patchSummary.destructiveWarnings.map((w, idx) => (
                        <div key={idx} style={{ color: 'var(--warning)' }}>
                          Warning: {w}
                        </div>
                      ))}
                      {pendingOutgoingFile.patchSummary.previewText && (
                        <pre
                          className="p-2 rounded-[6px] overflow-x-auto max-h-32 font-mono text-[11px]"
                          style={{ backgroundColor: 'var(--code-bg)' }}
                        >
                          {pendingOutgoingFile.patchSummary.previewText}
                        </pre>
                      )}
                    </div>
                  )}

                  {pendingOutgoingFile.secretScan?.hasWarnings && (
                    <div className="space-y-0.5 text-[11px] pl-6">
                      <div className="font-mono" style={{ color: 'var(--danger)' }}>
                        {pendingOutgoingFile.secretScan.findings
                          .map((f) => `${f.label} (${f.sampleRedacted})`)
                          .join(' · ')}
                      </div>
                      <div style={{ color: 'var(--muted)' }}>
                        {pendingOutgoingFile.secretScan.disclaimer}
                      </div>
                    </div>
                  )}
                </div>
              )}

              {replyTargetByRoom[activeRoom.roomId] && (
                <div
                  role="region"
                  aria-label="Replying to message"
                  className="px-3 py-1.5 rounded-[8px] border-l-2 border flex items-center justify-between gap-2 text-xs"
                  style={{
                    backgroundColor: 'var(--bg)',
                    borderColor: 'var(--border)',
                    borderLeftColor: 'var(--accent-fill)',
                  }}
                >
                  <div className="min-w-0">
                    <span className="font-semibold" style={{ color: 'var(--accent-text)' }}>
                      Replying to {replyTargetByRoom[activeRoom.roomId]?.authorName ?? 'message'}
                    </span>
                    <div className="truncate text-[11px]" style={{ color: 'var(--muted)' }}>
                      {replyTargetByRoom[activeRoom.roomId]?.preview}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() =>
                      setReplyTargetByRoom((prev) => ({ ...prev, [activeRoom.roomId]: null }))
                    }
                    className="px-2 py-0.5 text-[11px] rounded border cursor-pointer shrink-0"
                    style={{
                      borderColor: 'var(--border)',
                      color: 'var(--muted)',
                      backgroundColor: 'var(--surface)',
                    }}
                  >
                    Cancel
                  </button>
                </div>
              )}

              {composerNotice && (
                <div className="text-xs flex items-center justify-between gap-2" style={{ color: 'var(--warning)' }}>
                  <span>{composerNotice}</span>
                  <button
                    type="button"
                    onClick={() => setComposerNotice(null)}
                    className="underline cursor-pointer bg-transparent border-0"
                    style={{ color: 'var(--muted)' }}
                  >
                    Dismiss
                  </button>
                </div>
              )}

              <input
                ref={fileInputRef}
                type="file"
                className="hidden"
                onChange={(e) => {
                  const file = e.target.files?.[0];
                  if (file) void handleFileOffer(file);
                  e.target.value = '';
                }}
              />

              {(codeMode || activeRoom.labModeEnabled) && (
                <div className="flex flex-wrap items-center gap-2 text-xs pb-0.5">
                  {codeMode && (
                    <select
                      aria-label="Code language"
                      value={codeLanguage}
                      onChange={(e) => setCodeLanguage(e.target.value)}
                      className="h-7 px-2.5 rounded-[6px] border font-mono text-xs"
                      style={{
                        backgroundColor: 'var(--bg)',
                        borderColor: 'var(--border)',
                        color: 'var(--text)',
                      }}
                    >
                      {CODE_LANGUAGES.map((lang) => (
                        <option key={lang} value={lang}>
                          {lang}
                        </option>
                      ))}
                    </select>
                  )}

                  {activeRoom.labModeEnabled && (
                    <>
                      <select
                        aria-label="Lab message type"
                        value={composerLabKind}
                        onChange={(e) =>
                          setComposerLabKind(
                            e.target.value as 'normal' | 'lab_announcement' | 'lab_submission',
                          )
                        }
                        className="h-7 px-2.5 rounded-[6px] border text-xs"
                        style={{
                          backgroundColor: 'var(--bg)',
                          borderColor: 'var(--border)',
                          color: 'var(--text)',
                        }}
                      >
                        <option value="normal">Normal message</option>
                        {canManageLabAnnouncements(activeRoom, identity.authorId) && (
                          <option value="lab_announcement">Lab announcement</option>
                        )}
                        <option value="lab_submission">Lab submission</option>
                      </select>

                      {composerLabKind === 'lab_announcement' && (
                        <>
                          <input
                            type="text"
                            value={labAnnouncementTitle}
                            onChange={(e) => setLabAnnouncementTitle(e.target.value)}
                            placeholder="Announcement title"
                            className="h-7 px-2.5 rounded-[6px] border text-xs w-40"
                            style={{
                              backgroundColor: 'var(--bg)',
                              borderColor: 'var(--border)',
                              color: 'var(--text)',
                            }}
                          />
                          <input
                            type="text"
                            value={labAssignmentId}
                            onChange={(e) => setLabAssignmentId(e.target.value)}
                            placeholder="Assignment ID"
                            className="h-7 px-2.5 rounded-[6px] border font-mono text-xs w-28"
                            style={{
                              backgroundColor: 'var(--bg)',
                              borderColor: 'var(--border)',
                              color: 'var(--text)',
                            }}
                          />
                        </>
                      )}

                      {composerLabKind === 'lab_submission' && (
                        <input
                          type="text"
                          value={labAssignmentId}
                          onChange={(e) => setLabAssignmentId(e.target.value)}
                          placeholder="Assignment ID"
                          className="h-7 px-2.5 rounded-[6px] border font-mono text-xs w-28"
                          style={{
                            backgroundColor: 'var(--bg)',
                            borderColor: 'var(--border)',
                            color: 'var(--text)',
                          }}
                        />
                      )}
                    </>
                  )}
                </div>
              )}

              <div
                className="rounded-[12px] border px-3 py-2 flex items-end gap-2"
                style={{ backgroundColor: 'var(--raised)', borderColor: 'var(--border)' }}
              >
                <button
                  type="button"
                  onClick={() => fileInputRef.current?.click()}
                  title="Attach encrypted file (up to 100 MB)"
                  aria-label="Attach file"
                  className="w-8 h-8 rounded-[7px] inline-flex items-center justify-center cursor-pointer transition-colors hover:bg-[var(--hover)] shrink-0"
                  style={{ color: 'var(--muted)' }}
                >
                  <Paperclip className="w-4 h-4" />
                </button>

                <button
                  type="button"
                  onClick={() => setCodeMode((v) => !v)}
                  title={codeMode ? 'Exit code block mode' : 'Code block (Ctrl+Shift+V)'}
                  aria-label="Toggle code block mode"
                  aria-pressed={codeMode}
                  className="w-8 h-8 rounded-[7px] inline-flex items-center justify-center cursor-pointer transition-colors hover:bg-[var(--hover)] shrink-0"
                  style={{
                    backgroundColor: codeMode ? 'var(--accent-soft)' : 'transparent',
                    color: codeMode ? 'var(--accent-text)' : 'var(--muted)',
                  }}
                >
                  <Code2 className="w-4 h-4" />
                </button>

                <textarea
                  rows={codeMode ? 4 : 1}
                  value={draft}
                  disabled={activeRoom.members[identity.authorId]?.status === 'removed'}
                  onChange={(e) => setDraft(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' && !e.shiftKey) {
                      e.preventDefault();
                      void handleSendComposer();
                    } else if ((e.ctrlKey || e.metaKey) && e.shiftKey && e.key.toLowerCase() === 'v') {
                      setCodeMode(true);
                    }
                  }}
                  placeholder={
                    activeRoom.members[identity.authorId]?.status === 'removed'
                      ? 'You were removed from this room (read-only archive).'
                      : codeMode
                        ? `Paste or type ${codeLanguage} code…`
                        : `Message ${activeRoom.name}`
                  }
                  className={`flex-1 resize-none py-1.5 px-1 bg-transparent border-0 text-sm leading-5 focus:outline-none disabled:opacity-55 ${
                    codeMode ? 'font-mono text-[13px]' : ''
                  }`}
                  style={{ color: 'var(--text)' }}
                />

                <button
                  type="button"
                  onClick={() => void handleSendComposer()}
                  disabled={!draft.trim() || activeRoom.members[identity.authorId]?.status === 'removed'}
                  aria-label="Send message"
                  className="w-9 h-8 rounded-[8px] inline-flex items-center justify-center cursor-pointer shrink-0 disabled:opacity-45 border-0"
                  style={{ backgroundColor: 'var(--accent-fill)', color: 'var(--accent-on-fill)' }}
                >
                  <Send className="w-4 h-4" />
                </button>
              </div>

              <div
                className="flex items-center justify-center gap-3 text-[11px] pt-0.5"
                style={{ color: 'var(--muted)' }}
              >
                {draft.length > 0 && (
                  <span
                    className="font-mono tabular-nums"
                    style={{
                      color:
                        new TextEncoder().encode(draft).length > MAX_TEXT_MESSAGE_BYTES
                          ? 'var(--danger)'
                          : 'var(--muted)',
                    }}
                  >
                    {new TextEncoder().encode(draft).length.toLocaleString()} /{' '}
                    {MAX_TEXT_MESSAGE_BYTES.toLocaleString()} B ·
                  </span>
                )}
                <span>Enter sends · Shift+Enter for a new line · Drop a file to share, up to 100 MB</span>
              </div>
            </footer>
          </>
        )}

        {screen === 'room' && !activeRoom && !mobileRoomListVisible && (
          <div className="flex-1 flex flex-col items-center justify-center p-8 text-center space-y-3">
            <h1 className="text-[20px] font-semibold m-0">No room selected</h1>
            <p className="text-sm max-w-[380px] m-0" style={{ color: 'var(--muted)' }}>
              Create a new encrypted LAN room or join a teammate using a 12-character code. Press Ctrl+K anytime to switch.
            </p>
            <div className="flex items-center gap-2 pt-2">
              <button
                type="button"
                onClick={() => setScreen('create')}
                className="px-4 py-2 text-sm font-semibold rounded-[4px] cursor-pointer"
                style={{ backgroundColor: 'var(--accent-fill)', color: 'var(--accent-on-fill)' }}
              >
                Create room
              </button>
              <button
                type="button"
                onClick={() => setScreen('join')}
                className="px-4 py-2 text-sm font-semibold rounded-[4px] border cursor-pointer"
                style={{ borderColor: 'var(--border)', color: 'var(--text)' }}
              >
                Join with code
              </button>
            </div>
          </div>
        )}
      </main>

      {/* Collapsible Right Contextual Panel (Info | Pins | Files; auto-closes below 960px wide) */}
      {(showRightPanel || showMobilePanel) && activeRoom && (
        <div
          className={isMobile ? 'fixed inset-0 z-40 flex justify-end safe-bottom' : 'contents'}
          style={isMobile ? { backgroundColor: 'rgba(4, 6, 12, 0.62)' } : undefined}
          onClick={(e) => {
            if (isMobile && e.target === e.currentTarget) setMobilePanelOpen(false);
          }}
        >
        <RightContextPanel
          tab={rightPanelTab}
          room={activeRoom}
          selfId={identity.authorId}
          selfIdentity={identity}
          selfListenAddr={lanReachability.primaryAddr ?? ''}
          selfListenStatus={lanReachability.statusMessage}
          selfEndpointId={nativeRuntimeInfo?.endpointId ?? null}
          selfRelayUrl={nativeRuntimeInfo?.relayUrls?.[0] ?? null}
          selfRendezvousServer={rendezvousServer || null}
          hostFingerprint={activeRoomHostFingerprint}
          allPeersOffline={allPeersOffline}
          peerSnapshots={peerTransportSnapshots}
          inviteSecondsRemaining={inviteSecondsRemaining}
          copiedInvite={copiedInvite}
          orderedMessages={orderedMessages}
          pinnedMessages={activePinnedMessages}
          pinnedTasks={pinnedTasks}
          transferViews={transferViews}
          selectedFileId={selectedFileId}
          secretScanPrefs={secretScanPrefs}
          inspectFileBytes={(fileId) => fileTransferManagerRef.current.getInspectableFileBytes(fileId)}
          canManageInvites={identity ? canMemberManageInvites(activeRoom, identity.authorId) : false}
          onChangeTab={setRightPanelTab}
          onClose={() => {
            setRightPanelOpen(false);
            setMobilePanelOpen(false);
          }}
          onOpenRoomSettings={() => setScreen('room-settings')}
          onOpenGitHubUrl={(url) => {
            if (!isValidGitHubRepoUrl(url)) return;
            void openUrl(url).catch((err) => {
              setComposerNotice(
                `Unable to open external link: ${err instanceof Error ? err.message : String(err)}`,
              );
            });
          }}
          onToggleInvite={() => handleToggleInvite(activeRoom.roomId)}
          onCopyInviteCode={() => {
            void (async () => {
              try {
                await navigator.clipboard.writeText(activeRoom.joinCode);
                setCopiedInvite(true);
                setTimeout(() => setCopiedInvite(false), 1400);
              } catch {
                // ignore
              }
            })();
          }}
          onJumpToMessage={jumpToPinnedMessage}
          onUnpinMessage={(messageId) => togglePinnedMessage(messageId, activeRoom.roomId)}
          onUpdatePinnedTask={(messageId, patch) =>
            updatePinnedTask(messageId, patch, activeRoom.roomId)
          }
          onRemovePinnedTask={(messageId) => removePinnedTask(messageId, activeRoom.roomId)}
          onSelectFile={(msg) => {
            if (msg.kind.type === 'file_offer') {
              setSelectedFileId(msg.kind.fileId ?? msg.id);
              jumpToPinnedMessage(msg.id);
            }
          }}
          onClearSelectedFile={() => setSelectedFileId(null)}
          onFetchOrSaveFile={(msg) => void handleFetchFile(msg)}
          onCancelFile={(msg) => void handleCancelFileTransfer(msg)}
          onResumeFile={(msg) => void handleResumeFileTransfer(msg)}
        />
        </div>
      )}

      {/* Phone bottom navigation (never rendered at >= 768px) */}
      {isMobile && (
        <MobileNav
          activeSection={activeNavSection}
          totalUnread={totalUnread}
          labRoomCount={labRooms.length}
          securityAlertCount={securityAlertCount}
          lanConnected={!allPeersOffline}
          onSelectSection={handleSelectNavSection}
        />
      )}

      {/* Global Dialogs */}
      <CommandPalette
        open={commandPaletteOpen}
        rooms={roomList}
        onSelectRoom={selectRoom}
        onNavigate={(target) => setScreen(target)}
        onClose={() => setCommandPaletteOpen(false)}
      />

      <ShortcutsDialog open={shortcutsOpen} onClose={() => setShortcutsOpen(false)} />
    </div>
  );
}


