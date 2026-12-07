import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { openUrl } from '@tauri-apps/plugin-opener';
import {
  ArrowLeft,
  Bell,
  BellOff,
  ChevronDown,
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
import { JoinRoomModal, type PendingHostVerification } from './components/JoinRoomModal';
import { LabModeScreen } from './components/LabModeScreen';
import { MessageLine } from './components/MessageLine';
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
  parsePublicKeyFingerprint,
  randomRoomId,
  sha256Hex,
} from './engine/crypto';
import { generateJoinCode } from './engine/joinCode';
import { isValidEcP256PublicJwk, sameEcPublicKey } from './engine/keyExchange';
import { signMessage, verifyMessage } from './engine/messageAuth';
import {
  applyMessageAckToRoom,
  applySendOutcomeToRoom,
  buildMessageAckPacket,
  getMessagesDueForRetry,
  markMessageDeliveryPending,
  prepareDataPacketForSend,
  verifyMessageAckPacket,
} from './engine/delivery';
import {
  BrowserLanMesh,
  MAX_HELLO_ROOMS,
  buildCollabEventPacket,
  buildDataPacket,
  isValidGitHubRepoUrl,
  type IncomingPacketMeta,
  type LanSendResult,
  type LanWireCollabEvent,
  type LanWirePacket,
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
  applyKeyRotation,
  applySelfRemovalNotice,
  buildJoinAcceptPacket,
  buildJoinRejectPacket,
  buildKeyRotateAckPacket,
  buildMemberJoinedPacket,
  createHostJoinApproval,
  createJoinRequest,
  createSyncRequest,
  getCatchUpPacketsForPeer,
  getPendingRotationPacketsForRetry,
  markRotationAcked,
  verifyAndUnwrapJoinAccept,
  verifyJoinRejectPacket,
  verifyKeyRotateAckPacket,
  verifyKeyRotation,
  verifyMemberJoined,
  verifySelfRemovalNotice,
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
  processIncomingJoinRequest,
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
  runWithConcurrency,
  saveTextExportWithPicker,
  saveVerifiedFileWithPicker,
  validateIncomingFileOfferMetadata,
  validateOutgoingFileCandidate,
  verifyAndDecryptFileChunk,
  verifyFileControlPacket,
  type TransferProgressView,
  type ValidatedOutgoingFile,
} from './engine/fileTransfer';
import { formatBytes, nextDiscoveryStage, sanitizeWindowsFilename } from './engine/safety';
import {
  resolveReachableLanAddresses,
  sanitizePersistedListenAddr,
} from './engine/lanAddress';
import {
  DEFAULT_NOTIFICATION_PREFS,
  buildDesktopNotificationPayload,
} from './engine/notifications';
import { createRoomInviteUri } from './engine/qrInvite';
import {
  createInitialWorkspace,
  DISCOVERABLE_LAN_ROOMS,
  INITIAL_DIAGNOSTICS,
} from './engine/seed';
import {
  acquireLanMulticastLock,
  announceNativeRendezvous,
  clearNativeWorkspace,
  configureNativeP2pRelay,
  deleteNativeRoomFts,
  disconnectNativeP2pPeer,
  getNativePeerConnections,
  getNativeRuntimeInfo,
  indexNativeMessageFts,
  isAndroidRuntime,
  isTauriRuntime,
  listNativeWindowsAdapters,
  loadNativeWorkspaceResult,
  lookupNativeRendezvousPeer,
  lookupNativeRendezvousRoom,
  notifyNativeNetworkChanged,
  retryNativeVaultUnlock,
  saveNativeWorkspaceResult,
  setNativeResourceProfile,
  setTransferForegroundService,
  showAndroidNotification,
  subscribeCliFileOffers,
  subscribeNativeLifecycle,
  subscribeNativeNetworkChanged,
  subscribeNativeP2pStatus,
  subscribeTransferServiceStatus,
  syncNativePeerRelayMembers,
  takeCliStagedFile,
  validateNativeLocalhostShare,
  type NativeRuntimeInfo,
  type RelayConfig,
} from './engine/tauriBridge';
import {
  budgetForResourceProfile,
  computeEffectivePresenceTimeouts,
  type PeerTransportSnapshot,
  type ResourceProfile,
} from './engine/transport';
import {
  PeerEndpointDirectory,
  RENDEZVOUS_DEFAULT_TTL_MS,
  deriveBlindedRoomTag,
  sanitizeDirectSocketAddrs,
  validateCustomCaPem,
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
  FILE_CHUNK_CONCURRENCY,
  FILE_CHUNK_PIPELINE_LOW_WATER,
  FILE_CHUNK_WINDOW,
  MAX_FILE_BYTES,
  MAX_TEXT_MESSAGE_BYTES,
  type AuthorId,
  type DiagnosticsCounters,
  type DiscoveryStage,
  type LocalIdentity,
  type Member,
  type Message,
  type MessageKind,
  type NetworkInterfaceCandidate,
  type NotificationPreferences,
  type PinnedTaskStatus,
  type RoomData,
  type RoomId,
  type SecretScanPreferences,
  type SharedCollaborationOp,
  type SimNetSettings,
  type SyncDotState,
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
  rendezvousCaPem?: string;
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

export interface PeerEndpointHint {
  endpointId: string;
  relayUrl?: string;
  directAddrs?: string[];
}

async function fanoutControlP2p(
  mesh: BrowserLanMesh | null | undefined,
  packet: LanWirePacket,
  peerEndpoints: Record<string, PeerEndpointHint>,
  targetIds?: string[],
): Promise<{
  attempted: number;
  delivered: number;
  firstOkResult?: LanSendResult;
  lastError?: string;
}> {
  if (!mesh || !isTauriRuntime()) {
    return { attempted: 0, delivered: 0 };
  }
  const ids = targetIds ?? Object.keys(peerEndpoints);
  const tasks: Array<Promise<LanSendResult>> = [];
  for (const id of ids) {
    const ep = peerEndpoints[id];
    if (!ep) continue;
    const directAddrs = sanitizeDirectSocketAddrs(ep.directAddrs);
    tasks.push(
      mesh.sendP2p({
        authorId: id,
        endpointId: ep.endpointId,
        directAddrs,
        relayUrl: ep.relayUrl ?? null,
        lane: 'control',
        packet,
      }),
    );
  }
  if (tasks.length === 0) {
    return { attempted: 0, delivered: 0 };
  }
  const results = await Promise.all(tasks);
  let delivered = 0;
  let firstOkResult: LanSendResult | undefined;
  let lastError: string | undefined;
  for (const res of results) {
    if (res.ok) {
      delivered += 1;
      if (!firstOkResult) firstOkResult = res;
    } else if (res.error) {
      lastError = res.error;
    }
  }
  return { attempted: tasks.length, delivered, firstOkResult, lastError };
}

async function sendControlAndDataAcrossTransports(params: {
  mesh: BrowserLanMesh;
  packet: LanWirePacket;
  room: RoomData;
  selfId: AuthorId;
  peerEndpoints: Record<string, PeerEndpointHint>;
  remoteTargetIds?: string[];
}): Promise<LanSendResult> {
  const lanRes = await params.mesh.send(params.packet);
  if (!isTauriRuntime()) {
    return lanRes;
  }
  const targets =
    params.remoteTargetIds ??
    Object.values(params.room.members)
      .filter((m) => m.id !== params.selfId && m.status === 'active')
      .map((m) => m.id);
  const p2pRes = await fanoutControlP2p(
    params.mesh,
    params.packet,
    params.peerEndpoints,
    targets,
  );
  if (p2pRes.firstOkResult) {
    return p2pRes.firstOkResult;
  }
  if (p2pRes.attempted > 0 && !lanRes.ok) {
    return {
      ok: false,
      reason: 'transport_error',
      serializedBytes: lanRes.serializedBytes,
      error: p2pRes.lastError ?? lanRes.error,
    };
  }
  if (
    p2pRes.attempted > 0 &&
    p2pRes.delivered === 0 &&
    getConnectedPeerCount(params.room, params.selfId) === 0
  ) {
    return {
      ok: false,
      reason: 'transport_error',
      serializedBytes: lanRes.serializedBytes,
      error: p2pRes.lastError ?? 'Peer is unreachable on LAN, direct P2P, and relay paths.',
    };
  }
  return lanRes;
}

function sendControlEverywhere(
  mesh: BrowserLanMesh | null | undefined,
  packet: LanWirePacket,
  peerEndpoints: Record<string, PeerEndpointHint>,
  targetIds?: string[],
): void {
  if (!mesh) return;
  void mesh.send(packet);
  void fanoutControlP2p(mesh, packet, peerEndpoints, targetIds);
}

function hashNotificationTag(tag: string): number {
  let h = 41700;
  for (let i = 0; i < tag.length; i += 1) {
    h = (h * 31 + tag.charCodeAt(i)) | 0;
  }
  return Math.abs(h) + 1000;
}

export default function App() {
  const [ready, setReady] = useState(false);
  const [storageRecovery, setStorageRecovery] = useState<{
    reason: WorkspaceLoadReason;
    message: string;
    dataPreserved: boolean;
  } | null>(null);
  const [persistenceError, setPersistenceError] = useState<string | null>(null);
  const [confirmResetChecked, setConfirmResetChecked] = useState(false);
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
  const androidForegroundRef = useRef(true);
  const prevActiveTransferIdsRef = useRef<Set<string>>(new Set());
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
          const sendRes = await meshRef.current.send(created.packet);
          const roomTargets = Object.values(baseRoom.members)
            .filter((m) => m.id !== me.authorId && m.status === 'active')
            .map((m) => m.id);
          fanoutControlP2p(meshRef.current, created.packet, peerP2pEndpointsRef.current, roomTargets);
          if (!sendRes.ok) {
            setComposerNotice(
              `Saved pin/task change locally, but LAN broadcast failed (${sendRes.error}); peers will catch up on reconnect.`,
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
  const [rightPanelOpen, setRightPanelOpen] = useState(() =>
    typeof window !== 'undefined' ? window.innerWidth >= 960 : true,
  );
  const [mobileChatOpen, setMobileChatOpen] = useState(false);
  const [rightPanelTab, setRightPanelTab] = useState<'info' | 'pins' | 'files'>('info');
  const [roomHeaderMenuOpen, setRoomHeaderMenuOpen] = useState(false);
  const [selectedFileId, setSelectedFileId] = useState<string | null>(null);
  const [windowWidth, setWindowWidth] = useState(() =>
    typeof window !== 'undefined' ? window.innerWidth : 1280,
  );
  const [commandPaletteOpen, setCommandPaletteOpen] = useState(false);
  const [shortcutsOpen, setShortcutsOpen] = useState(false);
  const [searchOpen, setSearchOpen] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
  const [draft, setDraft] = useState('');
  const [codeMode, setCodeMode] = useState(false);
  const [codeLanguage, setCodeLanguage] = useState('rust');
  const [copiedInvite, setCopiedInvite] = useState(false);
  const [composerNotice, setComposerNotice] = useState<string | null>(null);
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
        expectedHostFingerprint: string | null;
        cancelTimeout?: () => void;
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
  nativeDirectAddrsRef.current = sanitizeDirectSocketAddrs(nativeRuntimeInfo?.directAddrs);
  const peerEndpointDirectoryRef = useRef<PeerEndpointDirectory>(new PeerEndpointDirectory());
  const peerP2pEndpointsRef = useRef<Record<AuthorId, PeerEndpointHint>>({});
  const [relayConfigState, setRelayConfigState] = useState<RelayConfig>({
    mode: 'default_public',
    customRelayUrls: [],
  });
  const envDefaultRendezvous =
    typeof import.meta !== 'undefined' &&
    import.meta.env &&
    typeof import.meta.env.VITE_DEVCHAT_RENDEZVOUS_URL === 'string'
      ? validateRendezvousServerHostPort(import.meta.env.VITE_DEVCHAT_RENDEZVOUS_URL) ?? ''
      : '';
  const [rendezvousServer, setRendezvousServer] = useState<string>(envDefaultRendezvous);
  const [rendezvousCaPem, setRendezvousCaPem] = useState<string>('');
  const [rendezvousStatus, setRendezvousStatus] = useState<string | null>(
    envDefaultRendezvous ? `Configured (${envDefaultRendezvous}, awaiting endpoint)` : null,
  );
  const lastNetworkTransitionAtRef = useRef<number>(0);
  const lastResumeAtRef = useRef<number>(0);
  const lastRendezvousAnnounceAtRef = useRef<number>(0);
  const lastWatcherAnnounceAtRef = useRef<number>(0);
  const rendezvousBackoffMsRef = useRef<number>(0);
  const rendezvousNextAllowedAtRef = useRef<number>(0);
  const rendezvousLookupCooldownRef = useRef<Map<string, number>>(new Map());
  const [resourceProfile, setResourceProfile] = useState<ResourceProfile>('good_network');
  const [peerTransportSnapshots, setPeerTransportSnapshots] = useState<PeerTransportSnapshot[]>([]);
  const [nativeAdapters, setNativeAdapters] = useState<NetworkInterfaceCandidate[] | null>(null);
  const prevAllPeersOfflineRef = useRef<boolean>(false);
  const meshRef = useRef<BrowserLanMesh | null>(null);
  const logEndRef = useRef<HTMLDivElement>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const searchInputRef = useRef<HTMLInputElement>(null);

  // Refs for fresh state inside BroadcastChannel callback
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
    rendezvousCaPem,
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
    rendezvousCaPem,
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
      });
      if (isCancelled?.()) return;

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

      if (isTauriRuntime()) {
        const runtimeInfo = await getNativeRuntimeInfo();
        if (isCancelled?.()) return;
        if (runtimeInfo?.vaultError) {
          setStorageRecovery({
            reason: 'native_storage_error',
            message: runtimeInfo.vaultError,
            dataPreserved: true,
          });
          setIdentity(null);
          setReady(true);
          return;
        }
      }

      if (result.status === 'ok') {
        const parsed = JSON.parse(result.workspaceJson) as PersistedWorkspace;
        if (parsed.identity && parsed.rooms) {
          const reconciled = reconcileWorkspaceOnRestart(
            parsed,
            parsed.identity.authorId,
            Date.now(),
          );
          const reconciledRooms: Record<RoomId, RoomData> = {};
          for (const [rId, room] of Object.entries(reconciled.workspace.rooms)) {
            reconciledRooms[rId] = reconcileRoomCollaborationOnRestart(
              room,
              parsed.identity.authorId,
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
          const restoredRelayCfg: RelayConfig =
            reconciled.workspace.relayConfig &&
            (reconciled.workspace.relayConfig.mode === 'disabled' ||
              reconciled.workspace.relayConfig.mode === 'custom' ||
              reconciled.workspace.relayConfig.mode === 'default_public')
              ? {
                  mode: reconciled.workspace.relayConfig.mode,
                  customRelayUrls: Array.isArray(reconciled.workspace.relayConfig.customRelayUrls)
                    ? reconciled.workspace.relayConfig.customRelayUrls
                    : [],
                }
              : { mode: 'default_public', customRelayUrls: [] };
          setRelayConfigState(restoredRelayCfg);
          if (
            isTauriRuntime() &&
            (restoredRelayCfg.mode !== 'default_public' || restoredRelayCfg.customRelayUrls.length > 0)
          ) {
            void configureNativeP2pRelay(restoredRelayCfg);
          }
          const restoredRendezvous = reconciled.workspace.rendezvousServer
            ? validateRendezvousServerHostPort(reconciled.workspace.rendezvousServer) ?? ''
            : envDefaultRendezvous;
          setRendezvousServer(restoredRendezvous);
          const restoredCaPem = reconciled.workspace.rendezvousCaPem
            ? validateCustomCaPem(reconciled.workspace.rendezvousCaPem) ?? ''
            : '';
          setRendezvousCaPem(restoredCaPem);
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
          setDiagnostics(reconciled.workspace.diagnostics ?? INITIAL_DIAGNOSTICS);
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

  // Live native LAN interface + UDP port polling (tracks Wi-Fi switches and IP changes without hardcoding)
  const refreshLanReachability = useCallback(async () => {
    if (!isTauriRuntime()) return;
    const [info, adapters] = await Promise.all([
      getNativeRuntimeInfo(),
      listNativeWindowsAdapters(),
    ]);
    if (info) setNativeRuntimeInfo(info);
    if (adapters) setNativeAdapters(adapters);
  }, []);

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
    const pollIntervalMs = isAndroidRuntime()
      ? 120_000
      : resourceProfile === 'good_network'
        ? 15_000
        : 35_000;
    const interval = window.setInterval(() => void refreshLanAndPeerSnapshots(), pollIntervalMs);
    const onNetworkChange = () => void refreshLanReachability();
    window.addEventListener('focus', onNetworkChange);
    window.addEventListener('online', onNetworkChange);
    window.addEventListener('offline', onNetworkChange);
    let unlistenTopNet: (() => void) | null = null;
    if (isAndroidRuntime()) {
      void subscribeNativeNetworkChanged((payload) => {
        if (payload.directAddrs !== undefined || payload.relayUrls !== undefined) {
          setNativeRuntimeInfo((prev) =>
            prev
              ? {
                  ...prev,
                  ...(payload.directAddrs !== undefined ? { directAddrs: payload.directAddrs } : {}),
                  ...(payload.relayUrls !== undefined ? { relayUrls: payload.relayUrls } : {}),
                }
              : prev,
          );
        }
        void refreshLanReachability();
      }).then((u) => {
        unlistenTopNet = u;
      });
    }
    return () => {
      window.clearTimeout(bootFollowup);
      window.clearInterval(interval);
      window.removeEventListener('focus', onNetworkChange);
      window.removeEventListener('online', onNetworkChange);
      window.removeEventListener('offline', onNetworkChange);
      unlistenTopNet?.();
    };
  }, [refreshLanReachability]);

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
        ...(rendezvousCaPem ? { rendezvousCaPem } : {}),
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
          } else {
            setPersistenceError(null);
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
  }, [ready, storageRecovery, theme, identity, rooms, activeRoomId, diagnostics, notificationPrefs, secretScanPrefs, relayConfigState, rendezvousServer, rendezvousCaPem]);

  const pulseSync = useCallback((roomId: RoomId) => {
    setSyncingRooms((prev) => ({ ...prev, [roomId]: true }));
    window.setTimeout(() => {
      setSyncingRooms((prev) => ({ ...prev, [roomId]: false }));
    }, 900);
  }, []);

  // Real multi-tab LAN mesh over BroadcastChannel
  useEffect(() => {
    if (!ready) return;

    const guard = new NetworkPacketGuard({ deferReplayCommit: true });
    const mesh = new BrowserLanMesh((pkt: LanWirePacket, meta?: IncomingPacketMeta) => {
      const { identity: me, rooms: currentRooms, activeRoomId: currentActive, screen: currentScreen } =
        stateRef.current;
      if (!me) return;
      if ('senderId' in pkt && pkt.senderId === me.authorId) return;

      const notePeerActivity = (roomId: RoomId, peerId: AuthorId) => {
        const currentRoom = stateRef.current.rooms[roomId];
        if (!currentRoom) return;
        const now = Date.now();
        if (meta?.endpointId) {
          const observedDirect =
            meta.sourceAddr && meta.sourceAddr !== '0.0.0.0' ? [meta.sourceAddr] : [];
          const candidate = peerEndpointDirectoryRef.current.upsertDirectPeer({
            authorId: peerId,
            endpointId: meta.endpointId,
            directAddrs: observedDirect,
            roomIds: [roomId],
            source: 'hello',
            nowMs: now,
          });
          if (candidate) {
            peerP2pEndpointsRef.current[peerId] = {
              endpointId: candidate.endpointId,
              ...(candidate.relayUrl ? { relayUrl: candidate.relayUrl } : {}),
              ...(candidate.directAddrs.length > 0 ? { directAddrs: candidate.directAddrs } : {}),
            };
          }
        }
        const res = syncCoordinatorRef.current.recordPeerActivity(currentRoom, peerId, now);
        if (res.room !== currentRoom) {
          setRooms((prev) => {
            const latest = prev[roomId];
            if (!latest) return prev;
            const latestRes = syncCoordinatorRef.current.recordPeerActivity(latest, peerId, now);
            return latestRes.room === latest
              ? prev
              : { ...prev, [roomId]: latestRes.room };
          });
        }
        if (
          res.reconnected &&
          !stateRef.current.allPeersOffline &&
          syncCoordinatorRef.current.shouldSendSync(`recon:${roomId}:${peerId}`, now)
        ) {
          sendControlEverywhere(
            mesh,
            {
              type: 'have',
              senderId: me.authorId,
              summary: buildHaveSummary(res.room),
            },
            peerP2pEndpointsRef.current,
            [peerId],
          );
          sendControlEverywhere(
            mesh,
            createSyncRequest({
              senderId: me.authorId,
              targetId: peerId,
              roomId,
              currentEpoch: res.room.currentEpoch,
            }),
            peerP2pEndpointsRef.current,
            [peerId],
          );
          for (const unacked of Object.values(res.room.messages)
            .filter(
              (m) =>
                m.authorId === me.authorId &&
                m.epoch === res.room.currentEpoch &&
                (m.deliveryStatus === 'pending' ||
                  (m.deliveryStatus === 'sent' && !(m.ackedBy ?? []).includes(peerId))),
            )
            .sort((a, b) => a.sequence - b.sequence)
            .slice(0, 16)) {
            const prep = prepareDataPacketForSend(me.authorId, roomId, unacked);
            if (prep.ok) {
              sendControlEverywhere(mesh, prep.packet, peerP2pEndpointsRef.current, [peerId]);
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
          for (const roomId of pkt.roomIds.slice(0, MAX_HELLO_ROOMS)) {
            const targetRoom = stateRef.current.rooms[roomId];
            const member = targetRoom?.members[pkt.senderId];
            if (!member || member.status !== 'active') continue;
            if (!sameEcPublicKey(member.publicKeyJwk, pkt.publicKeyJwk)) continue;
            verifiedMember = true;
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
          if (verifiedMember && pkt.endpointId) {
            const candidate = peerEndpointDirectoryRef.current.upsertDirectPeer({
              authorId: pkt.senderId,
              endpointId: pkt.endpointId,
              relayUrl: pkt.relayUrl,
              directAddrs: pkt.directAddrs,
              roomIds: pkt.roomIds,
              source: 'hello',
            });
            if (candidate) {
              peerP2pEndpointsRef.current[pkt.senderId] = {
                endpointId: candidate.endpointId,
                ...(candidate.relayUrl ? { relayUrl: candidate.relayUrl } : {}),
                ...(candidate.directAddrs.length > 0 ? { directAddrs: candidate.directAddrs } : {}),
              };
            }
          }
        })();
        return;
      }

      if (pkt.type === 'message_ack' && pkt.targetId === me.authorId) {
        const room = currentRooms[pkt.roomId];
        if (!room) return;
        void (async () => {
          const valid = await verifyMessageAckPacket({ room, packet: pkt });
          if (!valid) {
            setDiagnostics((d) => recordDrop(d, 'invalid_signature'));
            return;
          }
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
            sendControlEverywhere(
              mesh,
              createSyncRequest({
                senderId: me.authorId,
                targetId: pkt.senderId,
                roomId: room.roomId,
                currentEpoch: room.currentEpoch,
              }),
              peerP2pEndpointsRef.current,
              [pkt.senderId],
            );
          }
          if (
            room.ownerId !== pkt.senderId &&
            room.ownerId !== me.authorId &&
            syncCoordinatorRef.current.shouldSendSync(`sr:${room.roomId}:${room.ownerId}:${room.currentEpoch}`, now)
          ) {
            sendControlEverywhere(
              mesh,
              createSyncRequest({
                senderId: me.authorId,
                targetId: room.ownerId,
                roomId: room.roomId,
                currentEpoch: room.currentEpoch,
              }),
              peerP2pEndpointsRef.current,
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
              sendControlEverywhere(mesh, ack, peerP2pEndpointsRef.current, [pkt.message.authorId]);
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
            if (notif) {
              queueMicrotask(() => {
                if (isAndroidRuntime()) {
                  void showAndroidNotification({
                    notificationId: hashNotificationTag(notif.tag),
                    title: notif.title,
                    body: notif.body,
                    channel: 'messages',
                  });
                  return;
                }
                if (
                  typeof Notification !== 'undefined' &&
                  Notification.permission === 'granted'
                ) {
                  try {
                    new Notification(notif.title, { body: notif.body, tag: notif.tag });
                  } catch {
                    // Ignore OS notification denial or headless error.
                  }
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
              sendControlEverywhere(mesh, ack, peerP2pEndpointsRef.current, [pkt.message.authorId]);
            } catch {
              // Ack signing/sending failure does not block local ingestion.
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
            sendControlEverywhere(
              mesh,
              createSyncRequest({
                senderId: me.authorId,
                targetId: pkt.senderId,
                roomId: room.roomId,
                currentEpoch: room.currentEpoch,
              }),
              peerP2pEndpointsRef.current,
              [pkt.senderId],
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
                    sendControlEverywhere(
                      mesh,
                      {
                        type: 'have',
                        senderId: me.authorId,
                        summary: buildHaveSummary(target),
                      },
                      peerP2pEndpointsRef.current,
                      [pkt.senderId],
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
              sendControlEverywhere(
                mesh,
                createSyncRequest({
                  senderId: me.authorId,
                  targetId: pkt.senderId,
                  roomId: room.roomId,
                  currentEpoch: room.currentEpoch,
                }),
                peerP2pEndpointsRef.current,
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
                sendControlEverywhere(mesh, catchUp, peerP2pEndpointsRef.current, [pkt.senderId]);
              }
            }
          }
        }
        const wants = computeWants(room.logs, pkt.summary, 32);
        const collabWants = computeCollabWants(room.collabLogs, pkt.summary, 32);
        if (
          (wants.length > 0 || collabWants.length > 0) &&
          syncCoordinatorRef.current.shouldSendSync(`want:${room.roomId}:${pkt.senderId}`, now)
        ) {
          sendControlEverywhere(
            mesh,
            {
              type: 'want',
              senderId: me.authorId,
              targetId: pkt.senderId,
              roomId: room.roomId,
              wants,
              ...(collabWants.length > 0 ? { collabWants } : {}),
            },
            peerP2pEndpointsRef.current,
            [pkt.senderId],
          );
        }
        return;
      }

      if (pkt.type === 'want' && pkt.targetId === me.authorId) {
        const room = currentRooms[pkt.roomId];
        if (!room) return;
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
            const sendRes = await mesh.send(wirePacket);
            fanoutControlP2p(mesh, wirePacket, peerP2pEndpointsRef.current, [pkt.senderId]);
            if (!sendRes.ok) {
              setDiagnostics((d) =>
                recordDrop(
                  d,
                  sendRes.reason === 'oversized' ? 'oversized_body' : 'invalid_sequence',
                ),
              );
              setComposerNotice(`Sync retransmission failed: ${sendRes.error}`);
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
                    sendRes,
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
            const sendRes = await mesh.send(collabPacket);
            fanoutControlP2p(mesh, collabPacket, peerP2pEndpointsRef.current, [pkt.senderId]);
            if (!sendRes.ok) {
              setComposerNotice(`Pin/task sync retransmission failed: ${sendRes.error}`);
              break;
            }
          }
        })();
        return;
      }

      if (pkt.type === 'join_request') {
        const sourceAddr = meta?.sourceAddr;
        const senderEndpointId = meta?.endpointId;
        const now = Date.now();
        const slot = joinRateLimiterRef.current.reserveSourceSlot(sourceAddr, now);
        if (!slot.allowed) return;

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
          if (senderEndpointId && isTauriRuntime()) {
            const incomingDirect =
              meta?.sourceAddr && meta.sourceAddr !== '0.0.0.0' ? [meta.sourceAddr] : [];
            const candidate = peerEndpointDirectoryRef.current.upsertDirectPeer({
              authorId: pkt.senderId,
              endpointId: senderEndpointId,
              directAddrs: incomingDirect,
              source: 'hello',
              nowMs: now,
            });
            if (candidate) {
              peerP2pEndpointsRef.current[pkt.senderId] = {
                endpointId: candidate.endpointId,
                ...(candidate.relayUrl ? { relayUrl: candidate.relayUrl } : {}),
                ...(candidate.directAddrs.length > 0 ? { directAddrs: candidate.directAddrs } : {}),
              };
            }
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
            sendControlEverywhere(mesh, reject, peerP2pEndpointsRef.current, [verdict.requesterId]);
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
              },
            ];
            return next.slice(-32);
          });
          setComposerNotice(
            `Join request from ${pkt.displayName} for ${verdict.room.name} — verify fingerprint and approve or decline above.`,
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
            // Unauthenticated / invalid / wrong-room / wrong-peer / replayed accept:
            // never cancel timeouts, poison replay state, or disturb pending join state.
            return;
          }

          guard.commitReplay(pkt);
          pending.cancelTimeout?.();
          if (meta?.endpointId && isTauriRuntime()) {
            const observedDirect =
              meta.sourceAddr && meta.sourceAddr !== '0.0.0.0' ? [meta.sourceAddr] : [];
            const candidate = peerEndpointDirectoryRef.current.upsertDirectPeer({
              authorId: pkt.senderId,
              endpointId: meta.endpointId,
              directAddrs: observedDirect,
              roomIds: [auth.roomId],
              source: 'invite',
            });
            if (candidate) {
              peerP2pEndpointsRef.current[pkt.senderId] = {
                endpointId: candidate.endpointId,
                ...(candidate.relayUrl ? { relayUrl: candidate.relayUrl } : {}),
                ...(candidate.directAddrs.length > 0 ? { directAddrs: candidate.directAddrs } : {}),
              };
            }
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
            hostId: pkt.senderId,
            hostDisplayName: pkt.roomMeta.members[pkt.senderId]?.displayName ?? 'Room host',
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
        if (!room || room.ownerId !== pkt.senderId) return;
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
                [pkt.roomId]: {
                  ...target,
                  members: {
                    ...target.members,
                    [member.id]: { ...member, presence: 'connected' },
                  },
                  memberAnnouncements: {
                    ...(target.memberAnnouncements ?? {}),
                    [member.id]: pkt,
                  },
                },
              };
            });
          } catch {
            // Ignore unauthenticated member announcements.
          }
        })();
        return;
      }

      if (pkt.type === 'key_rotate') {
        const room = currentRooms[pkt.roomId];
        if (!room) return;
        if (pkt.senderId !== room.ownerId) {
          setDiagnostics((d) => recordDrop(d, 'invalid_signature'));
          return;
        }
        if (pkt.newEpoch <= room.currentEpoch) {
          if (room.rotationHistory?.[pkt.newEpoch]?.signatureHex === pkt.signatureHex) {
            // Duplicate retry of an already-applied rotation: re-acknowledge idempotently if active.
            if (
              pkt.removedMemberId !== me.authorId &&
              room.members[me.authorId]?.status === 'active'
            ) {
              void buildKeyRotateAckPacket({
                roomId: room.roomId,
                targetId: room.ownerId,
                epoch: pkt.newEpoch,
                senderIdentity: me,
              }).then((ack) =>
                sendControlEverywhere(mesh, ack, peerP2pEndpointsRef.current, [room.ownerId]),
              );
            }
            return;
          }
          setDiagnostics((d) => recordDrop(d, 'stale_epoch'));
          return;
        }
        if (pkt.newEpoch > room.currentEpoch + 1) {
          // Missed one or more earlier rotations while offline; ask for ordered catch-up.
          sendControlEverywhere(
            mesh,
            createSyncRequest({
              senderId: me.authorId,
              targetId: room.ownerId,
              roomId: room.roomId,
              currentEpoch: room.currentEpoch,
            }),
            peerP2pEndpointsRef.current,
            [room.ownerId],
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
              targetId: room.ownerId,
              epoch: rotation.newEpoch,
              senderIdentity: me,
            });
            sendControlEverywhere(mesh, ack, peerP2pEndpointsRef.current, [room.ownerId]);
            sendControlEverywhere(
              mesh,
              createSyncRequest({
                senderId: me.authorId,
                targetId: room.ownerId,
                roomId: room.roomId,
                currentEpoch: rotation.newEpoch,
              }),
              peerP2pEndpointsRef.current,
              [room.ownerId],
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
        if (!room || room.ownerId !== me.authorId) return;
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
        if (pkt.currentEpoch !== undefined && pkt.currentEpoch < room.currentEpoch) {
          for (const catchUp of getCatchUpPacketsForPeer(room, pkt.senderId, pkt.currentEpoch)) {
            sendControlEverywhere(mesh, catchUp, peerP2pEndpointsRef.current, [pkt.senderId]);
          }
        }
        sendControlEverywhere(
          mesh,
          {
            type: 'have',
            senderId: me.authorId,
            summary: buildHaveSummary(room),
          },
          peerP2pEndpointsRef.current,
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
            syncTransferView(pkt.fileId, true);
            updateFileOfferMessageState(pkt.roomId, pkt.fileId, 'stored');
            setComposerNotice(
              `File "${outcome.sanitizedName}" verified (SHA-256 matched). Click Save file… to choose its destination.`,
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
    }, {
      guard,
      onRejected: (reason) => {
        if (reason === 'oversized') {
          setDiagnostics((d) => recordDrop(d, 'oversized_body'));
        } else if (reason === 'replay') {
          setDiagnostics((d) => recordDrop(d, 'duplicate'));
        } else {
          setDiagnostics((d) => recordDrop(d, 'invalid_sequence'));
        }
      },
    });

    meshRef.current = mesh;
    return () => {
      mesh.close();
      meshRef.current = null;
    };
  }, [ready, pulseSync]);

  const buildSelfHelloPacket = useCallback(
    (me: LocalIdentity, activeRooms: RoomData[]): Extract<LanWirePacket, { type: 'hello' }> => ({
      type: 'hello',
      senderId: me.authorId,
      displayName: me.displayName,
      roomIds: activeRooms.map((r) => r.roomId).slice(0, MAX_HELLO_ROOMS),
      publicKeyJwk: me.publicKeyJwk,
      ...(nativeBulkTcpPortRef.current ? { bulkTcpPort: nativeBulkTcpPortRef.current } : {}),
      ...(nativeEndpointIdRef.current ? { endpointId: nativeEndpointIdRef.current } : {}),
      ...(nativeRelayUrlRef.current ? { relayUrl: nativeRelayUrlRef.current } : {}),
      ...(nativeDirectAddrsRef.current.length > 0
        ? { directAddrs: nativeDirectAddrsRef.current }
        : {}),
    }),
    [],
  );

  const runRendezvousAnnounce = useCallback(async (force = false) => {
    if (!isTauriRuntime()) return;
    const serverAddr = stateRef.current.rendezvousServer.trim();
    const me = stateRef.current.identity;
    if (!me || stateRef.current.allPeersOffline || !nativeEndpointIdRef.current) return;
    if (!serverAddr) {
      setRendezvousStatus('Directory server not configured (using LAN + Direct + N0 relay).');
      return;
    }
    const now = Date.now();
    if (!force) {
      if (!androidForegroundRef.current && isAndroidRuntime()) return;
      if (now < rendezvousNextAllowedAtRef.current) return;
      if (now - lastRendezvousAnnounceAtRef.current < 90_000) return;
    }
    lastRendezvousAnnounceAtRef.current = now;
    const activeRooms = Object.values(stateRef.current.rooms).filter(
      (r) => r.members[me.authorId]?.status === 'active',
    );
    const roomTags = await Promise.all(
      activeRooms.slice(0, 16).map((r) => deriveBlindedRoomTag(r.roomId)),
    );
    const customCaPem = stateRef.current.rendezvousCaPem.trim() || null;
    const res = await announceNativeRendezvous({
      serverAddr,
      authorId: me.authorId,
      directAddrs: nativeDirectAddrsRef.current,
      roomTags,
      ttlMs: RENDEZVOUS_DEFAULT_TTL_MS,
      customCaPem,
    });
    if (res.ok) {
      rendezvousBackoffMsRef.current = 0;
      rendezvousNextAllowedAtRef.current = 0;
      const timeLabel = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
      setRendezvousStatus(
        `TLS OK (${serverAddr}) — announced ${res.announcement.directAddrs.length} direct, ${res.announcement.relayUrl ? 'relay ready' : 'no relay'} at ${timeLabel}`,
      );
    } else {
      const nextBackoff =
        rendezvousBackoffMsRef.current === 0
          ? 5_000
          : Math.min(120_000, rendezvousBackoffMsRef.current * 2);
      rendezvousBackoffMsRef.current = nextBackoff;
      rendezvousNextAllowedAtRef.current = Date.now() + nextBackoff;
      setRendezvousStatus(
        `Unavailable (${serverAddr}, LAN unaffected): ${res.error} — retry in ${Math.round(nextBackoff / 1000)}s`,
      );
    }
  }, []);

  const runRendezvousRoomDiscovery = useCallback(
    async (roomIds?: RoomId[], force = false) => {
      if (!isTauriRuntime()) return;
      const serverAddr = stateRef.current.rendezvousServer.trim();
      const me = stateRef.current.identity;
      if (!serverAddr || !me || stateRef.current.allPeersOffline) return;

      const targetRooms = (
        roomIds
          ? roomIds.map((id) => stateRef.current.rooms[id]).filter((r): r is RoomData => Boolean(r))
          : Object.values(stateRef.current.rooms)
      ).filter((r) => r.members[me.authorId]?.status === 'active');
      if (targetRooms.length === 0) return;

      const now = Date.now();
      peerEndpointDirectoryRef.current.pruneExpired(now);
      const helloPkt = buildSelfHelloPacket(
        me,
        Object.values(stateRef.current.rooms).filter(
          (r) => r.members[me.authorId]?.status === 'active',
        ),
      );

      for (const room of targetRooms) {
        const lastLookup = rendezvousLookupCooldownRef.current.get(room.roomId) ?? 0;
        const remoteMembers = Object.values(room.members).filter(
          (m) => m.id !== me.authorId && m.status === 'active',
        );
        const needsCandidate = remoteMembers.some(
          (m) =>
            m.presence !== 'connected' ||
            peerEndpointDirectoryRef.current.needsRefresh(m.id, now),
        );
        if (!force && (!needsCandidate || now - lastLookup < 30_000)) {
          continue;
        }
        rendezvousLookupCooldownRef.current.set(room.roomId, now);

        const tag = await deriveBlindedRoomTag(room.roomId);
        const list = await lookupNativeRendezvousRoom(
          serverAddr,
          tag,
          stateRef.current.rendezvousCaPem.trim() || null,
        );
        if (list.length === 0) continue;

        const authorizedAuthors = new Set(remoteMembers.map((m) => m.id));
        const expectedEndpointByAuthor = new Map<string, string>();
        for (const m of remoteMembers) {
          const existing = peerP2pEndpointsRef.current[m.id];
          if (existing?.endpointId) {
            expectedEndpointByAuthor.set(m.id, existing.endpointId);
          }
        }
        const roomTagToRoomId = new Map<string, string>([[tag, room.roomId]]);

        const refreshedTargets: string[] = [];
        for (const ann of list) {
          const merged = peerEndpointDirectoryRef.current.upsertRendezvousAnnouncement({
            announcement: ann,
            authorizedAuthors,
            expectedEndpointByAuthor,
            roomTagToRoomId,
            nowMs: Date.now(),
          });
          if (merged.accepted && merged.candidate) {
            peerP2pEndpointsRef.current[merged.candidate.authorId] = {
              endpointId: merged.candidate.endpointId,
              ...(merged.candidate.relayUrl ? { relayUrl: merged.candidate.relayUrl } : {}),
              ...(merged.candidate.directAddrs.length > 0
                ? { directAddrs: merged.candidate.directAddrs }
                : {}),
            };
            refreshedTargets.push(merged.candidate.authorId);
          }
        }

        if (refreshedTargets.length > 0 && meshRef.current) {
          // Actively probe newly discovered/refreshed candidates; only a verified reply marks peer connected.
          void fanoutControlP2p(
            meshRef.current,
            helloPkt,
            peerP2pEndpointsRef.current,
            refreshedTargets,
          );
        }
      }
    },
    [buildSelfHelloPacket],
  );

  // Bounded retries (rotations & messages), peer heartbeat/timeout detection, and reconnect catch-up.
  useEffect(() => {
    if (!ready || !identity) return;
    const wasOffline = prevAllPeersOfflineRef.current;
    prevAllPeersOfflineRef.current = allPeersOffline;

    const triggerOnlineRecovery = (reason: 'reconnect' | 'online_event') => {
      const currentMesh = meshRef.current;
      const me = stateRef.current.identity;
      if (!currentMesh || !me || stateRef.current.allPeersOffline) return;

      rotationRetryCountRef.current.clear();
      const activeRooms = Object.values(stateRef.current.rooms).filter(
        (r) => r.members[me.authorId]?.status === 'active',
      );
      if (activeRooms.length > 0) {
        sendControlEverywhere(
          currentMesh,
          buildSelfHelloPacket(me, activeRooms),
          peerP2pEndpointsRef.current,
        );
      }
      if (isTauriRuntime() && stateRef.current.rendezvousServer.trim()) {
        void runRendezvousAnnounce(true);
        void runRendezvousRoomDiscovery(
          activeRooms.map((r) => r.roomId),
          true,
        );
      }

      const now = Date.now();
      for (const room of activeRooms) {
        const roomTargets = Object.values(room.members)
          .filter((m) => m.id !== me.authorId && m.status === 'active')
          .map((m) => m.id);
        if (room.ownerId === me.authorId) {
          for (const rot of getPendingRotationPacketsForRetry(room)) {
            sendControlEverywhere(currentMesh, rot, peerP2pEndpointsRef.current, roomTargets);
          }
        } else if (
          syncCoordinatorRef.current.shouldSendSync(
            `${reason}:sr:${room.roomId}:${room.currentEpoch}`,
            now,
          )
        ) {
          sendControlEverywhere(
            currentMesh,
            createSyncRequest({
              senderId: me.authorId,
              targetId: room.ownerId,
              roomId: room.roomId,
              currentEpoch: room.currentEpoch,
            }),
            peerP2pEndpointsRef.current,
            [room.ownerId],
          );
        }
        if (syncCoordinatorRef.current.shouldSendSync(`${reason}:have:${room.roomId}`, now)) {
          sendControlEverywhere(
            currentMesh,
            {
              type: 'have',
              senderId: me.authorId,
              summary: buildHaveSummary(room),
            },
            peerP2pEndpointsRef.current,
            roomTargets,
          );
        }
        for (const pendingMsg of getMessagesDueForRetry(room, me.authorId, now + 60_000)) {
          void attemptSendStoredMessage(room.roomId, pendingMsg.id, { allowAutoRetry: true });
        }
      }
    };

    const onBrowserOnline = () => {
      setComposerNotice(null);
      triggerOnlineRecovery('online_event');
    };
    const onBrowserOffline = () => {
      setComposerNotice('Network offline detected. Outgoing messages remain queued locally.');
    };
    window.addEventListener('online', onBrowserOnline);
    window.addEventListener('offline', onBrowserOffline);

    let unlistenNet: (() => void) | null = null;
    let unlistenLifecycle: (() => void) | null = null;
    let unlistenP2pStatus: (() => void) | null = null;
    let unlistenTransferSvc: (() => void) | null = null;
    if (isTauriRuntime()) {
      void subscribeNativeP2pStatus((status) => {
        if (status.error) {
          setComposerNotice(status.error);
        }
        if (status.ready) {
          const prevEid = nativeEndpointIdRef.current;
          const prevAddrsKey = nativeDirectAddrsRef.current.join(',');
          const prevRelay = nativeRelayUrlRef.current ?? '';

          const nextDirect =
            status.directAddrs !== undefined
              ? sanitizeDirectSocketAddrs(status.directAddrs)
              : nativeDirectAddrsRef.current;
          const nextRelay =
            status.relayUrls !== undefined
              ? status.relayUrls[0] ?? null
              : nativeRelayUrlRef.current;
          const nextEid = status.endpointId ?? prevEid;

          nativeEndpointIdRef.current = nextEid;
          nativeDirectAddrsRef.current = nextDirect;
          nativeRelayUrlRef.current = nextRelay;

          setNativeRuntimeInfo((prev) =>
            prev
              ? {
                  ...prev,
                  endpointId: nextEid,
                  directAddrs: nextDirect,
                  relayUrls: status.relayUrls ?? prev.relayUrls,
                  p2pError: status.error ?? null,
                }
              : prev,
          );

          const candidatesChanged =
            nextEid !== prevEid ||
            nextDirect.join(',') !== prevAddrsKey ||
            (nextRelay ?? '') !== prevRelay;

          if (!stateRef.current.allPeersOffline && candidatesChanged) {
            const nowWatcher = Date.now();
            const meNow = stateRef.current.identity;
            if (meNow && meshRef.current) {
              const activeRoomsNow = Object.values(stateRef.current.rooms).filter(
                (r) => r.members[meNow.authorId]?.status === 'active',
              );
              if (activeRoomsNow.length > 0) {
                sendControlEverywhere(
                  meshRef.current,
                  buildSelfHelloPacket(meNow, activeRoomsNow),
                  peerP2pEndpointsRef.current,
                );
              }
            }
            if (
              stateRef.current.rendezvousServer.trim() &&
              nowWatcher - lastWatcherAnnounceAtRef.current >= 4_000
            ) {
              lastWatcherAnnounceAtRef.current = nowWatcher;
              void runRendezvousAnnounce(true);
            }
            if (!prevEid && nextEid && stateRef.current.rendezvousServer.trim()) {
              void runRendezvousRoomDiscovery(undefined, true);
            }
          }
        }
      }).then((u) => {
        unlistenP2pStatus = u;
      });
    }
    if (isAndroidRuntime()) {
      void acquireLanMulticastLock(!allPeersOffline);
      void subscribeNativeNetworkChanged((payload) => {
        const handoffNow = Date.now();
        lastNetworkTransitionAtRef.current = handoffNow;
        if (payload.directAddrs !== undefined || payload.relayUrls !== undefined) {
          if (payload.directAddrs !== undefined) {
            nativeDirectAddrsRef.current = sanitizeDirectSocketAddrs(payload.directAddrs);
          }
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
        }
        const meNow = stateRef.current.identity;
        if (meNow) {
          setRooms((prev) => {
            let changed = false;
            const nextRooms: Record<RoomId, RoomData> = {};
            for (const [rId, room] of Object.entries(prev)) {
              const updated = syncCoordinatorRef.current.markConnectedPeersForHandoff(
                room,
                meNow.authorId,
                handoffNow,
              );
              nextRooms[rId] = updated;
              if (updated !== room) changed = true;
            }
            return changed ? nextRooms : prev;
          });
        }
        void refreshLanAndPeerSnapshots();
        if (!stateRef.current.allPeersOffline) {
          triggerOnlineRecovery('reconnect');
        }
      }).then((u) => {
        unlistenNet = u;
      });
      void subscribeNativeLifecycle((state) => {
        androidForegroundRef.current = state === 'foreground';
        if (state === 'foreground') {
          const resumeNow = Date.now();
          lastResumeAtRef.current = resumeNow;
          const meNow = stateRef.current.identity;
          if (meNow) {
            setRooms((prev) => {
              let changed = false;
              const nextRooms: Record<RoomId, RoomData> = {};
              for (const [rId, room] of Object.entries(prev)) {
                const updated = syncCoordinatorRef.current.markConnectedPeersForHandoff(
                  room,
                  meNow.authorId,
                  resumeNow,
                );
                nextRooms[rId] = updated;
                if (updated !== room) changed = true;
              }
              return changed ? nextRooms : prev;
            });
          }
          void acquireLanMulticastLock(!stateRef.current.allPeersOffline);
          if (!stateRef.current.allPeersOffline) {
            void notifyNativeNetworkChanged();
            triggerOnlineRecovery('reconnect');
          }
        } else {
          void acquireLanMulticastLock(false);
        }
      }).then((u) => {
        unlistenLifecycle = u;
      });
      void subscribeTransferServiceStatus((status) => {
        if ((status.state === 'blocked' || status.state === 'timed_out') && status.detail) {
          setComposerNotice(status.detail);
        }
      }).then((u) => {
        unlistenTransferSvc = u;
      });
    }

    if (allPeersOffline) {
      return () => {
        window.removeEventListener('online', onBrowserOnline);
        window.removeEventListener('offline', onBrowserOffline);
        unlistenNet?.();
        unlistenLifecycle?.();
        unlistenP2pStatus?.();
        unlistenTransferSvc?.();
        if (isAndroidRuntime()) {
          void acquireLanMulticastLock(false);
        }
      };
    }

    if (wasOffline) {
      triggerOnlineRecovery('reconnect');
    }

    const timer = window.setInterval(() => {
      const currentMesh = meshRef.current;
      const me = stateRef.current.identity;
      if (!currentMesh || !me || stateRef.current.allPeersOffline) return;

      const now = Date.now();
      const budget = budgetForResourceProfile(resourceProfile, isAndroidRuntime());
      const activeHeartbeatMs = Math.max(HEARTBEAT_INTERVAL_MS, budget.heartbeatIntervalMs);
      const { reconnectingTimeoutMs, offlineTimeoutMs } = computeEffectivePresenceTimeouts(
        budget,
        {
          nowMs: now,
          lastNetworkTransitionAtMs: lastNetworkTransitionAtRef.current,
          lastResumeAtMs: lastResumeAtRef.current,
        },
      );
      const activeRooms = Object.values(stateRef.current.rooms).filter(
        (r) => r.members[me.authorId]?.status === 'active',
      );

      // Adaptive authenticated hello heartbeat so peers detect disconnection/reconnection without burning mobile battery.
      if (
        activeRooms.length > 0 &&
        syncCoordinatorRef.current.shouldSendSync('hello:heartbeat', now, activeHeartbeatMs)
      ) {
        sendControlEverywhere(
          currentMesh,
          buildSelfHelloPacket(me, activeRooms),
          peerP2pEndpointsRef.current,
        );
      }

      if (activeRooms.length > 0 && isTauriRuntime() && stateRef.current.rendezvousServer.trim()) {
        void runRendezvousAnnounce(false);
        void runRendezvousRoomDiscovery(
          activeRooms.map((r) => r.roomId),
          false,
        );
      }

      for (const room of activeRooms) {
        // Detect peers entering 'reconnecting' state before full offline timeout.
        const reconnecting = syncCoordinatorRef.current.findReconnectingPeers(
          room,
          me.authorId,
          now,
          reconnectingTimeoutMs,
          offlineTimeoutMs,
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
          offlineTimeoutMs,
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
            sendControlEverywhere(currentMesh, rot, peerP2pEndpointsRef.current, roomTargets);
          }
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
      window.clearInterval(timer);
      window.clearInterval(fileStallTimer);
      unlistenNet?.();
      unlistenLifecycle?.();
      unlistenP2pStatus?.();
      unlistenTransferSvc?.();
      if (isAndroidRuntime()) {
        void acquireLanMulticastLock(false);
      }
    };
  }, [
    ready,
    identity,
    allPeersOffline,
    resourceProfile,
    buildSelfHelloPacket,
    runRendezvousAnnounce,
    runRendezvousRoomDiscovery,
    refreshLanAndPeerSnapshots,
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

  useEffect(() => {
    if (!isAndroidRuntime()) return;
    const allViews = Object.values(transferViews);
    const activeTransfers = allViews.filter(
      (v) => v.status === 'transferring' || v.status === 'verifying',
    );
    const activeIds = new Set(activeTransfers.map((v) => v.fileId));

    // Surface honest background transfer status if an active transfer paused, failed, cancelled, or completed.
    if (!androidForegroundRef.current) {
      for (const prevId of prevActiveTransferIdsRef.current) {
        if (activeIds.has(prevId)) continue;
        const finished = transferViews[prevId];
        if (!finished) continue;
        if (finished.status === 'completed') {
          void showAndroidNotification({
            notificationId: 41743,
            title: 'Encrypted transfer complete',
            body: `${finished.sanitizedName} verified`,
            channel: 'transfers',
          });
        } else if (finished.status === 'paused') {
          void showAndroidNotification({
            notificationId: 41743,
            title: 'Encrypted transfer paused',
            body: `${finished.sanitizedName} paused`,
            channel: 'transfers',
          });
        } else if (finished.status === 'cancelled') {
          void showAndroidNotification({
            notificationId: 41743,
            title: 'Encrypted transfer cancelled',
            body: `${finished.sanitizedName} was cancelled`,
            channel: 'transfers',
          });
        } else if (finished.status === 'failed') {
          void showAndroidNotification({
            notificationId: 41743,
            title: 'Encrypted transfer interrupted',
            body: finished.error || `${finished.sanitizedName} failed before completion`,
            channel: 'transfers',
          });
        }
      }
    }
    prevActiveTransferIdsRef.current = activeIds;

    if (activeTransfers.length === 0) {
      void setTransferForegroundService({
        active: false,
        title: 'DevChat file transfer',
        progressText: '',
        progressPct: null,
      });
      return;
    }
    const lead = activeTransfers[0];
    const pct =
      lead.size > 0
        ? Math.min(100, Math.round((lead.bytesTransferred / lead.size) * 100))
        : null;
    void setTransferForegroundService({
      active: true,
      title:
        activeTransfers.length > 1
          ? `DevChat · ${activeTransfers.length} encrypted transfers`
          : `DevChat · ${lead.direction === 'outbound' ? 'Sending' : 'Receiving'} file`,
      progressText: `${lead.sanitizedName} (${pct ?? 0}%)`,
      progressPct: pct,
    });
  }, [transferViews]);

  useEffect(() => {
    if (!isAndroidRuntime()) return;
    const handlePopState = () => {
      if (rightPanelOpen && window.innerWidth < 960) {
        setRightPanelOpen(false);
        return;
      }
      if (screen === 'room-settings' || screen === 'create' || screen === 'join') {
        setScreen('room');
        return;
      }
      if (screen === 'diagnostics' || screen === 'settings' || screen === 'lab') {
        setScreen('room');
        return;
      }
      if (screen === 'room' && mobileChatOpen) {
        setMobileChatOpen(false);
      }
    };
    window.addEventListener('popstate', handlePopState);
    return () => window.removeEventListener('popstate', handlePopState);
  }, [rightPanelOpen, screen, mobileChatOpen]);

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
    setMobileChatOpen(true);
    setSearchOpen(false);
    setSearchQuery('');
    setRoomHeaderMenuOpen(false);
    setSelectedFileId(null);
    if (isTauriRuntime() && stateRef.current.rendezvousServer.trim() && !stateRef.current.allPeersOffline) {
      void runRendezvousRoomDiscovery([roomId], true);
    }
    if (typeof window !== 'undefined' && window.innerWidth < 768) {
      try {
        window.history.pushState({ devchatView: 'chat', roomId }, '');
      } catch {
        // ignore
      }
    }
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
    void saveTextExportWithPicker({
      text: payload,
      fileName: `devchat-${sanitizeWindowsFilename(activeRoom.name)}-${Date.now()}.${format}`,
      mimeType: format === 'json' ? 'application/json' : 'text/plain',
    }).catch((err) => {
      setComposerNotice(`Export failed: ${err instanceof Error ? err.message : String(err)}`);
    });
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
      joinCode,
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
    setPendingHostVerification(null);
    setRooms((prev) => {
      const existing = prev[joinedRoom.roomId];
      if (!existing) return { ...prev, [joinedRoom.roomId]: joinedRoom };
      // Never downgrade an already-installed newer epoch.
      if (joinedRoom.currentEpoch < existing.currentEpoch) return prev;
      return {
        ...prev,
        [joinedRoom.roomId]: {
          ...existing,
          name: joinedRoom.name,
          ownerId: joinedRoom.ownerId,
          currentEpoch: joinedRoom.currentEpoch,
          joinCode: joinedRoom.joinCode,
          keys: { ...existing.keys, ...joinedRoom.keys },
          members: { ...existing.members, ...joinedRoom.members },
        },
      };
    });
    setActiveRoomId(joinedRoom.roomId);
    setScreen('room');
    pulseSync(joinedRoom.roomId);
    const resolver = pendingJoinResolversRef.current.get(packet.requestId);
    pendingJoinResolversRef.current.delete(packet.requestId);
    failedJoinAttemptsRef.current = 0;
    failedJoinCooldownUntilRef.current = 0;
    resolver?.({ ok: true, roomId: joinedRoom.roomId });

    // Ask the host for its have summary once the room state is installed.
    window.setTimeout(() => {
      sendControlEverywhere(
        meshRef.current,
        createSyncRequest({
          senderId: me.authorId,
          targetId: packet.senderId,
          roomId: joinedRoom.roomId,
          currentEpoch: joinedRoom.currentEpoch,
        }),
        peerP2pEndpointsRef.current,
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
    if (Date.now() > item.expiresAtMs) {
      setComposerNotice('Join request expired before approval. Ask the peer to re-request.');
      return;
    }

    try {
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
      });
      sendControlEverywhere(meshRef.current, accept, peerP2pEndpointsRef.current, [item.request.senderId]);

      const joiner = accept.roomMeta.members[item.request.senderId];
      const announcement = await buildMemberJoinedPacket({
        room,
        senderIdentity: host,
        member: joiner,
      });
      setRooms((prev) => {
        const target = prev[item.roomId];
        if (!target) return prev;
        if (target.members[item.request.senderId]?.status === 'active') return prev;
        if (target.members[item.request.senderId]?.status === 'removed') return prev;
        return {
          ...prev,
          [item.roomId]: {
            ...target,
            members: { ...target.members, [joiner.id]: joiner },
            logs: {
              ...target.logs,
              [joiner.id]: target.logs[joiner.id] ?? createEmptyLogState(),
            },
            memberAnnouncements: {
              ...(target.memberAnnouncements ?? {}),
              [joiner.id]: announcement,
            },
          },
        };
      });

      const roomTargets = Object.values(room.members)
        .filter((m) => m.id !== host.authorId && m.status === 'active')
        .map((m) => m.id);
      if (!roomTargets.includes(joiner.id)) roomTargets.push(joiner.id);
      sendControlEverywhere(meshRef.current, announcement, peerP2pEndpointsRef.current, roomTargets);
      sendControlEverywhere(
        meshRef.current,
        {
          type: 'have',
          senderId: host.authorId,
          summary: buildHaveSummary(room),
        },
        peerP2pEndpointsRef.current,
        roomTargets,
      );
      setComposerNotice(
        `Approved ${item.request.displayName} (${formatPublicKeyFingerprint(item.joinerFingerprint).slice(0, 23)}…) to join ${room.name}.`,
      );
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
    try {
      const reject = await buildJoinRejectPacket({
        room,
        senderId: host.authorId,
        targetId: item.request.senderId,
        requestId: item.request.requestId,
        reason: 'Join request declined by the room owner.',
        attemptsRemaining: 3,
      });
      sendControlEverywhere(meshRef.current, reject, peerP2pEndpointsRef.current, [item.request.senderId]);
      setComposerNotice(`Declined join request from ${item.request.displayName}.`);
    } catch {
      // Best-effort rejection notice.
    }
  }

  async function handleJoinRoom(
    canonicalCode: string,
    manualAddr: string | null,
    expectedHostFingerprint: string | null = null,
    p2pHint: { endpointId?: string; relayUrl?: string } | null = null,
  ): Promise<
    | { ok: true; roomId: string }
    | { ok: false; kind: 'wrong-code' | 'not-found'; message: string; attemptsRemaining?: number }
  > {
    if (!identity) {
      return { ok: false, kind: 'not-found', message: 'Local identity is not initialized.' };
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

    const demoMatch = DISCOVERABLE_LAN_ROOMS.find(
      (r) => r.joinCode.replace(/-/g, '').toUpperCase() === canonicalCode.toUpperCase(),
    );

    // 1. Check live multi-tab / LAN peers first
    if (meshRef.current) {
      const requestId = randomRoomId();
      let request: JoinRequestPacket;
      try {
        request = await createJoinRequest({
          identity,
          canonicalCode,
          requestId,
          timestampMs: Date.now(),
        });
      } catch (err) {
        return {
          ok: false,
          kind: 'wrong-code',
          message: err instanceof Error ? err.message : 'Invalid join code.',
        };
      }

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
          expectedHostFingerprint: normalizedExpectedFp,
          cancelTimeout: () => window.clearTimeout(timeout),
        });

        pendingJoinResolversRef.current.set(requestId, (res) => {
          if (settled) return;
          settled = true;
          window.clearTimeout(timeout);
          resolve(res);
        });

        // Only a proof of the join code is sent; the code itself never leaves
        // this device in a LAN packet.
        if (manualAddr && isTauriRuntime()) {
          void meshRef.current?.sendUnicast(manualAddr, request);
        }
        if (p2pHint?.endpointId && isTauriRuntime()) {
          const hintEndpointId = p2pHint.endpointId;
          const sendJoinP2p = async () => {
            let directAddrs: string[] = [];
            let relayUrl = p2pHint.relayUrl ?? null;
            const dirAddr = stateRef.current.rendezvousServer.trim();
            if (dirAddr) {
              const ann = await lookupNativeRendezvousPeer(
                dirAddr,
                hintEndpointId,
                stateRef.current.rendezvousCaPem.trim() || null,
              );
              if (ann && ann.expiresAtMs > Date.now()) {
                directAddrs = sanitizeDirectSocketAddrs(ann.directAddrs);
                if (!relayUrl && ann.relayUrl) {
                  relayUrl = ann.relayUrl;
                }
              }
            }
            await meshRef.current?.sendP2p({
              authorId: 'join-host',
              endpointId: hintEndpointId,
              directAddrs,
              relayUrl,
              lane: 'control',
              packet: request,
            });
          };
          void sendJoinP2p();
        }
        meshRef.current?.send(request);
      });

      if (tabResult) return tabResult;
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
    const sendRes = await sendControlAndDataAcrossTransports({
      mesh: meshRef.current,
      packet: prep.packet,
      room,
      selfId: identity.authorId,
      peerEndpoints: peerP2pEndpointsRef.current,
    });
    setRooms((prev) => {
      const target = prev[roomId];
      if (!target) return prev;
      return {
        ...prev,
        [roomId]: applySendOutcomeToRoom(
          target,
          msg.id,
          sendRes,
          identity.authorId,
          stateRef.current.allPeersOffline,
          { nowMs, allowAutoRetry: true },
        ),
      };
    });

    if (!sendRes.ok) {
      setDiagnostics((d) =>
        recordDrop(d, sendRes.reason === 'oversized' ? 'oversized_body' : 'invalid_sequence'),
      );
      setComposerNotice(
        `Failed to send message over LAN (${sendRes.error}); queued for automatic retry.`,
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
            nowMs,
          }),
        };
      });

      const sendRes = await sendControlAndDataAcrossTransports({
        mesh,
        packet: prep.packet,
        room,
        selfId: me.authorId,
        peerEndpoints: peerP2pEndpointsRef.current,
      });
      const completedAtMs = Date.now();
      setRooms((prev) => {
        const target = prev[roomId];
        if (!target) return prev;
        return {
          ...prev,
          [roomId]: applySendOutcomeToRoom(
            target,
            msgId,
            sendRes,
            me.authorId,
            stateRef.current.allPeersOffline,
            { nowMs: completedAtMs, allowAutoRetry: options.allowAutoRetry },
          ),
        };
      });

      if (!sendRes.ok) {
        setDiagnostics((d) =>
          recordDrop(d, sendRes.reason === 'oversized' ? 'oversized_body' : 'invalid_sequence'),
        );
        setComposerNotice(`Retry failed: ${sendRes.error}`);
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
      const res = ingestMessage(latest, stateRef.current.diagnostics, msg, true, isViewing);
      setDiagnostics(res.diagnostics);
      if (!res.accepted) return prev;
      return { ...prev, [roomId]: res.room };
    });
    pulseSync(roomId);
  }

  async function finalizeSendComposerMessage(roomId: RoomId, kind: MessageKind, body: string) {
    const result = await appendLocalMessage(roomId, kind, body);
    if (result.acceptedLocal) {
      setDraft('');
      setCodeMode(false);
      setComposerLabKind('normal');
      setLabAnnouncementTitle('');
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
      if (!allPeersOffline) {
        const roomTargets = Object.values(room.members)
          .filter((m) => m.id !== me.authorId && m.status === 'active')
          .map((m) => m.id);
        sendControlEverywhere(meshRef.current, pkt, peerP2pEndpointsRef.current, roomTargets);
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
      if (!allPeersOffline) {
        const roomTargets = Object.values(room.members)
          .filter((m) => m.id !== me.authorId && m.status === 'active')
          .map((m) => m.id);
        sendControlEverywhere(meshRef.current, pkt, peerP2pEndpointsRef.current, roomTargets);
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
      if (!allPeersOffline) {
        const roomTargets = Object.values(room.members)
          .filter((m) => m.id !== me.authorId && m.status === 'active')
          .map((m) => m.id);
        sendControlEverywhere(meshRef.current, pkt, peerP2pEndpointsRef.current, roomTargets);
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
      if (!allPeersOffline) {
        sendControlEverywhere(meshRef.current, reqPkt, peerP2pEndpointsRef.current, [params.targetId]);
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
      if (!allPeersOffline) {
        sendControlEverywhere(meshRef.current, resp, peerP2pEndpointsRef.current, [session.hostId]);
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
      if (!allPeersOffline) {
        sendControlEverywhere(meshRef.current, revokePkt, peerP2pEndpointsRef.current, [targetId]);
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
    const p2pTarget = isTauriRuntime() ? peerP2pEndpointsRef.current[targetPeerId] : undefined;
    if (p2pTarget) {
      const p2pRes = await mesh.sendP2p({
        authorId: targetPeerId,
        endpointId: p2pTarget.endpointId,
        directAddrs: sanitizeDirectSocketAddrs(p2pTarget.directAddrs),
        relayUrl: p2pTarget.relayUrl ?? null,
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
          bytes: verified.bytes,
          sanitizedFileName: verified.sanitizedName,
          mimeType: verified.mimeType,
        });
        if (res.saved) {
          setComposerNotice(`Saved "${res.fileName}" via destination picker (never auto-opened).`);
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
    setRooms((prev) => {
      const r = prev[roomId];
      if (!r) return prev;
      const nextActive = !r.inviteActive;
      return {
        ...prev,
        [roomId]: {
          ...r,
          inviteActive: nextActive,
          inviteExpiresAtMs: nextActive ? Date.now() + 5 * 60_000 : null,
        },
      };
    });
  }

  async function handleResetJoinCode(roomId: RoomId) {
    if (!identity) return;
    if (removingRoomsRef.current.has(roomId)) {
      setComposerNotice('Key rotation is in progress; please try again.');
      return;
    }
    const room = stateRef.current.rooms[roomId];
    if (!room || room.ownerId !== identity.authorId) return;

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

    setRooms((prev) => ({
      ...prev,
      [roomId]: {
        ...room,
        joinCode: newCode,
        inviteActive: true,
        inviteExpiresAtMs: Date.now() + 5 * 60_000,
        clock: hlc,
        localNextSeq: seq + 1,
        logs: { ...room.logs, [identity.authorId]: nextLog },
        messages: { ...room.messages, [sysMsg.id]: sysMsg },
      },
    }));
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

    // Rotation and system message are broadcast only after the local state
    // transition has committed successfully.
    const latestRoom = stateRef.current.rooms[roomId];
    const roomTargets = latestRoom
      ? Object.values(latestRoom.members)
          .filter((m) => m.id !== activeIdentity.authorId && m.status === 'active')
          .map((m) => m.id)
      : undefined;
    sendControlEverywhere(meshRef.current, result.rotationPacket, peerP2pEndpointsRef.current, roomTargets);
    sendControlEverywhere(
      meshRef.current,
      buildDataPacket(activeIdentity.authorId, roomId, result.systemMessage),
      peerP2pEndpointsRef.current,
      roomTargets,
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
      delete peerP2pEndpointsRef.current[targetId];
      peerEndpointDirectoryRef.current.delete(targetId);
      delete peerBulkTcpAddrsRef.current[targetId];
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
    sendControlEverywhere(
      meshRef.current,
      createSyncRequest({
        senderId: activeIdentity.authorId,
        targetId: room.ownerId,
        roomId: room.roomId,
        currentEpoch: room.currentEpoch,
      }),
      peerP2pEndpointsRef.current,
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
  }

  function handleToggleMute(roomId: RoomId) {
    setRooms((prev) => {
      const r = prev[roomId];
      if (!r) return prev;
      return { ...prev, [roomId]: { ...r, muted: !r.muted } };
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
    const roomTargets = Object.values(activeRoom.members)
      .filter((m) => m.id !== identity.authorId && m.status === 'active')
      .map((m) => m.id);
    if (activeRoom.ownerId === identity.authorId) {
      for (const rot of getPendingRotationPacketsForRetry(activeRoom)) {
        sendControlEverywhere(meshRef.current, rot, peerP2pEndpointsRef.current, roomTargets);
      }
    } else {
      sendControlEverywhere(
        meshRef.current,
        createSyncRequest({
          senderId: identity.authorId,
          targetId: activeRoom.ownerId,
          roomId: activeRoom.roomId,
          currentEpoch: activeRoom.currentEpoch,
        }),
        peerP2pEndpointsRef.current,
        [activeRoom.ownerId],
      );
    }
    // Broadcast real Have summary to any open tabs and remote peers
    sendControlEverywhere(
      meshRef.current,
      {
        type: 'have',
        senderId: identity.authorId,
        summary: buildHaveSummary(activeRoom),
      },
      peerP2pEndpointsRef.current,
      roomTargets,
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
        let diag = stateRef.current.diagnostics;
        for (const msg of toDeliver) {
          const res = ingestMessage(updated, diag, msg, true, true);
          updated = res.room;
          diag = res.diagnostics;
        }
        setDiagnostics(diag);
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
      setDiagnostics(res.diagnostics);
      return;
    }

    if (kind === 'duplicate_replay') {
      const existing = Object.values(activeRoom.messages)[0];
      if (existing) {
        const res = ingestMessage(activeRoom, diagnostics, existing, true, true);
        setDiagnostics(res.diagnostics);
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
      setDiagnostics(res.diagnostics);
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
        setDiagnostics(res.diagnostics);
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

  async function handleFirstRunComplete(newName: string) {
    if (storageRecovery) {
      throw new Error(
        'Cannot create a new workspace while existing local storage is awaiting recovery or reset.',
      );
    }
    if (typeof crypto === 'undefined' || !crypto.subtle) {
      throw new Error(
        'WebCrypto (crypto.subtle) is unavailable in this WebView context. Ensure HTTPS origin (https://tauri.localhost) is active.',
      );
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
  }

  async function handleDestructiveRecoveryReset() {
    if (!confirmResetChecked) return;
    await persistQueueRef.current;
    localStorage.removeItem(STORAGE_KEY);
    localStorage.removeItem('devchat-pinned-messages-v1');
    localStorage.removeItem('devchat-pinned-tasks-v1');
    pendingCollabWireRef.current = {};
    nextCollabSeqRef.current = {};
    if (isTauriRuntime()) {
      await clearNativeWorkspace();
    }
    setStorageRecovery(null);
    setConfirmResetChecked(false);
    setIdentity(null);
    setRooms({});
    setActiveRoomId(null);
    setDiagnostics(INITIAL_DIAGNOSTICS);
    setScreen('first-run');
    setReady(true);
  }

  async function handleResetWorkspace() {
    await persistQueueRef.current;
    localStorage.removeItem(STORAGE_KEY);
    localStorage.removeItem('devchat-pinned-messages-v1');
    localStorage.removeItem('devchat-pinned-tasks-v1');
    if (isTauriRuntime()) {
      await clearNativeWorkspace();
    }
    heldGapMessagesRef.current = {};
    pendingCollabWireRef.current = {};
    nextCollabSeqRef.current = {};
    failedJoinAttemptsRef.current = 0;
    failedJoinCooldownUntilRef.current = 0;
    joinRateLimiterRef.current = new JoinAttemptRateLimiter();
    authenticatedReplayCacheRef.current = new AuthenticatedReplayCache();
    const seeded = await createInitialWorkspace('Jaideep', lanReachability.primaryAddr ?? '');
    setIdentity(seeded.identity);
    setRooms(seeded.rooms);
    setActiveRoomId(seeded.activeRoomId);
    setDiagnostics(INITIAL_DIAGNOSTICS);
    setAllPeersOffline(false);
    setScreen('room');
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
              onClick={() => {
                void (async () => {
                  if (isTauriRuntime()) {
                    try {
                      await retryNativeVaultUnlock();
                    } catch {
                      // runWorkspaceBoot will re-surface the authoritative native error if still locked.
                    }
                  }
                  await runWorkspaceBoot();
                })();
              }}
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

  const isMobileViewport = windowWidth < 768;
  const showMobileRoomList = isMobileViewport && screen === 'room' && !mobileChatOpen;
  const showRoomsSidebar =
    isMobileViewport
      ? showMobileRoomList
      : screen === 'room' ||
        screen === 'create' ||
        screen === 'join' ||
        screen === 'room-settings';
  const showMobileMainPane = !isMobileViewport || !showMobileRoomList;
  const showRightPanel =
    rightPanelOpen && screen === 'room' && activeRoom !== null;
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
    if (section === 'rooms') setScreen('room');
    else if (section === 'lab') setScreen('lab');
    else if (section === 'security') setScreen('diagnostics');
    else setScreen('settings');
  };

  return (
    <div
      className="flex flex-col md:flex-row h-dvh w-full overflow-hidden pt-[env(safe-area-inset-top)] pb-[env(safe-area-inset-bottom)]"
      style={{ backgroundColor: 'var(--bg)' }}
    >
      {/* Column 1: Compact Left Navigation Rail (desktop/tablet) */}
      <div className="hidden md:flex shrink-0">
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
      </div>

      {/* Column 2: Rooms & Conversations Sidebar (full-screen room list on phones when chat is closed) */}
      {showRoomsSidebar && (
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
      {showMobileMainPane && (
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
          <div className="flex-1 min-h-0 overflow-y-auto overscroll-contain px-4">
            <FirstRunScreen
              initialName={identity?.displayName ?? ''}
              onComplete={handleFirstRunComplete}
              onCancel={() => setScreen('room')}
            />
          </div>
        )}

        {screen === 'create' && (
          <div className="flex-1 min-h-0 overflow-y-auto overscroll-contain px-4">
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
          <div className="flex-1 min-h-0 overflow-y-auto overscroll-contain px-4">
            <JoinRoomModal
              existingRoomIds={Object.keys(rooms)}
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
              onToggleMute={() => handleToggleMute(activeRoom.roomId)}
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
              rendezvousServer={rendezvousServer}
              rendezvousCaPem={rendezvousCaPem}
              rendezvousStatus={rendezvousStatus}
              onChangeResourceProfile={(nextProfile) => {
                setResourceProfile(nextProfile);
                if (isTauriRuntime()) {
                  void setNativeResourceProfile(nextProfile);
                }
              }}
              onConfigureRelay={async (cfg: RelayConfig) => {
                setRelayConfigState(cfg);
                const eid = await configureNativeP2pRelay(cfg);
                await refreshLanAndPeerSnapshots();
                if (stateRef.current.rendezvousServer.trim() && !stateRef.current.allPeersOffline) {
                  void runRendezvousAnnounce(true);
                }
                return eid;
              }}
              onConfigureRendezvous={async (rawHostPort: string, rawCaPem?: string) => {
                const cleaned = rawHostPort.trim();
                const cleanedCa = rawCaPem?.trim() ?? '';
                if (cleanedCa && !validateCustomCaPem(cleanedCa)) {
                  return {
                    ok: false,
                    error: 'Custom Root CA PEM must contain valid -----BEGIN CERTIFICATE----- / -----END CERTIFICATE----- blocks.',
                  };
                }
                if (!cleaned) {
                  setRendezvousServer('');
                  setRendezvousCaPem('');
                  stateRef.current.rendezvousServer = '';
                  stateRef.current.rendezvousCaPem = '';
                  setRendezvousStatus('Directory server cleared (using LAN + Direct + N0 relay).');
                  return { ok: true };
                }
                const valid = validateRendezvousServerHostPort(cleaned);
                if (!valid) {
                  return {
                    ok: false,
                    error: 'Rendezvous endpoint must be https://host[:port] or host:port over TLS (for example, https://rendezvous.example.com or 203.0.113.10:8443).',
                  };
                }
                setRendezvousServer(valid);
                setRendezvousCaPem(cleanedCa);
                stateRef.current.rendezvousServer = valid;
                stateRef.current.rendezvousCaPem = cleanedCa;
                await runRendezvousAnnounce(true);
                await runRendezvousRoomDiscovery(undefined, true);
                return { ok: true };
              }}
              onRefreshRendezvousNow={async () => {
                await runRendezvousAnnounce(true);
                await runRendezvousRoomDiscovery(undefined, true);
              }}
              onBack={() => setScreen('room')}
              onRestoreIdentity={(restored) => setIdentity(restored)}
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
              onRestoreIdentity={(restored) => setIdentity(restored)}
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
                  return false;
                }
                const result = await appendLocalMessage(roomId, kind, body);
                return result.acceptedLocal;
              }}
              onAttachFile={(file) => {
                setScreen('room');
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

        {screen === 'room' && activeRoom && (
          <>
            {/* Room Header */}
            <header
              className="h-[58px] px-3 sm:px-5 border-b flex items-center justify-between gap-2 sm:gap-3 shrink-0 relative"
              style={{ borderColor: 'var(--border)', backgroundColor: 'var(--bg)' }}
            >
              <div className="flex items-center gap-2 sm:gap-3 min-w-0">
                <button
                  type="button"
                  onClick={() => setMobileChatOpen(false)}
                  title="Back to rooms"
                  aria-label="Back to rooms"
                  className="md:hidden w-9 h-9 rounded-[8px] inline-flex items-center justify-center cursor-pointer bg-transparent border-0 shrink-0 hover:bg-[var(--hover)]"
                  style={{ color: 'var(--text)' }}
                >
                  <ArrowLeft className="w-4 h-4" />
                </button>
                <RoomSigil roomId={activeRoom.roomId} name={activeRoom.name} size="md" />
                <div className="min-w-0">
                  <h1 className="text-[16px] font-semibold m-0 leading-tight truncate">
                    {activeRoom.name}
                  </h1>
                  <div
                    className="flex items-center gap-2 text-[11px] truncate mt-0.5"
                    style={{ color: 'var(--muted)' }}
                  >
                    <span className="inline-flex items-center gap-1">
                      <span
                        className="w-1.5 h-1.5 rounded-full"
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
                    <span>·</span>
                    <span className="tabular-nums">{activeCount} member{activeCount === 1 ? '' : 's'}</span>
                    <span>·</span>
                    <span className="inline-flex items-center gap-1">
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
                  className="w-8 h-8 rounded-[7px] inline-flex items-center justify-center cursor-pointer transition-colors hover:bg-[var(--hover)]"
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
                  onClick={() => setRightPanelOpen((v) => !v)}
                  title={showRightPanel ? 'Hide room panel' : 'Show room panel'}
                  aria-label="Toggle room details panel"
                  className="w-8 h-8 rounded-[7px] border inline-flex items-center justify-center cursor-pointer transition-colors hover:bg-[var(--hover)]"
                  style={{
                    backgroundColor: showRightPanel ? 'var(--raised)' : 'transparent',
                    borderColor: showRightPanel ? 'var(--accent-fill)' : 'var(--border)',
                    color: showRightPanel ? 'var(--accent-text)' : 'var(--muted)',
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
                className="hidden sm:flex items-center justify-center gap-3 text-[11px] pt-0.5"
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

        {screen === 'room' && !activeRoom && (
          <div className="flex-1 flex flex-col items-center justify-center p-8 text-center space-y-3">
            <h1 className="text-[20px] font-semibold m-0">No room selected</h1>
            <p className="text-sm max-w-[380px] m-0" style={{ color: 'var(--muted)' }}>
              Create a new encrypted LAN room or join a teammate using a 12-character code or QR invite.
            </p>
            <div className="flex flex-wrap items-center justify-center gap-2 pt-2">
              <button
                type="button"
                onClick={() => setScreen('create')}
                className="min-h-[42px] px-4 py-2 text-sm font-semibold rounded-[8px] cursor-pointer"
                style={{ backgroundColor: 'var(--accent-fill)', color: 'var(--accent-on-fill)' }}
              >
                Create room
              </button>
              <button
                type="button"
                onClick={() => setScreen('join')}
                className="min-h-[42px] px-4 py-2 text-sm font-semibold rounded-[8px] border cursor-pointer"
                style={{ borderColor: 'var(--border)', color: 'var(--text)' }}
              >
                Join with code / QR
              </button>
            </div>
          </div>
        )}
      </main>
      )}

      {/* Bottom Navigation Bar (phones < 768px, hidden while inside active chat room or subviews) */}
      {isMobileViewport && !mobileChatOpen && screen !== 'room-settings' && screen !== 'create' && screen !== 'join' && (
        <div className="md:hidden shrink-0 border-t" style={{ borderColor: 'var(--border)', backgroundColor: 'var(--surface)' }}>
          <NavRail
            orientation="bottom"
            activeSection={activeNavSection}
            totalUnread={totalUnread}
            labRoomCount={labRooms.length}
            securityAlertCount={securityAlertCount}
            lanConnected={!allPeersOffline}
            identityName={identity.displayName}
            identityId={identity.authorId}
            onSelectSection={handleSelectNavSection}
          />
        </div>
      )}

      {/* Collapsible Right Contextual Panel (drawer overlay below 960px, docked column >= 960px) */}
      {showRightPanel && activeRoom && (
        <div
          className={
            windowWidth < 960
              ? 'fixed inset-0 z-40 flex justify-end bg-black/50 pt-[env(safe-area-inset-top)] pb-[env(safe-area-inset-bottom)]'
              : 'contents'
          }
          onClick={(e) => {
            if (windowWidth < 960 && e.target === e.currentTarget) {
              setRightPanelOpen(false);
            }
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
          hostFingerprint={activeRoomHostFingerprint}
          allPeersOffline={allPeersOffline}
          inviteSecondsRemaining={inviteSecondsRemaining}
          copiedInvite={copiedInvite}
          orderedMessages={orderedMessages}
          pinnedMessages={activePinnedMessages}
          pinnedTasks={pinnedTasks}
          transferViews={transferViews}
          selectedFileId={selectedFileId}
          secretScanPrefs={secretScanPrefs}
          inspectFileBytes={(fileId) => fileTransferManagerRef.current.getInspectableFileBytes(fileId)}
          onChangeTab={setRightPanelTab}
          onClose={() => setRightPanelOpen(false)}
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
