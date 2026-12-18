import type { WrappedSecret } from './keyExchange';

export const MAX_UDP_PACKET_BYTES = 65_000;
/**
 * Safe plaintext ceiling (28 KB) ensuring AES-256-GCM (+28B), hex encoding (2x -> 57,400B),
 * ECDSA signature, and JSON wire envelope fit within MAX_UDP_PACKET_BYTES (65,000B).
 */
export const MAX_TEXT_MESSAGE_BYTES = 28 * 1024;
export const MAX_MEMBERS_PER_ROOM = 50;
export const MAX_FILE_BYTES = 100 * 1024 * 1024;
/** Safe raw chunk size for JSON+Base64 UDP datagrams (44 KiB -> ~60.5 KB JSON <= 65 KB limit). */
export const FILE_CHUNK_RAW_BYTES = 44 * 1024;
/** High-throughput raw chunk size for binary-framed unicast TCP bulk transfer (128 KiB). */
export const FILE_CHUNK_TCP_BYTES = 128 * 1024;
export const MAX_FILE_CHUNK_BYTES = 256 * 1024;
export const MAX_FILE_CHUNKS = Math.ceil(MAX_FILE_BYTES / (16 * 1024));
export const FILE_CHUNK_WINDOW = 32;
export const FILE_CHUNK_PIPELINE_LOW_WATER = 16;
export const FILE_CHUNK_CONCURRENCY = 4;

export type AuthorId = string; // hex fingerprint of signing public key
export type RoomId = string; // 32-char hex (128-bit)
export type Epoch = number;
export type Sequence = number;
export type MemberSlot = 'host' | `${number}`;

export interface HlcTimestamp {
  physicalMs: number;
  logical: number;
}

export type MessageKind =
  | { type: 'text' }
  | { type: 'code'; language: string }
  | { type: 'system_join'; memberName: string }
  | { type: 'system_removal'; removedName: string; newEpoch: Epoch }
  | { type: 'system_code_reset'; epoch: Epoch }
  | {
      type: 'file_offer';
      fileId?: string;
      hash: string;
      name: string;
      rawName: string;
      size: number;
      mimeType?: string;
      totalChunks?: number;
      chunkSize?: number;
      isPatch?: boolean;
      state: 'offered' | 'fetching' | 'stored';
    }
  | { type: 'lab_announcement'; title: string; assignmentId: string }
  | {
      type: 'lab_submission';
      assignmentId: string;
      status: 'submitted' | 'reviewed';
      attachmentFileId?: string;
    };

export type MessageDeliveryStatus = 'pending' | 'sending' | 'sent' | 'delivered' | 'failed';

export interface ReplyReference {
  /** Original referenced message ID (`authorId:sequence`). */
  messageId: string;
  /** Safe truncated preview (display hint only; never treated as canonical signed text). */
  preview: string;
  authorName?: string;
  timestampMs?: number;
}

export interface Message {
  id: string; // `${authorId}:${sequence}`
  roomId: RoomId;
  epoch: Epoch;
  authorId: AuthorId;
  authorName: string;
  sequence: Sequence;
  hlc: HlcTimestamp;
  kind: MessageKind;
  body: string;
  replyTo?: ReplyReference;
  ciphertextHex: string;
  signatureHex: string;
  verified: boolean;
  deliveredTo: number;
  deliveryStatus?: MessageDeliveryStatus;
  deliveryError?: string;
  ackedBy?: AuthorId[];
  retryCount?: number;
  nextRetryAtMs?: number;
  lastAttemptAtMs?: number;
}

export type MemberRole = 'owner' | 'admin' | 'teacher' | 'member';
export type PeerPresence = 'connected' | 'nearby' | 'offline' | 'reconnecting';
export type SyncDotState = 'connected' | 'syncing' | 'offline' | 'error';

export interface NotificationPreferences {
  enabled: boolean;
  /** Default false so sensitive plaintext message bodies are not exposed on lock screens/toasts. */
  showPreview: boolean;
}

export interface SecretScanPreferences {
  enabled: boolean;
  detectEnvFiles: boolean;
}

export interface Member {
  id: AuthorId;
  displayName: string;
  role: MemberRole;
  slot?: MemberSlot;
  status: 'active' | 'removed';
  joinedEpoch: Epoch;
  removedEpoch?: Epoch;
  presence: PeerPresence;
  lanIp?: string;
  endpointId?: string;
  relayUrl?: string;
  publicKeyJwk?: JsonWebKey;
}

/** Signed delegation from Owner to Admin specifying granted permissions. */
export interface AdminDelegation {
  /** Admin's author ID. */
  adminId: AuthorId;
  /** Permissions granted by the Owner. */
  permissions: AdminPermission[];
  /** Monotonically increasing version for revocation & anti-rollback protection. */
  version?: number;
  /** Unix ms when delegation was issued. */
  issuedAtMs: number;
  /** Unix ms when delegation expires (0 = no expiry). */
  expiresAtMs: number;
  /** Owner's signature over the canonical delegation payload. */
  ownerSignatureHex: string;
  /** Owner's public key fingerprint for verification. */
  ownerFingerprint: string;
  /** Delegation lifecycle status. */
  status?: 'active' | 'revoked';
}

/** Permissions that can be delegated to an Admin. */
export type AdminPermission =
  | 'generate_invites'
  | 'manage_join_requests'
  | 'promote_member'
  | 'demote_admin'
  | 'remove_member'
  | 'rotate_keys';

export type MemberLogOperation =
  | 'add_member'
  | 'remove_member'
  | 'add_admin'
  | 'remove_admin';

export interface MemberLogEntry {
  roomId: RoomId;
  entryVersion: number;
  prevHash: string;
  operation: MemberLogOperation;
  targetMemberId: AuthorId;
  actorId: AuthorId;
  epoch: Epoch;
  timestampMs: number;
  signatureHex: string;
  targetDisplayName?: string;
  targetSlot?: MemberSlot;
  targetPublicKeyJwk?: JsonWebKey;
  permissions?: AdminPermission[];
  delegationVersion?: number;
  delegationExpiresAtMs?: number;
}

export interface AuthorLogStateData {
  highestContiguous: Sequence;
  outOfOrder: Sequence[];
}

export interface WantRange {
  authorId: AuthorId;
  start: Sequence;
  end: Sequence;
}

export interface HaveSummary {
  roomId: RoomId;
  currentEpoch?: Epoch;
  authors: Record<AuthorId, Sequence>;
  collabAuthors?: Record<AuthorId, Sequence>;
}

export type DropReason =
  | 'duplicate'
  | 'wrong_room'
  | 'invalid_sequence'
  | 'oversized_body'
  | 'invalid_signature'
  | 'unknown_author'
  | 'unknown_message'
  | 'removed_author'
  | 'stale_epoch';

export type MessageTimelineStage =
  | 'send_attempt'
  | 'send_result'
  | 'p2p_dial'
  | 'p2p_queued'
  | 'control_queue_full'
  | 'rust_verified'
  | 'rust_rejected'
  | 'rust_held'
  | 'unknown_sender_needs_log_sync'
  | 'spool_deferred'
  | 'spool_deferred_overflow'
  | 'spool_page_unreadable'
  | 'spool_ack_sent'
  | 'ingest_accepted'
  | 'ingest_dropped'
  | 'ack_sent'
  | 'ack_send_failed'
  | 'ack_validated'
  | 'ack_rejected'
  | 'outbox_retry'
  | 'network_change'
  | 'rendezvous_announce'
  | 'rendezvous_lookup'
  | 'relay_config'
  | 'error';

/**
 * Privacy-safe pipeline event. Uses only local timestamps, stage names,
 * short non-reversible references, path kinds, normalized reason codes and
 * counts/durations. Never contains message plaintext, keys, passwords or
 * raw credentials.
 */
export interface MessageTimelineEvent {
  atMs: number;
  stage: MessageTimelineStage;
  direction?: 'in' | 'out' | 'local';
  messageRef?: string;
  roomRef?: string;
  peerRef?: string;
  pathKind?: string;
  lane?: string;
  reason?: string;
  durationMs?: number;
  count?: number;
  directAddrCount?: number;
  relayedCandidate?: boolean;
  relayUrlConfigured?: boolean;
}

export type TransportHealthStatus =
  | 'unknown'
  | 'disabled'
  | 'configured'
  | 'ready'
  | 'failed';

export interface DiagnosticsCounters {
  droppedDuplicate: number;
  droppedInvalidSignature: number;
  droppedUnknownAuthor: number;
  droppedRemovedAuthor: number;
  droppedOversized: number;
  droppedOther: number;
  /** Relay reported the frame reached the final recipient's transport. */
  relayReceiptsForwarded?: number;
  /** Relay queued the frame because the recipient was unreachable. */
  relayReceiptsQueued?: number;
  /** Relay exhausted retries or TTL for the frame. */
  relayReceiptsFailed?: number;
  /** Durable ACK intents pending retry. */
  ackIntentsPending?: number;
  /** Durable ACK intents that exceeded max retries. */
  ackIntentsFailed?: number;
  /** Native/rust verifier rejections grouped by normalized reason code. */
  rejectedByReason?: Record<string, number>;
  /** P2P dial attempts/results observed through the LAN mesh bridge. */
  p2pDials?: number;
  p2pDelivered?: number;
  p2pFailed?: number;
  p2pTimeouts?: number;
  /** Control packets accepted into the bounded pending queue / queue full. */
  p2pQueued?: number;
  p2pQueueFull?: number;
  /** Outbound data-message send attempts and hard transport failures. */
  sendAttempts?: number;
  sendTransportErrors?: number;
  /** ACK lifecycle counters and latency (sender-side measurement). */
  ackSent?: number;
  ackSendFailed?: number;
  ackReceived?: number;
  ackValidated?: number;
  ackRejected?: number;
  ackLatencyTotalMs?: number;
  ackLatencySamples?: number;
  ackLastLatencyMs?: number;
  /** Durable spool / deferred UI spool counters. */
  spoolDeferred?: number;
  spoolDeferredOverflow?: number;
  spoolPageUnreadable?: number;
  spoolRecovered?: number;
  spoolAcked?: number;
  /** Persistent outbox size / exhausted entries. */
  outboxPending?: number;
  outboxFailed?: number;
  /** Network transition and rendezvous configuration health. */
  networkChangeEvents?: number;
  networkPollDetectedChanges?: number;
  rendezvousAnnounceAttempts?: number;
  rendezvousAnnounceSuccesses?: number;
  rendezvousAnnounceFailures?: number;
  rendezvousLookupAttempts?: number;
  rendezvousLookupHits?: number;
  rendezvousLookupFailures?: number;
  relayConfigErrors?: number;
  /** Fixed transport-health status codes (never raw error text). */
  turnStatus?: TransportHealthStatus;
  stunStatus?: TransportHealthStatus;
  /** Normalized (allowlisted) code for the most recent transport error. */
  lastTransportErrorCode?: string;
  /** Local timestamps for recent pipeline/network events (ms since epoch). */
  lastNetworkTransitionAtMs?: number;
  lastVerifiedMessageAtMs?: number;
  lastAckSentAtMs?: number;
  /** Bounded, privacy-safe recent pipeline timeline (oldest first). */
  messageTimeline?: MessageTimelineEvent[];
  /** Number of oldest timeline events evicted once the bound was reached. */
  timelineDropped?: number;
}

/** Durable outbound ACK intent for a received message that needs acknowledgement. */
export interface DurableAckIntent {
  /** Unique key for this ACK intent (roomId:messageId). */
  key: string;
  /** Room ID the message belongs to. */
  roomId: RoomId;
  /** Message ID being acknowledged. */
  messageId: string;
  /** Target peer (original sender) to receive the ACK. */
  targetId: AuthorId;
  /** Epoch of the message. */
  epoch: Epoch;
  /** Sequence number of the message. */
  sequence: Sequence;
  /** Native spool ID for this message (to check if still pending). */
  spoolId?: string;
  /** When this intent was created. */
  createdAtMs: number;
  /** Number of send attempts made. */
  attempts: number;
  /** Next scheduled retry time (ms since epoch). */
  nextRetryAtMs: number;
  /** Maximum retry attempts before giving up. */
  maxAttempts: number;
}

export interface EpochKeyRecord {
  epoch: Epoch;
  keyBase64: string;
  createdAtMs: number;
}

export interface StoredKeyRotationPacket {
  type: 'key_rotate';
  senderId: AuthorId;
  roomId: RoomId;
  removedMemberId: AuthorId;
  newEpoch: Epoch;
  wrappedKeys: Record<AuthorId, WrappedSecret>;
  signatureHex: string;
}

export interface StoredMemberJoinedPacket {
  type: 'member_joined';
  senderId: AuthorId;
  roomId: RoomId;
  member: Member;
  signatureHex: string;
}

export type PinnedTaskStatus = 'To do' | 'In progress' | 'Done';

export interface CollabEventStamp {
  hlc: HlcTimestamp;
  actorId: AuthorId;
  sequence: Sequence;
}

export type SharedCollaborationOp =
  | {
      kind: 'pin';
      messageId: string;
      pinned: boolean;
    }
  | {
      kind: 'task';
      messageId: string;
      action: 'create' | 'update' | 'remove';
      assignedTo?: AuthorId;
      status?: PinnedTaskStatus;
    };

export interface CollaborationSyncEvent {
  id: string; // `${actorId}:${sequence}`
  roomId: RoomId;
  epoch: Epoch;
  actorId: AuthorId;
  sequence: Sequence;
  hlc: HlcTimestamp;
  op: SharedCollaborationOp;
  ciphertextHex: string;
  signatureHex: string;
}

export interface SharedPinnedMessageEntry {
  messageId: string;
  pinned: boolean;
  stamp: CollabEventStamp;
}

export interface SharedTaskEntry {
  roomId: RoomId;
  messageId: string;
  exists: boolean;
  existsStamp?: CollabEventStamp;
  assignedTo: AuthorId;
  assignedToStamp?: CollabEventStamp;
  status: PinnedTaskStatus;
  statusStamp?: CollabEventStamp;
}

export interface RoomData {
  roomId: RoomId;
  name: string;
  githubRepoUrl?: string;
  ownerId: AuthorId;
  currentEpoch: Epoch;
  nextMemberSlot?: number;
  joinCode: string;
  /** Host/Admin-only secret for deriving rotating daily join & security codes (never shared with ordinary members). */
  adminSecretBase64?: string;
  /** Host setting: whether online members share pre-existing history (encrypted per joiner, no old keys) on admission. */
  allowHistoryOnJoin?: boolean;
  inviteActive: boolean;
  inviteExpiresAtMs: number | null;
  muted: boolean;
  createdAtMs: number;
  joinedAtMs: number;
  lastReadHlc: HlcTimestamp;
  unreadCount: number;
  keys: Record<Epoch, EpochKeyRecord>;
  members: Record<AuthorId, Member>;
  logs: Record<AuthorId, AuthorLogStateData>;
  messages: Record<string, Message>;
  clock: HlcTimestamp;
  localNextSeq: Sequence;
  collabNextSeq?: Sequence;
  collabLogs?: Record<AuthorId, AuthorLogStateData>;
  collabEvents?: Record<string, CollaborationSyncEvent>;
  pinnedMessages?: Record<string, SharedPinnedMessageEntry>;
  pinnedTasks?: Record<string, SharedTaskEntry>;
  rotationHistory?: Record<Epoch, StoredKeyRotationPacket>;
  pendingRotationAcks?: Record<Epoch, AuthorId[]>;
  memberAnnouncements?: Record<AuthorId, StoredMemberJoinedPacket>;
  /** Owner-signed delegations granting Admin permissions. */
  adminDelegations?: Record<AuthorId, AdminDelegation>;
  /** Highest delegation version revoked per adminId (prevents replay of older delegations). */
  revokedDelegationVersions?: Record<AuthorId, number>;
  /** Append-only, hash-linked, cryptographically signed membership & role log. */
  memberLog?: MemberLogEntry[];
  /** SHA-256 hex digest of the latest applied MemberLogEntry (or genesis zeros). */
  memberLogHeadHash?: string;
  labModeEnabled?: boolean;
  labSubmissions?: Record<
    string,
    { status: 'submitted' | 'reviewed'; reviewerId?: AuthorId; reviewedAtMs?: number }
  >;
}

export interface LocalIdentity {
  authorId: AuthorId;
  displayName: string;
  createdAtMs: number;
  publicKeyJwk: JsonWebKey;
  privateKeyJwk: JsonWebKey;
  listenAddr: string;
}

export interface NetworkInterfaceCandidate {
  name: string;
  description: string;
  ipv4: string;
  ipv6?: string | null;
  isUp: boolean;
  isLoopback: boolean;
}

export type DiscoveryStage = 'mdns' | 'udp_broadcast' | 'manual';

export interface SimNetSettings {
  dropRatePercent: number;
  partitioned: boolean;
  autoReplyEnabled: boolean;
}

/** Persistent outbox message for connectivity-aware retry. */
export interface OutboxMessage {
  /** Unique key: roomId:messageId */
  key: string;
  roomId: RoomId;
  messageId: string;
  authorId: AuthorId;
  epoch: Epoch;
  sequence: Sequence;
  /** Serialized encrypted packet ready to send. */
  packetJson: string;
  /** Serialized byte length. */
  serializedBytes: number;
  /** When this message was first queued. */
  createdAtMs: number;
  /** Number of send attempts made. */
  attempts: number;
  /** Maximum retry attempts (time-based, not hard cap). */
  maxAttempts: number;
  /** Next scheduled retry time (ms since epoch). */
  nextRetryAtMs: number;
  /** Last failure reason for diagnostics. */
  lastError?: string;
  /** Last transport result summary. */
  lastTransportResult?: 'lan_ok' | 'p2p_ok' | 'p2p_queued' | 'p2p_failed' | 'transport_error';
  /** Whether we have a valid peer hint for the target(s). */
  hasHint: boolean;
  /** Target peer IDs (for multi-target messages like collab events). */
  targetIds: AuthorId[];
  /** Time-to-live: messages expire after this many ms. */
  ttlMs: number;
}

/** Outbox persistence key. */
export const OUTBOX_STORAGE_KEY = 'devchat:outbox:v1';
/** Default max retry attempts (effectively unbounded by count, bounded by TTL). */
export const OUTBOX_MAX_ATTEMPTS = 1000;
/** Base retry delay for outbox (5 seconds). */
export const OUTBOX_BASE_RETRY_MS = 5_000;
/** Maximum retry delay for outbox (5 minutes). */
export const OUTBOX_MAX_RETRY_MS = 5 * 60 * 1000;
/** Default TTL for outbox messages (7 days). */
export const OUTBOX_DEFAULT_TTL_MS = 7 * 24 * 60 * 60 * 1000;

export interface AppScreenState {
  screen:
    | 'room'
    | 'first-run'
    | 'create'
    | 'join'
    | 'room-settings'
    | 'diagnostics'
    | 'settings';
}
