import { invoke } from '@tauri-apps/api/core';
import { listen, type UnlistenFn } from '@tauri-apps/api/event';
import type {
  AdaptiveNetworkBudget,
  PeerTransportSnapshot,
  ResourceProfile,
  TrafficLane,
  TransportPathKind,
} from './transport';
import type { NetworkInterfaceCandidate } from './types';

export type RelayConfigMode = 'disabled' | 'custom' | 'default_public';

export interface RelayConfig {
  mode: RelayConfigMode;
  customRelayUrls: string[];
  insecureSkipRelayCertVerify?: boolean;
}

export interface NativeRuntimeInfo {
  platform: string;
  rustBackend: boolean;
  dpapiEnabled: boolean;
  osVaultEnabled?: boolean;
  vaultBackend?: string;
  vaultError?: string | null;
  dbPath: string;
  lanIp: string | null;
  udpPort: number;
  bulkTcpPort?: number | null;
  endpointId?: string | null;
  directAddrs?: string[];
  relayMode?: RelayConfigMode;
  relayUrls?: string[];
  lanListening?: boolean;
  lanError?: string | null;
  p2pReady?: boolean;
  p2pError?: string | null;
  defaultRendezvousServer?: string | null;
}

interface IncomingLanEvent {
  packetJson: string;
  sourceAddr: string;
}

/** True when running inside the compiled Rust + Tauri 2 Windows desktop shell. */
export function isTauriRuntime(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;
}

export async function getNativeRuntimeInfo(): Promise<NativeRuntimeInfo | null> {
  if (!isTauriRuntime()) return null;
  try {
    return await invoke<NativeRuntimeInfo>('get_runtime_info');
  } catch {
    return null;
  }
}

/**
 * Opens the Android camera QR scanner activity. Resolves to the decoded text,
 * or null when the user cancels/times out. Rejects on non-Android platforms.
 */
export async function scanNativeQrCode(): Promise<string | null> {
  if (!isTauriRuntime()) return null;
  return await invoke<string | null>('scan_qr_code');
}

/** True when the native Android camera scanner can be used. */
export function canScanQrWithCamera(): boolean {
  return (
    isTauriRuntime() &&
    typeof navigator !== 'undefined' &&
    /Android/i.test(navigator.userAgent)
  );
}

export async function listNativeWindowsAdapters(): Promise<NetworkInterfaceCandidate[] | null> {
  if (!isTauriRuntime()) return null;
  try {
    return await invoke<NetworkInterfaceCandidate[]>('list_windows_adapters');
  } catch {
    return null;
  }
}

export type NativeLoadResult =
  | { ok: true; data: string | null }
  | { ok: false; error: string };

export type NativeSaveResult =
  | { ok: true }
  | { ok: false; error: string };

export async function loadNativeWorkspaceResult(): Promise<NativeLoadResult> {
  if (!isTauriRuntime()) return { ok: true, data: null };
  try {
    const data = await invoke<string | null>('load_workspace');
    return { ok: true, data };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

export async function saveNativeWorkspaceResult(workspaceJson: string): Promise<NativeSaveResult> {
  if (!isTauriRuntime()) {
    return { ok: false, error: 'Tauri native runtime is unavailable' };
  }
  try {
    await invoke('save_workspace', { workspaceJson });
    return { ok: true };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

export async function loadNativeWorkspace(): Promise<string | null> {
  const res = await loadNativeWorkspaceResult();
  return res.ok ? res.data : null;
}

export async function saveNativeWorkspace(workspaceJson: string): Promise<boolean> {
  const res = await saveNativeWorkspaceResult(workspaceJson);
  return res.ok;
}

export type NativeAccountResetStatus =
  | { status: 'idle' }
  | {
      status: 'failed_recoverable';
      stage: string;
      detail: string;
      rollback_attempted: boolean;
      rollback_restored: boolean;
    };

export async function clearNativeWorkspace(): Promise<void> {
  if (!isTauriRuntime()) return;
  await invoke('clear_workspace');
}

export async function getAccountResetStatus(): Promise<NativeAccountResetStatus> {
  if (!isTauriRuntime()) return { status: 'idle' };
  try {
    return await invoke<NativeAccountResetStatus>('get_account_reset_status');
  } catch (err) {
    return {
      status: 'failed_recoverable',
      stage: 'invoke',
      detail: err instanceof Error ? err.message : String(err),
      rollback_attempted: false,
      rollback_restored: false,
    };
  }
}

export async function indexNativeMessageFts(
  messageId: string,
  roomId: string,
  authorName: string,
  body: string,
): Promise<void> {
  if (!isTauriRuntime()) return;
  try {
    await invoke('index_message_fts', { messageId, roomId, authorName, body });
  } catch {
    // ignore indexing failures
  }
}

export interface NativeFtsSearchHit {
  messageId: string;
  roomId: string;
  authorName: string;
  body: string;
}

export async function searchNativeRoomFts(
  roomId: string,
  query: string,
  limit: number = 50,
): Promise<NativeFtsSearchHit[] | null> {
  if (!isTauriRuntime()) return null;
  try {
    return await invoke<NativeFtsSearchHit[]>('search_room_fts', { roomId, query, limit });
  } catch {
    return null;
  }
}

export async function deleteNativeRoomFts(roomId: string): Promise<void> {
  if (!isTauriRuntime()) return;
  try {
    await invoke('delete_room_fts', { roomId });
  } catch {
    // ignore cleanup failures
  }
}

export type NativeBroadcastResult =
  | { ok: true }
  | { ok: false; error: string };

export async function broadcastNativeLanPacket(packet: unknown): Promise<NativeBroadcastResult> {
  if (!isTauriRuntime()) {
    return { ok: true };
  }
  let packetJson: string;
  try {
    packetJson = JSON.stringify(packet);
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : 'Failed to serialize LAN packet.',
    };
  }
  try {
    await invoke('broadcast_lan_packet', { packetJson });
    return { ok: true };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

export async function subscribeNativeLanPackets(
  onPacket: (parsedPacket: unknown, sourceAddr: string) => void,
): Promise<UnlistenFn | null> {
  if (!isTauriRuntime()) return null;
  try {
    return await listen<IncomingLanEvent>('devchat://lan-packet', (event) => {
      try {
        const parsed = JSON.parse(event.payload.packetJson) as unknown;
        onPacket(parsed, event.payload.sourceAddr);
      } catch {
        // drop malformed UDP frames
      }
    });
  } catch {
    return null;
  }
}

export async function sendNativeBulkTcpPacket(
  targetAddr: string,
  packet: unknown,
): Promise<NativeBroadcastResult> {
  if (!isTauriRuntime()) {
    return { ok: false, error: 'Tauri native TCP runtime is unavailable' };
  }
  let packetJson: string;
  try {
    packetJson = JSON.stringify(packet);
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : 'Failed to serialize bulk TCP frame.',
    };
  }
  try {
    await invoke('send_bulk_tcp_packet', { targetAddr, packetJson });
    return { ok: true };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

export async function subscribeNativeBulkPackets(
  onPacket: (parsedPacket: unknown, sourceAddr: string) => void,
): Promise<UnlistenFn | null> {
  if (!isTauriRuntime()) return null;
  try {
    return await listen<IncomingLanEvent>('devchat://bulk-packet', (event) => {
      try {
        const parsed = JSON.parse(event.payload.packetJson) as unknown;
        onPacket(parsed, event.payload.sourceAddr);
      } catch {
        // drop malformed bulk TCP frames
      }
    });
  } catch {
    return null;
  }
}

export interface CliFileOfferNotification {
  requestId: string;
  room: string;
  sanitizedName: string;
  size: number;
}

export interface CliStagedFilePayload {
  requestId: string;
  room: string;
  sanitizedName: string;
  size: number;
  bytesBase64: string;
}

export async function subscribeCliFileOffers(
  onOffer: (offer: CliFileOfferNotification) => void,
): Promise<UnlistenFn | null> {
  if (!isTauriRuntime()) return null;
  try {
    return await listen<CliFileOfferNotification>('devchat://cli-file-offer', (event) => {
      onOffer(event.payload);
    });
  } catch {
    return null;
  }
}

export async function takeCliStagedFile(
  requestId: string,
): Promise<CliStagedFilePayload | null> {
  if (!isTauriRuntime()) return null;
  try {
    return await invoke<CliStagedFilePayload>('take_cli_staged_file', { requestId });
  } catch {
    return null;
  }
}

export async function validateNativeLocalhostShare(params: {
  port: number;
  durationMinutes: number;
  bindAllInterfaces: boolean;
  approved: boolean;
}): Promise<{ ok: true } | { ok: false; error: string }> {
  if (!isTauriRuntime()) return { ok: true };
  try {
    await invoke('validate_localhost_share', params);
    return { ok: true };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

export async function sendNativeUnicastLanPacket(
  targetAddr: string,
  packet: unknown,
): Promise<NativeBroadcastResult> {
  if (!isTauriRuntime()) {
    return { ok: true };
  }
  let packetJson: string;
  try {
    packetJson = JSON.stringify(packet);
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : 'Failed to serialize unicast LAN packet.',
    };
  }
  try {
    await invoke('send_unicast_lan_packet', { targetAddr, packetJson });
    return { ok: true };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

export async function getNativePeerConnections(): Promise<PeerTransportSnapshot[]> {
  if (!isTauriRuntime()) return [];
  try {
    return await invoke<PeerTransportSnapshot[]>('get_peer_connections');
  } catch {
    return [];
  }
}

export async function setNativeResourceProfile(
  profile: ResourceProfile,
): Promise<AdaptiveNetworkBudget | null> {
  if (!isTauriRuntime()) return null;
  try {
    return await invoke<AdaptiveNetworkBudget>('set_resource_profile', { profile });
  } catch {
    return null;
  }
}

export interface IncomingP2pEvent {
  packetJson: string;
  senderEndpointId: string;
  lane: TrafficLane;
  pathKind: TransportPathKind;
  sourceAddr: string;
}

export async function sendNativeP2pPacket(params: {
  authorId: string;
  endpointId: string;
  directAddrs?: string[];
  relayUrl?: string | null;
  lane: TrafficLane;
  packet: unknown;
}): Promise<{ ok: true; pathKind: TransportPathKind } | { ok: false; error: string }> {
  if (!isTauriRuntime()) {
    return { ok: false, error: 'Tauri native P2P transport is unavailable' };
  }
  let packetJson: string;
  try {
    packetJson = JSON.stringify(params.packet);
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : 'Failed to serialize P2P packet.',
    };
  }
  try {
    const pathKind = await invoke<TransportPathKind>('connect_and_send_p2p_packet', {
      authorId: params.authorId,
      endpointId: params.endpointId,
      directAddrs: params.directAddrs ?? [],
      relayUrl: params.relayUrl ?? null,
      lane: params.lane,
      packetJson,
    });
    return { ok: true, pathKind };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

export async function disconnectNativeP2pPeer(
  endpointId: string,
  authorId: string,
): Promise<void> {
  if (!isTauriRuntime()) return;
  try {
    await invoke('disconnect_p2p_peer', { endpointId, authorId });
  } catch {
    // ignore cleanup failures
  }
}

export async function configureNativeP2pRelay(
  relayConfig: RelayConfig,
): Promise<string | null> {
  if (!isTauriRuntime()) return null;
  try {
    return await invoke<string | null>('configure_p2p_relay', { relayConfig });
  } catch {
    return null;
  }
}

export async function syncNativePeerRelayMembers(
  roomId: string,
  activeMemberIds: string[],
): Promise<void> {
  if (!isTauriRuntime()) return;
  try {
    await invoke('sync_peer_relay_room_members', { roomId, activeMemberIds });
  } catch {
    // ignore sync failures
  }
}

export async function evaluateNativePeerRelay(
  envelopeJson: string,
  localPeerId: string,
  profile: ResourceProfile,
): Promise<string | null> {
  if (!isTauriRuntime()) return null;
  try {
    return await invoke<string | null>('evaluate_peer_relay', {
      envelopeJson,
      localPeerId,
      profile,
    });
  } catch {
    return null;
  }
}

export interface VerifierPublicJwk {
  kty: string;
  crv: string;
  x: string;
  y: string;
}

export interface VerifierMemberSnapshot {
  id: string;
  displayName: string;
  status: string;
  joinedEpoch: number;
  removedEpoch?: number | null;
  publicKeyJwk?: VerifierPublicJwk | null;
  highestSeq?: number | null;
}

export interface VerifierRoomSnapshot {
  roomId: string;
  currentEpoch: number;
  keys: Record<number, string>;
  members: Record<string, VerifierMemberSnapshot>;
}

export interface VerifiedRustMessage {
  spoolId: string;
  messageId: string;
  roomId: string;
  epoch: number;
  authorId: string;
  authorName: string;
  sequence: number;
  hlc: { physicalMs: number; logical: number };
  kindJson: string;
  replyToJson?: string | null;
  plaintextBody: string;
  ciphertextHex: string;
  signatureHex: string;
  commitmentHex?: string;
  sourceAddr: string;
  pathKind: TransportPathKind;
  senderEndpointId?: string | null;
}

export interface VerifiedRustControlEvent {
  packetType: string;
  roomId?: string | null;
  senderId: string;
  packetJson: string;
  sourceAddr: string;
  lane: TrafficLane;
  pathKind: TransportPathKind;
  senderEndpointId?: string | null;
}

export type VerifiedRustEvent =
  | ({ kind: 'message' } & VerifiedRustMessage)
  | ({ kind: 'duplicate_committed' } & VerifiedRustMessage)
  | ({ kind: 'duplicate_spooled' } & VerifiedRustMessage)
  | ({ kind: 'control' } & VerifiedRustControlEvent)
  | {
      kind: 'unknown_sender_needs_log_sync';
      roomId?: string;
      senderId?: string;
      room_id?: string;
      sender_id?: string;
    }
  | {
      kind: 'rejected';
      reason: string;
      roomId?: string | null;
      senderId?: string | null;
      room_id?: string | null;
      sender_id?: string | null;
    };

export interface SpooledVerifiedRecord {
  spoolId: string;
  roomId: string;
  messageId: string;
  authorId: string;
  verifiedJson: string;
  receivedAtMs: number;
}

export interface SpooledLoadPage {
  records: SpooledVerifiedRecord[];
  unreadableSpoolIds: string[];
  hasMore: boolean;
  nextCursorMs?: number | null;
  nextCursorId?: string | null;
}

export async function syncNativeVerifierRooms(rooms: VerifierRoomSnapshot[]): Promise<void> {
  if (!isTauriRuntime()) return;
  try {
    await invoke('sync_verifier_rooms', { rooms });
  } catch {
    // Non-fatal in mock/non-tauri environments
  }
}

export async function markNativeVerifierSyncActive(roomId: string): Promise<void> {
  if (!isTauriRuntime()) return;
  try {
    await invoke('mark_verifier_sync_active', { roomId });
  } catch {
    // Ignore
  }
}

export async function loadNativeSpooledMessages(): Promise<SpooledVerifiedRecord[]> {
  if (!isTauriRuntime()) return [];
  try {
    return await invoke<SpooledVerifiedRecord[]>('load_spooled_verified_messages');
  } catch {
    return [];
  }
}

export type NativeSpoolPageResult =
  | { ok: true; page: SpooledLoadPage }
  | { ok: false; error: string };

export type NativeSpoolPruneResult =
  | { ok: true; pruned: number }
  | { ok: false; error: string };

export async function loadNativeSpooledMessagesPage(params: {
  afterMs?: number | null;
  afterSpoolId?: string | null;
  limit?: number;
} = {}): Promise<NativeSpoolPageResult> {
  if (!isTauriRuntime()) {
    return { ok: true, page: { records: [], unreadableSpoolIds: [], hasMore: false } };
  }
  try {
    const page = await invoke<SpooledLoadPage>('load_spooled_verified_messages_page', {
      afterMs: params.afterMs ?? null,
      afterSpoolId: params.afterSpoolId ?? null,
      limit: params.limit ?? 128,
    });
    return { ok: true, page };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

export async function pruneExpiredNativeSpooledMessages(
  maxAgeMs: number,
): Promise<NativeSpoolPruneResult> {
  if (!isTauriRuntime()) return { ok: true, pruned: 0 };
  try {
    const pruned = await invoke<number>('prune_expired_spooled_verified_messages', { maxAgeMs });
    return { ok: true, pruned };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

export type NativeErrorKind =
  | 'unavailable'
  | 'revision_conflict'
  | 'missing_spool'
  | 'account_mismatch'
  | 'validation_failed'
  | 'db_error'
  | 'ipc_error';

export type NativeResult<T> =
  | { ok: true; value: T }
  | { ok: false; kind: NativeErrorKind; error: string };

function classifyNativeError(err: unknown): { kind: NativeErrorKind; error: string } {
  const msg = err instanceof Error ? err.message : String(err);
  if (/revision conflict/i.test(msg)) return { kind: 'revision_conflict', error: msg };
  if (/missing staged spool record/i.test(msg)) return { kind: 'missing_spool', error: msg };
  if (/account identity mismatch/i.test(msg)) return { kind: 'account_mismatch', error: msg };
  if (/validation failed|invalid store input|must be non-negative/i.test(msg)) {
    return { kind: 'validation_failed', error: msg };
  }
  if (/sqlite error|crypto error|local store|vault/i.test(msg)) {
    return { kind: 'db_error', error: msg };
  }
  if (/unavailable/i.test(msg)) return { kind: 'unavailable', error: msg };
  return { kind: 'ipc_error', error: msg };
}

export async function ackNativeSpooledMessage(spoolId: string): Promise<NativeResult<boolean>> {
  if (!isTauriRuntime()) {
    return { ok: false, kind: 'unavailable', error: 'Native SQLite store is unavailable outside Tauri.' };
  }
  try {
    const value = await invoke<boolean>('ack_spooled_verified_message', { spoolId });
    return { ok: true, value };
  } catch (err) {
    return { ok: false, ...classifyNativeError(err) };
  }
}

export interface CommitMessageCandidate {
  spoolId: string;
  roomId: string;
  messageId: string;
  authorId: string;
  epoch: number;
  sequence: number;
  commitmentHex: string;
}

export interface CommitWorkspaceResult {
  newRevision: number;
  ackedSpoolIds: string[];
  mismatchedSpoolIds: string[];
  queuedAckIntentKeys: string[];
}

export type NativeCommitWorkspaceOutcome =
  | { ok: true; result: CommitWorkspaceResult }
  | { ok: false; kind: NativeErrorKind; error: string; isRevisionConflict: boolean };

export interface PendingAckIntent {
  intentKey: string;
  roomId: string;
  authorId: string;
  messageId: string;
  commitmentHex: string;
  accountId: string;
  accountGeneration: number;
  attempts: number;
  nextRetryAtMs: number;
  createdAtMs: number;
  expiresAtMs: number;
  lastError?: string | null;
}

export async function getNativeWorkspaceRevision(): Promise<NativeResult<number>> {
  if (!isTauriRuntime()) {
    return { ok: false, kind: 'unavailable', error: 'Native SQLite store is unavailable outside Tauri.' };
  }
  try {
    const value = await invoke<number>('get_workspace_revision');
    return { ok: true, value };
  } catch (err) {
    return { ok: false, ...classifyNativeError(err) };
  }
}

export async function commitNativeWorkspaceWithAcks(params: {
  workspaceJson: string;
  expectedRevision?: number | null;
  accountId: string;
  accountGeneration: number;
  candidates: CommitMessageCandidate[];
}): Promise<NativeCommitWorkspaceOutcome> {
  if (!isTauriRuntime()) {
    return {
      ok: false,
      kind: 'unavailable',
      error: 'Native SQLite store is unavailable outside Tauri.',
      isRevisionConflict: false,
    };
  }
  try {
    const result = await invoke<CommitWorkspaceResult>('commit_workspace_with_acks', {
      workspaceJson: params.workspaceJson,
      expectedRevision: params.expectedRevision ?? null,
      accountId: params.accountId,
      accountGeneration: params.accountGeneration,
      candidates: params.candidates,
    });
    return { ok: true, result };
  } catch (err) {
    const classified = classifyNativeError(err);
    return {
      ok: false,
      kind: classified.kind,
      error: classified.error,
      isRevisionConflict: classified.kind === 'revision_conflict',
    };
  }
}

export async function isNativeMessageCommittedForAccount(params: {
  roomId: string;
  authorId: string;
  messageId: string;
  commitmentHex: string;
  accountId: string;
}): Promise<NativeResult<boolean>> {
  if (!isTauriRuntime()) {
    return { ok: false, kind: 'unavailable', error: 'Native SQLite store is unavailable outside Tauri.' };
  }
  try {
    const value = await invoke<boolean>('is_message_committed_for_account', {
      roomId: params.roomId,
      authorId: params.authorId,
      messageId: params.messageId,
      commitmentHex: params.commitmentHex,
      accountId: params.accountId,
    });
    return { ok: true, value };
  } catch (err) {
    return { ok: false, ...classifyNativeError(err) };
  }
}

export async function loadDueNativeAckIntents(params: {
  accountId: string;
  nowMs?: number;
  limit?: number;
}): Promise<NativeResult<PendingAckIntent[]>> {
  if (!isTauriRuntime()) {
    return { ok: false, kind: 'unavailable', error: 'Native SQLite store is unavailable outside Tauri.' };
  }
  try {
    const value = await invoke<PendingAckIntent[]>('load_due_ack_intents', {
      accountId: params.accountId,
      nowMs: params.nowMs ?? null,
      limit: params.limit ?? 64,
    });
    return { ok: true, value };
  } catch (err) {
    return { ok: false, ...classifyNativeError(err) };
  }
}

export async function updateNativeAckIntent(params: {
  intentKey: string;
  accountId: string;
  delivered: boolean;
  expired: boolean;
  nextRetryAtMs: number;
  lastError?: string | null;
}): Promise<NativeResult<boolean>> {
  if (!isTauriRuntime()) {
    return { ok: false, kind: 'unavailable', error: 'Native SQLite store is unavailable outside Tauri.' };
  }
  try {
    const value = await invoke<boolean>('update_ack_intent', {
      intentKey: params.intentKey,
      accountId: params.accountId,
      delivered: params.delivered,
      expired: params.expired,
      nextRetryAtMs: params.nextRetryAtMs,
      lastError: params.lastError ?? null,
    });
    return { ok: true, value };
  } catch (err) {
    return { ok: false, ...classifyNativeError(err) };
  }
}

export async function enqueueNativeVerifiedReackIntent(params: {
  roomId: string;
  authorId: string;
  messageId: string;
  commitmentHex: string;
  accountId: string;
  accountGeneration: number;
}): Promise<NativeResult<boolean>> {
  if (!isTauriRuntime()) {
    return { ok: false, kind: 'unavailable', error: 'Native SQLite store is unavailable outside Tauri.' };
  }
  try {
    const value = await invoke<boolean>('enqueue_verified_reack_intent', {
      roomId: params.roomId,
      authorId: params.authorId,
      messageId: params.messageId,
      commitmentHex: params.commitmentHex,
      accountId: params.accountId,
      accountGeneration: params.accountGeneration,
    });
    return { ok: true, value };
  } catch (err) {
    return { ok: false, ...classifyNativeError(err) };
  }
}

export async function deleteNativeRoomStateForAccount(
  roomId: string,
  accountId?: string | null,
): Promise<NativeResult<void>> {
  if (!isTauriRuntime()) {
    return { ok: false, kind: 'unavailable', error: 'Native SQLite store is unavailable outside Tauri.' };
  }
  try {
    await invoke('delete_room_state_for_account', {
      roomId,
      accountId: accountId ?? null,
    });
    return { ok: true, value: undefined };
  } catch (err) {
    return { ok: false, ...classifyNativeError(err) };
  }
}

export async function ackNativePendingSyncNotices(
  pairs: Array<[string, string]>,
): Promise<NativeResult<number>> {
  if (!isTauriRuntime()) {
    return { ok: false, kind: 'unavailable', error: 'Native SQLite store is unavailable outside Tauri.' };
  }
  if (pairs.length === 0) return { ok: true, value: 0 };
  try {
    const value = await invoke<number>('ack_pending_sync_notices', { pairs });
    return { ok: true, value };
  } catch (err) {
    return { ok: false, ...classifyNativeError(err) };
  }
}

export async function recordNativeVerifierSeenMessage(
  roomId: string,
  senderId: string,
  messageId: string,
): Promise<boolean> {
  if (!isTauriRuntime()) return false;
  try {
    return await invoke<boolean>('record_verifier_seen_message', {
      roomId,
      senderId,
      messageId,
    });
  } catch {
    return false;
  }
}

export async function drainNativeVerifierEvents(): Promise<NativeResult<VerifiedRustEvent[]>> {
  if (!isTauriRuntime()) {
    return { ok: false, kind: 'unavailable', error: 'Native SQLite store is unavailable outside Tauri.' };
  }
  try {
    const value = await invoke<VerifiedRustEvent[]>('drain_verifier_events');
    return { ok: true, value };
  } catch (err) {
    return { ok: false, ...classifyNativeError(err) };
  }
}

export async function subscribeNativeVerifiedEvents(
  onEvent: (event: VerifiedRustEvent) => void,
  onDrainError?: (error: string, kind: NativeErrorKind) => void,
): Promise<UnlistenFn | null> {
  if (!isTauriRuntime()) return null;
  try {
    const unlisten = await listen<VerifiedRustEvent>('devchat://verified-event', (event) => {
      onEvent(event.payload);
    });
    const pendingRes = await drainNativeVerifierEvents();
    if (!pendingRes.ok) {
      onDrainError?.(pendingRes.error, pendingRes.kind);
    } else {
      for (const evt of pendingRes.value) {
        onEvent(evt);
      }
    }
    return unlisten;
  } catch {
    return null;
  }
}

export function isAndroidTauriRuntime(): boolean {
  return (
    isTauriRuntime() &&
    typeof navigator !== 'undefined' &&
    /Android/i.test(navigator.userAgent)
  );
}

export async function quarantineStoreNativeFile(params: {
  fileId: string;
  expectedSha256Hex: string;
  sanitizedFilename: string;
  bytesBase64: string;
}): Promise<string | null> {
  if (!isTauriRuntime()) return null;
  return await invoke<string>('quarantine_store_file', {
    fileId: params.fileId,
    expectedSha256Hex: params.expectedSha256Hex,
    sanitizedFilename: params.sanitizedFilename,
    bytesBase64: params.bytesBase64,
  });
}

export async function quarantineReadNativeFileForSave(fileId: string): Promise<string | null> {
  if (!isTauriRuntime()) return null;
  return await invoke<string>('quarantine_read_for_save', { fileId });
}

export async function quarantineExportNativeFileSaf(params: {
  fileId: string;
  sanitizedFilename: string;
  mimeType: string;
}): Promise<boolean> {
  if (!isTauriRuntime()) return false;
  return await invoke<boolean>('quarantine_export_saf', {
    fileId: params.fileId,
    sanitizedFilename: params.sanitizedFilename,
    mimeType: params.mimeType,
  });
}

export async function quarantineDeleteNativeFile(fileId: string): Promise<boolean> {
  if (!isTauriRuntime()) return false;
  return await invoke<boolean>('quarantine_delete_file', { fileId });
}

export async function punchNativeP2pPeer(directAddrs: string[]): Promise<number> {
  if (!isTauriRuntime() || directAddrs.length === 0) return 0;
  try {
    return await invoke<number>('punch_p2p_peer', { directAddrs });
  } catch {
    return 0;
  }
}

export async function coordinateNativeP2pPunchSession(params: {
  sessionId: string;
  directAddrs: string[];
  startDelayMs?: number;
  durationMs?: number;
}): Promise<number> {
  if (!isTauriRuntime() || params.directAddrs.length === 0) return 0;
  try {
    return await invoke<number>('coordinate_p2p_punch_session', {
      sessionId: params.sessionId,
      directAddrs: params.directAddrs,
      startDelayMs: params.startDelayMs ?? 250,
      durationMs: params.durationMs ?? 2_500,
    });
  } catch {
    return 0;
  }
}

export async function cancelNativeP2pPunchSession(sessionId: string): Promise<boolean> {
  if (!isTauriRuntime() || !sessionId) return false;
  try {
    return await invoke<boolean>('cancel_p2p_punch_session', { sessionId });
  } catch {
    return false;
  }
}

export async function saveNativeFileSaf(params: {
  filename: string;
  mimeType: string;
  bytesBase64: string;
}): Promise<boolean> {
  if (!isTauriRuntime()) return false;
  return await invoke<boolean>('save_file_saf', {
    filename: params.filename,
    mimeType: params.mimeType,
    bytesBase64: params.bytesBase64,
  });
}

export async function subscribeNativeP2pPackets(
  onPacket: (parsedPacket: unknown, meta: Omit<IncomingP2pEvent, 'packetJson'>) => void,
): Promise<UnlistenFn | null> {
  if (!isTauriRuntime()) return null;
  try {
    return await listen<IncomingP2pEvent>('devchat://p2p-packet', (event) => {
      try {
        const parsed = JSON.parse(event.payload.packetJson) as unknown;
        onPacket(parsed, {
          senderEndpointId: event.payload.senderEndpointId,
          lane: event.payload.lane,
          pathKind: event.payload.pathKind,
          sourceAddr: event.payload.sourceAddr,
        });
      } catch {
        // drop malformed frames
      }
    });
  } catch {
    return null;
  }
}

export interface SignedPeerAnnouncement {
  version: number;
  authorId: string;
  endpointId: string;
  relayUrl?: string | null;
  relayedAddr?: string | null;
  directAddrs: string[];
  roomTags: string[];
  issuedAtMs: number;
  expiresAtMs: number;
  nonce: string;
  signatureHex: string;
}

export async function announceNativeRendezvous(params: {
  serverAddr: string;
  authorId: string;
  directAddrs?: string[];
  roomTags?: string[];
  ttlMs?: number;
  customCaPem?: string | null;
}): Promise<{ ok: true; announcement: SignedPeerAnnouncement } | { ok: false; error: string }> {
  if (!isTauriRuntime()) {
    return { ok: false, error: 'Tauri runtime is unavailable' };
  }
  try {
    const cleanCa = params.customCaPem?.trim() || null;
    const announcement = await invoke<SignedPeerAnnouncement>('announce_rendezvous', {
      serverAddr: params.serverAddr,
      authorId: params.authorId,
      directAddrs: params.directAddrs ?? [],
      roomTags: params.roomTags ?? [],
      ttlMs: params.ttlMs ?? null,
      ...(cleanCa ? { customCaPem: cleanCa } : {}),
    });
    return { ok: true, announcement };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

export async function lookupNativeRendezvousPeer(
  serverAddr: string,
  endpointId: string,
  customCaPem?: string | null,
): Promise<SignedPeerAnnouncement | null> {
  if (!isTauriRuntime()) return null;
  try {
    const cleanCa = customCaPem?.trim() || null;
    return await invoke<SignedPeerAnnouncement | null>('lookup_rendezvous_peer', {
      serverAddr,
      endpointId,
      ...(cleanCa ? { customCaPem: cleanCa } : {}),
    });
  } catch {
    return null;
  }
}

export async function lookupNativeRendezvousAuthor(
  serverAddr: string,
  authorId: string,
  customCaPem?: string | null,
): Promise<SignedPeerAnnouncement | null> {
  if (!isTauriRuntime()) return null;
  try {
    const cleanCa = customCaPem?.trim() || null;
    return await invoke<SignedPeerAnnouncement | null>('lookup_rendezvous_author', {
      serverAddr,
      authorId,
      ...(cleanCa ? { customCaPem: cleanCa } : {}),
    });
  } catch {
    return null;
  }
}

export async function lookupNativeRendezvousRoom(
  serverAddr: string,
  roomTag: string,
  customCaPem?: string | null,
): Promise<SignedPeerAnnouncement[]> {
  if (!isTauriRuntime()) return [];
  try {
    const cleanCa = customCaPem?.trim() || null;
    return await invoke<SignedPeerAnnouncement[]>('lookup_rendezvous_room', {
      serverAddr,
      roomTag,
      ...(cleanCa ? { customCaPem: cleanCa } : {}),
    });
  } catch {
    return [];
  }
}

export async function checkNativeRendezvousHealth(
  serverAddr: string,
  customCaPem?: string | null,
): Promise<{ ok: true } | { ok: false; error: string }> {
  if (!isTauriRuntime()) {
    return { ok: false, error: 'Tauri runtime is unavailable' };
  }
  try {
    const cleanCa = customCaPem?.trim() || null;
    await invoke('check_rendezvous_health', {
      serverAddr,
      ...(cleanCa ? { customCaPem: cleanCa } : {}),
    });
    return { ok: true };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

export async function notifyNativeNetworkChanged(): Promise<void> {
  if (!isTauriRuntime()) return;
  try {
    await invoke('notify_network_changed');
  } catch {
    // ignore
  }
}

export async function subscribeNativeNetworkChanged(
  onChanged: (payload: {
    interfaces: NetworkInterfaceCandidate[];
    directAddrs?: string[];
    relayUrls?: string[];
  }) => void,
): Promise<UnlistenFn | null> {
  if (!isTauriRuntime()) return null;
  try {
    return await listen<{
      interfaces?: NetworkInterfaceCandidate[];
      directAddrs?: string[];
      relayUrls?: string[];
    }>('devchat://network-changed', (event) => {
      onChanged({
        interfaces: event.payload?.interfaces ?? [],
        directAddrs: event.payload?.directAddrs,
        relayUrls: event.payload?.relayUrls,
      });
    });
  } catch {
    return null;
  }
}

export async function subscribeNativeP2pStatus(
  onStatus: (status: {
    ready: boolean;
    endpointId?: string | null;
    directAddrs?: string[];
    relayUrls?: string[];
    error?: string | null;
  }) => void,
): Promise<UnlistenFn | null> {
  if (!isTauriRuntime()) return null;
  try {
    return await listen<{
      ready?: boolean;
      endpointId?: string | null;
      directAddrs?: string[];
      relayUrls?: string[];
      error?: string | null;
    }>('devchat://p2p-status', (event) => {
      onStatus({
        ready: Boolean(event.payload?.ready),
        endpointId: event.payload?.endpointId ?? null,
        directAddrs: event.payload?.directAddrs,
        relayUrls: event.payload?.relayUrls,
        error: event.payload?.error ?? null,
      });
    });
  } catch {
    return null;
  }
}
