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
  p2pError?: string | null;
}

interface IncomingLanEvent {
  packetJson: string;
  sourceAddr: string;
}

/** True when running inside the compiled Rust + Tauri 2 desktop or Android shell. */
export function isTauriRuntime(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;
}

export function isAndroidRuntime(): boolean {
  return (
    isTauriRuntime() &&
    typeof navigator !== 'undefined' &&
    /Android/i.test(navigator.userAgent)
  );
}

export async function getNativeRuntimeInfo(): Promise<NativeRuntimeInfo | null> {
  if (!isTauriRuntime()) return null;
  try {
    return await invoke<NativeRuntimeInfo>('get_runtime_info');
  } catch {
    return null;
  }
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

export async function clearNativeWorkspace(): Promise<void> {
  if (!isTauriRuntime()) return;
  try {
    await invoke('clear_workspace');
  } catch {
    // ignore cleanup failures
  }
}

export async function retryNativeVaultUnlock(): Promise<{ ok: true } | { ok: false; error: string }> {
  if (!isTauriRuntime()) return { ok: true };
  try {
    await invoke<boolean>('retry_vault_unlock');
    return { ok: true };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : String(err),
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
    const announcement = await invoke<SignedPeerAnnouncement>('announce_rendezvous', {
      serverAddr: params.serverAddr,
      authorId: params.authorId,
      directAddrs: params.directAddrs ?? [],
      roomTags: params.roomTags ?? [],
      ttlMs: params.ttlMs ?? null,
      customCaPem: params.customCaPem ?? null,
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
    return await invoke<SignedPeerAnnouncement | null>('lookup_rendezvous_peer', {
      serverAddr,
      endpointId,
      customCaPem: customCaPem ?? null,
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
    return await invoke<SignedPeerAnnouncement[]>('lookup_rendezvous_room', {
      serverAddr,
      roomTag,
      customCaPem: customCaPem ?? null,
    });
  } catch {
    return [];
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

export async function acquireLanMulticastLock(acquire: boolean): Promise<boolean> {
  if (!isTauriRuntime()) return false;
  try {
    return await invoke<boolean>('acquire_lan_multicast_lock', { acquire });
  } catch {
    return false;
  }
}

export async function scanNativeQrCode(): Promise<
  { ok: true; value: string | null } | { ok: false; error: string }
> {
  if (!isTauriRuntime()) {
    return { ok: false, error: 'Native camera scanner is only available on Android.' };
  }
  try {
    const value = await invoke<string | null>('scan_qr_code');
    return { ok: true, value };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

export async function saveNativeFileSaf(params: {
  filename: string;
  mimeType: string;
  bytesBase64: string;
}): Promise<{ ok: true; saved: boolean } | { ok: false; error: string }> {
  if (!isTauriRuntime()) {
    return { ok: false, error: 'Android Storage Access Framework is unavailable in browser mode.' };
  }
  try {
    const saved = await invoke<boolean>('save_file_saf', {
      filename: params.filename,
      mimeType: params.mimeType,
      bytesBase64: params.bytesBase64,
    });
    return { ok: true, saved };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

export async function showAndroidNotification(params: {
  notificationId: number;
  title: string;
  body: string;
  channel?: 'messages' | 'transfers';
}): Promise<void> {
  if (!isTauriRuntime()) return;
  try {
    await invoke('show_android_notification', {
      notificationId: params.notificationId,
      title: params.title,
      body: params.body,
      channel: params.channel ?? 'messages',
    });
  } catch {
    // ignore notification errors when permission is withheld
  }
}

export async function setTransferForegroundService(params: {
  active: boolean;
  title: string;
  progressText: string;
  progressPct?: number | null;
}): Promise<void> {
  if (!isTauriRuntime()) return;
  try {
    await invoke('set_transfer_foreground_service', {
      active: params.active,
      title: params.title,
      progressText: params.progressText,
      progressPct: params.progressPct ?? null,
    });
  } catch {
    // ignore foreground service failures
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

export async function subscribeNativeLifecycle(
  onState: (state: 'foreground' | 'background') => void,
): Promise<UnlistenFn | null> {
  if (!isTauriRuntime()) return null;
  try {
    return await listen<{ state?: string }>('devchat://lifecycle', (event) => {
      const state = event.payload?.state;
      if (state === 'foreground' || state === 'background') {
        onState(state);
      }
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

export async function subscribeTransferServiceStatus(
  onStatus: (status: { state: 'active' | 'stopped' | 'blocked' | 'timed_out'; detail: string }) => void,
): Promise<UnlistenFn | null> {
  if (!isTauriRuntime()) return null;
  try {
    return await listen<{ state?: string; detail?: string }>(
      'devchat://transfer-service-status',
      (event) => {
        const st = event.payload?.state;
        if (st === 'active' || st === 'stopped' || st === 'blocked' || st === 'timed_out') {
          onStatus({ state: st, detail: event.payload?.detail ?? '' });
        }
      },
    );
  } catch {
    return null;
  }
}
