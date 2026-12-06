import type { AuthorId } from './types';

export type TransportPathKind =
  | 'lan_direct'
  | 'direct_ipv6'
  | 'direct_ipv4'
  | 'peer_relay'
  | 'external_relay';

export type PeerConnectionState =
  | 'discovering'
  | 'connecting'
  | 'authenticating'
  | 'direct_connection'
  | 'peer_relay'
  | 'external_relay'
  | 'reconnecting'
  | 'offline';

export type TrafficLane = 'control' | 'bulk';

export type ResourceProfile = 'good_network' | 'weak_or_metered' | 'mobile_battery';

export interface AdaptiveNetworkBudget {
  profile: ResourceProfile;
  maxConcurrentTransfers: number;
  fileChunkWindow: number;
  heartbeatIntervalMs: number;
  offlineTimeoutMs: number;
  retryBaseMs: number;
  peerRelayEligible: boolean;
  allowBackgroundLanMulticast: boolean;
}

export interface PeerTransportSnapshot {
  authorId: AuthorId;
  endpointId?: string | null;
  state: PeerConnectionState;
  activePath?: TransportPathKind | null;
  relayUrl?: string | null;
  rttMs?: number | null;
  lastError?: string | null;
  updatedAtMs: number;
  reconnectAttempts: number;
}

export function budgetForResourceProfile(
  profile: ResourceProfile,
  isMobilePlatform: boolean = false,
): AdaptiveNetworkBudget {
  const peerRelayEligible = !isMobilePlatform && profile === 'good_network';
  switch (profile) {
    case 'weak_or_metered':
      return {
        profile,
        maxConcurrentTransfers: 1,
        fileChunkWindow: 8,
        heartbeatIntervalMs: 20_000,
        offlineTimeoutMs: 65_000,
        retryBaseMs: 3_500,
        peerRelayEligible: false,
        allowBackgroundLanMulticast: false,
      };
    case 'mobile_battery':
      return {
        profile,
        maxConcurrentTransfers: 1,
        fileChunkWindow: 12,
        heartbeatIntervalMs: 35_000,
        offlineTimeoutMs: 90_000,
        retryBaseMs: 4_000,
        peerRelayEligible: false,
        allowBackgroundLanMulticast: false,
      };
    case 'good_network':
    default:
      return {
        profile: 'good_network',
        maxConcurrentTransfers: 4,
        fileChunkWindow: 32,
        heartbeatIntervalMs: 12_000,
        offlineTimeoutMs: 40_000,
        retryBaseMs: 1_500,
        peerRelayEligible,
        allowBackgroundLanMulticast: !isMobilePlatform,
      };
  }
}

export function computeRetryDelayWithJitter(
  baseMs: number,
  attempt: number,
  maxMs: number = 60_000,
  randUnit: number = Math.random(),
): number {
  const safeAttempt = Math.max(0, Math.min(attempt, 10));
  const exp = Math.min(maxMs, baseMs * Math.pow(2, safeAttempt));
  const jitter = Math.floor(exp * 0.2 * Math.max(0, Math.min(1, randUnit)));
  return Math.min(maxMs, exp + jitter);
}

export function formatConnectionStateLabel(snapshot?: PeerTransportSnapshot | null): string {
  if (!snapshot) return 'LAN / Local';
  switch (snapshot.state) {
    case 'discovering':
      return 'Discovering peer';
    case 'connecting':
      return 'Connecting';
    case 'authenticating':
      return 'Authenticating';
    case 'direct_connection':
      return snapshot.activePath === 'lan_direct'
        ? 'Direct LAN'
        : snapshot.activePath === 'direct_ipv6'
          ? 'Direct P2P (IPv6)'
          : 'Direct P2P (IPv4)';
    case 'peer_relay':
      return 'Peer Relay (1-hop)';
    case 'external_relay':
      return 'External Relay (E2EE)';
    case 'reconnecting':
      return 'Reconnecting';
    case 'offline':
      return snapshot.lastError ? `Offline (${snapshot.lastError})` : 'Offline';
  }
}
