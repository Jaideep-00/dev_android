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
  | 'offline'
  | 'unreachable';

export type TrafficLane = 'control' | 'bulk';

export type ResourceProfile = 'good_network' | 'weak_or_metered' | 'mobile_battery';

export interface AdaptiveNetworkBudget {
  profile: ResourceProfile;
  maxConcurrentTransfers: number;
  fileChunkWindow: number;
  heartbeatIntervalMs: number;
  reconnectingTimeoutMs: number;
  offlineTimeoutMs: number;
  retryBaseMs: number;
  peerRelayEligible: boolean;
  allowBackgroundLanMulticast: boolean;
}

export interface PresenceTransitionContext {
  nowMs: number;
  lastNetworkTransitionAtMs?: number | null;
  lastResumeAtMs?: number | null;
}

export const NETWORK_HANDOFF_GRACE_MS = 15_000;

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
        reconnectingTimeoutMs: 42_000,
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
        reconnectingTimeoutMs: 60_000,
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
        reconnectingTimeoutMs: 26_000,
        offlineTimeoutMs: 40_000,
        retryBaseMs: 1_500,
        peerRelayEligible,
        allowBackgroundLanMulticast: !isMobilePlatform,
      };
  }
}

/**
 * Computes effective reconnecting/offline thresholds aligned with the active adaptive heartbeat
 * interval plus a bounded grace extension during recent network switches or OS sleep/resume.
 */
export function computeEffectivePresenceTimeouts(
  budget: AdaptiveNetworkBudget,
  ctx: PresenceTransitionContext,
): { reconnectingTimeoutMs: number; offlineTimeoutMs: number; inGraceWindow: boolean } {
  const netRecent =
    typeof ctx.lastNetworkTransitionAtMs === 'number' &&
    ctx.nowMs >= ctx.lastNetworkTransitionAtMs &&
    ctx.nowMs - ctx.lastNetworkTransitionAtMs <= NETWORK_HANDOFF_GRACE_MS;
  const resumeRecent =
    typeof ctx.lastResumeAtMs === 'number' &&
    ctx.nowMs >= ctx.lastResumeAtMs &&
    ctx.nowMs - ctx.lastResumeAtMs <= NETWORK_HANDOFF_GRACE_MS;
  const inGraceWindow = netRecent || resumeRecent;
  const reconnectingTimeoutMs = Math.max(
    budget.reconnectingTimeoutMs,
    Math.round(budget.heartbeatIntervalMs * 1.7),
  );
  const offlineTimeoutMs =
    Math.max(budget.offlineTimeoutMs, reconnectingTimeoutMs + budget.heartbeatIntervalMs) +
    (inGraceWindow ? NETWORK_HANDOFF_GRACE_MS : 0);
  return { reconnectingTimeoutMs, offlineTimeoutMs, inGraceWindow };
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
    case 'unreachable':
      return snapshot.lastError ? `Unreachable (${snapshot.lastError})` : 'Unreachable';
  }
}

/**
 * Concise truthful path/liveness badge label derived from live transport snapshots.
 * Never treats a stored member list entry alone as online.
 */
export function formatShortConnectionStatus(
  snapshot: PeerTransportSnapshot | undefined | null,
  memberPresence: 'connected' | 'nearby' | 'reconnecting' | 'offline' | undefined,
  allPeersOffline: boolean,
): { label: string; color: string } {
  if (allPeersOffline) {
    return { label: 'Offline', color: 'var(--muted)' };
  }
  if (snapshot) {
    switch (snapshot.state) {
      case 'discovering':
      case 'connecting':
      case 'authenticating':
      case 'reconnecting':
        return { label: 'Connecting', color: 'var(--warning)' };
      case 'direct_connection':
        if (snapshot.activePath === 'lan_direct') {
          return { label: 'LAN direct', color: 'var(--success)' };
        }
        return { label: 'Direct P2P', color: 'var(--success)' };
      case 'external_relay':
        return { label: 'TURN relay', color: 'var(--info)' };
      case 'peer_relay':
        return { label: 'Peer relay', color: 'var(--info)' };
      case 'unreachable':
        return { label: 'Unreachable', color: 'var(--danger)' };
      case 'offline':
        return { label: 'Offline', color: 'var(--muted)' };
    }
  }
  switch (memberPresence) {
    case 'connected':
      return { label: 'LAN direct', color: 'var(--success)' };
    case 'nearby':
      return { label: 'LAN', color: 'var(--info)' };
    case 'reconnecting':
      return { label: 'Connecting', color: 'var(--warning)' };
    default:
      return { label: 'Offline', color: 'var(--muted)' };
  }
}
