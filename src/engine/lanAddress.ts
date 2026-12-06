import {
  isUsableLanIpv4,
  isVirtualAdapter,
  scoreLanInterfaceCandidate,
  selectLanInterface,
} from './safety';
import type { NativeRuntimeInfo } from './tauriBridge';
import type { NetworkInterfaceCandidate } from './types';

export const DEVCHAT_LAN_UDP_PORT = 41739;

export type LanReachabilityMode =
  | 'tauri-lan'
  | 'tauri-no-lan'
  | 'tauri-no-socket'
  | 'browser-only';

export interface ReachableLanSummary {
  mode: LanReachabilityMode;
  socketListening: boolean;
  udpPort: number | null;
  primaryAddr: string | null;
  allAddrs: string[];
  statusMessage: string;
}

/**
 * Strips legacy bogus addresses (`0.0.0.0:*`, `:4000` placeholder defaults, loopback, APIPA)
 * so persisted identities never display unreachable manual LAN destinations.
 */
export function sanitizePersistedListenAddr(raw: string | null | undefined): string {
  if (typeof raw !== 'string') return '';
  const trimmed = raw.trim();
  const match = /^(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})$/.exec(trimmed);
  if (!match) return '';
  const [, ip, portStr] = match;
  const port = Number(portStr);
  if (!Number.isSafeInteger(port) || port <= 0 || port > 65535) return '';
  // Legacy unimplemented port 4000 defaults were placeholders, not a live UDP listener.
  if (port === 4000) return '';
  if (!isUsableLanIpv4(ip)) return '';
  return `${ip}:${port}`;
}

/**
 * Resolves reachable LAN manual connection endpoints from the active native runtime
 * and host network interfaces. Never invents `0.0.0.0` or hardcoded IPs/ports.
 */
export function resolveReachableLanAddresses(params: {
  isTauri: boolean;
  runtimeInfo: NativeRuntimeInfo | null;
  adapters: NetworkInterfaceCandidate[] | null;
}): ReachableLanSummary {
  const { isTauri, runtimeInfo, adapters } = params;

  if (!isTauri) {
    return {
      mode: 'browser-only',
      socketListening: false,
      udpPort: null,
      primaryAddr: null,
      allAddrs: [],
      statusMessage: 'Browser preview — same-device tabs only (no LAN UDP listener)',
    };
  }

  if (!runtimeInfo) {
    return {
      mode: 'tauri-no-socket',
      socketListening: false,
      udpPort: null,
      primaryAddr: null,
      allAddrs: [],
      statusMessage: 'Checking native LAN UDP listener…',
    };
  }

  const socketListening =
    runtimeInfo.lanListening === true &&
    Number.isSafeInteger(runtimeInfo.udpPort) &&
    runtimeInfo.udpPort > 0 &&
    runtimeInfo.udpPort <= 65535;

  if (!socketListening) {
    return {
      mode: 'tauri-no-socket',
      socketListening: false,
      udpPort: null,
      primaryAddr: null,
      allAddrs: [],
      statusMessage: runtimeInfo.lanError
        ? runtimeInfo.lanError
        : 'LAN UDP socket is not listening on this host.',
    };
  }

  const port = runtimeInfo.udpPort;
  const orderedIps: string[] = [];
  const seen = new Set<string>();

  const pushIp = (ip: string | null | undefined) => {
    if (!ip || !isUsableLanIpv4(ip)) return;
    const clean = ip.trim();
    if (!seen.has(clean)) {
      seen.add(clean);
      orderedIps.push(clean);
    }
  };

  if (adapters && adapters.length > 0) {
    const primaryCandidate = selectLanInterface(adapters);
    if (primaryCandidate) {
      pushIp(primaryCandidate.ipv4);
    }
    const usablePhysical = adapters
      .filter(
        (c) =>
          c.isUp &&
          !c.isLoopback &&
          !isVirtualAdapter(c.name, c.description) &&
          isUsableLanIpv4(c.ipv4),
      )
      .sort((a, b) => scoreLanInterfaceCandidate(b) - scoreLanInterfaceCandidate(a));
    for (const candidate of usablePhysical) {
      pushIp(candidate.ipv4);
    }
  }

  // Fallback to runtimeInfo.lanIp if adapters list wasn't loaded or omitted it
  if (orderedIps.length === 0) {
    pushIp(runtimeInfo.lanIp);
  }

  if (orderedIps.length === 0) {
    return {
      mode: 'tauri-no-lan',
      socketListening: true,
      udpPort: port,
      primaryAddr: null,
      allAddrs: [],
      statusMessage: `No active LAN IPv4 address (UDP listener bound on port ${port})`,
    };
  }

  const allAddrs = orderedIps.map((ip) => `${ip}:${port}`);
  return {
    mode: 'tauri-lan',
    socketListening: true,
    udpPort: port,
    primaryAddr: allAddrs[0],
    allAddrs,
    statusMessage: allAddrs[0],
  };
}
