import { describe, expect, it } from 'vitest';
import { generateIdentityKeypair } from './crypto';
import {
  DEVCHAT_LAN_UDP_PORT,
  resolveReachableLanAddresses,
  sanitizePersistedListenAddr,
} from './lanAddress';
import { isUsableLanIpv4, selectLanInterface } from './safety';
import { createInitialWorkspace } from './seed';
import type { NetworkInterfaceCandidate } from './types';

describe('lanAddress - Bug 1 manual LAN address resolution', () => {
  it('filters out 0.0.0.0, loopback, link-local APIPA, and broadcast IPv4 addresses', () => {
    expect(isUsableLanIpv4('0.0.0.0')).toBe(false);
    expect(isUsableLanIpv4('127.0.0.1')).toBe(false);
    expect(isUsableLanIpv4('169.254.12.34')).toBe(false);
    expect(isUsableLanIpv4('224.0.0.1')).toBe(false);
    expect(isUsableLanIpv4('192.168.1.255')).toBe(false);
    expect(isUsableLanIpv4('not-an-ip')).toBe(false);

    expect(isUsableLanIpv4('192.168.1.42')).toBe(true);
    expect(isUsableLanIpv4('10.20.30.40')).toBe(true);
    expect(isUsableLanIpv4('172.16.0.5')).toBe(true);
  });

  it('sanitizes persisted listenAddr values and strips legacy 0.0.0.0:4000 / *:4000', () => {
    expect(sanitizePersistedListenAddr('0.0.0.0:4000')).toBe('');
    expect(sanitizePersistedListenAddr('192.168.1.42:4000')).toBe('');
    expect(sanitizePersistedListenAddr('0.0.0.0:41739')).toBe('');
    expect(sanitizePersistedListenAddr('127.0.0.1:41739')).toBe('');
    expect(sanitizePersistedListenAddr('169.254.5.6:41739')).toBe('');
    expect(sanitizePersistedListenAddr('')).toBe('');
    expect(sanitizePersistedListenAddr(undefined)).toBe('');

    expect(sanitizePersistedListenAddr('192.168.1.42:41739')).toBe('192.168.1.42:41739');
  });

  it('never initializes identity or workspace with 0.0.0.0:4000 or hardcoded :4000', async () => {
    const generated = await generateIdentityKeypair('Alice');
    expect(generated.listenAddr).toBe('');

    const wsDefault = await createInitialWorkspace('Alice');
    expect(wsDefault.identity.listenAddr).toBe('');
    expect(wsDefault.identity.listenAddr).not.toContain('0.0.0.0');
    expect(wsDefault.identity.listenAddr).not.toContain(':4000');

    const wsWithAddr = await createInitialWorkspace('Alice', '192.168.1.42:41739');
    expect(wsWithAddr.identity.listenAddr).toBe('192.168.1.42:41739');
  });

  it('reports no LAN UDP address in browser-only environments', () => {
    const res = resolveReachableLanAddresses({
      isTauri: false,
      runtimeInfo: null,
      adapters: null,
    });
    expect(res.mode).toBe('browser-only');
    expect(res.socketListening).toBe(false);
    expect(res.udpPort).toBeNull();
    expect(res.primaryAddr).toBeNull();
    expect(res.allAddrs).toEqual([]);
  });

  it('reports tauri-no-socket when native UDP listener is unbound or errored', () => {
    const res = resolveReachableLanAddresses({
      isTauri: true,
      runtimeInfo: {
        platform: 'windows',
        rustBackend: true,
        dpapiEnabled: true,
        dbPath: 'devchat.db',
        lanIp: '192.168.1.42',
        udpPort: 0,
        lanListening: false,
        lanError: 'LAN UDP socket unavailable: address in use',
      },
      adapters: null,
    });
    expect(res.mode).toBe('tauri-no-socket');
    expect(res.socketListening).toBe(false);
    expect(res.primaryAddr).toBeNull();
    expect(res.udpPort).toBeNull();
  });

  it('selects real physical LAN IP with actual bound UDP port across multiple interfaces', () => {
    const adapters: NetworkInterfaceCandidate[] = [
      {
        name: 'vEthernet (WSL)',
        description: 'IPv4 Interface (vEthernet (WSL))',
        ipv4: '172.28.16.1',
        isUp: true,
        isLoopback: false,
      },
      {
        name: 'Ethernet',
        description: 'Realtek PCIe GbE Family Controller',
        ipv4: '10.0.0.18',
        isUp: true,
        isLoopback: false,
      },
      {
        name: 'Wi-Fi',
        description: 'Intel(R) Wi-Fi 6E AX211 160MHz',
        ipv4: '192.168.1.42',
        isUp: true,
        isLoopback: false,
      },
      {
        name: 'Tailscale',
        description: 'Tailscale Tunnel',
        ipv4: '100.64.0.5',
        isUp: true,
        isLoopback: false,
      },
      {
        name: 'Loopback',
        description: 'Software Loopback Interface',
        ipv4: '127.0.0.1',
        isUp: true,
        isLoopback: true,
      },
    ];

    expect(selectLanInterface(adapters)?.ipv4).toBe('10.0.0.18');

    const res = resolveReachableLanAddresses({
      isTauri: true,
      runtimeInfo: {
        platform: 'windows',
        rustBackend: true,
        dpapiEnabled: true,
        dbPath: 'devchat.db',
        lanIp: '10.0.0.18',
        udpPort: DEVCHAT_LAN_UDP_PORT,
        lanListening: true,
        lanError: null,
      },
      adapters,
    });

    expect(res.mode).toBe('tauri-lan');
    expect(res.socketListening).toBe(true);
    expect(res.udpPort).toBe(41739);
    expect(res.primaryAddr).toBe('10.0.0.18:41739');
    expect(res.allAddrs).toEqual(['10.0.0.18:41739', '192.168.1.42:41739']);

    // RFC1918 Wi-Fi outranks non-RFC1918 physical adapter
    const wifiVsNonRfc = resolveReachableLanAddresses({
      isTauri: true,
      runtimeInfo: {
        platform: 'windows',
        rustBackend: true,
        dpapiEnabled: true,
        dbPath: 'devchat.db',
        lanIp: '192.168.1.42',
        udpPort: DEVCHAT_LAN_UDP_PORT,
        lanListening: true,
        lanError: null,
      },
      adapters: [
        {
          name: 'Cellular',
          description: 'Mobile Broadband',
          ipv4: '172.32.5.10',
          isUp: true,
          isLoopback: false,
        },
        adapters[2],
      ],
    });
    expect(wifiVsNonRfc.primaryAddr).toBe('192.168.1.42:41739');
    expect(wifiVsNonRfc.allAddrs).toEqual(['192.168.1.42:41739', '172.32.5.10:41739']);

    // Ephemeral fallback port case when primary port was occupied
    const ephemeral = resolveReachableLanAddresses({
      isTauri: true,
      runtimeInfo: {
        platform: 'windows',
        rustBackend: true,
        dpapiEnabled: true,
        dbPath: 'devchat.db',
        lanIp: '10.42.0.99',
        udpPort: 55123,
        lanListening: true,
        lanError: null,
      },
      adapters: null,
    });
    expect(ephemeral.primaryAddr).toBe('10.42.0.99:55123');
    expect(ephemeral.udpPort).toBe(55123);
  });

  it('handles disconnected LAN (only loopback/virtual/APIPA) without displaying 0.0.0.0', () => {
    const adapters: NetworkInterfaceCandidate[] = [
      {
        name: 'vEthernet (WSL)',
        description: 'Hyper-V Virtual Ethernet Adapter',
        ipv4: '172.28.16.1',
        isUp: true,
        isLoopback: false,
      },
      {
        name: 'Ethernet',
        description: 'APIPA No DHCP',
        ipv4: '169.254.18.4',
        isUp: true,
        isLoopback: false,
      },
      {
        name: 'Loopback',
        description: 'Loopback',
        ipv4: '127.0.0.1',
        isUp: true,
        isLoopback: true,
      },
    ];

    const res = resolveReachableLanAddresses({
      isTauri: true,
      runtimeInfo: {
        platform: 'windows',
        rustBackend: true,
        dpapiEnabled: true,
        dbPath: 'devchat.db',
        lanIp: null,
        udpPort: 41739,
        lanListening: true,
        lanError: null,
      },
      adapters,
    });

    expect(res.mode).toBe('tauri-no-lan');
    expect(res.socketListening).toBe(true);
    expect(res.udpPort).toBe(41739);
    expect(res.primaryAddr).toBeNull();
    expect(res.allAddrs).toEqual([]);
    expect(res.statusMessage).not.toContain('0.0.0.0');
  });
});
