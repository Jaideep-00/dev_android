import { generateIdentityKeypair } from './crypto';
import type {
  DiagnosticsCounters,
  LocalIdentity,
  RoomData,
} from './types';

export interface DiscoverableLanRoom {
  roomId: string;
  name: string;
  joinCode: string;
  hostName: string;
  hostAddr: string;
  memberCount: number;
  previewMessages: Array<{
    authorName: string;
    kind: import('./types').MessageKind;
    body: string;
  }>;
}

// No hardcoded demo rooms or fake LAN invitations.
export const DISCOVERABLE_LAN_ROOMS: DiscoverableLanRoom[] = [];

export const INITIAL_DIAGNOSTICS: DiagnosticsCounters = {
  droppedDuplicate: 0,
  droppedInvalidSignature: 0,
  droppedUnknownAuthor: 0,
  droppedRemovedAuthor: 0,
  droppedOversized: 0,
  droppedOther: 0,
  relayReceiptsForwarded: 0,
  relayReceiptsQueued: 0,
  relayReceiptsFailed: 0,
  ackIntentsPending: 0,
  ackIntentsFailed: 0,
  rejectedByReason: {},
  p2pDials: 0,
  p2pDelivered: 0,
  p2pFailed: 0,
  p2pTimeouts: 0,
  p2pQueued: 0,
  p2pQueueFull: 0,
  sendAttempts: 0,
  sendTransportErrors: 0,
  ackSent: 0,
  ackSendFailed: 0,
  ackReceived: 0,
  ackValidated: 0,
  ackRejected: 0,
  ackLatencyTotalMs: 0,
  ackLatencySamples: 0,
  ackLastLatencyMs: 0,
  spoolDeferred: 0,
  spoolDeferredOverflow: 0,
  spoolPageUnreadable: 0,
  spoolRecovered: 0,
  spoolAcked: 0,
  outboxPending: 0,
  outboxFailed: 0,
  networkChangeEvents: 0,
  networkPollDetectedChanges: 0,
  rendezvousAnnounceAttempts: 0,
  rendezvousAnnounceSuccesses: 0,
  rendezvousAnnounceFailures: 0,
  rendezvousLookupAttempts: 0,
  rendezvousLookupHits: 0,
  rendezvousLookupFailures: 0,
  relayConfigErrors: 0,
  turnStatus: 'unknown',
  stunStatus: 'unknown',
  messageTimeline: [],
  timelineDropped: 0,
};

export async function createInitialWorkspace(
  displayName: string,
  listenAddr: string = '',
): Promise<{
  identity: LocalIdentity;
  rooms: Record<string, RoomData>;
  activeRoomId: string | null;
}> {
  const cleanName = displayName.trim();

  if (!cleanName) {
    throw new Error('A display name is required.');
  }

  // Generate only this computer's identity.
  // No demo rooms, users, or messages are created.
  const identity = await generateIdentityKeypair(
    cleanName,
    listenAddr
  );

  return {
    identity,
    rooms: {},
    activeRoomId: null,
  };
}
