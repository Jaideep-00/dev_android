import { deriveAuthorId, randomRoomId, signPayload, verifyPayload } from './crypto';
import { isValidEcP256PublicJwk } from './keyExchange';
import type { LanWirePacket } from './lanChannel';
import type {
  AuthorId,
  Epoch,
  LocalIdentity,
  RoomData,
  RoomId,
  SecretScanPreferences,
} from './types';

// ---------------------------------------------------------------------------
// 12.1 Git diff & patch inspection (never executes patches automatically)
// ---------------------------------------------------------------------------

export interface GitPatchSummary {
  isPatch: boolean;
  changedFiles: string[];
  additions: number;
  deletions: number;
  hunks: number;
  hasBinaryDiff: boolean;
  previewText: string;
  destructiveWarnings: string[];
}

export function isGitDiffOrPatchFilename(filename: string): boolean {
  const lower = filename.trim().toLowerCase();
  return lower.endsWith('.patch') || lower.endsWith('.diff');
}

export function inspectGitDiffOrPatch(filename: string, bytes: Uint8Array): GitPatchSummary {
  const maxInspectBytes = Math.min(bytes.byteLength, 256 * 1024);
  const text = new TextDecoder('utf-8', { fatal: false }).decode(
    bytes.subarray(0, maxInspectBytes),
  );
  const lines = text.split(/\r?\n/);

  const looksLikeDiffContent = lines.some(
    (l) =>
      l.startsWith('diff --git ') ||
      l.startsWith('--- a/') ||
      l.startsWith('+++ b/') ||
      /^@@ -\d+(?:,\d+)? \+\d+(?:,\d+)? @@/.test(l),
  );
  const isPatch = isGitDiffOrPatchFilename(filename) || looksLikeDiffContent;
  if (!isPatch) {
    return {
      isPatch: false,
      changedFiles: [],
      additions: 0,
      deletions: 0,
      hunks: 0,
      hasBinaryDiff: false,
      previewText: '',
      destructiveWarnings: [],
    };
  }

  const changedFilesSet = new Set<string>();
  const destructiveWarnings: string[] = [];
  let additions = 0;
  let deletions = 0;
  let hunks = 0;
  let hasBinaryDiff = false;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line.startsWith('diff --git ')) {
      const m = /^diff --git a\/(.+?) b\/(.+)$/.exec(line);
      if (m) changedFilesSet.add(m[2]);
    } else if (line.startsWith('+++ b/')) {
      changedFilesSet.add(line.slice(6).trim());
    } else if (line === '+++ /dev/null') {
      destructiveWarnings.push('Deletes one or more repository files (+++ /dev/null).');
    } else if (line.startsWith('deleted file mode')) {
      destructiveWarnings.push('Contains deleted file mode entries.');
    } else if (line.startsWith('GIT binary patch')) {
      hasBinaryDiff = true;
      destructiveWarnings.push('Contains a GIT binary patch; inspect before applying manually.');
    } else if (/^@@ -\d+(?:,\d+)? \+\d+(?:,\d+)? @@/.test(line)) {
      hunks += 1;
    } else if (line.startsWith('+') && !line.startsWith('+++ ')) {
      additions += 1;
      if (/\b(rm\s+-rf|DROP\s+TABLE|TRUNCATE\s+TABLE|DELETE\s+FROM)\b/i.test(line)) {
        destructiveWarnings.push('Added line contains a potentially destructive shell or SQL command.');
      }
    } else if (line.startsWith('-') && !line.startsWith('--- ')) {
      deletions += 1;
    }
  }

  if (deletions > 50 && deletions > additions * 2) {
    destructiveWarnings.push(`Large deletion ratio detected (${deletions} lines removed vs ${additions} added).`);
  }

  const uniqueWarnings = Array.from(new Set(destructiveWarnings));
  const previewLines = lines.slice(0, 36);
  let previewText = previewLines.join('\n');
  if (previewText.length > 3500) {
    previewText = `${previewText.slice(0, 3500)}\n…`;
  } else if (lines.length > 36) {
    previewText = `${previewText}\n… (${lines.length - 36} more lines)`;
  }

  return {
    isPatch: true,
    changedFiles: Array.from(changedFilesSet).slice(0, 32),
    additions,
    deletions,
    hunks,
    hasBinaryDiff,
    previewText,
    destructiveWarnings: uniqueWarnings,
  };
}

// ---------------------------------------------------------------------------
// 12.2 Local secret & .env detection (strictly on-device; never externalized)
// ---------------------------------------------------------------------------

export const DEFAULT_SECRET_SCAN_PREFS: SecretScanPreferences = {
  enabled: true,
  detectEnvFiles: true,
};

export const SECRET_SCAN_DISCLAIMER =
  'On-device pattern detector only (never uploads content externally). Best-effort heuristics — review sensitive files manually.';

export interface SecretFinding {
  category: 'env_file' | 'private_key' | 'api_key' | 'token' | 'credentials';
  label: string;
  sampleRedacted: string;
}

export interface SecretScanResult {
  hasWarnings: boolean;
  findings: SecretFinding[];
  disclaimer: string;
}

function redactSecretSample(raw: string): string {
  const clean = raw.replace(/[\x00-\x1f\x7f]/g, '').trim();
  if (clean.length <= 8) return '****';
  return `${clean.slice(0, 4)}****${clean.slice(-4)}`;
}

const SECRET_RULES: Array<{
  category: SecretFinding['category'];
  label: string;
  regex: RegExp;
}> = [
  {
    category: 'private_key',
    label: 'Private key PEM block',
    regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/,
  },
  {
    category: 'api_key',
    label: 'AWS access key ID',
    regex: /\bAKIA[0-9A-Z]{16}\b/,
  },
  {
    category: 'token',
    label: 'GitHub personal access token',
    regex: /\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b/,
  },
  {
    category: 'token',
    label: 'GitLab access token',
    regex: /\bglpat-[A-Za-z0-9\-_]{20,}\b/,
  },
  {
    category: 'api_key',
    label: 'Provider secret key (sk- / AIza)',
    regex: /\b(?:sk-(?:ant-|proj-|live_|test_)?[A-Za-z0-9\-_]{16,}|AIza[0-9A-Za-z\-_]{35})\b/,
  },
  {
    category: 'token',
    label: 'Slack or Bearer JWT token',
    regex: /\bxox[baprs]-[A-Za-z0-9-]{12,}\b|\bBearer\s+eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\b/i,
  },
  {
    category: 'credentials',
    label: 'Hardcoded secret / password / database URI assignment',
    regex: /\b(?:API_KEY|SECRET_KEY|ACCESS_TOKEN|AUTH_TOKEN|PRIVATE_KEY|DB_PASSWORD|PASSWORD|JWT_SECRET)\s*[:=]\s*['"]?[A-Za-z0-9\/_+=-]{8,}['"]?|[a-zA-Z]+:\/\/[^:\s/@]+:[^@\s]{4,}@[^\s/]+/i,
  },
];

const SENSITIVE_FILENAME_PATTERNS = [
  /(^|[/\\])\.env(\..+)?$/i,
  /(^|[/\\])(id_rsa|id_ed25519|id_ecdsa)(\.pub)?$/i,
  /\.(pem|key|p12|pfx|keystore)$/i,
  /(^|[/\\])secrets?\.(json|ya?ml|toml)$/i,
];

/**
 * Scans text or file names/samples locally on-device for common API keys,
 * tokens, private keys, and `.env` / credential files before sending.
 */
export function scanForSensitiveSecrets(params: {
  text?: string;
  filename?: string;
  fileTextSample?: string;
  prefs?: SecretScanPreferences;
}): SecretScanResult {
  const prefs = params.prefs ?? DEFAULT_SECRET_SCAN_PREFS;
  if (!prefs.enabled) {
    return { hasWarnings: false, findings: [], disclaimer: SECRET_SCAN_DISCLAIMER };
  }

  const findings: SecretFinding[] = [];
  const seenLabels = new Set<string>();

  if (prefs.detectEnvFiles && params.filename) {
    const fn = params.filename.trim();
    if (SENSITIVE_FILENAME_PATTERNS.some((rx) => rx.test(fn))) {
      seenLabels.add('env_file');
      findings.push({
        category: 'env_file',
        label: 'Sensitive environment or key file (.env / key material)',
        sampleRedacted: fn.split(/[/\\]/).pop() || '.env',
      });
    }
  }

  const combinedText = [params.text ?? '', params.fileTextSample ?? '']
    .filter(Boolean)
    .join('\n')
    .slice(0, 256 * 1024);

  if (combinedText) {
    for (const rule of SECRET_RULES) {
      const match = rule.regex.exec(combinedText);
      if (match && !seenLabels.has(rule.label)) {
        seenLabels.add(rule.label);
        findings.push({
          category: rule.category,
          label: rule.label,
          sampleRedacted: redactSecretSample(match[0]),
        });
      }
    }
  }

  return {
    hasWarnings: findings.length > 0,
    findings,
    disclaimer: SECRET_SCAN_DISCLAIMER,
  };
}

// ---------------------------------------------------------------------------
// 12.4 Localhost server sharing (explicit approval, bounded scope, no 0.0.0.0)
// ---------------------------------------------------------------------------

export type LocalhostShareRequestPacket = Extract<LanWirePacket, { type: 'localhost_share_request' }>;
export type LocalhostShareResponsePacket = Extract<LanWirePacket, { type: 'localhost_share_response' }>;
export type LocalhostShareRevokePacket = Extract<LanWirePacket, { type: 'localhost_share_revoke' }>;

export interface LocalhostShareSession {
  shareId: string;
  roomId: RoomId;
  hostId: AuthorId;
  peerId: AuthorId;
  port: number;
  durationMinutes: number;
  scope: 'room_members_only' | 'selected_peer';
  label: string;
  bindAddress: '127.0.0.1';
  status: 'pending_approval' | 'active' | 'declined' | 'revoked' | 'expired';
  createdAtMs: number;
  expiresAtMs: number;
}

export function validateLocalhostShareInputs(params: {
  port: number;
  durationMinutes: number;
  label: string;
  bindAllInterfaces?: boolean;
}): { ok: true; label: string } | { ok: false; error: string } {
  if (params.bindAllInterfaces) {
    return {
      ok: false,
      error: 'Exposing all local network interfaces (0.0.0.0) is blocked by default.',
    };
  }
  if (!Number.isSafeInteger(params.port) || params.port < 1024 || params.port > 65535) {
    return { ok: false, error: 'Port must be an unprivileged local TCP port between 1024 and 65535.' };
  }
  if (
    !Number.isSafeInteger(params.durationMinutes) ||
    params.durationMinutes < 1 ||
    params.durationMinutes > 120
  ) {
    return { ok: false, error: 'Duration must be between 1 and 120 minutes (no persistent public tunnels).' };
  }
  const cleanLabel = params.label.replace(/[\x00-\x1f\x7f]/g, '').trim();
  if (!cleanLabel || cleanLabel.length > 128) {
    return { ok: false, error: 'Service label must be 1 to 128 characters.' };
  }
  return { ok: true, label: cleanLabel };
}

function canonicalLocalhostSharePayload(
  pkt:
    | Omit<LocalhostShareRequestPacket, 'signatureHex'>
    | Omit<LocalhostShareResponsePacket, 'signatureHex'>
    | Omit<LocalhostShareRevokePacket, 'signatureHex'>,
): string {
  if (pkt.type === 'localhost_share_request') {
    return [
      'devchat-lh-req-v1',
      pkt.roomId,
      pkt.senderId,
      pkt.targetId,
      pkt.shareId,
      String(pkt.port),
      String(pkt.durationMinutes),
      pkt.scope,
      pkt.label,
      String(pkt.epoch),
    ].join(':');
  }
  if (pkt.type === 'localhost_share_response') {
    return [
      'devchat-lh-resp-v1',
      pkt.roomId,
      pkt.senderId,
      pkt.targetId,
      pkt.shareId,
      String(pkt.approved),
      String(pkt.port),
      String(pkt.durationMinutes),
      pkt.scope,
      String(pkt.epoch),
    ].join(':');
  }
  return [
    'devchat-lh-revoke-v1',
    pkt.roomId,
    pkt.senderId,
    pkt.targetId,
    pkt.shareId,
    String(pkt.epoch),
    pkt.reason ?? '',
  ].join(':');
}

export async function buildLocalhostShareRequest(params: {
  room: RoomData;
  senderIdentity: LocalIdentity;
  targetId: AuthorId;
  port: number;
  durationMinutes: number;
  scope?: 'room_members_only' | 'selected_peer';
  label: string;
  shareId?: string;
}): Promise<LocalhostShareRequestPacket> {
  const checked = validateLocalhostShareInputs({
    port: params.port,
    durationMinutes: params.durationMinutes,
    label: params.label,
  });
  if (!checked.ok) throw new Error(checked.error);
  if (params.senderIdentity.authorId === params.targetId) {
    throw new Error('Cannot send localhost share request to yourself.');
  }
  const shareId = params.shareId ?? randomRoomId();
  const scope = params.scope ?? 'selected_peer';
  const unsigned: Omit<LocalhostShareRequestPacket, 'signatureHex'> = {
    type: 'localhost_share_request',
    senderId: params.senderIdentity.authorId,
    targetId: params.targetId,
    roomId: params.room.roomId,
    shareId,
    port: params.port,
    durationMinutes: params.durationMinutes,
    scope,
    label: checked.label,
    epoch: params.room.currentEpoch,
  };
  const signatureHex = await signPayload(
    params.senderIdentity.privateKeyJwk,
    canonicalLocalhostSharePayload(unsigned),
  );
  return { ...unsigned, signatureHex };
}

export async function buildLocalhostShareResponse(params: {
  room: RoomData;
  senderIdentity: LocalIdentity;
  request: Pick<LocalhostShareRequestPacket, 'senderId' | 'shareId' | 'port' | 'durationMinutes' | 'scope'>;
  approved: boolean;
}): Promise<LocalhostShareResponsePacket> {
  const unsigned: Omit<LocalhostShareResponsePacket, 'signatureHex'> = {
    type: 'localhost_share_response',
    senderId: params.senderIdentity.authorId,
    targetId: params.request.senderId,
    roomId: params.room.roomId,
    shareId: params.request.shareId,
    approved: params.approved,
    port: params.request.port,
    durationMinutes: params.request.durationMinutes,
    scope: params.request.scope,
    epoch: params.room.currentEpoch,
  };
  const signatureHex = await signPayload(
    params.senderIdentity.privateKeyJwk,
    canonicalLocalhostSharePayload(unsigned),
  );
  return { ...unsigned, signatureHex };
}

export async function buildLocalhostShareRevoke(params: {
  room: RoomData;
  senderIdentity: LocalIdentity;
  targetId: AuthorId;
  shareId: string;
  reason?: string;
}): Promise<LocalhostShareRevokePacket> {
  const unsigned: Omit<LocalhostShareRevokePacket, 'signatureHex'> = {
    type: 'localhost_share_revoke',
    senderId: params.senderIdentity.authorId,
    targetId: params.targetId,
    roomId: params.room.roomId,
    shareId: params.shareId,
    epoch: params.room.currentEpoch,
    ...(params.reason ? { reason: params.reason } : {}),
  };
  const signatureHex = await signPayload(
    params.senderIdentity.privateKeyJwk,
    canonicalLocalhostSharePayload(unsigned),
  );
  return { ...unsigned, signatureHex };
}

export async function verifyLocalhostSharePacket(params: {
  room: RoomData;
  localAuthorId: AuthorId;
  packet: LocalhostShareRequestPacket | LocalhostShareResponsePacket | LocalhostShareRevokePacket;
}): Promise<boolean> {
  const { room, localAuthorId, packet } = params;
  if (packet.roomId !== room.roomId) return false;
  if (packet.targetId !== localAuthorId) return false;
  if (packet.epoch !== room.currentEpoch) return false;

  const sender = room.members[packet.senderId];
  if (!sender || sender.status !== 'active' || !isValidEcP256PublicJwk(sender.publicKeyJwk)) {
    return false;
  }
  if (sender.removedEpoch !== undefined && packet.epoch >= sender.removedEpoch) {
    return false;
  }
  if ((await deriveAuthorId(sender.publicKeyJwk)) !== packet.senderId) {
    return false;
  }
  return verifyPayload(
    sender.publicKeyJwk,
    canonicalLocalhostSharePayload(packet),
    packet.signatureHex,
  );
}

// ---------------------------------------------------------------------------
// 12.5 Lab Mode (role-based announcements & submissions)
// ---------------------------------------------------------------------------

export type LabControlPacket = Extract<LanWirePacket, { type: 'lab_control' }>;

export function canManageLabAnnouncements(room: RoomData, actorId: AuthorId): boolean {
  const member = room.members[actorId];
  if (!member || member.status !== 'active') return false;
  return member.role === 'owner' || member.role === 'teacher';
}

function canonicalLabControlPayload(fields: Omit<LabControlPacket, 'signatureHex'>): string {
  return [
    'devchat-lab-ctl-v1',
    fields.roomId,
    fields.senderId,
    fields.action,
    String(fields.enabled ?? ''),
    fields.targetMemberId ?? '',
    fields.targetRole ?? '',
    fields.submissionMsgId ?? '',
    fields.status ?? '',
    String(fields.epoch),
  ].join(':');
}

export async function buildLabControlPacket(params: {
  room: RoomData;
  senderIdentity: LocalIdentity;
  action: LabControlPacket['action'];
  enabled?: boolean;
  targetMemberId?: AuthorId;
  targetRole?: 'teacher' | 'member';
  submissionMsgId?: string;
  status?: 'submitted' | 'reviewed';
}): Promise<LabControlPacket> {
  const { room, senderIdentity, action } = params;
  if ((action === 'toggle_lab' || action === 'set_role') && senderIdentity.authorId !== room.ownerId) {
    throw new Error('Only the room owner can configure Lab Mode or assign teacher roles.');
  }
  if (action === 'review_submission' && !canManageLabAnnouncements(room, senderIdentity.authorId)) {
    throw new Error('Only room owners or teachers can mark lab submissions as reviewed.');
  }
  const unsigned: Omit<LabControlPacket, 'signatureHex'> = {
    type: 'lab_control',
    senderId: senderIdentity.authorId,
    roomId: room.roomId,
    action,
    ...(params.enabled !== undefined ? { enabled: params.enabled } : {}),
    ...(params.targetMemberId !== undefined ? { targetMemberId: params.targetMemberId } : {}),
    ...(params.targetRole !== undefined ? { targetRole: params.targetRole } : {}),
    ...(params.submissionMsgId !== undefined ? { submissionMsgId: params.submissionMsgId } : {}),
    ...(params.status !== undefined ? { status: params.status } : {}),
    epoch: room.currentEpoch,
  };
  const signatureHex = await signPayload(
    senderIdentity.privateKeyJwk,
    canonicalLabControlPayload(unsigned),
  );
  return { ...unsigned, signatureHex };
}

export async function verifyAndApplyLabControlPacket(params: {
  room: RoomData;
  packet: LabControlPacket;
  nowMs?: number;
}): Promise<{ ok: true; room: RoomData } | { ok: false; error: string }> {
  const { room, packet } = params;
  const nowMs = params.nowMs ?? Date.now();
  if (packet.roomId !== room.roomId) {
    return { ok: false, error: 'Lab control belongs to a different room.' };
  }
  if (packet.epoch !== room.currentEpoch) {
    return { ok: false, error: 'Lab control epoch mismatch.' };
  }
  const sender = room.members[packet.senderId];
  if (!sender || sender.status !== 'active' || !isValidEcP256PublicJwk(sender.publicKeyJwk)) {
    return { ok: false, error: 'Lab control sender is not an active member.' };
  }
  if ((await deriveAuthorId(sender.publicKeyJwk)) !== packet.senderId) {
    return { ok: false, error: 'Lab control sender identity mismatch.' };
  }
  const sigValid = await verifyPayload(
    sender.publicKeyJwk,
    canonicalLabControlPayload(packet),
    packet.signatureHex,
  );
  if (!sigValid) {
    return { ok: false, error: 'Invalid lab control signature.' };
  }

  if (packet.action === 'toggle_lab') {
    if (packet.senderId !== room.ownerId) {
      return { ok: false, error: 'Only the room owner may toggle Lab Mode.' };
    }
    return {
      ok: true,
      room: { ...room, labModeEnabled: Boolean(packet.enabled) },
    };
  }

  if (packet.action === 'set_role') {
    if (packet.senderId !== room.ownerId) {
      return { ok: false, error: 'Only the room owner may assign teacher roles.' };
    }
    if (!packet.targetMemberId || !packet.targetRole || packet.targetMemberId === room.ownerId) {
      return { ok: false, error: 'Invalid role update target.' };
    }
    const target = room.members[packet.targetMemberId];
    if (!target || target.status !== 'active') {
      return { ok: false, error: 'Target member is not active.' };
    }
    return {
      ok: true,
      room: {
        ...room,
        members: {
          ...room.members,
          [target.id]: { ...target, role: packet.targetRole },
        },
      },
    };
  }

  if (packet.action === 'review_submission') {
    if (!canManageLabAnnouncements(room, packet.senderId)) {
      return { ok: false, error: 'Only owners or teachers may review lab submissions.' };
    }
    if (!packet.submissionMsgId) {
      return { ok: false, error: 'Missing submission message ID.' };
    }
    const msg = room.messages[packet.submissionMsgId];
    if (!msg || msg.kind.type !== 'lab_submission') {
      return { ok: false, error: 'Submission message not found.' };
    }
    const nextStatus = packet.status ?? 'reviewed';
    return {
      ok: true,
      room: {
        ...room,
        messages: {
          ...room.messages,
          [msg.id]: {
            ...msg,
            kind: { ...msg.kind, status: nextStatus },
          },
        },
        labSubmissions: {
          ...(room.labSubmissions ?? {}),
          [msg.id]: {
            status: nextStatus,
            reviewerId: packet.senderId,
            reviewedAtMs: nowMs,
          },
        },
      },
    };
  }

  return { ok: false, error: 'Unknown lab control action.' };
}
