import { get, send, type Json } from './api';

export type OperationTabId = 'deauth' | 'uncloak' | 'handshake' | 'pmkid' | 'beacon' | 'evil-twin';
export type WorkbenchId = 'disruption' | 'key-audit' | 'rf-stress';
export type OpsStep = { label: string; state: 'pending' | 'active' | 'done' | 'failed' };
export type PassiveModuleLink = { id: string; label: string };
export type OpsStory = {
  finding: string;
  action: string;
  verify: string;
  sourceModule: PassiveModuleLink;
  verifyModules: ReadonlyArray<PassiveModuleLink>;
};
export type OpsWorkbench = {
  id: WorkbenchId;
  label: string;
  blurb: string;
  shieldHint: string;
  operations: ReadonlyArray<{ id: OperationTabId; label: string }>;
};

export const WORKBENCHES: readonly OpsWorkbench[] = [
  {
    id: 'key-audit',
    label: 'WPA2 Key Audit',
    blurb: 'Validate WPA2-PSK posture flagged in Inspector via 4-way handshake or PMKID.',
    shieldHint: 'Audit WPA2/PMF posture in Inspector, then verify passphrase resilience here',
    operations: [
      { id: 'handshake', label: '4-Way Handshake' },
      { id: 'pmkid', label: 'Clientless PMKID' },
    ],
  },
  {
    id: 'disruption',
    label: 'Link & Concealment Audit',
    blurb: 'Test 802.11w PMF resilience against deauth or validate hidden-SSID exposure.',
    shieldHint: 'Verify reconnects in Spotter & Tracker or revealed names in Whistleblower',
    operations: [
      { id: 'deauth', label: 'PMF Deauth Check' },
      { id: 'uncloak', label: 'Hidden-SSID Reveal' },
    ],
  },
  {
    id: 'rf-stress',
    label: 'Detector & Rogue-AP Stress',
    blurb: 'Stress-test Lookout flood detection or simulate a rogue AP for Inspector.',
    shieldHint: 'Verify live anomaly alerts in Lookout & downgrade findings in Inspector',
    operations: [
      { id: 'beacon', label: 'Beacon Flood Stress' },
      { id: 'evil-twin', label: 'Rogue AP Simulation' },
    ],
  },
];

const OPERATION_STORIES: Record<OperationTabId, OpsStory> = {
  handshake: {
    finding: 'Inspector observed a WPA2-PSK AP (confirm AKM suites and PMF posture first).',
    action: 'Passively capture EAPOL M1–M4 on client reconnect, then test passphrase strength offline.',
    verify: 'Review AP posture in Inspector or replay the saved capture in Saved results.',
    sourceModule: { id: 'inspector', label: 'Inspector' },
    verifyModules: [
      { id: 'inspector', label: 'Inspector' },
      { id: 'saved-results', label: 'Saved results' },
    ],
  },
  pmkid: {
    finding: 'Inspector observed a WPA2-PSK AP that may expose a PMKID without an active client.',
    action: 'Capture scoped RSN PMKID frames, convert to .22000 hashes, and verify passphrase resilience.',
    verify: 'Cross-check AP security findings and advertised RSN fields in Inspector.',
    sourceModule: { id: 'inspector', label: 'Inspector' },
    verifyModules: [
      { id: 'inspector', label: 'Inspector' },
    ],
  },
  deauth: {
    finding: 'Spotter observed an active client link; check Inspector for 802.11w PMF protection.',
    action: 'Transmit bounded deauth frames and hold passive capture on the channel for 10 seconds.',
    verify: 'Confirm client drop/reconnect in Spotter & Tracker (PMF Required should resist).',
    sourceModule: { id: 'spotter', label: 'Spotter' },
    verifyModules: [
      { id: 'spotter', label: 'Spotter' },
      { id: 'tracker', label: 'Tracker' },
      { id: 'inspector', label: 'Inspector' },
    ],
  },
  uncloak: {
    finding: 'Whistleblower flagged a hidden AP with an observed client attached.',
    action: 'Prompt a brief client reconnect and hold passive capture for 10 seconds to catch the SSID.',
    verify: 'Confirm the revealed SSID, frame evidence, and confidence score in Whistleblower.',
    sourceModule: { id: 'whistleblower', label: 'Whistleblower' },
    verifyModules: [
      { id: 'whistleblower', label: 'Whistleblower' },
      { id: 'spotter', label: 'Spotter' },
    ],
  },
  beacon: {
    finding: 'Lookout tracks rolling beacon density to classify beacon-flood anomalies.',
    action: 'Broadcast controlled lab beacons on an isolated channel to stress-test flood detection.',
    verify: 'Stop the flood and inspect anomaly classification and channel load in Lookout.',
    sourceModule: { id: 'lookout', label: 'Lookout' },
    verifyModules: [
      { id: 'lookout', label: 'Lookout' },
      { id: 'inspector', label: 'Inspector' },
    ],
  },
  'evil-twin': {
    finding: 'Inspector audits ESS groups for open or weaker rogue APs cloning a network name.',
    action: 'Host a controlled open lab AP, DHCP pool, and JSON portal on a separate AP interface.',
    verify: 'Inspect station leases here and verify downgrade or rogue-AP alerts in Inspector.',
    sourceModule: { id: 'inspector', label: 'Inspector' },
    verifyModules: [
      { id: 'inspector', label: 'Inspector' },
      { id: 'spotter', label: 'Spotter' },
    ],
  },
};

export function operationStory(operation: string): OpsStory | null {
  const tab = operationTabForActive(operation);
  return tab ? OPERATION_STORIES[tab] : null;
}
export type OpsTool = { name: string; available: boolean; path?: string | null };
export type OpsCache = { path: string | null; available: boolean; modifiedAt: number; entries: number; error?: string | null };
export type OpsOperation = { id: string; label: string; ready: boolean; missing: string[] };
export type OpsInterface = {
  name: string;
  up: boolean;
  loopback: boolean;
  virtual: boolean;
  ipv4Addresses?: string[];
};
export type OpsCapabilities = {
  operationsEnabled: boolean;
  tools: OpsTool[];
  operations: OpsOperation[];
  monitorInterfaces: string[];
  interfaces: OpsInterface[];
  caches: { accessPoints: OpsCache; lanHosts: OpsCache };
  wordlist: { path: string | null; available: boolean };
  capture: Json;
  activeOperation: string | null;
  activeOperationId?: string | null;
  generatedAt: number;
};
export type OperationHistoryEntry = {
  id: string;
  operation: string;
  target: string | null;
  interfaceName: string | null;
  startedAt: string;
  endedAt: string;
  durationMs: number;
  outcome: string;
  success: boolean;
};
export type OpsLaunchIntent = {
  id: number;
  tab: OperationTabId;
  targetId?: string;
  apId?: string;
  apBssid?: string;
  clientMac?: string;
  ssid?: string;
  channel?: number;
  frequencyMhz?: number;
};

export type LanHostEntry = {
  ip: string;
  mac: string;
  vendor?: string;
  wirelessMatched?: boolean;
  targetId?: string | null;
  apSsid?: string | null;
  channel?: number | null;
  rssi?: number | null;
};

export type LanHostsReport = {
  available: boolean;
  hosts: LanHostEntry[];
  error?: string | null;
};

export type ExtractedPmkid = {
  pmkid: string;
  apBssid: string;
  stationMac: string;
  essid?: string;
};

export type ConnectedStation = {
  mac: string;
  connectedAt?: string;
};

export type DhcpLease = {
  ip: string;
  mac: string;
  hostname?: string;
  expiresAtEpochSeconds?: number;
};

export type OpsTarget = {
  id: string;
  mac: string;
  type?: string;
  vendor?: string;
  label?: string;
  rssi?: number;
  apId?: string;
  apBssid?: string;
  apSsid?: string | null;
  channel?: number;
  frequencyMhz?: number;
  evidenceSource?: string;
  lastSeen?: number;
  sessionId?: string;
  apSecurity?: string | null;
  pmfStatus?: string | null;
  akmSuites?: string[];
  dfsChannel?: boolean;
  lanIp?: string | null;
  lanHostname?: string | null;
};
export type ObservedAp = {
  bssid: string;
  ssid?: string | null;
  ssidHidden?: boolean;
  channel?: number;
  band?: string;
  frequencyMhz?: number;
  clients?: string[];
  stationCount?: number | null;
  lastSeen?: number;
  security?: string | null;
  managementFrameProtection?: string | null;
  akmSuites?: string[];
  rssiDbm?: number | null;
  dfsChannel?: boolean;
};
export type InspectorReport = { accessPoints?: ObservedAp[] };
export type OpsStatus = {
  running?: boolean;
  stage?: string;
  phase?: string;
  remainingSeconds?: number | null;
  elapsedSeconds?: number;
  command?: string;
  output?: string;
  error?: string | null;
  tool?: string;
  beaconSeen?: boolean;
  observedMessages?: number[];
  verifiable?: boolean;
  verifiablePair?: string | null;
  peerMac?: string | null;
  eapolFrames?: number;
  pmkidCount?: number;
  eapolPairCount?: number;
  verifiedCount?: number;
  ssidCount?: number;
  connectedStations?: ConnectedStation[];
  dhcpLeases?: DhcpLease[];
  credentials?: Array<{ time: string; client: string; username: string; password: string }>;
  [key: string]: unknown;
};

export const opsApi = {
  capabilities: (signal?: AbortSignal) => get<OpsCapabilities>('/api/ops/capabilities', signal),
  targets: (signal?: AbortSignal) => get<OpsTarget[]>('/api/ops/targets', signal),
  accessPoints: (signal?: AbortSignal) => get<InspectorReport>('/api/capture/access-points', signal),
  lanHosts: (signal?: AbortSignal) => get<LanHostsReport>('/api/ops/lan-hosts', signal),
  status: (operation: string, signal?: AbortSignal) => get<OpsStatus>(statusPath(operation), signal),
  start: (path: string, body: Json) => send<Json>(path, 'POST', body),
  stop: (operationId?: string | null) =>
    send<Json>('/api/ops/stop', 'POST', operationId ? { operationId } : {}),
  finishHandshake: () => send<{ finishing?: boolean }>('/api/ops/handshake/finish', 'POST', {}),
  saveHandshakeRecording: (body?: { capFilePath?: string; name?: string }) =>
    send<Json>('/api/ops/handshake/save-recording', 'POST', body ?? {}),
  finishPmkid: () => send<{ finishing?: boolean }>('/api/ops/pmkid/finish', 'POST', {}),
  verifyPmkid: (body: { wordlistPath: string; hashPath?: string; apBssid?: string }) =>
    send<Json>('/api/ops/pmkid/verify', 'POST', body),
  history: (signal?: AbortSignal) => get<OperationHistoryEntry[]>('/api/ops/history', signal),
  clearHistory: () => send<Json>('/api/ops/history', 'DELETE'),
};

export function statusPath(operation: string): string {
  if (operation === 'deauth' || operation === 'uncloak') return '/api/ops/status';
  if (operation === 'handshake' || operation === 'handshake-verify') return '/api/ops/handshake/status';
  if (operation === 'pmkid' || operation === 'pmkid-verify') return '/api/ops/pmkid/status';
  return `/api/ops/${operation}/status`;
}

export function startPath(operation: string): string {
  if (operation === 'handshake-verify') return '/api/ops/handshake/verify';
  if (operation === 'pmkid-verify') return '/api/ops/pmkid/verify';
  return `/api/ops/${operation}`;
}

export function operationReadiness(capabilities: OpsCapabilities | null, id: string): OpsOperation | undefined {
  return capabilities?.operations.find(operation => operation.id === id);
}

export function targetLabel(target: OpsTarget): string {
  const network = target.apSsid || 'hidden network';
  const channel = target.channel ? `CH ${target.channel}` : 'channel unknown';
  const frequency = target.frequencyMhz ? ` · ${target.frequencyMhz} MHz` : '';
  const owner = target.label || target.type || target.mac;
  return `${owner} · ${network} · ${channel}${frequency}`;
}

export function accessPointLabel(ap: ObservedAp): string {
  const name = ap.ssid || 'Hidden SSID';
  const channel = ap.channel ? `CH ${ap.channel}` : 'channel unknown';
  const frequency = ap.frequencyMhz ? ` · ${ap.frequencyMhz} MHz` : '';
  const clients = ap.clients?.length ? `${ap.clients.length} client${ap.clients.length === 1 ? '' : 's'}` : 'no observed clients';
  return `${name} · ${channel}${frequency} · ${clients}`;
}

export function toolSummary(capabilities: OpsCapabilities | null): string {
  if (!capabilities) return 'Checking prerequisites…';
  const ready = capabilities.operations.filter(operation => operation.ready).length;
  return `${ready}/${capabilities.operations.length} operation paths ready`;
}

export function errorMessage(error: unknown): string {
  if (error instanceof Error) return error.message;
  return String(error);
}

/**
 * Continuous operations (beacon, evil twin) answer their start request while the
 * backend keeps running. `active` is therefore the source of truth for the slot:
 * a missing status means the console has not learned the state yet, not that the
 * operation stopped.
 */
export function operationIsRunning(busy: boolean, active: string | null, status: OpsStatus | null): boolean {
  return busy || (active !== null && (status === null || !!status.running));
}

/** The operation whose status should be polled, or null when polling can stop. */
export function polledOperation(active: string | null, busy: boolean, status: OpsStatus | null): string | null {
  return active !== null && operationIsRunning(busy, active, status) ? active : null;
}

/**
 * A remounted console loses its local `active` state while the backend keeps the
 * single operation slot. Adopt that operation so status polling and Stop remain
 * reachable. Returns null when the current local operation should stand.
 */
export function adoptBackendOperation(
  backendActive: string | null | undefined,
  currentActive: string | null,
  busy: boolean,
): string | null {
  if (!backendActive || busy) return null;
  if (currentActive === backendActive) return null;
  // Network name reveal runs through the injector slot, so the backend reports it as deauth.
  if (currentActive === 'uncloak' && backendActive === 'deauth') return null;
  return backendActive;
}

export function operationTabForActive(active: string | null | undefined): OperationTabId | null {
  if (active === 'handshake-verify') return 'handshake';
  if (active === 'pmkid-verify') return 'pmkid';
  if (active === 'deauth' || active === 'uncloak' || active === 'handshake'
      || active === 'pmkid' || active === 'beacon' || active === 'evil-twin') {
    return active;
  }
  return null;
}

export function isDfsChannel(channel?: number | null, frequencyMhz?: number | null): boolean {
  if (typeof frequencyMhz === 'number') return frequencyMhz >= 5250 && frequencyMhz <= 5730;
  if (typeof channel === 'number') return (channel >= 52 && channel <= 64) || (channel >= 100 && channel <= 144);
  return false;
}

export function pskSuitabilityWarning(security?: string | null, akmSuites?: string[] | null): string | null {
  const sec = (security ?? '').toUpperCase();
  const akms = (akmSuites ?? []).map((s) => s.toUpperCase());
  const hasPsk = akms.some((s) => s === 'PSK' || s.startsWith('PSK/') || s.startsWith('FT/PSK'))
    || sec.includes('PSK');
  const hasNonPskOnly = !hasPsk && (
    akms.includes('SAE')
    || akms.includes('OWE')
    || akms.some((s) => s.includes('802.1X'))
    || sec.includes('WPA3')
    || sec.includes('OWE')
    || sec.includes('ENTERPRISE')
  );
  if (hasNonPskOnly) {
    return 'AP does not advertise WPA/WPA2-PSK; offline dictionary recovery is not applicable.';
  }
  if (sec === 'OPEN') {
    return 'Open network has no PSK handshake or PMKID exchange.';
  }
  return null;
}

export function pmfDeauthWarning(pmfStatus?: string | null): string | null {
  if (pmfStatus?.toLowerCase() === 'required') {
    return '802.11w PMF is Required; compliant stations drop unprotected deauthentication frames.';
  }
  return null;
}

export function parseSsidList(raw: string): string[] {
  return raw.split(/\r?\n/).map((line) => line.trim()).filter((line) => line.length > 0);
}

export function validRssi(rssi?: number | null): number | null {
  return typeof rssi === 'number' && Number.isFinite(rssi) && rssi <= 0 && rssi >= -120 ? rssi : null;
}

export function sortObservedAps(aps: ObservedAp[]): ObservedAp[] {
  return [...aps].sort((a, b) => {
    const rssiA = validRssi(a.rssiDbm);
    const rssiB = validRssi(b.rssiDbm);
    if (rssiA !== null && rssiB !== null && rssiA !== rssiB) return rssiB - rssiA;
    if (rssiA !== null && rssiB === null) return -1;
    if (rssiA === null && rssiB !== null) return 1;
    const namedA = Boolean(a.ssid?.trim());
    const namedB = Boolean(b.ssid?.trim());
    if (namedA !== namedB) return namedA ? -1 : 1;
    const ssidCmp = (a.ssid ?? '').localeCompare(b.ssid ?? '', undefined, { sensitivity: 'base' });
    return ssidCmp !== 0 ? ssidCmp : a.bssid.localeCompare(b.bssid);
  });
}

export function sortOpsTargets(targets: OpsTarget[]): OpsTarget[] {
  return [...targets].sort((a, b) => {
    const rssiA = validRssi(a.rssi);
    const rssiB = validRssi(b.rssi);
    if (rssiA !== null && rssiB !== null && rssiA !== rssiB) return rssiB - rssiA;
    if (rssiA !== null && rssiB === null) return -1;
    if (rssiA === null && rssiB !== null) return 1;
    const namedA = Boolean(a.apSsid?.trim());
    const namedB = Boolean(b.apSsid?.trim());
    if (namedA !== namedB) return namedA ? -1 : 1;
    const ssidCmp = (a.apSsid ?? '').localeCompare(b.apSsid ?? '', undefined, { sensitivity: 'base' });
    return ssidCmp !== 0 ? ssidCmp : a.id.localeCompare(b.id);
  });
}

export function matchesTargetFilter(query: string, fields: Array<string | number | null | undefined>): boolean {
  const needle = query.trim().toLowerCase();
  if (!needle) return true;
  return fields.some(value => value != null && String(value).toLowerCase().includes(needle));
}

/** Hidden is historical evidence; an already revealed name is no longer an uncloak candidate. */
export function uncloakCandidates(aps: ObservedAp[]): ObservedAp[] {
  return aps.filter(ap => ap.ssidHidden && !ap.ssid && (ap.clients?.length ?? 0) > 0);
}

export function evilTwinChannelSupported(channel: number): boolean {
  return Number.isInteger(channel) && (channel >= 1 && channel <= 14
    || channel >= 32 && channel <= 144 && channel % 4 === 0
    || channel >= 149 && channel <= 177 && (channel - 149) % 4 === 0);
}

export function pmkidRequestBody(params: {
  interfaceName: string;
  wordlistPath: string;
  durationSeconds: number;
  captureOnly?: boolean;
  selectedApId?: string;
  apBssid?: string;
  frequencyMhz?: number | null;
}): Json {
  const body: Json = {
    interface: params.interfaceName,
    durationSeconds: params.durationSeconds,
  };
  if (params.wordlistPath.trim()) body.wordlistPath = params.wordlistPath;
  if (params.captureOnly) body.captureOnly = true;
  if (params.selectedApId) {
    body.apId = params.selectedApId;
    return body;
  }
  const bssid = params.apBssid?.trim();
  if (bssid) body.apBssid = bssid;
  if (typeof params.frequencyMhz === 'number' && Number.isInteger(params.frequencyMhz) && params.frequencyMhz > 0) {
    body.frequencyMhz = params.frequencyMhz;
  }
  return body;
}

export function evilTwinAddressSummary(interfaces: OpsInterface[] | undefined, ifaceName: string) {
  const trimmed = ifaceName.trim();
  const match = trimmed ? interfaces?.find(item => item.name === trimmed) : undefined;
  const addresses = match?.ipv4Addresses ?? [];
  return {
    found: !!match,
    up: !!match?.up,
    addresses,
    hasPortalAddress: addresses.includes('10.0.0.1'),
  };
}

export function formatHistoryDuration(durationMs: number): string {
  if (!Number.isFinite(durationMs) || durationMs < 0) return '—';
  if (durationMs < 1000) return `${Math.round(durationMs)} ms`;
  return `${(durationMs / 1000).toFixed(1)} s`;
}

export function isLocallyAdministeredMac(mac?: string | null): boolean {
  if (!mac) return false;
  const match = /^([0-9a-f]{2})(?::[0-9a-f]{2}){5}$/i.exec(mac.trim());
  if (!match) return false;
  const first = Number.parseInt(match[1], 16);
  return (first & 1) === 0 && (first & 2) !== 0;
}

export function workbenchForOperation(op: OperationTabId): WorkbenchId {
  return WORKBENCHES.find(wb => wb.operations.some(item => item.id === op))?.id ?? 'key-audit';
}

export function workbenchReadiness(capabilities: OpsCapabilities | null, workbenchId: WorkbenchId) {
  const ops = WORKBENCHES.find(wb => wb.id === workbenchId)?.operations ?? [];
  const readyCount = ops.filter(item => operationReadiness(capabilities, item.id)?.ready).length;
  return {
    readyCount,
    total: ops.length,
    allReady: ops.length > 0 && readyCount === ops.length,
    anyReady: readyCount > 0,
  };
}

function buildSteps(
  labels: readonly [string, string, string, string],
  doneCount: number,
  activeIdx: number | null,
  failedIdx: number | null,
): OpsStep[] {
  return labels.map((label, idx) => ({
    label,
    state: failedIdx === idx ? 'failed' : idx < doneCount ? 'done' : activeIdx === idx ? 'active' : 'pending',
  }));
}

export function operationSteps(
  operation: string,
  status: OpsStatus | null,
  result: Json | null,
  isRunning: boolean,
  uncloakRemaining?: number | null,
  uncloakRevealed?: boolean,
): OpsStep[] {
  const hasError = Boolean(status?.error || result?.error);
  switch (operation) {
    case 'deauth': {
      const labels = ['Target', 'Tune & Inject', '10s Hold', 'Complete'] as const;
      if (result && result.success === false || hasError) return buildSteps(labels, 1, null, 1);
      if (result?.success) return buildSteps(labels, 4, null, null);
      if (isRunning) return buildSteps(labels, 1, 1, null);
      return buildSteps(labels, 0, null, null);
    }
    case 'uncloak': {
      const labels = ['Hidden AP', 'Deauth', '10s Watch', 'Revealed'] as const;
      if (uncloakRevealed) return buildSteps(labels, 4, null, null);
      if (hasError) return buildSteps(labels, 1, null, 1);
      if (typeof uncloakRemaining === 'number' && uncloakRemaining > 0) return buildSteps(labels, 2, 2, null);
      if (uncloakRemaining === 0) return buildSteps(labels, 3, null, null);
      if (isRunning) return buildSteps(labels, 1, 1, null);
      if (result) return buildSteps(labels, 2, 2, null);
      return buildSteps(labels, 0, null, null);
    }
    case 'handshake-verify': {
      const labels = ['Tune', 'Beacon', 'EAPOL', 'Verify PSK'] as const;
      if (result && typeof result.vulnerable === 'boolean') return buildSteps(labels, 4, null, null);
      if (hasError) return buildSteps(labels, 3, null, 3);
      if (isRunning || status?.running) return buildSteps(labels, 3, 3, null);
      return buildSteps(labels, 3, null, null);
    }
    case 'handshake': {
      const labels = ['Tune', 'Beacon', 'EAPOL', 'Verify PSK'] as const;
      const observed = Array.isArray(status?.observedMessages) ? status.observedMessages.length : 0;
      if (result) {
        if (result.handshakeDetected || result.verifiable) return buildSteps(labels, 3, null, null);
        return buildSteps(labels, status?.beaconSeen ? 2 : 1, null, 2);
      }
      if (hasError) return buildSteps(labels, status?.beaconSeen ? 2 : 0, null, status?.beaconSeen ? 2 : 0);
      if (isRunning) {
        if (status?.beaconSeen || observed > 0 || status?.verifiable) return buildSteps(labels, 2, 2, null);
        const stage = (status?.stage ?? '').toLowerCase();
        if (stage.includes('beacon') || stage.includes('ready')) return buildSteps(labels, 1, 1, null);
        return buildSteps(labels, 0, 0, null);
      }
      return buildSteps(labels, 0, null, null);
    }
    case 'pmkid-verify': {
      const labels = ['Configure', 'Capture', 'Extract', 'Verify PSK'] as const;
      if (result && typeof result.vulnerable === 'boolean') return buildSteps(labels, 4, null, null);
      if (hasError) return buildSteps(labels, 3, null, 3);
      if (isRunning || status?.running) return buildSteps(labels, 3, 3, null);
      return buildSteps(labels, 3, null, null);
    }
    case 'pmkid': {
      const labels = ['Configure', 'Capture', 'Extract', 'Verify PSK'] as const;
      if (result) {
        if (result.captured) return buildSteps(labels, result.verificationSkipped ? 3 : 4, null, null);
        return buildSteps(labels, 2, null, 2);
      }
      if (hasError) return buildSteps(labels, 1, null, 1);
      if (status?.phase === 'VERIFYING') return buildSteps(labels, 3, 3, null);
      if (status?.phase === 'CONVERTING') return buildSteps(labels, 2, 2, null);
      if (status?.phase === 'CAPTURING' || isRunning) return buildSteps(labels, 1, 1, null);
      return buildSteps(labels, 0, null, null);
    }
    case 'beacon': {
      const labels = ['Configure', 'Start Tool', 'Flooding', 'Stopped'] as const;
      if (hasError) return buildSteps(labels, 1, null, 1);
      if (status?.running || (result?.running && status?.running !== false)) return buildSteps(labels, 2, 2, null);
      if (isRunning) return buildSteps(labels, 1, 1, null);
      if (result || status) return buildSteps(labels, 4, null, null);
      return buildSteps(labels, 0, null, null);
    }
    case 'evil-twin': {
      const labels = ['Configure', 'AP & DHCP', 'Portal Active', 'Stopped'] as const;
      if (hasError) return buildSteps(labels, 1, null, 1);
      if (status?.running || (result?.running && status?.running !== false)) {
        return (status?.stage ?? '').toLowerCase().includes('portal active')
          ? buildSteps(labels, 2, 2, null)
          : buildSteps(labels, 1, 1, null);
      }
      if (isRunning) return buildSteps(labels, 1, 1, null);
      if (result || status) return buildSteps(labels, 4, null, null);
      return buildSteps(labels, 0, null, null);
    }
    default:
      return [];
  }
}
