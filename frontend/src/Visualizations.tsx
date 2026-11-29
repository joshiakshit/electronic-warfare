import { useState } from 'react';
import { ArrowRight, ArrowUpRight } from 'lucide-react';
import type { AccessPointObservation, CaptureHealth, CaptureStatus, InspectorAccessPoint, Json, TopologyReport } from './api';
import { channelBand, deviceClassification, highestSeverity } from './observations';

function resolveApBand(ap: AccessPointObservation): string {
  if (typeof ap.frequencyMhz === 'number' && ap.frequencyMhz > 0) {
    const resolved = channelBand(ap.frequencyMhz);
    if (resolved !== 'Band unavailable') return resolved;
  }
  if (ap.band) return ap.band;
  if (typeof ap.channel === 'number') {
    if (ap.channel >= 1 && ap.channel <= 14) return '2.4 GHz';
    if (ap.channel >= 32 && ap.channel <= 177) return '5 GHz';
  }
  return '';
}

type SecurityKey = 'wpa3' | 'transition' | 'wpa2' | 'enterprise' | 'open';

type SecurityCategory = {
  key: SecurityKey;
  label: string;
  color: string;
  count: number;
};

type DonutSegment = {
  key: string;
  label: string;
  color: string;
  count: number;
  pct: number;
  offset: number;
  length: number;
};

function buildDonutSegments(items: { key: string; label: string; color: string; count: number }[], radius: number): DonutSegment[] {
  const total = items.reduce((sum, item) => sum + item.count, 0);
  if (total === 0) return [];
  const circumference = 2 * Math.PI * radius;
  let offset = 0;
  return items.filter(item => item.count > 0).map(item => {
    const fraction = item.count / total;
    const length = fraction * circumference;
    const segment: DonutSegment = {
      ...item,
      pct: Math.round(fraction * 100),
      offset,
      length,
    };
    offset += length;
    return segment;
  });
}

function classifyApSecurity(ap: AccessPointObservation): SecurityKey {
  const akms = (ap.advertisedSecurity ?? []).flatMap(p => p.authentication ?? []);
  const modes = (ap as Json).securityModes as string[] | undefined;
  const sec = (ap.security ?? '').toLowerCase();
  const hasSae = akms.some(a => a.startsWith('SAE') || a.startsWith('FT/SAE')) || sec.includes('wpa3');
  const hasPsk = akms.some(a => a.startsWith('PSK') || a.startsWith('FT/PSK')) || sec.includes('wpa2') || sec.includes('psk');
  const hasEnt = akms.some(a => a.includes('802.1X')) || sec.includes('enterprise');

  if (hasEnt) return 'enterprise';
  if (hasSae && (hasPsk || modes?.includes('WPA2/WPA3'))) return 'transition';
  if (hasSae) return 'wpa3';
  if (hasPsk) return 'wpa2';
  return 'open';
}

/** Compact 1-row workflow strip showing live stage counts across Shield -> Sword modules. */
export function OverviewPipeline({ health, topology, probes, onNavigate }: {
  status?: CaptureStatus;
  health?: CaptureHealth | null;
  topology?: TopologyReport | null;
  probes?: number;
  onNavigate: (id: string) => void;
}) {
  const apCount = topology?.accessPoints?.length ?? 0;
  const hiddenCount = (topology?.accessPoints ?? []).filter(ap => ap.ssidHidden).length;
  const linkCount = topology?.edges?.length ?? 0;
  const deviceCount = topology?.devices?.length ?? 0;
  const roamCount = topology?.roams?.length ?? 0;

  const stages = [
    { step: '01', target: 'lookout', title: 'Sense & Map', stat: `${apCount} APs · ${linkCount} links` },
    { step: '02', target: 'inspector', title: 'Audit & Expose', stat: `${hiddenCount} hidden · ${probes ?? 0} probes` },
    { step: '03', target: 'profiler', title: 'Profile & Track', stat: `${deviceCount} devices · ${roamCount} roams` },
    { step: '04', target: 'ops', title: 'Lab Verification', stat: health?.decoded ? `${health.decoded.toLocaleString()} frames` : 'Active testbed' },
  ];

  return (
    <section className="pipeline-section" aria-label="Workflow pipeline">
      <div className="pipeline-strip">
        {stages.map((stage, index) => (
          <button key={stage.step} type="button" className="pipeline-step-btn" onClick={() => onNavigate(stage.target)}>
            <span className="pipeline-step-top">
              <span className="pipeline-step">{stage.step}</span>
              <strong>{stage.title}</strong>
              {index < stages.length - 1 && <ArrowRight size={13} className="pipeline-chevron" aria-hidden="true" />}
            </span>
            <span className="pipeline-stat mono">{stage.stat}</span>
          </button>
        ))}
      </div>
    </section>
  );
}

/** Overview charts summarizing RF security posture and band/signal distribution. */
export function OverviewVisuals({ topology, onNavigate }: {
  topology?: TopologyReport | null;
  onNavigate: (id: string) => void;
}) {
  const aps = topology?.accessPoints ?? [];
  if (aps.length === 0) return null;

  const counts = { wpa3: 0, transition: 0, wpa2: 0, enterprise: 0, open: 0 };
  const bands = { b24: 0, b5: 0, b6: 0, other: 0 };
  const signal = { strong: 0, moderate: 0, weak: 0, unknown: 0 };

  for (const ap of aps) {
    counts[classifyApSecurity(ap)]++;
    const band = resolveApBand(ap);
    if (band.startsWith('2.4')) bands.b24++;
    else if (band.startsWith('5')) bands.b5++;
    else if (band.startsWith('6')) bands.b6++;
    else bands.other++;

    const rssi = (ap as Json).rssiMedian as number | undefined;
    if (typeof rssi !== 'number') signal.unknown++;
    else if (rssi >= -60) signal.strong++;
    else if (rssi >= -75) signal.moderate++;
    else signal.weak++;
  }

  const secCatalog = [
    { key: 'wpa3', label: 'WPA3 / SAE', color: 'var(--positive)', count: counts.wpa3 },
    { key: 'transition', label: 'WPA2 / WPA3', color: 'var(--viz-blue)', count: counts.transition },
    { key: 'wpa2', label: 'WPA2-PSK', color: 'var(--viz-purple)', count: counts.wpa2 },
    { key: 'enterprise', label: 'Enterprise', color: 'var(--viz-cyan)', count: counts.enterprise },
    { key: 'open', label: 'Open / Legacy', color: 'var(--danger)', count: counts.open },
  ];

  const radius = 44;
  const circumference = 2 * Math.PI * radius;
  const segments = buildDonutSegments(secCatalog, radius);

  const bandBars = [
    { label: '2.4 GHz', count: bands.b24, color: 'var(--viz-blue)' },
    { label: '5 GHz', count: bands.b5, color: 'var(--viz-purple)' },
    { label: '6 GHz', count: bands.b6, color: 'var(--positive)' },
    { label: 'Unknown band', count: bands.other, color: 'var(--muted)' },
  ].filter(b => b.count > 0 || (b.label !== '6 GHz' && b.label !== 'Unknown band'));

  const signalBars = [
    { label: 'Strong (≥ -60 dBm)', count: signal.strong, color: 'var(--positive)' },
    { label: 'Moderate (-60 to -75)', count: signal.moderate, color: 'var(--warning)' },
    { label: 'Weak (< -75 dBm)', count: signal.weak, color: 'var(--danger)' },
    ...(signal.unknown > 0 ? [{ label: 'No RSSI yet', count: signal.unknown, color: 'var(--muted)' }] : []),
  ];
  const hasSignal = signal.strong + signal.moderate + signal.weak > 0;

  return (
    <section className="viz-grid" aria-label="Airspace summary visualizations">
      <div className="viz-card">
        <div className="viz-card-head">
          <div>
            <h3>Security posture mix</h3>
            <span className="viz-sub">Advertised authentication tiers across {aps.length} APs</span>
          </div>
          <button type="button" className="text-button" onClick={() => onNavigate('inspector')}>
            Inspect <ArrowUpRight size={13} aria-hidden="true" />
          </button>
        </div>
        <div className="donut-wrap">
          <svg className="donut-svg" viewBox="0 0 120 120" role="img" aria-label={`Security posture across ${aps.length} access points`}>
            <circle cx="60" cy="60" r={radius} fill="none" stroke="var(--line)" strokeWidth="13" />
            {segments.map(seg => (
              <circle
                key={seg.key}
                cx="60"
                cy="60"
                r={radius}
                fill="none"
                stroke={seg.color}
                strokeWidth="13"
                strokeDasharray={`${seg.length} ${circumference}`}
                strokeDashoffset={-seg.offset}
                transform="rotate(-90 60 60)"
              >
                <title>{`${seg.label}: ${seg.count} (${seg.pct}%)`}</title>
              </circle>
            ))}
            <text x="60" y="57" textAnchor="middle" className="donut-total">{aps.length}</text>
            <text x="60" y="72" textAnchor="middle" className="donut-caption">APs</text>
          </svg>
          <ul className="donut-legend">
            {secCatalog.map(item => (
              <li key={item.key}>
                <span className="legend-dot" style={{ background: item.color }} aria-hidden="true" />
                <span className="legend-label">{item.label}</span>
                <span className="legend-val mono">{item.count}</span>
              </li>
            ))}
          </ul>
        </div>
      </div>

      <div className="viz-card">
        <div className="viz-card-head">
          <div>
            <h3>Spectrum &amp; signal distribution</h3>
            <span className="viz-sub">Band occupancy and median RSSI proximity tiers</span>
          </div>
          <button type="button" className="text-button" onClick={() => onNavigate('lookout')}>
            Channels <ArrowUpRight size={13} aria-hidden="true" />
          </button>
        </div>
        <div className="viz-bars-group">
          <div className="viz-bars-block">
            <span className="viz-mini-label">Band distribution</span>
            {bandBars.map(bar => (
              <div className="h-bar-row" key={bar.label}>
                <span className="h-bar-name">{bar.label}</span>
                <div className="h-bar-track">
                  <div className="h-bar-fill" style={{ width: `${(bar.count / aps.length) * 100}%`, background: bar.color }} />
                </div>
                <span className="h-bar-val mono">{bar.count}</span>
              </div>
            ))}
          </div>
          {hasSignal && (
            <div className="viz-bars-block">
              <span className="viz-mini-label">Signal proximity</span>
              {signalBars.map(bar => (
                <div className="h-bar-row" key={bar.label}>
                  <span className="h-bar-name">{bar.label}</span>
                  <div className="h-bar-track">
                    <div className="h-bar-fill" style={{ width: `${(bar.count / aps.length) * 100}%`, background: bar.color }} />
                  </div>
                  <span className="h-bar-val mono">{bar.count}</span>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </section>
  );
}

const band24Channels = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14];
const band5Channels = [36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144, 149, 153, 157, 161, 165];

function severityStroke(ap: InspectorAccessPoint) {
  const sev = highestSeverity(ap.securityFindings);
  if (sev === 'HIGH') return { color: 'var(--danger)', label: 'HIGH' };
  if (sev === 'MEDIUM') return { color: 'var(--warning)', label: 'MEDIUM' };
  if (sev === 'LOW') return { color: 'var(--viz-blue)', label: 'LOW' };
  return { color: 'var(--positive)', label: 'CLEAN' };
}

/** RF channel spectrum bell-lobe visualization and finding breakdown for Inspector. */
export function InspectorVisuals({ rows }: { rows: Json[] }) {
  const aps = rows as InspectorAccessPoint[];
  const aps24 = aps.filter(ap => resolveApBand(ap).startsWith('2.4') && ap.channel);
  const aps5 = aps.filter(ap => resolveApBand(ap).startsWith('5') && ap.channel);
  const defaultBand: '2.4' | '5' = aps24.length >= aps5.length ? '2.4' : '5';
  const [selectedBand, setSelectedBand] = useState<'2.4' | '5'>(defaultBand);

  if (aps.length === 0) return null;

  const activeBand = selectedBand === '2.4' && aps24.length === 0 && aps5.length > 0 ? '5'
    : selectedBand === '5' && aps5.length === 0 && aps24.length > 0 ? '2.4' : selectedBand;
  const ticks = activeBand === '2.4' ? band24Channels : band5Channels;
  const bandAps = activeBand === '2.4' ? aps24 : aps5;

  const width = 760;
  const height = 165;
  const padL = 44;
  const padR = 20;
  const padT = 18;
  const padB = 28;
  const plotW = width - padL - padR;
  const plotH = height - padT - padB;
  const baseY = padT + plotH;

  const strongestRssi = bandAps.reduce((max, ap) => {
    const val = (ap as Json).rssiMedian;
    return typeof val === 'number' && val > max ? val : max;
  }, -30);
  const topDbm = Math.max(-30, Math.min(0, Math.ceil(strongestRssi / 10) * 10));
  const floorDbm = -95;
  const dbmSpan = Math.max(10, topDbm - floorDbm);
  const gridDbms = topDbm >= -20 ? [-20, -40, -60, -80] : [-40, -60, -80];

  const xForChannel = (ch: number) => {
    const idx = ticks.indexOf(ch);
    if (idx >= 0) return padL + (idx + 0.5) * (plotW / ticks.length);
    const min = ticks[0];
    const max = ticks[ticks.length - 1];
    const ratio = max > min ? (ch - min) / (max - min) : 0.5;
    return padL + Math.max(0.05, Math.min(0.95, ratio)) * plotW;
  };

  const yForRssi = (rssi?: number | null) => {
    const clamped = Math.max(floorDbm, Math.min(topDbm, typeof rssi === 'number' ? rssi : -72));
    const norm = (clamped - floorDbm) / dbmSpan;
    return baseY - Math.max(0.14, norm) * (plotH - 8);
  };

  let high = 0; let med = 0; let low = 0; let clean = 0;
  const gens = new Map<string, number>();
  for (const ap of aps) {
    const sev = highestSeverity(ap.securityFindings);
    if (sev === 'HIGH') high++;
    else if (sev === 'MEDIUM') med++;
    else if (sev === 'LOW') low++;
    else clean++;
    const gen = ap.apRadio?.wifiGeneration && ap.apRadio.wifiGeneration !== 'Unknown' ? ap.apRadio.wifiGeneration : 'Legacy';
    gens.set(gen, (gens.get(gen) ?? 0) + 1);
  }
  const genList = [...gens.entries()].sort((a, b) => b[1] - a[1]);

  return (
    <section className="viz-grid viz-grid-inspector" aria-label="Inspector RF spectrum and posture charts">
      <div className="viz-card viz-card-wide">
        <div className="viz-card-head">
          <div>
            <h3>Channel occupancy &amp; risk lobes</h3>
            <span className="viz-sub">AP signal peaks colored by highest security severity ({topDbm} dBm top to -95 dBm floor)</span>
          </div>
          <div className="viz-band-tabs" role="group" aria-label="Spectrum band filter">
            <button type="button" aria-pressed={activeBand === '2.4'} disabled={aps24.length === 0}
                    onClick={() => setSelectedBand('2.4')}>2.4 GHz ({aps24.length})</button>
            <button type="button" aria-pressed={activeBand === '5'} disabled={aps5.length === 0}
                    onClick={() => setSelectedBand('5')}>5 GHz ({aps5.length})</button>
          </div>
        </div>
        {bandAps.length > 0 ? (
          <svg className="spectrum-svg" viewBox={`0 0 ${width} ${height}`} role="img" aria-label={`${activeBand} GHz RF channel distribution`}>
            {gridDbms.map(dbm => {
              const y = yForRssi(dbm);
              return (
                <g key={dbm}>
                  <line x1={padL} y1={y} x2={width - padR} y2={y} className="spectrum-gridline" />
                  <text x={padL - 6} y={y + 3} textAnchor="end" className="spectrum-axis-label">{dbm}</text>
                </g>
              );
            })}
            <line x1={padL} y1={baseY} x2={width - padR} y2={baseY} className="spectrum-baseline" />
            {ticks.map((ch, idx) => {
              if (activeBand === '5' && idx % 2 === 1 && idx !== ticks.length - 1) return null;
              return (
                <text key={ch} x={xForChannel(ch)} y={baseY + 16} textAnchor="middle" className="spectrum-axis-label">
                  {ch}
                </text>
              );
            })}
            {bandAps.map(ap => {
              const cx = xForChannel(ap.channel!);
              const py = yForRssi((ap as Json).rssiMedian);
              const halfW = activeBand === '2.4' ? 42 : 24;
              const { color, label } = severityStroke(ap);
              const d = `M ${cx - halfW},${baseY} C ${cx - halfW * 0.48},${baseY} ${cx - halfW * 0.32},${py} ${cx},${py} C ${cx + halfW * 0.32},${py} ${cx + halfW * 0.48},${baseY} ${cx + halfW},${baseY}`;
              const rssiVal = (ap as Json).rssiMedian;
              return (
                <g key={ap.bssid}>
                  <path d={d} fill={color} fillOpacity="0.14" stroke={color} strokeWidth="1.6">
                    <title>{`${ap.ssid || 'Hidden AP'} (${ap.bssid}) · CH ${ap.channel}${typeof rssiVal === 'number' ? ` · ${rssiVal} dBm` : ''} · ${label}`}</title>
                  </path>
                  <circle cx={cx} cy={py} r="3" fill={color}>
                    <title>{`${ap.ssid || 'Hidden AP'} · CH ${ap.channel}`}</title>
                  </circle>
                </g>
              );
            })}
          </svg>
        ) : (
          <p className="viz-empty">No 2.4 GHz or 5 GHz channel coordinates reported for observed APs.</p>
        )}
      </div>

      <div className="viz-card">
        <div className="viz-card-head">
          <div>
            <h3>Risk &amp; generation breakdown</h3>
            <span className="viz-sub">{aps.length} audited access points</span>
          </div>
        </div>
        <div className="stacked-bar" role="img" aria-label={`Findings: ${high} high, ${med} medium, ${low} low, ${clean} clean`}>
          {high > 0 && <span style={{ width: `${(high / aps.length) * 100}%`, background: 'var(--danger)' }} title={`High: ${high}`} />}
          {med > 0 && <span style={{ width: `${(med / aps.length) * 100}%`, background: 'var(--warning)' }} title={`Medium: ${med}`} />}
          {low > 0 && <span style={{ width: `${(low / aps.length) * 100}%`, background: 'var(--viz-blue)' }} title={`Low: ${low}`} />}
          {clean > 0 && <span style={{ width: `${(clean / aps.length) * 100}%`, background: 'var(--positive)' }} title={`Clean: ${clean}`} />}
        </div>
        <div className="stacked-legend">
          <span><i style={{ background: 'var(--danger)' }} />High <b>{high}</b></span>
          <span><i style={{ background: 'var(--warning)' }} />Medium <b>{med}</b></span>
          <span><i style={{ background: 'var(--viz-blue)' }} />Low <b>{low}</b></span>
          <span><i style={{ background: 'var(--positive)' }} />Clean <b>{clean}</b></span>
        </div>
        <div className="viz-bars-block">
          <span className="viz-mini-label">Wi-Fi generations</span>
          <div className="gen-chips">
            {genList.map(([gen, count]) => (
              <span className="gen-chip" key={gen}>{gen} <b className="mono">{count}</b></span>
            ))}
          </div>
        </div>
      </div>
    </section>
  );
}

/** Fleet classification and MAC-randomization visualizations for Profiler. */
export function ProfilerVisuals({ rows }: { rows: Json[] }) {
  if (rows.length === 0) return null;

  const classes = new Map<string, number>();
  let randomized = 0;
  let globalMac = 0;
  const clusterIds = new Set<string>();

  for (const row of rows) {
    const cls = deviceClassification(row) || 'Unclassified';
    classes.set(cls, (classes.get(cls) ?? 0) + 1);
    if (row.locallyAdministered || row.randomizedScanSeen) randomized++;
    else globalMac++;
    if (row.inferredCorrelation?.id) clusterIds.add(row.inferredCorrelation.id);
  }

  const sortedClasses = [...classes.entries()].sort((a, b) => b[1] - a[1]);
  const topClasses = sortedClasses.slice(0, 5);
  const otherCount = sortedClasses.slice(5).reduce((sum, entry) => sum + entry[1], 0);
  if (otherCount > 0) topClasses.push(['Other', otherCount]);

  const radius = 38;
  const circumference = 2 * Math.PI * radius;
  const macCatalog = [
    { key: 'rand', label: 'Randomized MAC', color: 'var(--viz-purple)', count: randomized },
    { key: 'global', label: 'Global OUI', color: 'var(--positive)', count: globalMac },
  ];
  const segments = buildDonutSegments(macCatalog, radius);

  return (
    <section className="viz-grid" aria-label="Profiler device fleet visualizations">
      <div className="viz-card">
        <div className="viz-card-head">
          <div>
            <h3>Device fleet breakdown</h3>
            <span className="viz-sub">Structural &amp; OUI classifications ({rows.length} total)</span>
          </div>
        </div>
        <div className="viz-bars-block">
          {topClasses.map(([label, count]) => (
            <div className="h-bar-row" key={label}>
              <span className="h-bar-name">{label}</span>
              <div className="h-bar-track">
                <div className="h-bar-fill" style={{
                  width: `${(count / rows.length) * 100}%`,
                  background: label === 'Unclassified' ? 'var(--muted)' : 'var(--viz-blue)',
                }} />
              </div>
              <span className="h-bar-val mono">{count}</span>
            </div>
          ))}
        </div>
      </div>

      <div className="viz-card">
        <div className="viz-card-head">
          <div>
            <h3>MAC randomization &amp; correlation</h3>
            <span className="viz-sub">{clusterIds.size} IE-linked correlation {clusterIds.size === 1 ? 'cluster' : 'clusters'}</span>
          </div>
        </div>
        <div className="donut-wrap">
          <svg className="donut-svg donut-svg-sm" viewBox="0 0 104 104" role="img" aria-label={`${randomized} randomized and ${globalMac} global MAC addresses`}>
            <circle cx="52" cy="52" r={radius} fill="none" stroke="var(--line)" strokeWidth="11" />
            {segments.map(seg => (
              <circle
                key={seg.key}
                cx="52"
                cy="52"
                r={radius}
                fill="none"
                stroke={seg.color}
                strokeWidth="11"
                strokeDasharray={`${seg.length} ${circumference}`}
                strokeDashoffset={-seg.offset}
                transform="rotate(-90 52 52)"
              >
                <title>{`${seg.label}: ${seg.count} (${seg.pct}%)`}</title>
              </circle>
            ))}
            <text x="52" y="49" textAnchor="middle" className="donut-total">{rows.length}</text>
            <text x="52" y="63" textAnchor="middle" className="donut-caption">MACs</text>
          </svg>
          <ul className="donut-legend">
            {macCatalog.map(item => (
              <li key={item.key}>
                <span className="legend-dot" style={{ background: item.color }} aria-hidden="true" />
                <span className="legend-label">{item.label}</span>
                <span className="legend-val mono">{item.count}</span>
              </li>
            ))}
            <li>
              <span className="legend-dot" style={{ background: 'var(--viz-cyan)' }} aria-hidden="true" />
              <span className="legend-label">Correlated clusters</span>
              <span className="legend-val mono">{clusterIds.size}</span>
            </li>
          </ul>
        </div>
      </div>
    </section>
  );
}
