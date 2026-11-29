import { ArrowUpRight } from 'lucide-react';
import type { CaptureHealth, CaptureStatus, Json, TopologyReport } from './api';
import { channelReading } from './navigation';
import { date, observationKey, observationValue, roamApLabel } from './observations';
import { OverviewPipeline, OverviewVisuals } from './Visualizations';

export function Overview({ status, health, topology, probes, onNavigate }: {
  probes?: number; status?: CaptureStatus; health?: CaptureHealth | null;
  topology?: TopologyReport | null; onNavigate: (id: string) => void;
}) {
  const recent = (topology?.roams ?? []).slice().sort((a, b) => b.time - a.time).slice(0, 5);
  const aps = new Map(topology?.accessPoints?.map(ap => [ap.bssid, ap]));
  const strongestAps = [...(topology?.accessPoints ?? [])]
    .sort((a, b) => ((b as Json).rssiMedian ?? -999) - ((a as Json).rssiMedian ?? -999))
    .slice(0, 5);
  const counts = [
    { label: 'Decoded frames', value: health?.decoded, target: 'capture-health' },
    { label: 'Probe requests', value: probes ?? (status?.wifi.captureMode === 'idle' ? undefined : status?.wifi.probeRequests), target: 'de-cloaker' },
    { label: 'Observed access points', value: topology?.accessPoints?.length, target: 'inspector' },
    { label: 'Confirmed client links', value: topology?.edges.length, target: 'spotter' },
  ];

  return (
    <>
      <div className="overview-counts">
        {counts.map(({ label, value, target }) => (
          <button type="button" className="overview-count" onClick={() => onNavigate(target)} key={target}
                  aria-label={`${label}, ${value ?? 'unavailable'}`}>
            <span className="count-label">{label}<ArrowUpRight size={14} aria-hidden="true" /></span>
            <strong>{value?.toLocaleString() ?? '—'}</strong>
          </button>
        ))}
      </div>

      <OverviewVisuals topology={topology} onNavigate={onNavigate} />
      <OverviewPipeline status={status} health={health} topology={topology} probes={probes ?? status?.wifi.probeRequests} onNavigate={onNavigate} />

      {recent.length > 0 ? (
        <section className="overview-activity" aria-labelledby="recent-ap-changes">
          <div className="overview-activity-header">
            <h2 id="recent-ap-changes">Recent AP changes</h2>
            <button type="button" className="text-button" onClick={() => onNavigate('tracker')}>
              View Tracker <ArrowUpRight size={13} aria-hidden="true" />
            </button>
          </div>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th scope="col">Client</th><th scope="col">From AP</th><th scope="col">To AP</th>
                  <th scope="col">Evidence method</th><th scope="col">Observed at</th>
                </tr>
              </thead>
              <tbody>
                {recent.map(item => (
                  <tr key={observationKey('roams', item)}>
                    <td className="mono">{item.clientId}</td>
                    <td><span className="roam-ap">{roamApLabel(aps.get(item.fromBssid), item.fromChannel, item.fromBand)}<code>{item.fromBssid}</code></span></td>
                    <td><span className="roam-ap">{roamApLabel(aps.get(item.toBssid), item.toChannel, item.toBand)}<code>{item.toBssid}</code></span></td>
                    <td>{observationValue('method', item)}</td>
                    <td className="mono" title={date(item.time)}>{date(item.time, true)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      ) : strongestAps.length > 0 ? (
        <section className="overview-activity" aria-labelledby="strongest-aps-heading">
          <div className="overview-activity-header">
            <div className="overview-activity-title">
              <h2 id="strongest-aps-heading">Strongest observed access points</h2>
              <span className="result-count">No AP changes observed yet</span>
            </div>
            <button type="button" className="text-button" onClick={() => onNavigate('inspector')}>
              View Inspector <ArrowUpRight size={13} aria-hidden="true" />
            </button>
          </div>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th scope="col">Network name</th><th scope="col">Channel</th>
                  <th scope="col">Security</th><th scope="col">Median signal</th>
                </tr>
              </thead>
              <tbody>
                {strongestAps.map(ap => {
                  const rssi = (ap as Json).rssiMedian;
                  return (
                    <tr key={ap.bssid}>
                      <td>
                        <span className="roam-ap">
                          {ap.ssidHidden ? 'Hidden network' : ap.ssid || 'Unnamed AP'}
                          <code>{ap.bssid}</code>
                        </span>
                      </td>
                      <td className="mono">{channelReading(ap.channel, ap.frequencyMhz) || '—'}</td>
                      <td>{ap.security || '—'}</td>
                      <td className="mono">{typeof rssi === 'number' ? `${rssi} dBm` : '—'}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </section>
      ) : (
        <section className="overview-activity" aria-labelledby="recent-ap-changes">
          <div className="overview-activity-header">
            <h2 id="recent-ap-changes">Recent AP changes</h2>
          </div>
          <p className="overview-empty">
            {topology ? 'No AP changes observed.' : topology === null ? 'AP changes unavailable.' : 'Loading AP changes…'}
          </p>
        </section>
      )}
    </>
  );
}
