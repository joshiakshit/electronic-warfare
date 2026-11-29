import { useMemo } from 'react';
import type { AccessPointObservation, SpotterObservations } from './api';
import { isActiveLink, observationValue, spotterClientLabel } from './observations';
import { endpointKey, linkEvidence, linkTouches, topologyDiagram, type TopologyEndpoint } from './spotterTopology';
import { SearchableSelect, type SelectOption } from './SearchableSelect';

const evidenceLabels = {
  association: 'Association or reassociation',
  data: 'Data frames',
  other: 'Other evidence',
} as const;

function apName(ap: AccessPointObservation) {
  return observationValue('ssid', ap);
}

export function SpotterApTags({ ap, essSize }: { ap: AccessPointObservation; essSize?: number }) {
  if (!ap.nonTransmitted && !ap.mldId && !ap.radioGroupId && !ap.managementFeatures?.twtResponder && !(essSize && essSize > 1))
    return null;
  return <span className="spotter-tags">
    {ap.nonTransmitted && <small title="Nontransmitted Multiple BSSID profile">MBSSID</small>}
    {ap.mldId && <small title={`Multi-link device · ${ap.mldId}`}>MLD</small>}
    {ap.radioGroupId && <small title={`Radio group · ${ap.radioGroupId}`}>Co-hosted</small>}
    {essSize != null && essSize > 1 && <small title={`${essSize} access points in this extended service set`}>ESS</small>}
    {ap.managementFeatures?.twtResponder && <small title="Target Wake Time responder">TWT</small>}
  </span>;
}

export function essSizes(groups?: SpotterObservations['essGroups']) {
  return new Map(Object.values(groups ?? {}).flatMap(members => members.map(id => [id, members.length] as const)));
}

export function SpotterTopology({ accessPoints, edges, devices, essGroups, meshLinks, selected, onSelect }: SpotterObservations & {
  selected: TopologyEndpoint | null;
  onSelect: (endpoint: TopologyEndpoint | null) => void;
}) {
  const graph = useMemo(() => topologyDiagram(accessPoints, edges, selected), [accessPoints, edges, selected]);
  const clientLabels = useMemo(() => new Map(devices?.map(device => [device.id, spotterClientLabel(device)])), [devices]);
  const groupSizes = useMemo(() => essSizes(essGroups), [essGroups]);
  const selectValue = selected ? endpointKey(selected) : '';
  const hasDiagram = graph.aps.length > 0;

  if (!hasDiagram && !meshLinks?.length) {
    return <div className="report-empty"><strong>No topology observations yet</strong></div>;
  }

  const height = Math.max(graph.aps.length, graph.clients.length, 1) * 70;
  const apPositions = new Map(graph.aps.map((ap, index) => [ap.bssid, height * (index + 0.5) / graph.aps.length]));
  const clientPositions = new Map(graph.clients.map((id, index) => [id, height * (index + 0.5) / graph.clients.length]));
  const activeLinks = selected ? graph.links.filter(link => linkTouches(selected, link)) : [];
  const neighborAps = new Set(activeLinks.map(link => link.bssid));
  const neighborClients = new Set(activeLinks.map(link => link.clientId));
  const evidence = new Set(graph.links.map(link => linkEvidence(link.source)));

  function toggle(endpoint: TopologyEndpoint) {
    onSelect(endpointKey(endpoint) === selectValue ? null : endpoint);
  }

  return (
    <div className="spotter-topology">
      {!!meshLinks?.length && <a className="spotter-backhaul" href="#spotter-mesh">Backhaul links ({meshLinks.length})</a>}
      {graph.bounded && (
        <div className="topology-toolbar">
          <span>
            Showing {graph.aps.length}/{graph.allAps.length} APs, {graph.clients.length}/{graph.allClients.length} clients,
            and {graph.links.length}/{edges.length} observed links
          </span>
          <div className="topology-focus-field">
            <span>Focus endpoint</span>
            <SearchableSelect
              value={selectValue}
              emptyOptionLabel="All endpoints"
              searchPlaceholder="Search AP or client…"
              ariaLabel="Focus endpoint"
              onChange={value => {
                const separator = value.indexOf(':');
                onSelect(value ? { kind: value.startsWith('ap:') ? 'ap' : 'client', id: value.slice(separator + 1) } : null);
              }}
              options={[
                ...graph.allAps.map((ap): SelectOption => ({
                  value: endpointKey({ kind: 'ap', id: ap.bssid }),
                  label: apName(ap),
                  detail: ap.bssid,
                  group: 'Access points',
                })),
                ...graph.allClients.map((id): SelectOption => ({
                  value: endpointKey({ kind: 'client', id }),
                  label: clientLabels.get(id) || id,
                  detail: clientLabels.get(id) ? id : undefined,
                  group: 'Observed clients',
                })),
              ]}
            />
          </div>
        </div>
      )}
      {hasDiagram && <div className="topology-grid">
        <h3>Access points</h3>
        <h3 className="topology-client-heading">Observed clients</h3>
        <div className="topology-nodes">
          {graph.aps.map(ap => {
            const endpoint: TopologyEndpoint = { kind: 'ap', id: ap.bssid };
            const name = apName(ap);
            return (
              <button key={ap.bssid} type="button" className="topology-node"
                      aria-label={`Access point ${name}, ${ap.bssid}`} aria-pressed={endpointKey(endpoint) === selectValue}
                      aria-controls="spotter-client-links" data-neighbor={neighborAps.has(ap.bssid) || undefined}
                      title={`${name} · ${ap.bssid}`} onClick={() => toggle(endpoint)}>
                <span>{name}</span>
                <code>{ap.channel ? `CH ${ap.channel} · ` : ''}{ap.bssid}</code>
                <SpotterApTags ap={ap} essSize={groupSizes.get(ap.bssid)} />
              </button>
            );
          })}
        </div>
        <div className="topology-wires" style={{ height }} aria-hidden="true">
          <svg className="topology-svg" viewBox={`0 0 240 ${height}`} preserveAspectRatio="none">
            {graph.links.map(link => {
              const from = apPositions.get(link.bssid)!;
              const to = clientPositions.get(link.clientId)!;
              const active = selected && linkTouches(selected, link);
              const classes = `topology-wire ${linkEvidence(link.source)}${active ? ' active' : ''}${isActiveLink(link) ? '' : ' historical'}`;
              const d = `M 0,${from} C 110,${from} 130,${to} 240,${to}`;
              return (
                <g key={JSON.stringify([link.bssid, link.clientId])}>
                  <path d={d} fill="none" vectorEffect="non-scaling-stroke" className={classes}>
                    <title>{observationValue('state', link)}</title>
                  </path>
                  <circle cx="3" cy={from} r={active ? 3 : 2} className={`topology-anchor${active ? ' active' : ''}`} />
                  <circle cx="237" cy={to} r={active ? 3 : 2} className={`topology-anchor${active ? ' active' : ''}`} />
                </g>
              );
            })}
          </svg>
        </div>
        <div className="topology-nodes">
          {graph.clients.length ? graph.clients.map(id => {
            const endpoint: TopologyEndpoint = { kind: 'client', id };
            const label = clientLabels.get(id);
            return (
              <button key={id} type="button" className="topology-node"
                      aria-label={label ? `${label}, ${id}` : `Client ${id}`} aria-pressed={endpointKey(endpoint) === selectValue}
                      aria-controls="spotter-client-links" data-neighbor={neighborClients.has(id) || undefined}
                      title={label ? `${label} · ${id}` : id} onClick={() => toggle(endpoint)}>
                {label && <span>{label}</span>}
                <code>{id}</code>
              </button>
            );
          }) : <span className="topology-empty-clients">No client links observed</span>}
        </div>
      </div>}
      {evidence.size > 0 && (
        <ul className="topology-key" aria-label="Wire evidence">
          {Object.entries(evidenceLabels).filter(([kind]) => evidence.has(kind as keyof typeof evidenceLabels)).map(([kind, label]) => (
            <li key={kind}><span className={`topology-swatch ${kind}`} aria-hidden="true" />{label}</li>
          ))}
          {graph.links.some(link => !isActiveLink(link)) && (
            <li><span className="topology-swatch historical" aria-hidden="true" />Historical link</li>
          )}
        </ul>
      )}
    </div>
  );
}
