import type { HostInfo } from "./types";

export interface TopologyState {
  zoom: number;
  panX: number;
  panY: number;
  showPorts: boolean;
  showLatency: boolean;
  selectedHostKey: string | null;
}

function esc(s: string): string {
  return s
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

export function renderTopologyView(
  hosts: HostInfo[],
  proxyUrl: string | null,
  topo: TopologyState
): string {
  if (hosts.length === 0) {
    return `<div class="empty-state">
      <div class="empty-title">No topology data yet</div>
      <div class="empty-sub">Run a scan or open a saved Nmap XML file to explore hosts and open ports interactively.</div>
    </div>`;
  }

  const shown = hosts.slice(0, 24);
  const hasProxy = Boolean(proxyUrl);
  const width = 920;
  const height = Math.max(440, 140 + shown.length * 70);

  const rootX = 110;
  const rootY = height / 2;
  const proxyX = 330;
  const proxyY = height / 2;
  const hostX = hasProxy ? 610 : 480;

  let edges = "";
  let nodes = "";

  nodes += `
    <g transform="translate(${rootX}, ${rootY})">
      <circle r="34" fill="var(--surface)" stroke="var(--accent)" stroke-width="2.5"/>
      <circle r="44" fill="none" stroke="var(--accent)" stroke-opacity="0.25" stroke-width="1.5" stroke-dasharray="4 4"/>
      <text y="4" text-anchor="middle" fill="var(--text)" font-size="12" font-weight="700">RustMap</text>
    </g>
  `;

  if (hasProxy && proxyUrl) {
    edges += `<line x1="${rootX + 34}" y1="${rootY}" x2="${proxyX - 80}" y2="${proxyY}" stroke="var(--accent)" stroke-width="2" stroke-dasharray="6 4"/>`;
    nodes += `
      <g transform="translate(${proxyX}, ${proxyY})">
        <rect x="-80" y="-26" width="160" height="52" rx="12" fill="var(--surface-2)" stroke="var(--green)" stroke-width="2"/>
        <text y="-4" text-anchor="middle" fill="var(--green)" font-size="10" font-weight="700" letter-spacing="0.06em">PROXY</text>
        <text y="13" text-anchor="middle" fill="var(--text)" font-size="10.5">${esc(proxyUrl)}</text>
      </g>
    `;
  }

  const startX = hasProxy ? proxyX + 80 : rootX + 34;
  const startY = hasProxy ? proxyY : rootY;

  let focusedHost: HostInfo | null = null;

  shown.forEach((host, idx) => {
    const key = host.hostnames[0] || host.address;
    const isFocused = topo.selectedHostKey === key;
    if (isFocused) focusedHost = host;

    const step = height / (shown.length + 1);
    const hy = step * (idx + 1);
    const openPorts = host.ports.filter((p) => p.state === "open");
    const label = host.hostnames[0] || host.address || "unknown";
    const subParts = [host.hostnames[0] ? host.address : host.status];
    if (topo.showLatency && host.latency_ms !== null) {
      subParts.push(`${host.latency_ms}ms`);
    }
    if (topo.showPorts) {
      const portPreview = openPorts
        .slice(0, 4)
        .map((p) => `${p.port_id}/${p.service_name || p.protocol}`)
        .join(", ");
      const extra = openPorts.length > 4 ? ` +${openPorts.length - 4}` : "";
      subParts.push(`${openPorts.length} open${portPreview ? ": " + portPreview + extra : ""}`);
    }

    const stroke = isFocused
      ? "var(--accent)"
      : openPorts.length > 0
        ? "var(--green)"
        : "var(--text-dim)";

    const midX = (startX + hostX - 95) / 2;
    edges += `<path d="M ${startX} ${startY} C ${midX} ${startY}, ${midX} ${hy}, ${hostX - 95} ${hy}" fill="none" stroke="${stroke}" stroke-opacity="${isFocused ? "1" : "0.65"}" stroke-width="${isFocused ? "2.8" : "1.8"}"/>`;

    nodes += `
      <g class="topo-node" data-topo-host="${esc(key)}" transform="translate(${hostX}, ${hy})" style="cursor:pointer">
        <rect x="-95" y="-28" width="310" height="56" rx="12" fill="var(--surface)" stroke="${stroke}" stroke-width="${isFocused ? "2.5" : "1.6"}"/>
        <circle cx="-76" cy="-8" r="5" fill="${stroke}"/>
        <text x="-64" y="-4" fill="var(--text)" font-size="12.5" font-weight="600">${esc(label)}</text>
        <text x="-64" y="13" fill="var(--text-muted)" font-size="10.5">${esc(subParts.join(" · "))}</text>
      </g>
    `;
  });

  const focusedCard = focusedHost
    ? (() => {
        const fh = focusedHost as HostInfo;
        const opens = fh.ports.filter((p) => p.state === "open");
        return `<div class="topo-inspector">
          <b>${esc(fh.hostnames[0] || fh.address)}</b> (${esc(fh.address)}) — ${opens.length} open ports:
          ${opens.map((p) => `<span class="badge badge-open" style="margin-left:4px">${p.port_id}/${esc(p.service_name || p.protocol)}</span>`).join("") || "none"}
        </div>`;
      })()
    : "";

  return `
    <div class="table-tools" style="justify-content:space-between">
      <div class="row" style="gap:6px">
        <button class="btn btn-sm" id="topo-zoom-in">Zoom +</button>
        <button class="btn btn-sm" id="topo-zoom-out">Zoom -</button>
        <button class="btn btn-sm" id="topo-reset">Reset</button>
        <span style="color:var(--text-muted);font-size:12px;margin-left:4px">${Math.round(topo.zoom * 100)}%</span>
        <label class="checkbox-label" style="margin-left:10px"><input type="checkbox" id="topo-ports" ${topo.showPorts ? "checked" : ""}/> Ports</label>
        <label class="checkbox-label"><input type="checkbox" id="topo-latency" ${topo.showLatency ? "checked" : ""}/> Latency</label>
      </div>
      <button class="btn btn-sm" id="topo-export-svg">Export SVG</button>
    </div>
    ${focusedCard}
    <div class="topology-wrap" id="topo-stage">
      <svg id="topo-svg" viewBox="0 0 ${width} ${height}" class="topology-svg" xmlns="http://www.w3.org/2000/svg">
        <g transform="translate(${topo.panX}, ${topo.panY}) scale(${topo.zoom})">
          ${edges}
          ${nodes}
        </g>
      </svg>
    </div>
  `;
}
