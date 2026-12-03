import type { ScanRecord } from "./types";

function esc(s: string): string {
  return s
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

export function renderTopologySvg(scan: ScanRecord | null): string {
  if (!scan || !scan.parsed || scan.parsed.hosts.length === 0) {
    return `<div class="empty-state">
      <div class="empty-title">No topology data yet</div>
      <div class="empty-sub">Run a scan to visualize the route from RustMap through your proxy to discovered hosts and open ports.</div>
    </div>`;
  }

  const hosts = scan.parsed.hosts.slice(0, 12);
  const hasProxy = Boolean(scan.proxy_url);
  const width = 880;
  const height = Math.max(420, 160 + hosts.length * 76);

  const rootX = 110;
  const rootY = height / 2;
  const proxyX = 320;
  const proxyY = height / 2;
  const hostX = hasProxy ? 590 : 470;

  let edges = "";
  let nodes = "";

  // Origin node: RustMap
  nodes += `
    <g transform="translate(${rootX}, ${rootY})">
      <circle r="34" fill="#0f172a" stroke="#38bdf8" stroke-width="2.5"/>
      <circle r="44" fill="none" stroke="rgba(56,189,248,0.22)" stroke-width="1.5" stroke-dasharray="4 4"/>
      <text y="4" text-anchor="middle" fill="#e2e8f0" font-size="12" font-weight="600">RustMap</text>
    </g>
  `;

  if (hasProxy && scan.proxy_url) {
    edges += `<line x1="${rootX + 34}" y1="${rootY}" x2="${proxyX - 42}" y2="${proxyY}" stroke="#38bdf8" stroke-width="2" stroke-dasharray="6 4"/>`;
    nodes += `
      <g transform="translate(${proxyX}, ${proxyY})">
        <rect x="-78" y="-26" width="156" height="52" rx="12" fill="#0f2336" stroke="#34d399" stroke-width="2"/>
        <text y="-4" text-anchor="middle" fill="#34d399" font-size="10" font-weight="700" letter-spacing="0.06em">PROXY GATEWAY</text>
        <text y="13" text-anchor="middle" fill="#cbd5e1" font-size="10.5">${esc(scan.proxy_url)}</text>
      </g>
    `;
  }

  const startX = hasProxy ? proxyX + 78 : rootX + 34;
  const startY = hasProxy ? proxyY : rootY;

  hosts.forEach((host, idx) => {
    const step = height / (hosts.length + 1);
    const hy = step * (idx + 1);
    const openPorts = host.ports.filter((p) => p.state === "open");
    const label = host.hostnames[0] || host.address || "unknown";
    const sub = host.hostnames[0] ? host.address : host.status;
    const stroke = openPorts.length > 0 ? "#34d399" : "#64748b";

    const midX = (startX + hostX - 90) / 2;
    edges += `<path d="M ${startX} ${startY} C ${midX} ${startY}, ${midX} ${hy}, ${hostX - 90} ${hy}" fill="none" stroke="${stroke}" stroke-opacity="0.7" stroke-width="2"/>`;

    const portPreview = openPorts
      .slice(0, 5)
      .map((p) => `${p.port_id}/${p.service_name || p.protocol}`)
      .join(" · ");
    const extraCount = openPorts.length > 5 ? ` +${openPorts.length - 5}` : "";

    nodes += `
      <g transform="translate(${hostX}, ${hy})">
        <rect x="-90" y="-28" width="275" height="56" rx="12" fill="#131c2e" stroke="${stroke}" stroke-width="1.8"/>
        <circle cx="-72" cy="-8" r="5" fill="${stroke}"/>
        <text x="-60" y="-4" fill="#f8fafc" font-size="12.5" font-weight="600">${esc(label)}</text>
        <text x="-60" y="13" fill="#94a3b8" font-size="10.5">${esc(sub)} · ${openPorts.length} open${portPreview ? " — " + esc(portPreview + extraCount) : ""}</text>
      </g>
    `;
  });

  return `<div class="topology-wrap">
    <svg viewBox="0 0 ${width} ${height}" class="topology-svg" xmlns="http://www.w3.org/2000/svg">
      ${edges}
      ${nodes}
    </svg>
  </div>`;
}
