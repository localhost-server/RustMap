import type { ScanDiff, ScanRecord } from "./types";

function esc(s: string): string {
  return s
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

export function renderDiffModal(
  scans: ScanRecord[],
  scanAId: string,
  scanBId: string,
  diff: ScanDiff | null,
  rawMode: boolean
): string {
  const options = scans
    .map(
      (s) =>
        `<option value="${esc(s.id)}">${esc(s.target)} — ${esc(s.profile)} (${new Date(s.started_at).toLocaleTimeString()})</option>`
    )
    .join("");

  const optsA = scans
    .map(
      (s) =>
        `<option value="${esc(s.id)}" ${s.id === scanAId ? "selected" : ""}>${esc(s.target)} — ${esc(s.profile)} (${new Date(s.started_at).toLocaleTimeString()})</option>`
    )
    .join("");

  const optsB = scans
    .map(
      (s) =>
        `<option value="${esc(s.id)}" ${s.id === scanBId ? "selected" : ""}>${esc(s.target)} — ${esc(s.profile)} (${new Date(s.started_at).toLocaleTimeString()})</option>`
    )
    .join("");

  let body = "";
  if (scans.length < 2) {
    body = `<div class="empty-state">
      <div class="empty-title">Need at least two scans to compare</div>
      <div class="empty-sub">Run two scans or import Nmap XML files using Open XML, then compare them here.</div>
    </div>`;
  } else if (!diff) {
    body = `<div class="empty-state"><div class="empty-sub">Select two scans above to compare.</div></div>`;
  } else if (rawMode) {
    const formatted = diff.text_diff
      .split("\n")
      .map((line) => {
        const safe = esc(line);
        if (line.startsWith("+")) return `<span class="line-open">${safe}</span>`;
        if (line.startsWith("-")) return `<span class="line-closed">${safe}</span>`;
        if (line.startsWith("~")) return `<span class="line-notice">${safe}</span>`;
        return safe;
      })
      .join("\n");
    body = `<div class="terminal" style="height:340px">${formatted}</div>`;
  } else {
    const changedHosts = diff.host_diffs.filter((h) => h.change !== "unchanged");
    body = `
      <div class="metrics-bar" style="border-radius:8px;border:1px solid var(--border);margin-bottom:10px">
        <div class="metric-card"><span class="metric-label">+ Hosts</span><span class="metric-value green">${diff.hosts_added}</span></div>
        <div class="metric-card"><span class="metric-label">- Hosts</span><span class="metric-value" style="color:var(--rose)">${diff.hosts_removed}</span></div>
        <div class="metric-card"><span class="metric-label">+ Open Ports</span><span class="metric-value green">${diff.ports_opened}</span></div>
        <div class="metric-card"><span class="metric-label">- Closed/Removed</span><span class="metric-value" style="color:var(--rose)">${diff.ports_closed_or_removed}</span></div>
        <div class="metric-card"><span class="metric-label">~ Changed</span><span class="metric-value accent">${diff.ports_changed}</span></div>
      </div>
      ${
        changedHosts.length === 0
          ? `<div class="empty-state" style="padding:28px"><div class="empty-title">No differences found</div><div class="empty-sub">Both scans produced identical host and port results.</div></div>`
          : changedHosts
              .map(
                (h) => `
              <div class="host-card">
                <div class="host-card-header">
                  <div class="host-title">${esc(h.display_name)}</div>
                  <span class="badge ${h.change === "added" ? "badge-open" : h.change === "removed" ? "badge-closed" : "badge-filtered"}">${esc(h.change)}</span>
                </div>
                <table class="ports-table">
                  <thead><tr><th>Port</th><th>Change</th><th>Before</th><th>After</th></tr></thead>
                  <tbody>
                    ${h.port_diffs
                      .map(
                        (p) => `<tr>
                        <td class="input-mono"><b>${p.port_id}</b>/${esc(p.protocol)}</td>
                        <td><span class="badge ${p.change === "added" ? "badge-open" : p.change === "removed" ? "badge-closed" : "badge-filtered"}">${esc(p.change)}</span></td>
                        <td class="input-mono" style="color:var(--rose)">${esc(p.before ?? "-")}</td>
                        <td class="input-mono" style="color:var(--green)">${esc(p.after ?? "-")}</td>
                      </tr>`
                      )
                      .join("")}
                  </tbody>
                </table>
              </div>`
              )
              .join("")
      }
    `;
  }

  void options;
  return `
    <div class="modal-backdrop" id="diff-backdrop">
      <div class="modal-card modal-wide">
        <div class="modal-head">
          <div class="modal-title">Compare Scan Results</div>
          <div class="row" style="gap:6px">
            <button class="btn btn-sm" id="diff-toggle-raw">${rawMode ? "Structured View" : "Unified Diff"}</button>
            <button class="btn btn-sm" id="diff-close">Close</button>
          </div>
        </div>

        <div class="pe-grid" style="grid-template-columns:1fr 1fr">
          <div class="pe-field">
            <label>Scan A (Baseline)</label>
            <select id="diff-scan-a">${optsA}</select>
          </div>
          <div class="pe-field">
            <label>Scan B (Comparison)</label>
            <select id="diff-scan-b">${optsB}</select>
          </div>
        </div>

        <div class="pe-body" style="max-height:420px;overflow-y:auto">${body}</div>
      </div>
    </div>
  `;
}
