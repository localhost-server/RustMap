import "./styles.css";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { renderDiffModal } from "./diffView";
import { hostMatchesFilter } from "./hostFilter";
import {
  buildCommandFromDraft,
  createDraftFromProfile,
  renderProfileEditorModal,
  type ProfileDraft,
  type ProfileEditorTab,
} from "./profileEditor";
import { renderTopologyView, type TopologyState } from "./topology";
import type {
  AppBootstrap,
  HostInfo,
  NseScriptMeta,
  ProxySettings,
  ProxyTestResult,
  ScanDiff,
  ScanProfile,
  ScanRecord,
} from "./types";

type SidebarTab = "hosts" | "services" | "scans";
type MainTab = "output" | "ports" | "hosts" | "topology" | "scans";
type PortFilter = "all" | "open" | "closed" | "filtered";

interface AppState {
  theme: "dark" | "light";
  proxy: ProxySettings;
  profiles: ScanProfile[];
  nseScripts: NseScriptMeta[];
  nseLoaded: boolean;
  history: ScanRecord[];
  recentTargets: string[];
  selectedScanId: string | null;
  activeScanIds: Set<string>;
  sidebarTab: SidebarTab;
  selectedHostFilter: string | null;
  selectedServiceFilter: string | null;
  hostFilterOpen: boolean;
  hostFilterText: string;
  historySearchText: string;
  targetInput: string;
  normalizedPreview: string;
  selectedProfileId: string;
  commandInput: string;
  activeTab: MainTab;
  portFilter: PortFilter;
  portSearch: string;
  proxyTestState: { testing: boolean; ok: boolean | null; message: string };
  proxychainsFound: boolean;
  authModalOpen: boolean;
  exportModalOpen: boolean;
  exportFormat: "xml" | "txt" | "csv" | "json";
  exportPath: string;
  profileDraft: ProfileDraft | null;
  profileError: string;
  diffModalOpen: boolean;
  diffScanAId: string;
  diffScanBId: string;
  diffResult: ScanDiff | null;
  diffRawMode: boolean;
  topo: TopologyState;
  errorBanner: string;
  toastBanner: string;
}

const state: AppState = {
  theme: "dark",
  proxy: {
    enabled: true,
    proxy_type: "socks5",
    host: "192.168.31.204",
    port: 10000,
    proxy_dns: true,
    username: "",
    password: "",
    proxychains_path: "",
    concurrency: 50,
    max_retries: 1,
  },
  profiles: [],
  nseScripts: [],
  nseLoaded: false,
  history: [],
  recentTargets: [],
  selectedScanId: null,
  activeScanIds: new Set<string>(),
  sidebarTab: "hosts",
  selectedHostFilter: null,
  selectedServiceFilter: null,
  hostFilterOpen: false,
  hostFilterText: "",
  historySearchText: "",
  targetInput: "",
  normalizedPreview: "",
  selectedProfileId: "proxy-fast",
  commandInput: "nmap -sT -Pn -F -T3",
  activeTab: "output",
  portFilter: "all",
  portSearch: "",
  proxyTestState: { testing: false, ok: null, message: "" },
  proxychainsFound: true,
  authModalOpen: false,
  exportModalOpen: false,
  exportFormat: "xml",
  exportPath: "",
  profileDraft: null,
  profileError: "",
  diffModalOpen: false,
  diffScanAId: "",
  diffScanBId: "",
  diffResult: null,
  diffRawMode: false,
  topo: {
    zoom: 1,
    panX: 0,
    panY: 0,
    showPorts: true,
    showLatency: true,
    selectedHostKey: null,
  },
  errorBanner: "",
  toastBanner: "",
};

function esc(s: string): string {
  return s
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function applyTheme(theme: "dark" | "light") {
  state.theme = theme;
  document.documentElement.setAttribute("data-theme", theme);
}

function isProxyActive(p: ProxySettings): boolean {
  return p.enabled && p.host.trim().length > 0 && p.port > 0;
}

function displayProxyUrl(p: ProxySettings): string {
  const scheme = p.proxy_type === "socks5" && p.proxy_dns ? "socks5h" : p.proxy_type;
  return `${scheme}://${p.host.trim()}:${p.port}`;
}

function getSelectedScan(): ScanRecord | null {
  if (!state.selectedScanId) return state.history[0] ?? null;
  return state.history.find((s) => s.id === state.selectedScanId) ?? state.history[0] ?? null;
}

function getFilteredHosts(scan: ScanRecord | null): HostInfo[] {
  const hosts = scan?.parsed?.hosts ?? [];
  return hosts.filter((h) => hostMatchesFilter(h, state.hostFilterText));
}

function formatTerminalHtml(raw: string): string {
  if (!raw) {
    return `<span style="color:#64748b">Ready. Enter a URL and click Start Scan.</span>`;
  }
  return raw
    .split("\n")
    .map((line) => {
      const safe = esc(line);
      if (line.startsWith("[RustMap")) return `<span class="line-notice">${safe}</span>`;
      if (/^\d+\/(tcp|udp)\s+open\b/.test(line)) return `<span class="line-open">${safe}</span>`;
      if (/^\d+\/(tcp|udp)\s+closed\b/.test(line)) return `<span class="line-closed">${safe}</span>`;
      if (/^\d+\/(tcp|udp)\s+filtered\b/.test(line)) return `<span class="line-filtered">${safe}</span>`;
      if (line.startsWith("Warning:") || line.includes("adjust_timeouts")) {
        return `<span class="line-warn">${safe}</span>`;
      }
      return safe;
    })
    .join("\n");
}

function formatTime(iso: string): string {
  try {
    return new Date(iso).toLocaleTimeString([], {
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
  } catch {
    return iso;
  }
}

async function syncCommandFromProfileAndTarget() {
  const profile = state.profiles.find((p) => p.id === state.selectedProfileId);
  const baseCmd = profile ? profile.command : "nmap";
  try {
    const [norm, cmd] = await Promise.all([
      invoke<string>("normalize_target_input", { input: state.targetInput }),
      invoke<string>("preview_command", {
        profileCommand: baseCmd,
        targetInput: state.targetInput,
      }),
    ]);
    state.normalizedPreview = norm !== state.targetInput.trim() ? norm : "";
    state.commandInput = cmd;

    const cmdEl = document.getElementById("command-input") as HTMLInputElement | null;
    if (cmdEl) cmdEl.value = cmd;
    const hintEl = document.getElementById("target-hint");
    if (hintEl) {
      hintEl.textContent = state.normalizedPreview ? `→ ${state.normalizedPreview}` : "";
      hintEl.style.display = state.normalizedPreview ? "inline-flex" : "none";
    }
  } catch {
    // ignore preview errors
  }
}

async function persistProxy() {
  try {
    await invoke("save_proxy", { settings: state.proxy });
  } catch {
    // ignore background save errors
  }
}

async function handleTestProxy() {
  state.proxyTestState = {
    testing: true,
    ok: null,
    message: `Testing ${displayProxyUrl(state.proxy)}...`,
  };
  render();
  await persistProxy();
  try {
    const res = await invoke<ProxyTestResult>("test_proxy", { settings: state.proxy });
    state.proxyTestState = { testing: false, ok: res.ok, message: res.message };
  } catch (err) {
    state.proxyTestState = { testing: false, ok: false, message: String(err) };
  }
  render();
}

async function handleStartScan() {
  state.errorBanner = "";
  state.toastBanner = "";
  const profile = state.profiles.find((p) => p.id === state.selectedProfileId);
  const cleanTarget = await invoke<string>("normalize_target_input", {
    input: state.targetInput,
  });
  if (cleanTarget && cleanTarget !== state.targetInput.trim()) {
    state.targetInput = cleanTarget;
    state.normalizedPreview = "";
  }
  if (!state.commandInput.trim()) {
    state.errorBanner = "Please enter a URL or Nmap command.";
    render();
    return;
  }

  try {
    const record = await invoke<ScanRecord>("start_scan", {
      target: state.targetInput.trim() || "custom",
      profile: profile ? profile.name : "Custom",
      command: state.commandInput.trim(),
      proxy: state.proxy,
    });
    state.activeScanIds.add(record.id);
    if (record.target && record.target !== "custom") {
      state.recentTargets = [
        record.target,
        ...state.recentTargets.filter((t) => t !== record.target),
      ].slice(0, 40);
    }
    state.history = [record, ...state.history.filter((s) => s.id !== record.id)];
    state.selectedScanId = record.id;
    state.selectedHostFilter = null;
    state.selectedServiceFilter = null;
    state.activeTab = "output";
    render();
  } catch (err) {
    state.errorBanner = String(err);
    render();
  }
}

async function handleCancelScan(scanId: string) {
  try {
    await invoke("cancel_scan", { scanId });
  } catch (err) {
    state.errorBanner = String(err);
    render();
  }
}

async function handleDeleteHistory(scanId: string, ev?: Event) {
  ev?.stopPropagation();
  try {
    state.history = await invoke<ScanRecord[]>("delete_history", { scanId });
    state.activeScanIds.delete(scanId);
    if (state.selectedScanId === scanId) {
      state.selectedScanId = state.history[0]?.id ?? null;
    }
    render();
  } catch (err) {
    state.errorBanner = String(err);
    render();
  }
}

async function openProfileEditor(isNew: boolean) {
  const current = state.profiles.find((p) => p.id === state.selectedProfileId) ?? null;
  state.profileDraft = createDraftFromProfile(
    isNew
      ? {
          id: "",
          name: "",
          command: state.commandInput || "nmap",
          description: "",
        }
      : current,
    isNew
  );
  state.profileError = "";
  render();

  if (!state.nseLoaded) {
    try {
      state.nseScripts = await invoke<NseScriptMeta[]>("list_nse_scripts");
      state.nseLoaded = true;
      if (state.profileDraft) render();
    } catch {
      // ignore if nmap scripts dir not found
    }
  }
}

async function openDiffModal() {
  state.diffModalOpen = true;
  if (state.history.length >= 2) {
    state.diffScanAId = state.history[1].id;
    state.diffScanBId = state.history[0].id;
    await recomputeDiff();
  } else {
    state.diffResult = null;
    render();
  }
}

async function recomputeDiff() {
  const a = state.history.find((s) => s.id === state.diffScanAId);
  const b = state.history.find((s) => s.id === state.diffScanBId);
  if (!a || !b) {
    state.diffResult = null;
    render();
    return;
  }
  try {
    state.diffResult = await invoke<ScanDiff>("compare_scans", { scanA: a, scanB: b });
  } catch (err) {
    state.errorBanner = String(err);
  }
  render();
}

async function handleImportXmlFile(file: File) {
  try {
    const xmlContent = await file.text();
    const record = await invoke<ScanRecord>("import_xml", {
      filename: file.name,
      xmlContent,
    });
    state.history = [record, ...state.history.filter((s) => s.id !== record.id)];
    state.selectedScanId = record.id;
    state.activeTab = "ports";
    state.toastBanner = `Imported ${file.name} (${record.parsed?.hosts.length ?? 0} host(s))`;
    state.errorBanner = "";
    render();
  } catch (err) {
    state.errorBanner = `XML import failed: ${String(err)}`;
    render();
  }
}

async function handleExportScan() {
  const scan = getSelectedScan();
  if (!scan) return;
  try {
    const savedPath = await invoke<string>("export_scan", {
      record: scan,
      format: state.exportFormat,
      path: state.exportPath,
    });
    state.exportModalOpen = false;
    state.toastBanner = `Saved scan to ${savedPath}`;
    state.errorBanner = "";
    render();
  } catch (err) {
    state.errorBanner = String(err);
    render();
  }
}

function renderSidebarContent(selectedScan: ScanRecord | null, filteredHosts: HostInfo[]): string {
  if (state.sidebarTab === "hosts") {
    if (filteredHosts.length === 0) {
      return `<div class="empty-state" style="padding:24px 12px"><div class="empty-sub">No hosts in this scan${state.hostFilterText ? " matching filter" : ""}.</div></div>`;
    }
    return `
      ${
        state.selectedHostFilter
          ? `<div style="margin-bottom:4px"><button class="btn btn-sm" id="clear-host-filter" style="width:100%;justify-content:center">Show All Hosts (${filteredHosts.length})</button></div>`
          : ""
      }
      ${filteredHosts
        .map((h) => {
          const key = h.hostnames[0] || h.address;
          const opens = h.ports.filter((p) => p.state === "open").length;
          const osLabel = h.os_matches[0]?.name ?? h.address;
          const active = state.selectedHostFilter === key;
          return `<div class="history-item ${active ? "selected" : ""}" data-select-host="${esc(key)}">
            <div class="history-top">
              <span class="dot ${h.status === "up" ? "green" : "rose"}"></span>
              <span class="history-target">${esc(key)}</span>
            </div>
            <div class="history-meta">
              <span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(osLabel)}</span>
              <span>${opens} open</span>
            </div>
          </div>`;
        })
        .join("")}
    `;
  }

  if (state.sidebarTab === "services") {
    const svcMap = new Map<string, { service: string; ports: Set<number>; hosts: Set<string> }>();
    for (const h of filteredHosts) {
      const hKey = h.hostnames[0] || h.address;
      for (const p of h.ports) {
        if (p.state !== "open") continue;
        const svc = p.service_name || `${p.protocol}/${p.port_id}`;
        const entry = svcMap.get(svc) ?? { service: svc, ports: new Set(), hosts: new Set() };
        entry.ports.add(p.port_id);
        entry.hosts.add(hKey);
        svcMap.set(svc, entry);
      }
    }
    const services = Array.from(svcMap.values()).sort((a, b) => b.hosts.size - a.hosts.size || a.service.localeCompare(b.service));
    if (services.length === 0) {
      return `<div class="empty-state" style="padding:24px 12px"><div class="empty-sub">No open services found yet.</div></div>`;
    }
    return `
      ${
        state.selectedServiceFilter
          ? `<div style="margin-bottom:4px"><button class="btn btn-sm" id="clear-svc-filter" style="width:100%;justify-content:center">Show All Services (${services.length})</button></div>`
          : ""
      }
      ${services
        .map((s) => {
          const active = state.selectedServiceFilter === s.service;
          return `<div class="history-item ${active ? "selected" : ""}" data-select-svc="${esc(s.service)}">
            <div class="history-top">
              <span class="dot green"></span>
              <span class="history-target input-mono">${esc(s.service)}</span>
            </div>
            <div class="history-meta">
              <span>ports: ${Array.from(s.ports).slice(0, 4).join(", ")}</span>
              <span>${s.hosts.size} host${s.hosts.size === 1 ? "" : "s"}</span>
            </div>
          </div>`;
        })
        .join("")}
    `;
  }

  // Scans tab
  const q = state.historySearchText.trim().toLowerCase();
  const visibleScans = !q
    ? state.history
    : state.history.filter(
        (s) =>
          s.target.toLowerCase().includes(q) ||
          s.profile.toLowerCase().includes(q) ||
          s.command.toLowerCase().includes(q) ||
          s.output.toLowerCase().includes(q)
      );

  if (visibleScans.length === 0) {
    return `<div class="empty-state" style="padding:24px 12px"><div class="empty-sub">${q ? "No saved scans match your search." : "No scans yet."}</div></div>`;
  }

  return visibleScans
    .map((item) => {
      const dotClass =
        item.status === "running"
          ? "amber"
          : item.status === "completed"
            ? "green"
            : "rose";
      const opens =
        item.parsed?.hosts.reduce(
          (acc, h) => acc + h.ports.filter((p) => p.state === "open").length,
          0
        ) ?? 0;
      return `<div class="history-item ${selectedScan?.id === item.id ? "selected" : ""}" data-scan-id="${esc(item.id)}">
        <div class="history-top">
          <span class="dot ${dotClass}"></span>
          <span class="history-target">${esc(item.target)}</span>
          ${
            item.status === "running"
              ? `<button class="btn btn-danger btn-sm" style="padding:1px 6px;font-size:10.5px" data-stop-id="${esc(item.id)}">Stop</button>`
              : `<button class="history-delete" data-delete-id="${esc(item.id)}" title="Delete scan">×</button>`
          }
        </div>
        <div class="history-meta">
          <span>${esc(item.profile)}</span>
          <span>${opens} open · ${formatTime(item.started_at)}</span>
        </div>
      </div>`;
    })
    .join("");
}

function renderPortsTab(hosts: HostInfo[], scan: ScanRecord | null): string {
  if (hosts.length === 0) {
    return `<div class="empty-state">
      <div class="empty-title">No port results yet</div>
      <div class="empty-sub">${scan?.status === "running" ? "Scan is running — structured port results appear when Nmap completes." : "Run a scan or open a saved Nmap XML file to inspect open ports and services."}</div>
    </div>`;
  }

  const rows = hosts
    .filter((h) => !state.selectedHostFilter || (h.hostnames[0] || h.address) === state.selectedHostFilter)
    .flatMap((h) =>
      h.ports.map((p) => ({
        host: h.hostnames[0] ? `${h.hostnames[0]} (${h.address})` : h.address,
        port: p,
      }))
    );

  const q = state.portSearch.trim().toLowerCase();
  const filtered = rows.filter(({ host, port }) => {
    if (state.portFilter !== "all" && port.state !== state.portFilter) return false;
    if (state.selectedServiceFilter) {
      const svc = port.service_name || `${port.protocol}/${port.port_id}`;
      if (svc !== state.selectedServiceFilter) return false;
    }
    if (!q) return true;
    const hay = `${host} ${port.port_id} ${port.protocol} ${port.state} ${port.service_name} ${port.product} ${port.version}`.toLowerCase();
    return hay.includes(q);
  });

  const chips: PortFilter[] = ["all", "open", "closed", "filtered"];
  const chipsHtml = chips
    .map(
      (c) =>
        `<button class="chip ${state.portFilter === c ? "active" : ""}" data-port-filter="${c}">${c.toUpperCase()}</button>`
    )
    .join("");

  const bodyHtml =
    filtered.length === 0
      ? `<tr><td colspan="6" style="text-align:center;color:var(--text-dim);padding:24px">No ports match the current filter.</td></tr>`
      : filtered
          .map(({ host, port }) => {
            const badgeClass =
              port.state === "open"
                ? "badge-open"
                : port.state === "closed"
                  ? "badge-closed"
                  : "badge-filtered";
            const banner = [port.product, port.version, port.extra_info].filter(Boolean).join(" ");
            const scripts = port.scripts
              .map((s) => `<div class="script-block"><b>${esc(s.id)}</b>: ${esc(s.output)}</div>`)
              .join("");
            return `<tr>
              <td class="input-mono">${esc(host)}</td>
              <td class="input-mono"><b>${port.port_id}</b>/${esc(port.protocol)}</td>
              <td><span class="badge ${badgeClass}">${esc(port.state)}</span></td>
              <td class="input-mono">${esc(port.service_name || "-")}</td>
              <td>${esc(banner || "-")}</td>
              <td>${scripts || `<span style="color:var(--text-dim)">${esc(port.reason || "-")}</span>`}</td>
            </tr>`;
          })
          .join("");

  return `
    <div class="table-tools">
      <input type="text" id="port-search" placeholder="Filter ports, services, banners..." value="${esc(state.portSearch)}" style="width:250px" />
      ${chipsHtml}
      ${state.selectedHostFilter ? `<span class="chip active">Host: ${esc(state.selectedHostFilter)}</span>` : ""}
      ${state.selectedServiceFilter ? `<span class="chip active">Service: ${esc(state.selectedServiceFilter)}</span>` : ""}
    </div>
    <table class="ports-table">
      <thead>
        <tr>
          <th>Host</th>
          <th>Port</th>
          <th>State</th>
          <th>Service</th>
          <th>Product / Version</th>
          <th>Reason / Scripts</th>
        </tr>
      </thead>
      <tbody>${bodyHtml}</tbody>
    </table>
  `;
}

function renderHostsTab(hosts: HostInfo[]): string {
  const shown = hosts.filter(
    (h) => !state.selectedHostFilter || (h.hostnames[0] || h.address) === state.selectedHostFilter
  );
  if (shown.length === 0) {
    return `<div class="empty-state">
      <div class="empty-title">No host details available</div>
      <div class="empty-sub">Complete a scan or open an XML file to inspect host status, latency, OS matches, and NSE scripts.</div>
    </div>`;
  }

  return shown
    .map((h) => {
      const openCount = h.ports.filter((p) => p.state === "open").length;
      const title = h.hostnames[0] || h.address;
      const osHtml =
        h.os_matches.length > 0
          ? `<div class="detail-kv"><div class="detail-k">OS Match</div><div class="detail-v">${esc(h.os_matches[0].name)} (${esc(h.os_matches[0].accuracy)}%)</div></div>`
          : "";
      const scriptsHtml = h.host_scripts
        .map((s) => `<div class="script-block"><b>${esc(s.id)}</b>\n${esc(s.output)}</div>`)
        .join("");

      return `<div class="host-card">
        <div class="host-card-header">
          <div class="host-title">${esc(title)}</div>
          <span class="badge ${h.status === "up" ? "badge-open" : "badge-closed"}">${esc(h.status || "unknown")}</span>
        </div>
        <div class="detail-grid">
          <div class="detail-kv"><div class="detail-k">Address</div><div class="detail-v">${esc(h.address || "-")}</div></div>
          <div class="detail-kv"><div class="detail-k">Hostnames</div><div class="detail-v">${esc(h.hostnames.join(", ") || "-")}</div></div>
          <div class="detail-kv"><div class="detail-k">Open Ports</div><div class="detail-v">${openCount} / ${h.ports.length}</div></div>
          <div class="detail-kv"><div class="detail-k">Latency</div><div class="detail-v">${h.latency_ms !== null ? `${h.latency_ms} ms` : "-"}</div></div>
          ${osHtml}
        </div>
        ${scriptsHtml}
      </div>`;
    })
    .join("");
}

function renderScansManagerTab(): string {
  if (state.history.length === 0) {
    return `<div class="empty-state"><div class="empty-title">No scans recorded</div><div class="empty-sub">Start one or more concurrent scans above to monitor them here.</div></div>`;
  }
  return `
    <table class="ports-table">
      <thead>
        <tr>
          <th>Status</th>
          <th>Target</th>
          <th>Profile</th>
          <th>Command</th>
          <th>Proxy</th>
          <th>Actions</th>
        </tr>
      </thead>
      <tbody>
        ${state.history
          .map((s) => {
            const badge =
              s.status === "running"
                ? "badge-filtered"
                : s.status === "completed"
                  ? "badge-open"
                  : "badge-closed";
            return `<tr>
              <td><span class="badge ${badge}">${esc(s.status)}</span></td>
              <td class="input-mono">${esc(s.target)}</td>
              <td>${esc(s.profile)}</td>
              <td class="input-mono" style="max-width:300px;overflow:hidden;text-overflow:ellipsis">${esc(s.command)}</td>
              <td class="input-mono" style="font-size:11.5px">${esc(s.proxy_url || "Direct")}</td>
              <td>
                <div class="row" style="gap:5px">
                  <button class="btn btn-sm" data-view-scan="${esc(s.id)}">View</button>
                  ${
                    s.status === "running"
                      ? `<button class="btn btn-danger btn-sm" data-stop-id="${esc(s.id)}">Stop</button>`
                      : `<button class="btn btn-sm" data-delete-id="${esc(s.id)}">Remove</button>`
                  }
                </div>
              </td>
            </tr>`;
          })
          .join("")}
      </tbody>
    </table>
  `;
}

function renderTabBody(scan: ScanRecord | null, filteredHosts: HostInfo[]): string {
  if (state.activeTab === "output") {
    return `<div class="terminal" id="terminal-view">${formatTerminalHtml(scan?.output ?? "")}</div>`;
  }
  if (state.activeTab === "ports") return renderPortsTab(filteredHosts, scan);
  if (state.activeTab === "hosts") return renderHostsTab(filteredHosts);
  if (state.activeTab === "topology") {
    return renderTopologyView(filteredHosts, scan?.proxy_url ?? null, state.topo);
  }
  return renderScansManagerTab();
}

function render() {
  const root = document.getElementById("app");
  if (!root) return;

  const selected = getSelectedScan();
  const filteredHosts = getFilteredHosts(selected);
  const runningCount = state.activeScanIds.size;
  const hostsUp = filteredHosts.filter((h) => h.status === "up").length;
  const allPorts = filteredHosts.flatMap((h) => h.ports);
  const openPorts = allPorts.filter((p) => p.state === "open").length;
  const otherPorts = allPorts.length - openPorts;
  const elapsed = selected?.parsed?.elapsed
    ? `${selected.parsed.elapsed}s`
    : selected?.status === "running"
      ? "running..."
      : "-";

  const proxyActive = isProxyActive(state.proxy);

  const proxyStatusClass =
    state.proxyTestState.ok === true
      ? "ok"
      : state.proxyTestState.ok === false
        ? "err"
        : "muted";

  const authLabel = state.proxy.username && state.proxy.password ? "Auth*" : "Auth...";

  root.innerHTML = `
    <div class="shell">
      <input type="file" id="xml-file-input" accept=".xml" style="display:none" />

      <header class="topbar">
        <div class="topbar-left">
          <div class="brand">
            <div class="brand-logo">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" style="color:var(--accent)">
                <circle cx="12" cy="12" r="9"/>
                <circle cx="12" cy="12" r="4"/>
                <line x1="12" y1="3" x2="12" y2="12"/>
              </svg>
            </div>
            <span class="brand-name">RustMap</span>
          </div>

          <div class="menu-actions">
            <button class="btn btn-ghost" id="btn-open-xml" title="Open Nmap XML (Ctrl+O)">Open XML</button>
            <button class="btn btn-ghost" id="btn-export" ${!selected ? "disabled" : ""} title="Save / Export Scan">Export</button>
            <button class="btn btn-ghost" id="btn-compare" title="Compare two scans (Ctrl+D)">Compare</button>
            <button class="btn btn-ghost ${state.hostFilterOpen ? "active" : ""}" id="btn-toggle-filter" title="Filter Hosts (Ctrl+L)">Filter</button>
            <button class="btn btn-ghost" id="btn-theme" title="Toggle Dark / Light Mode">${state.theme === "dark" ? "Light" : "Dark"}</button>
          </div>
        </div>

        <div class="topbar-right">
          <div class="proxy-pill ${proxyActive ? "active" : ""}">
            <span class="dot ${proxyActive ? "green" : ""}"></span>
            <span>${proxyActive ? esc(displayProxyUrl(state.proxy)) : "Direct"}</span>
          </div>
        </div>
      </header>

      ${
        !state.proxychainsFound && proxyActive
          ? `<div class="warning-banner"><span>proxychains4 not found on PATH or ~/.local/bin — install proxychains4 for proxied scans.</span></div>`
          : ""
      }
      ${
        state.errorBanner
          ? `<div class="warning-banner" style="color:var(--rose);border-color:rgba(251,113,133,0.4);background:rgba(251,113,133,0.12)"><span>${esc(state.errorBanner)}</span><button class="btn btn-sm" id="dismiss-error">×</button></div>`
          : ""
      }
      ${
        state.toastBanner
          ? `<div class="toast-banner"><span>${esc(state.toastBanner)}</span><button class="btn btn-sm" id="dismiss-toast">×</button></div>`
          : ""
      }

      <section class="controls">
        <div class="row">
          <div class="field grow">
            <label for="target-input">Target</label>
            <input type="text" id="target-input" list="recent-targets" class="input-full" placeholder="Enter URL" value="${esc(state.targetInput)}" />
            <datalist id="recent-targets">
              ${state.recentTargets.map((t) => `<option value="${esc(t)}"></option>`).join("")}
            </datalist>
            <span id="target-hint" class="target-hint" style="display:${state.normalizedPreview ? "inline-flex" : "none"}">${state.normalizedPreview ? esc("→ " + state.normalizedPreview) : ""}</span>
          </div>
          <div class="field">
            <label for="profile-select">Profile</label>
            <select id="profile-select">
              ${state.profiles
                .map(
                  (p) =>
                    `<option value="${esc(p.id)}" ${p.id === state.selectedProfileId ? "selected" : ""}>${esc(p.name)}</option>`
                )
                .join("")}
            </select>
            <button class="btn btn-sm" id="btn-edit-profile" title="Edit selected profile">Edit</button>
            <button class="btn btn-sm" id="btn-new-profile" title="Create new scan profile">+ New</button>
          </div>
          <button class="btn btn-primary" id="scan-btn">Start Scan</button>
          ${
            selected?.status === "running"
              ? `<button class="btn btn-danger" id="cancel-btn">Stop</button>`
              : ""
          }
        </div>

        <div class="row">
          <div class="field grow">
            <label for="command-input">Command</label>
            <input type="text" id="command-input" class="input-full input-mono" value="${esc(state.commandInput)}" />
          </div>
          <button class="btn btn-sm" id="copy-cmd-btn">Copy</button>
        </div>

        <div class="proxy-strip">
          <label class="checkbox-label">
            <input type="checkbox" id="proxy-enabled" ${state.proxy.enabled ? "checked" : ""} />
            Use Proxy
          </label>
          <div class="field">
            <label for="proxy-type">Type</label>
            <select id="proxy-type" ${!state.proxy.enabled ? "disabled" : ""}>
              <option value="socks5" ${state.proxy.proxy_type === "socks5" ? "selected" : ""}>SOCKS5</option>
              <option value="http" ${state.proxy.proxy_type === "http" ? "selected" : ""}>HTTP</option>
              <option value="socks4" ${state.proxy.proxy_type === "socks4" ? "selected" : ""}>SOCKS4</option>
            </select>
          </div>
          <div class="field">
            <label for="proxy-host">Host</label>
            <input type="text" id="proxy-host" class="input-host input-mono" placeholder="Leave blank for Direct" value="${esc(state.proxy.host)}" ${!state.proxy.enabled ? "disabled" : ""} />
          </div>
          <div class="field">
            <label for="proxy-port">Port</label>
            <input type="number" id="proxy-port" class="input-port input-mono" min="1" max="65535" placeholder="Port" value="${state.proxy.port > 0 ? state.proxy.port : ""}" ${!state.proxy.enabled ? "disabled" : ""} />
          </div>
          <div class="field" title="Minimum concurrent probes (--min-parallelism). Set 0 for Nmap default.">
            <label for="proxy-concurrency">Concurrency</label>
            <input type="number" id="proxy-concurrency" class="input-num input-mono" min="0" max="1000" step="10" value="${state.proxy.concurrency}" ${!state.proxy.enabled ? "disabled" : ""} />
          </div>
          <div class="field" title="Maximum probe retries (--max-retries).">
            <label for="proxy-retries">Max Retries</label>
            <input type="number" id="proxy-retries" class="input-num input-mono" min="0" max="20" value="${Math.max(0, state.proxy.max_retries)}" ${!state.proxy.enabled ? "disabled" : ""} />
          </div>
          <label class="checkbox-label" title="Resolve hostnames through the proxy (prevents local DNS leaks).">
            <input type="checkbox" id="proxy-dns" ${state.proxy.proxy_dns ? "checked" : ""} ${!state.proxy.enabled ? "disabled" : ""} />
            Remote DNS
          </label>
          <button class="btn btn-sm" id="proxy-auth-btn" ${!state.proxy.enabled ? "disabled" : ""}>${authLabel}</button>
          <button class="btn btn-sm" id="proxy-test-btn" ${!proxyActive || state.proxyTestState.testing ? "disabled" : ""}>${state.proxyTestState.testing ? "Testing..." : "Test"}</button>
          <span class="proxy-status ${proxyStatusClass}">${esc(state.proxyTestState.message)}</span>
        </div>
      </section>

      ${
        state.hostFilterOpen
          ? `<div class="filter-bar">
              <label for="host-filter-input" style="font-weight:600;color:var(--text-muted)">Host Filter:</label>
              <input type="text" id="host-filter-input" class="input-mono" style="flex:1" placeholder="Examples: open:80  service:http  os:linux  !port:443" value="${esc(state.hostFilterText)}" />
              <button class="btn btn-sm" id="host-filter-clear">Clear</button>
            </div>`
          : ""
      }

      <div class="workspace">
        <aside class="sidebar">
          <div class="sidebar-tabs">
            <button class="sidebar-tab ${state.sidebarTab === "hosts" ? "active" : ""}" data-sidebar-tab="hosts">Hosts (${filteredHosts.length})</button>
            <button class="sidebar-tab ${state.sidebarTab === "services" ? "active" : ""}" data-sidebar-tab="services">Services</button>
            <button class="sidebar-tab ${state.sidebarTab === "scans" ? "active" : ""}" data-sidebar-tab="scans">Scans (${state.history.length})</button>
          </div>
          ${
            state.sidebarTab === "scans"
              ? `<div class="sidebar-search">
                  <input type="text" id="history-search" class="input-full" placeholder="Search all scans (Ctrl+F)..." value="${esc(state.historySearchText)}" />
                </div>`
              : ""
          }
          <div class="history-list">
            ${renderSidebarContent(selected, filteredHosts)}
          </div>
        </aside>

        <main class="main-panel">
          <div class="metrics-bar">
            <div class="metric-card">
              <span class="metric-label">Hosts Up</span>
              <span class="metric-value accent">${hostsUp}</span>
            </div>
            <div class="metric-card">
              <span class="metric-label">Open Ports</span>
              <span class="metric-value green">${openPorts}</span>
            </div>
            <div class="metric-card">
              <span class="metric-label">Closed / Filtered</span>
              <span class="metric-value">${otherPorts}</span>
            </div>
            <div class="metric-card">
              <span class="metric-label">Elapsed</span>
              <span class="metric-value">${esc(elapsed)}</span>
            </div>
            ${
              runningCount > 0
                ? `<div class="metric-card"><span class="dot amber"></span><span class="metric-value" style="font-size:12px;color:var(--amber)">${runningCount} active</span></div>`
                : ""
            }
            ${
              selected?.proxy_url
                ? `<div class="metric-card"><span class="metric-label">Via</span><span class="metric-value" style="font-size:11.5px;color:var(--green)">${esc(selected.proxy_url)}</span></div>`
                : ""
            }
          </div>

          <div class="tabs-bar">
            <div class="tabs">
              <button class="tab-btn ${state.activeTab === "output" ? "active" : ""}" data-tab="output">Nmap Output</button>
              <button class="tab-btn ${state.activeTab === "ports" ? "active" : ""}" data-tab="ports">Ports / Hosts (${allPorts.length})</button>
              <button class="tab-btn ${state.activeTab === "hosts" ? "active" : ""}" data-tab="hosts">Host Details</button>
              <button class="tab-btn ${state.activeTab === "topology" ? "active" : ""}" data-tab="topology">Topology</button>
              <button class="tab-btn ${state.activeTab === "scans" ? "active" : ""}" data-tab="scans">Scans (${state.history.length})</button>
            </div>
            ${
              state.history.length > 1
                ? `<select id="active-scan-select" style="max-width:260px;padding:4px 26px 4px 8px;font-size:12px">
                    ${state.history
                      .map(
                        (s) =>
                          `<option value="${esc(s.id)}" ${selected?.id === s.id ? "selected" : ""}>${esc(s.target)} (${esc(s.profile)})</option>`
                      )
                      .join("")}
                  </select>`
                : ""
            }
          </div>

          <div class="tab-content">
            ${renderTabBody(selected, filteredHosts)}
          </div>
        </main>
      </div>
    </div>

    ${
      state.authModalOpen
        ? `<div class="modal-backdrop" id="auth-backdrop">
            <div class="modal-card">
              <div class="modal-title">Proxy Authentication</div>
              <div class="pe-field">
                <label for="auth-user">Username</label>
                <input type="text" id="auth-user" value="${esc(state.proxy.username)}" />
              </div>
              <div class="pe-field">
                <label for="auth-pass">Password</label>
                <input type="password" id="auth-pass" value="${esc(state.proxy.password)}" />
              </div>
              <div class="modal-actions">
                <button class="btn btn-sm" id="auth-cancel">Cancel</button>
                <button class="btn btn-primary btn-sm" id="auth-save">Save</button>
              </div>
            </div>
          </div>`
        : ""
    }

    ${
      state.exportModalOpen && selected
        ? `<div class="modal-backdrop" id="export-backdrop">
            <div class="modal-card">
              <div class="modal-title">Save / Export Scan</div>
              <div class="pe-field">
                <label>Format</label>
                <select id="export-format">
                  <option value="xml" ${state.exportFormat === "xml" ? "selected" : ""}>Nmap XML (.xml)</option>
                  <option value="txt" ${state.exportFormat === "txt" ? "selected" : ""}>Plain Text Output (.txt)</option>
                  <option value="csv" ${state.exportFormat === "csv" ? "selected" : ""}>CSV Table (.csv)</option>
                  <option value="json" ${state.exportFormat === "json" ? "selected" : ""}>Structured JSON (.json)</option>
                </select>
              </div>
              <div class="pe-field">
                <label>Destination Path (leave blank for Downloads folder)</label>
                <input type="text" id="export-path" class="input-mono" placeholder="~/Downloads/rustmap-scan.xml" value="${esc(state.exportPath)}" />
              </div>
              <div class="modal-actions">
                <button class="btn btn-sm" id="export-cancel">Cancel</button>
                <button class="btn btn-primary btn-sm" id="export-confirm">Save File</button>
              </div>
            </div>
          </div>`
        : ""
    }

    ${
      state.profileDraft
        ? renderProfileEditorModal(state.profileDraft, state.nseScripts, state.profileError)
        : ""
    }

    ${
      state.diffModalOpen
        ? renderDiffModal(
            state.history,
            state.diffScanAId,
            state.diffScanBId,
            state.diffResult,
            state.diffRawMode
          )
        : ""
    }
  `;

  bindEvents(selected);

  if (state.activeTab === "output" && selected?.status === "running") {
    const term = document.getElementById("terminal-view");
    if (term) term.scrollTop = term.scrollHeight;
  }
}

function bindProfileEditorEvents() {
  const d = state.profileDraft;
  if (!d) return;

  const updatePreview = () => {
    const code = document.getElementById("pe-preview-code");
    if (code) code.textContent = buildCommandFromDraft(d);
  };

  document.getElementById("pe-close")?.addEventListener("click", () => {
    state.profileDraft = null;
    render();
  });
  document.getElementById("pe-cancel")?.addEventListener("click", () => {
    state.profileDraft = null;
    render();
  });

  document.querySelectorAll<HTMLElement>("[data-pe-tab]").forEach((el) => {
    el.addEventListener("click", () => {
      d.activeTab = el.dataset.peTab as ProfileEditorTab;
      render();
    });
  });

  const bindText = (id: string, setter: (v: string) => void) => {
    const el = document.getElementById(id) as HTMLInputElement | HTMLSelectElement | null;
    el?.addEventListener("input", () => {
      setter(el.value);
      updatePreview();
    });
    el?.addEventListener("change", () => {
      setter(el.value);
      updatePreview();
    });
  };
  const bindCheck = (id: string, setter: (v: boolean) => void) => {
    const el = document.getElementById(id) as HTMLInputElement | null;
    el?.addEventListener("change", () => {
      setter(el.checked);
      updatePreview();
    });
  };

  bindText("pe-name", (v) => (d.name = v));
  bindText("pe-desc", (v) => (d.description = v));
  bindText("pe-tcp-scan", (v) => (d.tcpScan = v));
  bindText("pe-nontcp-scan", (v) => (d.nonTcpScan = v));
  bindText("pe-timing", (v) => (d.timing = v));
  bindCheck("pe-sv", (v) => (d.versionDetect = v));
  bindCheck("pe-o", (v) => (d.osDetect = v));
  bindCheck("pe-a", (v) => (d.aggressive = v));
  bindCheck("pe-f", (v) => (d.fastScan = v));
  bindCheck("pe-n", (v) => (d.disableDns = v));
  bindCheck("pe-tr", (v) => (d.traceroute = v));
  bindCheck("pe-6", (v) => (d.ipv6 = v));

  bindCheck("pe-pn", (v) => (d.noPing = v));
  bindCheck("pe-pe", (v) => (d.icmpEcho = v));
  bindCheck("pe-pp", (v) => (d.icmpTimestamp = v));
  bindCheck("pe-pm", (v) => (d.icmpNetmask = v));
  bindText("pe-ps", (v) => (d.tcpSynPing = v));
  bindText("pe-pa", (v) => (d.tcpAckPing = v));
  bindText("pe-pu", (v) => (d.udpPing = v));

  bindText("pe-ports", (v) => (d.ports = v));
  bindText("pe-top-ports", (v) => (d.topPorts = v));
  bindText("pe-exclude", (v) => (d.excludeHosts = v));
  bindText("pe-exclude-ports", (v) => (d.excludePorts = v));
  bindCheck("pe-norand", (v) => (d.noRandomize = v));

  bindText("pe-script-args", (v) => (d.scriptArgs = v));
  bindText("pe-min-par", (v) => (d.minParallelism = v));
  bindText("pe-max-par", (v) => (d.maxParallelism = v));
  bindText("pe-max-ret", (v) => (d.maxRetries = v));
  bindText("pe-host-to", (v) => (d.hostTimeout = v));
  bindText("pe-min-rate", (v) => (d.minRate = v));
  bindText("pe-max-rate", (v) => (d.maxRate = v));
  bindText("pe-scan-delay", (v) => (d.scanDelay = v));

  bindText("pe-verbosity", (v) => (d.verbosity = v));
  bindText("pe-debugging", (v) => (d.debugging = v));
  bindText("pe-src-port", (v) => (d.sourcePort = v));
  bindText("pe-spoof-mac", (v) => (d.spoofMac = v));
  bindCheck("pe-reason", (v) => (d.reason = v));
  bindCheck("pe-open-only", (v) => (d.openOnly = v));
  bindCheck("pe-frag", (v) => (d.fragment = v));
  bindText("pe-extra", (v) => (d.extraFlags = v));

  const scSearch = document.getElementById("pe-script-search") as HTMLInputElement | null;
  scSearch?.addEventListener("input", () => {
    d.scriptSearch = scSearch.value;
    const pos = scSearch.selectionStart ?? d.scriptSearch.length;
    render();
    const next = document.getElementById("pe-script-search") as HTMLInputElement | null;
    if (next) {
      next.focus();
      next.setSelectionRange(pos, pos);
    }
  });

  const scCat = document.getElementById("pe-script-cat") as HTMLSelectElement | null;
  scCat?.addEventListener("change", () => {
    d.scriptCategory = scCat.value;
    render();
  });

  document.getElementById("pe-add-default-cat")?.addEventListener("click", () => {
    if (!d.selectedScripts.includes("default")) d.selectedScripts.push("default");
    render();
  });
  document.getElementById("pe-add-vuln-cat")?.addEventListener("click", () => {
    if (!d.selectedScripts.includes("vuln")) d.selectedScripts.push("vuln");
    render();
  });

  document.querySelectorAll<HTMLInputElement>("[data-nse-name]").forEach((cb) => {
    cb.addEventListener("change", () => {
      const name = cb.dataset.nseName;
      if (!name) return;
      if (cb.checked) {
        if (!d.selectedScripts.includes(name)) d.selectedScripts.push(name);
      } else {
        d.selectedScripts = d.selectedScripts.filter((s) => s !== name);
      }
      render();
    });
  });

  document.querySelectorAll<HTMLElement>("[data-remove-script]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const name = btn.dataset.removeScript;
      d.selectedScripts = d.selectedScripts.filter((s) => s !== name);
      render();
    });
  });

  document.getElementById("pe-save")?.addEventListener("click", async () => {
    const command = buildCommandFromDraft(d);
    if (!d.name.trim()) {
      state.profileError = "Please enter a profile name.";
      render();
      return;
    }
    try {
      const updated = await invoke<ScanProfile[]>("save_profile", {
        profile: {
          id: d.id,
          name: d.name.trim(),
          command,
          description: d.description.trim(),
          builtin: false,
        },
      });
      state.profiles = updated;
      const saved = updated.find((p) => p.name === d.name.trim()) ?? updated[updated.length - 1];
      if (saved) state.selectedProfileId = saved.id;
      state.profileDraft = null;
      state.profileError = "";
      await syncCommandFromProfileAndTarget();
      state.toastBanner = `Saved profile "${saved?.name ?? d.name}"`;
      render();
    } catch (err) {
      state.profileError = String(err);
      render();
    }
  });

  document.getElementById("pe-delete")?.addEventListener("click", async () => {
    try {
      const updated = await invoke<ScanProfile[]>("remove_profile", { profileId: d.id });
      state.profiles = updated;
      state.selectedProfileId = updated[0]?.id ?? "";
      state.profileDraft = null;
      await syncCommandFromProfileAndTarget();
      render();
    } catch (err) {
      state.profileError = String(err);
      render();
    }
  });
}

function bindTopologyEvents() {
  document.getElementById("topo-zoom-in")?.addEventListener("click", () => {
    state.topo.zoom = Math.min(2.5, +(state.topo.zoom + 0.15).toFixed(2));
    render();
  });
  document.getElementById("topo-zoom-out")?.addEventListener("click", () => {
    state.topo.zoom = Math.max(0.4, +(state.topo.zoom - 0.15).toFixed(2));
    render();
  });
  document.getElementById("topo-reset")?.addEventListener("click", () => {
    state.topo.zoom = 1;
    state.topo.panX = 0;
    state.topo.panY = 0;
    state.topo.selectedHostKey = null;
    render();
  });
  const portsCb = document.getElementById("topo-ports") as HTMLInputElement | null;
  portsCb?.addEventListener("change", () => {
    state.topo.showPorts = portsCb.checked;
    render();
  });
  const latCb = document.getElementById("topo-latency") as HTMLInputElement | null;
  latCb?.addEventListener("change", () => {
    state.topo.showLatency = latCb.checked;
    render();
  });

  document.querySelectorAll<HTMLElement>("[data-topo-host]").forEach((node) => {
    node.addEventListener("click", () => {
      const key = node.dataset.topoHost ?? null;
      state.topo.selectedHostKey = state.topo.selectedHostKey === key ? null : key;
      render();
    });
  });

  const stage = document.getElementById("topo-stage");
  if (stage) {
    stage.addEventListener(
      "wheel",
      (ev) => {
        ev.preventDefault();
        const delta = ev.deltaY < 0 ? 0.1 : -0.1;
        state.topo.zoom = Math.min(2.5, Math.max(0.4, +(state.topo.zoom + delta).toFixed(2)));
        render();
      },
      { passive: false }
    );

    let dragging = false;
    let startX = 0;
    let startY = 0;
    let origX = 0;
    let origY = 0;
    stage.addEventListener("mousedown", (ev) => {
      if ((ev.target as HTMLElement).closest(".topo-node")) return;
      dragging = true;
      startX = ev.clientX;
      startY = ev.clientY;
      origX = state.topo.panX;
      origY = state.topo.panY;
    });
    window.addEventListener("mousemove", (ev) => {
      if (!dragging) return;
      state.topo.panX = origX + (ev.clientX - startX);
      state.topo.panY = origY + (ev.clientY - startY);
      const g = document.querySelector("#topo-svg > g");
      if (g) g.setAttribute("transform", `translate(${state.topo.panX}, ${state.topo.panY}) scale(${state.topo.zoom})`);
    });
    window.addEventListener("mouseup", () => {
      dragging = false;
    });
  }

  document.getElementById("topo-export-svg")?.addEventListener("click", () => {
    const svg = document.getElementById("topo-svg");
    if (!svg) return;
    const blob = new Blob([svg.outerHTML], { type: "image/svg+xml" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "rustmap-topology.svg";
    a.click();
    URL.revokeObjectURL(url);
  });
}

function bindEvents(selected: ScanRecord | null) {
  document.getElementById("dismiss-error")?.addEventListener("click", () => {
    state.errorBanner = "";
    render();
  });
  document.getElementById("dismiss-toast")?.addEventListener("click", () => {
    state.toastBanner = "";
    render();
  });

  const fileInput = document.getElementById("xml-file-input") as HTMLInputElement | null;
  document.getElementById("btn-open-xml")?.addEventListener("click", () => fileInput?.click());
  fileInput?.addEventListener("change", () => {
    const file = fileInput.files?.[0];
    if (file) void handleImportXmlFile(file);
  });

  document.getElementById("btn-export")?.addEventListener("click", () => {
    state.exportModalOpen = true;
    render();
  });
  document.getElementById("btn-compare")?.addEventListener("click", () => void openDiffModal());
  document.getElementById("btn-toggle-filter")?.addEventListener("click", () => {
    state.hostFilterOpen = !state.hostFilterOpen;
    render();
    if (state.hostFilterOpen) document.getElementById("host-filter-input")?.focus();
  });
  document.getElementById("btn-theme")?.addEventListener("click", () => {
    const next = state.theme === "dark" ? "light" : "dark";
    applyTheme(next);
    void invoke("save_theme", { theme: next });
    render();
  });

  const targetInput = document.getElementById("target-input") as HTMLInputElement | null;
  targetInput?.addEventListener("input", () => {
    state.targetInput = targetInput.value;
    void syncCommandFromProfileAndTarget();
  });
  targetInput?.addEventListener("keydown", (e) => {
    if (e.key === "Enter") void handleStartScan();
  });

  const profileSelect = document.getElementById("profile-select") as HTMLSelectElement | null;
  profileSelect?.addEventListener("change", () => {
    state.selectedProfileId = profileSelect.value;
    void syncCommandFromProfileAndTarget();
  });
  document.getElementById("btn-edit-profile")?.addEventListener("click", () => void openProfileEditor(false));
  document.getElementById("btn-new-profile")?.addEventListener("click", () => void openProfileEditor(true));

  const cmdInput = document.getElementById("command-input") as HTMLInputElement | null;
  cmdInput?.addEventListener("input", () => {
    state.commandInput = cmdInput.value;
  });
  cmdInput?.addEventListener("keydown", (e) => {
    if (e.key === "Enter") void handleStartScan();
  });
  document.getElementById("copy-cmd-btn")?.addEventListener("click", () => {
    void navigator.clipboard.writeText(state.commandInput);
    state.toastBanner = "Command copied to clipboard.";
    render();
  });

  document.getElementById("scan-btn")?.addEventListener("click", () => void handleStartScan());
  document.getElementById("cancel-btn")?.addEventListener("click", () => {
    if (selected?.status === "running") void handleCancelScan(selected.id);
  });

  // Proxy controls
  const proxyEnabled = document.getElementById("proxy-enabled") as HTMLInputElement | null;
  proxyEnabled?.addEventListener("change", () => {
    state.proxy.enabled = proxyEnabled.checked;
    void persistProxy();
    render();
  });
  const proxyType = document.getElementById("proxy-type") as HTMLSelectElement | null;
  proxyType?.addEventListener("change", () => {
    state.proxy.proxy_type = proxyType.value;
    void persistProxy();
    render();
  });
  const proxyHost = document.getElementById("proxy-host") as HTMLInputElement | null;
  proxyHost?.addEventListener("change", () => {
    state.proxy.host = proxyHost.value.trim();
    void persistProxy();
    render();
  });
  const proxyPort = document.getElementById("proxy-port") as HTMLInputElement | null;
  proxyPort?.addEventListener("change", () => {
    const val = Number.parseInt(proxyPort.value, 10);
    if (proxyPort.value.trim() === "") {
      state.proxy.port = 0;
      void persistProxy();
      render();
    } else if (!Number.isNaN(val) && val >= 1 && val <= 65535) {
      state.proxy.port = val;
      void persistProxy();
      render();
    }
  });
  const proxyConc = document.getElementById("proxy-concurrency") as HTMLInputElement | null;
  proxyConc?.addEventListener("change", () => {
    const val = Number.parseInt(proxyConc.value, 10);
    if (!Number.isNaN(val) && val >= 0 && val <= 1000) {
      state.proxy.concurrency = val;
      void persistProxy();
    }
  });
  const proxyRetries = document.getElementById("proxy-retries") as HTMLInputElement | null;
  proxyRetries?.addEventListener("change", () => {
    const val = Number.parseInt(proxyRetries.value, 10);
    if (!Number.isNaN(val) && val >= 0 && val <= 20) {
      state.proxy.max_retries = val;
      void persistProxy();
    }
  });
  const proxyDns = document.getElementById("proxy-dns") as HTMLInputElement | null;
  proxyDns?.addEventListener("change", () => {
    state.proxy.proxy_dns = proxyDns.checked;
    void persistProxy();
    render();
  });
  document.getElementById("proxy-test-btn")?.addEventListener("click", () => void handleTestProxy());
  document.getElementById("proxy-auth-btn")?.addEventListener("click", () => {
    state.authModalOpen = true;
    render();
  });

  // Host filter bar
  const hfInput = document.getElementById("host-filter-input") as HTMLInputElement | null;
  hfInput?.addEventListener("input", () => {
    state.hostFilterText = hfInput.value;
    const pos = hfInput.selectionStart ?? state.hostFilterText.length;
    render();
    const next = document.getElementById("host-filter-input") as HTMLInputElement | null;
    if (next) {
      next.focus();
      next.setSelectionRange(pos, pos);
    }
  });
  document.getElementById("host-filter-clear")?.addEventListener("click", () => {
    state.hostFilterText = "";
    render();
  });

  // Sidebar tabs & items
  document.querySelectorAll<HTMLElement>("[data-sidebar-tab]").forEach((el) => {
    el.addEventListener("click", () => {
      state.sidebarTab = (el.dataset.sidebarTab as SidebarTab) ?? "hosts";
      render();
    });
  });

  const histSearch = document.getElementById("history-search") as HTMLInputElement | null;
  histSearch?.addEventListener("input", () => {
    state.historySearchText = histSearch.value;
    const pos = histSearch.selectionStart ?? state.historySearchText.length;
    render();
    const next = document.getElementById("history-search") as HTMLInputElement | null;
    if (next) {
      next.focus();
      next.setSelectionRange(pos, pos);
    }
  });

  document.querySelectorAll<HTMLElement>("[data-select-host]").forEach((el) => {
    el.addEventListener("click", () => {
      const key = el.dataset.selectHost ?? null;
      state.selectedHostFilter = state.selectedHostFilter === key ? null : key;
      state.selectedServiceFilter = null;
      if (state.activeTab === "output") state.activeTab = "ports";
      render();
    });
  });
  document.getElementById("clear-host-filter")?.addEventListener("click", () => {
    state.selectedHostFilter = null;
    render();
  });

  document.querySelectorAll<HTMLElement>("[data-select-svc]").forEach((el) => {
    el.addEventListener("click", () => {
      const svc = el.dataset.selectSvc ?? null;
      state.selectedServiceFilter = state.selectedServiceFilter === svc ? null : svc;
      state.selectedHostFilter = null;
      state.activeTab = "ports";
      render();
    });
  });
  document.getElementById("clear-svc-filter")?.addEventListener("click", () => {
    state.selectedServiceFilter = null;
    render();
  });

  document.querySelectorAll<HTMLElement>("[data-scan-id]").forEach((el) => {
    el.addEventListener("click", () => {
      state.selectedScanId = el.dataset.scanId ?? null;
      state.selectedHostFilter = null;
      state.selectedServiceFilter = null;
      render();
    });
  });
  document.querySelectorAll<HTMLElement>("[data-view-scan]").forEach((el) => {
    el.addEventListener("click", () => {
      state.selectedScanId = el.dataset.viewScan ?? null;
      state.activeTab = "output";
      render();
    });
  });
  document.querySelectorAll<HTMLElement>("[data-stop-id]").forEach((el) => {
    el.addEventListener("click", (ev) => {
      ev.stopPropagation();
      if (el.dataset.stopId) void handleCancelScan(el.dataset.stopId);
    });
  });
  document.querySelectorAll<HTMLElement>("[data-delete-id]").forEach((el) => {
    el.addEventListener("click", (ev) => {
      if (el.dataset.deleteId) void handleDeleteHistory(el.dataset.deleteId, ev);
    });
  });

  const activeScanSelect = document.getElementById("active-scan-select") as HTMLSelectElement | null;
  activeScanSelect?.addEventListener("change", () => {
    state.selectedScanId = activeScanSelect.value;
    state.selectedHostFilter = null;
    state.selectedServiceFilter = null;
    render();
  });

  // Main tabs
  document.querySelectorAll<HTMLElement>("[data-tab]").forEach((el) => {
    el.addEventListener("click", () => {
      state.activeTab = (el.dataset.tab as MainTab) ?? "output";
      render();
    });
  });
  document.querySelectorAll<HTMLElement>("[data-port-filter]").forEach((el) => {
    el.addEventListener("click", () => {
      state.portFilter = (el.dataset.portFilter as PortFilter) ?? "all";
      render();
    });
  });
  const portSearch = document.getElementById("port-search") as HTMLInputElement | null;
  portSearch?.addEventListener("input", () => {
    state.portSearch = portSearch.value;
    const pos = portSearch.selectionStart ?? state.portSearch.length;
    render();
    const next = document.getElementById("port-search") as HTMLInputElement | null;
    if (next) {
      next.focus();
      next.setSelectionRange(pos, pos);
    }
  });

  // Auth modal
  document.getElementById("auth-cancel")?.addEventListener("click", () => {
    state.authModalOpen = false;
    render();
  });
  document.getElementById("auth-save")?.addEventListener("click", () => {
    state.proxy.username = (document.getElementById("auth-user") as HTMLInputElement | null)?.value ?? "";
    state.proxy.password = (document.getElementById("auth-pass") as HTMLInputElement | null)?.value ?? "";
    state.authModalOpen = false;
    void persistProxy();
    render();
  });

  // Export modal
  const expFmt = document.getElementById("export-format") as HTMLSelectElement | null;
  expFmt?.addEventListener("change", () => {
    state.exportFormat = expFmt.value as "xml" | "txt" | "csv" | "json";
  });
  const expPath = document.getElementById("export-path") as HTMLInputElement | null;
  expPath?.addEventListener("input", () => {
    state.exportPath = expPath.value;
  });
  document.getElementById("export-cancel")?.addEventListener("click", () => {
    state.exportModalOpen = false;
    render();
  });
  document.getElementById("export-confirm")?.addEventListener("click", () => void handleExportScan());

  // Diff modal
  document.getElementById("diff-close")?.addEventListener("click", () => {
    state.diffModalOpen = false;
    render();
  });
  document.getElementById("diff-toggle-raw")?.addEventListener("click", () => {
    state.diffRawMode = !state.diffRawMode;
    render();
  });
  const diffA = document.getElementById("diff-scan-a") as HTMLSelectElement | null;
  diffA?.addEventListener("change", () => {
    state.diffScanAId = diffA.value;
    void recomputeDiff();
  });
  const diffB = document.getElementById("diff-scan-b") as HTMLSelectElement | null;
  diffB?.addEventListener("change", () => {
    state.diffScanBId = diffB.value;
    void recomputeDiff();
  });

  if (state.profileDraft) bindProfileEditorEvents();
  if (state.activeTab === "topology") bindTopologyEvents();
}

function bindGlobalShortcuts() {
  window.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape") {
      if (state.profileDraft || state.diffModalOpen || state.exportModalOpen || state.authModalOpen) {
        state.profileDraft = null;
        state.diffModalOpen = false;
        state.exportModalOpen = false;
        state.authModalOpen = false;
        render();
      }
      return;
    }
    if (!ev.ctrlKey) return;
    const key = ev.key.toLowerCase();
    if (key === "o") {
      ev.preventDefault();
      (document.getElementById("xml-file-input") as HTMLInputElement | null)?.click();
    } else if (key === "d") {
      ev.preventDefault();
      void openDiffModal();
    } else if (key === "l") {
      ev.preventDefault();
      state.hostFilterOpen = !state.hostFilterOpen;
      render();
      if (state.hostFilterOpen) document.getElementById("host-filter-input")?.focus();
    } else if (key === "f") {
      ev.preventDefault();
      state.sidebarTab = "scans";
      render();
      document.getElementById("history-search")?.focus();
    }
  });
}

async function bootstrap() {
  bindGlobalShortcuts();

  await listen<{ scan_id: string; chunk: string }>("scan-output", (event) => {
    const { scan_id, chunk } = event.payload;
    const rec = state.history.find((s) => s.id === scan_id);
    if (rec) {
      rec.output += chunk;
      if (state.selectedScanId === scan_id && state.activeTab === "output") {
        const term = document.getElementById("terminal-view");
        if (term) {
          term.innerHTML = formatTerminalHtml(rec.output);
          term.scrollTop = term.scrollHeight;
        }
      }
    }
  });

  await listen<{ record: ScanRecord }>("scan-finished", (event) => {
    const finished = event.payload.record;
    state.activeScanIds.delete(finished.id);
    const idx = state.history.findIndex((s) => s.id === finished.id);
    if (idx >= 0) {
      state.history[idx] = finished;
    } else {
      state.history.unshift(finished);
    }
    render();
  });

  try {
    const data = await invoke<AppBootstrap>("load_app_state");
    applyTheme(data.theme === "light" ? "light" : "dark");
    state.proxy = data.proxy;
    state.profiles = data.profiles;
    state.history = data.history;
    state.recentTargets = data.recent_targets;
    state.proxychainsFound = data.proxychains_found;
    state.selectedProfileId = data.profiles[0]?.id ?? "proxy-fast";
    state.commandInput = data.profiles[0]?.command ?? "nmap -sT -Pn -F -T3";
    state.selectedScanId = data.history[0]?.id ?? null;
  } catch (err) {
    state.errorBanner = `Bootstrap error: ${String(err)}`;
  }
  render();
}

void bootstrap();
