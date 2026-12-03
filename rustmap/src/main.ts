import "./styles.css";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { renderTopologySvg } from "./topology";
import type {
  AppBootstrap,
  ProxySettings,
  ProxyTestResult,
  ScanProfile,
  ScanRecord,
} from "./types";

type TabId = "output" | "ports" | "hosts" | "topology";
type PortFilter = "all" | "open" | "closed" | "filtered";

interface AppState {
  proxy: ProxySettings;
  profiles: ScanProfile[];
  history: ScanRecord[];
  selectedScanId: string | null;
  activeScanId: string | null;
  targetInput: string;
  normalizedPreview: string;
  selectedProfileId: string;
  commandInput: string;
  activeTab: TabId;
  portFilter: PortFilter;
  portSearch: string;
  proxyTestState: { testing: boolean; ok: boolean | null; message: string };
  proxychainsFound: boolean;
  authModalOpen: boolean;
  errorBanner: string;
}

const state: AppState = {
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
  history: [],
  selectedScanId: null,
  activeScanId: null,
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
  errorBanner: "",
};

function esc(s: string): string {
  return s
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function displayProxyUrl(p: ProxySettings): string {
  const scheme =
    p.proxy_type === "socks5" && p.proxy_dns ? "socks5h" : p.proxy_type;
  return `${scheme}://${p.host}:${p.port}`;
}

function getSelectedScan(): ScanRecord | null {
  if (!state.selectedScanId) return state.history[0] ?? null;
  return state.history.find((s) => s.id === state.selectedScanId) ?? state.history[0] ?? null;
}

function formatTerminalHtml(raw: string): string {
  if (!raw) {
    return `<span style="color:#64748b">Ready. Enter a target (or paste a full URL) and click Scan.</span>`;
  }
  return raw
    .split("\n")
    .map((line) => {
      const safe = esc(line);
      if (line.startsWith("[RustMap")) {
        return `<span class="line-notice">${safe}</span>`;
      }
      if (/^\d+\/(tcp|udp)\s+open\b/.test(line)) {
        return `<span class="line-open">${safe}</span>`;
      }
      if (/^\d+\/(tcp|udp)\s+closed\b/.test(line)) {
        return `<span class="line-closed">${safe}</span>`;
      }
      if (/^\d+\/(tcp|udp)\s+filtered\b/.test(line)) {
        return `<span class="line-filtered">${safe}</span>`;
      }
      if (line.startsWith("Warning:") || line.includes("adjust_timeouts")) {
        return `<span class="line-warn">${safe}</span>`;
      }
      return safe;
    })
    .join("\n");
}

function formatTime(iso: string): string {
  try {
    const d = new Date(iso);
    return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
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
    const res = await invoke<ProxyTestResult>("test_proxy", {
      settings: state.proxy,
    });
    state.proxyTestState = { testing: false, ok: res.ok, message: res.message };
  } catch (err) {
    state.proxyTestState = {
      testing: false,
      ok: false,
      message: String(err),
    };
  }
  render();
}

async function handleStartScan() {
  state.errorBanner = "";
  const profile = state.profiles.find((p) => p.id === state.selectedProfileId);
  const cleanTarget = await invoke<string>("normalize_target_input", {
    input: state.targetInput,
  });
  if (cleanTarget && cleanTarget !== state.targetInput.trim()) {
    state.targetInput = cleanTarget;
    state.normalizedPreview = "";
  }
  if (!state.commandInput.trim()) {
    state.errorBanner = "Please enter a target or Nmap command.";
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
    state.activeScanId = record.id;
    state.history = [record, ...state.history.filter((s) => s.id !== record.id)];
    state.selectedScanId = record.id;
    state.activeTab = "output";
    render();
  } catch (err) {
    state.errorBanner = String(err);
    render();
  }
}

async function handleCancelScan() {
  if (!state.activeScanId) return;
  try {
    await invoke("cancel_scan", { scanId: state.activeScanId });
  } catch (err) {
    state.errorBanner = String(err);
    render();
  }
}

async function handleDeleteHistory(scanId: string, ev: Event) {
  ev.stopPropagation();
  try {
    state.history = await invoke<ScanRecord[]>("delete_history", { scanId });
    if (state.selectedScanId === scanId) {
      state.selectedScanId = state.history[0]?.id ?? null;
    }
    render();
  } catch (err) {
    state.errorBanner = String(err);
    render();
  }
}

function applyPreset(preset: "socks5" | "http" | "direct") {
  if (preset === "direct") {
    state.proxy.enabled = false;
  } else if (preset === "socks5") {
    state.proxy.enabled = true;
    state.proxy.proxy_type = "socks5";
    state.proxy.port = 10000;
    state.proxy.proxy_dns = true;
  } else {
    state.proxy.enabled = true;
    state.proxy.proxy_type = "http";
    state.proxy.port = 8080;
  }
  state.proxyTestState = { testing: false, ok: null, message: "" };
  void persistProxy();
  render();
}

function renderPortsTab(scan: ScanRecord | null): string {
  if (!scan || !scan.parsed || scan.parsed.hosts.length === 0) {
    return `<div class="empty-state">
      <div class="empty-title">No port results yet</div>
      <div class="empty-sub">${scan?.status === "running" ? "Scan is running — structured port results appear automatically as soon as Nmap completes." : "Run a scan to inspect discovered open ports, services, and versions."}</div>
    </div>`;
  }

  const rows = scan.parsed.hosts.flatMap((h) =>
    h.ports.map((p) => ({
      host: h.hostnames[0] ? `${h.hostnames[0]} (${h.address})` : h.address,
      port: p,
    }))
  );

  const q = state.portSearch.trim().toLowerCase();
  const filtered = rows.filter(({ host, port }) => {
    if (state.portFilter !== "all" && port.state !== state.portFilter) return false;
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
      ? `<tr><td colspan="6" style="text-align:center;color:#64748b;padding:24px">No ports match the current filter.</td></tr>`
      : filtered
          .map(({ host, port }) => {
            const badgeClass =
              port.state === "open"
                ? "badge-open"
                : port.state === "closed"
                  ? "badge-closed"
                  : "badge-filtered";
            const banner = [port.product, port.version, port.extra_info]
              .filter(Boolean)
              .join(" ");
            const scripts = port.scripts
              .map((s) => `<div class="script-block"><b>${esc(s.id)}</b>: ${esc(s.output)}</div>`)
              .join("");
            return `<tr>
              <td class="input-mono">${esc(host)}</td>
              <td class="input-mono"><b>${port.port_id}</b>/${esc(port.protocol)}</td>
              <td><span class="badge ${badgeClass}">${esc(port.state)}</span></td>
              <td class="input-mono">${esc(port.service_name || "-")}</td>
              <td>${esc(banner || "-")}</td>
              <td>${scripts || `<span style="color:#64748b">${esc(port.reason || "-")}</span>`}</td>
            </tr>`;
          })
          .join("");

  return `
    <div class="table-tools">
      <input type="text" id="port-search" placeholder="Filter by port, service, banner..." value="${esc(state.portSearch)}" style="width:260px" />
      ${chipsHtml}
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

function renderHostsTab(scan: ScanRecord | null): string {
  if (!scan || !scan.parsed || scan.parsed.hosts.length === 0) {
    return `<div class="empty-state">
      <div class="empty-title">No host details available</div>
      <div class="empty-sub">Complete a scan to inspect host status, latency, OS matches, and NSE scripts.</div>
    </div>`;
  }

  return scan.parsed.hosts
    .map((h) => {
      const openCount = h.ports.filter((p) => p.state === "open").length;
      const title = h.hostnames[0] || h.address;
      const osHtml =
        h.os_matches.length > 0
          ? `<div class="detail-kv"><div class="detail-k">OS Guess</div><div class="detail-v">${esc(h.os_matches[0].name)} (${esc(h.os_matches[0].accuracy)}%)</div></div>`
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

function renderTabBody(scan: ScanRecord | null): string {
  if (state.activeTab === "output") {
    return `<div class="terminal" id="terminal-view">${formatTerminalHtml(scan?.output ?? "")}</div>`;
  }
  if (state.activeTab === "ports") return renderPortsTab(scan);
  if (state.activeTab === "hosts") return renderHostsTab(scan);
  return renderTopologySvg(scan);
}

function render() {
  const root = document.getElementById("app");
  if (!root) return;

  const selected = getSelectedScan();
  const isRunning = state.activeScanId !== null;
  const hostsUp = selected?.parsed?.hosts.filter((h) => h.status === "up").length ?? 0;
  const allPorts = selected?.parsed?.hosts.flatMap((h) => h.ports) ?? [];
  const openPorts = allPorts.filter((p) => p.state === "open").length;
  const otherPorts = allPorts.length - openPorts;
  const elapsed = selected?.parsed?.elapsed ? `${selected.parsed.elapsed}s` : selected?.status === "running" ? "running..." : "-";

  const activePreset = !state.proxy.enabled
    ? "direct"
    : state.proxy.proxy_type === "socks5" && state.proxy.port === 10000
      ? "socks5"
      : state.proxy.proxy_type === "http" && state.proxy.port === 8080
        ? "http"
        : "";

  const proxyStatusClass =
    state.proxyTestState.ok === true
      ? "ok"
      : state.proxyTestState.ok === false
        ? "err"
        : "muted";

  const authLabel = state.proxy.username && state.proxy.password ? "Auth*" : "Auth...";

  root.innerHTML = `
    <div class="shell">
      <header class="topbar">
        <div class="brand">
          <div class="brand-logo">
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="#38bdf8" stroke-width="2">
              <circle cx="12" cy="12" r="9"/>
              <circle cx="12" cy="12" r="4"/>
              <line x1="12" y1="3" x2="12" y2="12"/>
            </svg>
          </div>
          <span class="brand-name">RustMap</span>
          <span class="brand-badge">Tauri · Rust</span>
        </div>

        <div class="topbar-right">
          <div class="preset-group">
            <button class="preset-btn ${activePreset === "socks5" ? "active" : ""}" id="preset-socks5">SOCKS5h :10000</button>
            <button class="preset-btn ${activePreset === "http" ? "active" : ""}" id="preset-http">HTTP :8080</button>
            <button class="preset-btn ${activePreset === "direct" ? "active" : ""}" id="preset-direct">Direct</button>
          </div>
          <div class="proxy-pill ${state.proxy.enabled ? "active" : ""}">
            <span class="dot ${state.proxy.enabled ? "green" : ""}"></span>
            <span>${state.proxy.enabled ? esc(displayProxyUrl(state.proxy)) : "Direct (No Proxy)"}</span>
          </div>
        </div>
      </header>

      ${
        !state.proxychainsFound && state.proxy.enabled
          ? `<div class="warning-banner">proxychains4 was not found on PATH or ~/.local/bin — install proxychains4 to enable proxied scans.</div>`
          : ""
      }
      ${
        state.errorBanner
          ? `<div class="warning-banner" style="color:#fb7185;border-color:rgba(251,113,133,0.4);background:rgba(251,113,133,0.12)">${esc(state.errorBanner)}</div>`
          : ""
      }

      <section class="controls">
        <div class="row">
          <div class="field grow">
            <label for="target-input">Target</label>
            <input type="text" id="target-input" class="input-full" placeholder="github.com, 192.168.1.0/24, or paste any URL..." value="${esc(state.targetInput)}" />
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
          </div>
          ${
            isRunning
              ? `<button class="btn btn-danger" id="cancel-btn">Stop Scan</button>`
              : `<button class="btn btn-primary" id="scan-btn">Start Scan</button>`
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
            <input type="text" id="proxy-host" class="input-host input-mono" value="${esc(state.proxy.host)}" ${!state.proxy.enabled ? "disabled" : ""} />
          </div>
          <div class="field">
            <label for="proxy-port">Port</label>
            <input type="number" id="proxy-port" class="input-port input-mono" min="1" max="65535" value="${state.proxy.port}" ${!state.proxy.enabled ? "disabled" : ""} />
          </div>
          <div class="field" title="Minimum concurrent probes (--min-parallelism). Set 0 for Nmap default.">
            <label for="proxy-concurrency">Concurrency</label>
            <input type="number" id="proxy-concurrency" class="input-num input-mono" min="0" max="1000" step="10" value="${state.proxy.concurrency}" ${!state.proxy.enabled ? "disabled" : ""} />
          </div>
          <div class="field" title="Maximum retries per probe (--max-retries).">
            <label for="proxy-retries">Max Retries</label>
            <input type="number" id="proxy-retries" class="input-num input-mono" min="0" max="20" value="${Math.max(0, state.proxy.max_retries)}" ${!state.proxy.enabled ? "disabled" : ""} />
          </div>
          <label class="checkbox-label" title="Resolve hostnames through the proxy (prevents local DNS leaks).">
            <input type="checkbox" id="proxy-dns" ${state.proxy.proxy_dns ? "checked" : ""} ${!state.proxy.enabled ? "disabled" : ""} />
            Remote DNS
          </label>
          <button class="btn btn-sm" id="proxy-auth-btn" ${!state.proxy.enabled ? "disabled" : ""}>${authLabel}</button>
          <button class="btn btn-sm" id="proxy-test-btn" ${!state.proxy.enabled || state.proxyTestState.testing ? "disabled" : ""}>${state.proxyTestState.testing ? "Testing..." : "Test"}</button>
          <span class="proxy-status ${proxyStatusClass}">${esc(state.proxyTestState.message)}</span>
        </div>
      </section>

      <div class="workspace">
        <aside class="sidebar">
          <div class="sidebar-header">
            <span>Scan History (${state.history.length})</span>
          </div>
          <div class="history-list">
            ${
              state.history.length === 0
                ? `<div class="empty-state" style="padding:28px 12px"><div class="empty-sub">No scans yet. Paste a target or URL above to start.</div></div>`
                : state.history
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
                      return `<div class="history-item ${selected?.id === item.id ? "selected" : ""}" data-scan-id="${esc(item.id)}">
                        <div class="history-top">
                          <span class="dot ${dotClass}"></span>
                          <span class="history-target">${esc(item.target)}</span>
                          <button class="history-delete" data-delete-id="${esc(item.id)}" title="Delete scan">×</button>
                        </div>
                        <div class="history-meta">
                          <span>${esc(item.profile)}</span>
                          <span>${opens} open · ${formatTime(item.started_at)}</span>
                        </div>
                      </div>`;
                    })
                    .join("")
            }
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
              selected?.proxy_url
                ? `<div class="metric-card"><span class="metric-label">Via</span><span class="metric-value" style="font-size:12px;color:#34d399">${esc(selected.proxy_url)}</span></div>`
                : ""
            }
          </div>

          <div class="tabs-bar">
            <div class="tabs">
              <button class="tab-btn ${state.activeTab === "output" ? "active" : ""}" data-tab="output">Nmap Output</button>
              <button class="tab-btn ${state.activeTab === "ports" ? "active" : ""}" data-tab="ports">Ports & Services (${allPorts.length})</button>
              <button class="tab-btn ${state.activeTab === "hosts" ? "active" : ""}" data-tab="hosts">Host Details</button>
              <button class="tab-btn ${state.activeTab === "topology" ? "active" : ""}" data-tab="topology">Topology</button>
            </div>
            ${
              selected
                ? `<button class="btn btn-sm" id="export-json-btn">Copy JSON</button>`
                : ""
            }
          </div>

          <div class="tab-content">
            ${renderTabBody(selected)}
          </div>
        </main>
      </div>
    </div>

    ${
      state.authModalOpen
        ? `<div class="modal-backdrop" id="auth-backdrop">
            <div class="modal-card">
              <div class="modal-title">Proxy Authentication</div>
              <div class="field" style="flex-direction:column;align-items:stretch">
                <label for="auth-user">Username</label>
                <input type="text" id="auth-user" value="${esc(state.proxy.username)}" />
              </div>
              <div class="field" style="flex-direction:column;align-items:stretch">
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
  `;

  bindEvents(selected);

  // Keep live terminal scrolled to bottom while running.
  if (state.activeTab === "output" && selected?.status === "running") {
    const term = document.getElementById("terminal-view");
    if (term) term.scrollTop = term.scrollHeight;
  }
}

function bindEvents(selected: ScanRecord | null) {
  document.getElementById("preset-socks5")?.addEventListener("click", () => applyPreset("socks5"));
  document.getElementById("preset-http")?.addEventListener("click", () => applyPreset("http"));
  document.getElementById("preset-direct")?.addEventListener("click", () => applyPreset("direct"));

  const targetInput = document.getElementById("target-input") as HTMLInputElement | null;
  targetInput?.addEventListener("input", () => {
    state.targetInput = targetInput.value;
    void syncCommandFromProfileAndTarget();
  });
  targetInput?.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !state.activeScanId) {
      void handleStartScan();
    }
  });

  const profileSelect = document.getElementById("profile-select") as HTMLSelectElement | null;
  profileSelect?.addEventListener("change", () => {
    state.selectedProfileId = profileSelect.value;
    void syncCommandFromProfileAndTarget();
  });

  const cmdInput = document.getElementById("command-input") as HTMLInputElement | null;
  cmdInput?.addEventListener("input", () => {
    state.commandInput = cmdInput.value;
  });
  cmdInput?.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !state.activeScanId) {
      void handleStartScan();
    }
  });

  document.getElementById("copy-cmd-btn")?.addEventListener("click", () => {
    void navigator.clipboard.writeText(state.commandInput);
  });

  document.getElementById("scan-btn")?.addEventListener("click", () => void handleStartScan());
  document.getElementById("cancel-btn")?.addEventListener("click", () => void handleCancelScan());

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
    if (!Number.isNaN(val) && val >= 1 && val <= 65535) {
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

  document.getElementById("auth-cancel")?.addEventListener("click", () => {
    state.authModalOpen = false;
    render();
  });
  document.getElementById("auth-save")?.addEventListener("click", () => {
    const u = (document.getElementById("auth-user") as HTMLInputElement | null)?.value ?? "";
    const p = (document.getElementById("auth-pass") as HTMLInputElement | null)?.value ?? "";
    state.proxy.username = u;
    state.proxy.password = p;
    state.authModalOpen = false;
    void persistProxy();
    render();
  });

  document.querySelectorAll<HTMLElement>("[data-scan-id]").forEach((el) => {
    el.addEventListener("click", () => {
      state.selectedScanId = el.dataset.scanId ?? null;
      render();
    });
  });

  document.querySelectorAll<HTMLElement>("[data-delete-id]").forEach((el) => {
    el.addEventListener("click", (ev) => {
      if (el.dataset.deleteId) void handleDeleteHistory(el.dataset.deleteId, ev);
    });
  });

  document.querySelectorAll<HTMLElement>("[data-tab]").forEach((el) => {
    el.addEventListener("click", () => {
      state.activeTab = (el.dataset.tab as TabId) ?? "output";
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

  document.getElementById("export-json-btn")?.addEventListener("click", () => {
    if (selected) {
      void navigator.clipboard.writeText(JSON.stringify(selected, null, 2));
    }
  });
}

async function bootstrap() {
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
    if (state.activeScanId === finished.id) {
      state.activeScanId = null;
    }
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
    state.proxy = data.proxy;
    state.profiles = data.profiles;
    state.history = data.history;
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
