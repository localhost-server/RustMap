import type { NseScriptMeta, ScanProfile } from "./types";

export type ProfileEditorTab = "scan" | "ping" | "target" | "scripting" | "timing" | "other";

export interface ProfileDraft {
  id: string;
  isNew: boolean;
  name: string;
  description: string;
  activeTab: ProfileEditorTab;
  // Scan
  tcpScan: string; // "" | "-sT" | "-sS" | "-sA" | "-sW" | "-sM" | "-sN" | "-sF" | "-sX"
  nonTcpScan: string; // "" | "-sU" | "-sO" | "-sL" | "-sn"
  timing: string; // "" | "-T0" .. "-T5"
  versionDetect: boolean;
  osDetect: boolean;
  aggressive: boolean;
  fastScan: boolean;
  disableDns: boolean;
  traceroute: boolean;
  ipv6: boolean;
  // Ping
  noPing: boolean;
  icmpEcho: boolean;
  icmpTimestamp: boolean;
  icmpNetmask: boolean;
  tcpSynPing: string;
  tcpAckPing: string;
  udpPing: string;
  // Target
  ports: string;
  topPorts: string;
  excludeHosts: string;
  excludePorts: string;
  noRandomize: boolean;
  // Scripting
  selectedScripts: string[];
  scriptArgs: string;
  scriptSearch: string;
  scriptCategory: string;
  // Timing
  minParallelism: string;
  maxParallelism: string;
  maxRetries: string;
  hostTimeout: string;
  minRate: string;
  maxRate: string;
  scanDelay: string;
  // Other
  verbosity: string; // "" | "-v" | "-vv"
  debugging: string; // "" | "-d" | "-dd"
  reason: boolean;
  openOnly: boolean;
  fragment: boolean;
  sourcePort: string;
  spoofMac: string;
  extraFlags: string;
}

function esc(s: string): string {
  return s
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

export function createDraftFromProfile(profile: ScanProfile | null, isNew: boolean): ProfileDraft {
  const d: ProfileDraft = {
    id: isNew ? "" : profile?.id ?? "",
    isNew,
    name: isNew ? "" : profile?.name ?? "",
    description: isNew ? "" : profile?.description ?? "",
    activeTab: "scan",
    tcpScan: "",
    nonTcpScan: "",
    timing: "",
    versionDetect: false,
    osDetect: false,
    aggressive: false,
    fastScan: false,
    disableDns: false,
    traceroute: false,
    ipv6: false,
    noPing: false,
    icmpEcho: false,
    icmpTimestamp: false,
    icmpNetmask: false,
    tcpSynPing: "",
    tcpAckPing: "",
    udpPing: "",
    ports: "",
    topPorts: "",
    excludeHosts: "",
    excludePorts: "",
    noRandomize: false,
    selectedScripts: [],
    scriptArgs: "",
    scriptSearch: "",
    scriptCategory: "all",
    minParallelism: "",
    maxParallelism: "",
    maxRetries: "",
    hostTimeout: "",
    minRate: "",
    maxRate: "",
    scanDelay: "",
    verbosity: "",
    debugging: "",
    reason: false,
    openOnly: false,
    fragment: false,
    sourcePort: "",
    spoofMac: "",
    extraFlags: "",
  };

  const cmd = (profile?.command ?? "nmap").trim();
  const tokens = cmd.split(/\s+/).filter(Boolean);
  const extras: string[] = [];

  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i];
    if (i === 0 && t === "nmap") continue;

    if (["-sT", "-sS", "-sA", "-sW", "-sM", "-sN", "-sF", "-sX"].includes(t)) {
      d.tcpScan = t;
    } else if (["-sU", "-sO", "-sL", "-sn", "-sP"].includes(t)) {
      d.nonTcpScan = t === "-sP" ? "-sn" : t;
    } else if (/^-T[0-5]$/.test(t)) {
      d.timing = t;
    } else if (t === "-sV") {
      d.versionDetect = true;
    } else if (t === "-O") {
      d.osDetect = true;
    } else if (t === "-A") {
      d.aggressive = true;
    } else if (t === "-F") {
      d.fastScan = true;
    } else if (t === "-n") {
      d.disableDns = true;
    } else if (t === "--traceroute") {
      d.traceroute = true;
    } else if (t === "-6") {
      d.ipv6 = true;
    } else if (t === "-Pn" || t === "-PN" || t === "-P0") {
      d.noPing = true;
    } else if (t === "-PE") {
      d.icmpEcho = true;
    } else if (t === "-PP") {
      d.icmpTimestamp = true;
    } else if (t === "-PM") {
      d.icmpNetmask = true;
    } else if (t.startsWith("-PS")) {
      d.tcpSynPing = t.slice(3) || "80,443";
    } else if (t.startsWith("-PA")) {
      d.tcpAckPing = t.slice(3) || "80,443";
    } else if (t.startsWith("-PU")) {
      d.udpPing = t.slice(3) || "53";
    } else if (t === "-p" && tokens[i + 1]) {
      d.ports = tokens[++i];
    } else if (t === "--top-ports" && tokens[i + 1]) {
      d.topPorts = tokens[++i];
    } else if (t === "--exclude" && tokens[i + 1]) {
      d.excludeHosts = tokens[++i];
    } else if (t === "--exclude-ports" && tokens[i + 1]) {
      d.excludePorts = tokens[++i];
    } else if (t === "-r") {
      d.noRandomize = true;
    } else if (t === "-sC") {
      if (!d.selectedScripts.includes("default")) d.selectedScripts.push("default");
    } else if (t === "--script" && tokens[i + 1]) {
      const list = tokens[++i].split(",").map((s) => s.trim()).filter(Boolean);
      for (const s of list) {
        if (!d.selectedScripts.includes(s)) d.selectedScripts.push(s);
      }
    } else if (t.startsWith("--script=")) {
      const list = t.slice(9).split(",").map((s) => s.trim()).filter(Boolean);
      for (const s of list) {
        if (!d.selectedScripts.includes(s)) d.selectedScripts.push(s);
      }
    } else if (t === "--script-args" && tokens[i + 1]) {
      d.scriptArgs = tokens[++i];
    } else if (t === "--min-parallelism" && tokens[i + 1]) {
      d.minParallelism = tokens[++i];
    } else if (t === "--max-parallelism" && tokens[i + 1]) {
      d.maxParallelism = tokens[++i];
    } else if (t === "--max-retries" && tokens[i + 1]) {
      d.maxRetries = tokens[++i];
    } else if (t === "--host-timeout" && tokens[i + 1]) {
      d.hostTimeout = tokens[++i];
    } else if (t === "--min-rate" && tokens[i + 1]) {
      d.minRate = tokens[++i];
    } else if (t === "--max-rate" && tokens[i + 1]) {
      d.maxRate = tokens[++i];
    } else if (t === "--scan-delay" && tokens[i + 1]) {
      d.scanDelay = tokens[++i];
    } else if (t === "-v" || t === "-vv") {
      d.verbosity = t;
    } else if (t === "-d" || t === "-dd") {
      d.debugging = t;
    } else if (t === "--reason") {
      d.reason = true;
    } else if (t === "--open") {
      d.openOnly = true;
    } else if (t === "-f") {
      d.fragment = true;
    } else if ((t === "-g" || t === "--source-port") && tokens[i + 1]) {
      d.sourcePort = tokens[++i];
    } else if (t === "--spoof-mac" && tokens[i + 1]) {
      d.spoofMac = tokens[++i];
    } else {
      extras.push(t);
    }
  }

  d.extraFlags = extras.join(" ");
  return d;
}

export function buildCommandFromDraft(d: ProfileDraft): string {
  const parts: string[] = ["nmap"];
  if (d.tcpScan) parts.push(d.tcpScan);
  if (d.nonTcpScan) parts.push(d.nonTcpScan);
  if (d.timing) parts.push(d.timing);
  if (d.aggressive) parts.push("-A");
  if (d.versionDetect) parts.push("-sV");
  if (d.osDetect) parts.push("-O");
  if (d.fastScan) parts.push("-F");
  if (d.disableDns) parts.push("-n");
  if (d.traceroute) parts.push("--traceroute");
  if (d.ipv6) parts.push("-6");

  if (d.noPing) parts.push("-Pn");
  if (d.icmpEcho) parts.push("-PE");
  if (d.icmpTimestamp) parts.push("-PP");
  if (d.icmpNetmask) parts.push("-PM");
  if (d.tcpSynPing.trim()) parts.push(`-PS${d.tcpSynPing.trim()}`);
  if (d.tcpAckPing.trim()) parts.push(`-PA${d.tcpAckPing.trim()}`);
  if (d.udpPing.trim()) parts.push(`-PU${d.udpPing.trim()}`);

  if (d.ports.trim()) parts.push("-p", d.ports.trim());
  if (d.topPorts.trim()) parts.push("--top-ports", d.topPorts.trim());
  if (d.excludeHosts.trim()) parts.push("--exclude", d.excludeHosts.trim());
  if (d.excludePorts.trim()) parts.push("--exclude-ports", d.excludePorts.trim());
  if (d.noRandomize) parts.push("-r");

  if (d.selectedScripts.length > 0) {
    if (d.selectedScripts.length === 1 && d.selectedScripts[0] === "default") {
      parts.push("-sC");
    } else {
      parts.push("--script", d.selectedScripts.join(","));
    }
  }
  if (d.scriptArgs.trim()) parts.push("--script-args", d.scriptArgs.trim());

  if (d.minParallelism.trim()) parts.push("--min-parallelism", d.minParallelism.trim());
  if (d.maxParallelism.trim()) parts.push("--max-parallelism", d.maxParallelism.trim());
  if (d.maxRetries.trim()) parts.push("--max-retries", d.maxRetries.trim());
  if (d.hostTimeout.trim()) parts.push("--host-timeout", d.hostTimeout.trim());
  if (d.minRate.trim()) parts.push("--min-rate", d.minRate.trim());
  if (d.maxRate.trim()) parts.push("--max-rate", d.maxRate.trim());
  if (d.scanDelay.trim()) parts.push("--scan-delay", d.scanDelay.trim());

  if (d.verbosity) parts.push(d.verbosity);
  if (d.debugging) parts.push(d.debugging);
  if (d.reason) parts.push("--reason");
  if (d.openOnly) parts.push("--open");
  if (d.fragment) parts.push("-f");
  if (d.sourcePort.trim()) parts.push("--source-port", d.sourcePort.trim());
  if (d.spoofMac.trim()) parts.push("--spoof-mac", d.spoofMac.trim());
  if (d.extraFlags.trim()) parts.push(d.extraFlags.trim());

  return parts.join(" ");
}

export function renderProfileEditorModal(
  draft: ProfileDraft,
  nseScripts: NseScriptMeta[],
  errorMsg: string
): string {
  const preview = buildCommandFromDraft(draft);
  const tabs: { id: ProfileEditorTab; label: string }[] = [
    { id: "scan", label: "Scan" },
    { id: "ping", label: "Ping" },
    { id: "target", label: "Target" },
    { id: "scripting", label: `Scripting (${draft.selectedScripts.length})` },
    { id: "timing", label: "Timing" },
    { id: "other", label: "Other" },
  ];

  let body = "";
  if (draft.activeTab === "scan") {
    body = `
      <div class="pe-grid">
        <div class="pe-field">
          <label>TCP Scan</label>
          <select id="pe-tcp-scan">
            <option value="" ${draft.tcpScan === "" ? "selected" : ""}>Default</option>
            <option value="-sT" ${draft.tcpScan === "-sT" ? "selected" : ""}>TCP connect (-sT)</option>
            <option value="-sS" ${draft.tcpScan === "-sS" ? "selected" : ""}>TCP SYN stealth (-sS)</option>
            <option value="-sA" ${draft.tcpScan === "-sA" ? "selected" : ""}>ACK scan (-sA)</option>
            <option value="-sW" ${draft.tcpScan === "-sW" ? "selected" : ""}>Window scan (-sW)</option>
            <option value="-sM" ${draft.tcpScan === "-sM" ? "selected" : ""}>Maimon scan (-sM)</option>
            <option value="-sN" ${draft.tcpScan === "-sN" ? "selected" : ""}>Null scan (-sN)</option>
            <option value="-sF" ${draft.tcpScan === "-sF" ? "selected" : ""}>FIN scan (-sF)</option>
            <option value="-sX" ${draft.tcpScan === "-sX" ? "selected" : ""}>Xmas scan (-sX)</option>
          </select>
        </div>
        <div class="pe-field">
          <label>Non-TCP Scan</label>
          <select id="pe-nontcp-scan">
            <option value="" ${draft.nonTcpScan === "" ? "selected" : ""}>None</option>
            <option value="-sU" ${draft.nonTcpScan === "-sU" ? "selected" : ""}>UDP scan (-sU)</option>
            <option value="-sO" ${draft.nonTcpScan === "-sO" ? "selected" : ""}>IP protocol (-sO)</option>
            <option value="-sL" ${draft.nonTcpScan === "-sL" ? "selected" : ""}>List scan (-sL)</option>
            <option value="-sn" ${draft.nonTcpScan === "-sn" ? "selected" : ""}>No port scan / Ping (-sn)</option>
          </select>
        </div>
        <div class="pe-field">
          <label>Timing Template</label>
          <select id="pe-timing">
            <option value="" ${draft.timing === "" ? "selected" : ""}>Default (-T3)</option>
            <option value="-T0" ${draft.timing === "-T0" ? "selected" : ""}>Paranoid (-T0)</option>
            <option value="-T1" ${draft.timing === "-T1" ? "selected" : ""}>Sneaky (-T1)</option>
            <option value="-T2" ${draft.timing === "-T2" ? "selected" : ""}>Polite (-T2)</option>
            <option value="-T3" ${draft.timing === "-T3" ? "selected" : ""}>Normal (-T3)</option>
            <option value="-T4" ${draft.timing === "-T4" ? "selected" : ""}>Aggressive (-T4)</option>
            <option value="-T5" ${draft.timing === "-T5" ? "selected" : ""}>Insane (-T5)</option>
          </select>
        </div>
      </div>
      <div class="pe-checks">
        <label class="checkbox-label"><input type="checkbox" id="pe-sv" ${draft.versionDetect ? "checked" : ""}/> Service / Version Detection (-sV)</label>
        <label class="checkbox-label"><input type="checkbox" id="pe-o" ${draft.osDetect ? "checked" : ""}/> OS Detection (-O)</label>
        <label class="checkbox-label"><input type="checkbox" id="pe-a" ${draft.aggressive ? "checked" : ""}/> Aggressive (-A: OS, version, scripts, traceroute)</label>
        <label class="checkbox-label"><input type="checkbox" id="pe-f" ${draft.fastScan ? "checked" : ""}/> Fast Mode — Top 100 Ports (-F)</label>
        <label class="checkbox-label"><input type="checkbox" id="pe-n" ${draft.disableDns ? "checked" : ""}/> Disable Reverse DNS (-n)</label>
        <label class="checkbox-label"><input type="checkbox" id="pe-tr" ${draft.traceroute ? "checked" : ""}/> Traceroute (--traceroute)</label>
        <label class="checkbox-label"><input type="checkbox" id="pe-6" ${draft.ipv6 ? "checked" : ""}/> Enable IPv6 (-6)</label>
      </div>
    `;
  } else if (draft.activeTab === "ping") {
    body = `
      <div class="pe-checks">
        <label class="checkbox-label"><input type="checkbox" id="pe-pn" ${draft.noPing ? "checked" : ""}/> Don't ping before scanning (-Pn)</label>
        <label class="checkbox-label"><input type="checkbox" id="pe-pe" ${draft.icmpEcho ? "checked" : ""}/> ICMP Echo ping (-PE)</label>
        <label class="checkbox-label"><input type="checkbox" id="pe-pp" ${draft.icmpTimestamp ? "checked" : ""}/> ICMP Timestamp ping (-PP)</label>
        <label class="checkbox-label"><input type="checkbox" id="pe-pm" ${draft.icmpNetmask ? "checked" : ""}/> ICMP Netmask ping (-PM)</label>
      </div>
      <div class="pe-grid">
        <div class="pe-field"><label>TCP SYN Ping Ports (-PS)</label><input type="text" id="pe-ps" placeholder="80,443" value="${esc(draft.tcpSynPing)}"/></div>
        <div class="pe-field"><label>TCP ACK Ping Ports (-PA)</label><input type="text" id="pe-pa" placeholder="80,443" value="${esc(draft.tcpAckPing)}"/></div>
        <div class="pe-field"><label>UDP Ping Ports (-PU)</label><input type="text" id="pe-pu" placeholder="53,161" value="${esc(draft.udpPing)}"/></div>
      </div>
    `;
  } else if (draft.activeTab === "target") {
    body = `
      <div class="pe-grid">
        <div class="pe-field"><label>Ports to Scan (-p)</label><input type="text" id="pe-ports" placeholder="22,80,443 or 1-1000" value="${esc(draft.ports)}"/></div>
        <div class="pe-field"><label>Top Ports (--top-ports)</label><input type="text" id="pe-top-ports" placeholder="100" value="${esc(draft.topPorts)}"/></div>
        <div class="pe-field"><label>Exclude Hosts (--exclude)</label><input type="text" id="pe-exclude" placeholder="192.168.1.1" value="${esc(draft.excludeHosts)}"/></div>
        <div class="pe-field"><label>Exclude Ports (--exclude-ports)</label><input type="text" id="pe-exclude-ports" placeholder="25,445" value="${esc(draft.excludePorts)}"/></div>
      </div>
      <div class="pe-checks">
        <label class="checkbox-label"><input type="checkbox" id="pe-norand" ${draft.noRandomize ? "checked" : ""}/> Scan ports sequentially (-r)</label>
      </div>
    `;
  } else if (draft.activeTab === "scripting") {
    const categories = ["all", "default", "safe", "discovery", "vuln", "auth", "brute", "exploit", "intrusive", "version"];
    const q = draft.scriptSearch.trim().toLowerCase();
    const filtered = nseScripts.filter((s) => {
      if (draft.scriptCategory !== "all" && !s.categories.includes(draft.scriptCategory)) return false;
      if (!q) return true;
      return s.name.toLowerCase().includes(q) || s.description.toLowerCase().includes(q);
    });

    const selectedChips =
      draft.selectedScripts.length === 0
        ? `<span style="color:var(--text-dim);font-size:12px">No scripts selected.</span>`
        : draft.selectedScripts
            .map(
              (name) =>
                `<span class="chip active" style="display:inline-flex;align-items:center;gap:5px">${esc(name)} <button class="chip-x" data-remove-script="${esc(name)}">×</button></span>`
            )
            .join("");

    body = `
      <div class="row" style="margin-bottom:8px">
        <input type="text" id="pe-script-search" placeholder="Search ${nseScripts.length} installed NSE scripts..." value="${esc(draft.scriptSearch)}" style="flex:1"/>
        <select id="pe-script-cat">
          ${categories.map((c) => `<option value="${c}" ${draft.scriptCategory === c ? "selected" : ""}>Category: ${c}</option>`).join("")}
        </select>
        <button class="btn btn-sm" id="pe-add-default-cat">+ default</button>
        <button class="btn btn-sm" id="pe-add-vuln-cat">+ vuln</button>
      </div>
      <div class="pe-selected-scripts">${selectedChips}</div>
      <div class="nse-list">
        ${
          filtered.length === 0
            ? `<div class="empty-state" style="padding:18px"><div class="empty-sub">No matching NSE scripts found.</div></div>`
            : filtered
                .slice(0, 120)
                .map((s) => {
                  const checked = draft.selectedScripts.includes(s.name);
                  return `<label class="nse-item ${checked ? "selected" : ""}">
                    <input type="checkbox" data-nse-name="${esc(s.name)}" ${checked ? "checked" : ""}/>
                    <div class="nse-body">
                      <div class="nse-head">
                        <span class="input-mono" style="font-weight:600">${esc(s.name)}</span>
                        <span class="nse-cats">${esc(s.categories.join(", "))}</span>
                      </div>
                      <div class="nse-desc">${esc(s.description || "No description")}</div>
                    </div>
                  </label>`;
                })
                .join("")
        }
      </div>
      <div class="pe-field" style="margin-top:8px">
        <label>Script Arguments (--script-args)</label>
        <input type="text" id="pe-script-args" class="input-mono" placeholder="userdb=users.txt,http.useragent=Mozilla/5.0" value="${esc(draft.scriptArgs)}"/>
      </div>
    `;
  } else if (draft.activeTab === "timing") {
    body = `
      <div class="pe-grid">
        <div class="pe-field"><label>Min Parallelism (--min-parallelism)</label><input type="text" id="pe-min-par" placeholder="50" value="${esc(draft.minParallelism)}"/></div>
        <div class="pe-field"><label>Max Parallelism (--max-parallelism)</label><input type="text" id="pe-max-par" placeholder="100" value="${esc(draft.maxParallelism)}"/></div>
        <div class="pe-field"><label>Max Retries (--max-retries)</label><input type="text" id="pe-max-ret" placeholder="1" value="${esc(draft.maxRetries)}"/></div>
        <div class="pe-field"><label>Host Timeout (--host-timeout)</label><input type="text" id="pe-host-to" placeholder="15m" value="${esc(draft.hostTimeout)}"/></div>
        <div class="pe-field"><label>Min Rate (--min-rate)</label><input type="text" id="pe-min-rate" placeholder="100" value="${esc(draft.minRate)}"/></div>
        <div class="pe-field"><label>Max Rate (--max-rate)</label><input type="text" id="pe-max-rate" placeholder="500" value="${esc(draft.maxRate)}"/></div>
        <div class="pe-field"><label>Scan Delay (--scan-delay)</label><input type="text" id="pe-scan-delay" placeholder="100ms" value="${esc(draft.scanDelay)}"/></div>
      </div>
    `;
  } else {
    body = `
      <div class="pe-grid">
        <div class="pe-field">
          <label>Verbosity</label>
          <select id="pe-verbosity">
            <option value="" ${draft.verbosity === "" ? "selected" : ""}>Normal</option>
            <option value="-v" ${draft.verbosity === "-v" ? "selected" : ""}>Verbose (-v)</option>
            <option value="-vv" ${draft.verbosity === "-vv" ? "selected" : ""}>Very Verbose (-vv)</option>
          </select>
        </div>
        <div class="pe-field">
          <label>Debugging</label>
          <select id="pe-debugging">
            <option value="" ${draft.debugging === "" ? "selected" : ""}>Off</option>
            <option value="-d" ${draft.debugging === "-d" ? "selected" : ""}>Debug (-d)</option>
            <option value="-dd" ${draft.debugging === "-dd" ? "selected" : ""}>Debug 2 (-dd)</option>
          </select>
        </div>
        <div class="pe-field"><label>Source Port (--source-port)</label><input type="text" id="pe-src-port" placeholder="53" value="${esc(draft.sourcePort)}"/></div>
        <div class="pe-field"><label>Spoof MAC (--spoof-mac)</label><input type="text" id="pe-spoof-mac" placeholder="0" value="${esc(draft.spoofMac)}"/></div>
      </div>
      <div class="pe-checks">
        <label class="checkbox-label"><input type="checkbox" id="pe-reason" ${draft.reason ? "checked" : ""}/> Show port state reason (--reason)</label>
        <label class="checkbox-label"><input type="checkbox" id="pe-open-only" ${draft.openOnly ? "checked" : ""}/> Only show open ports (--open)</label>
        <label class="checkbox-label"><input type="checkbox" id="pe-frag" ${draft.fragment ? "checked" : ""}/> Fragment IP packets (-f)</label>
      </div>
      <div class="pe-field" style="margin-top:8px">
        <label>Extra Options</label>
        <input type="text" id="pe-extra" class="input-mono" placeholder="--version-light --defeat-rst-ratelimit" value="${esc(draft.extraFlags)}"/>
      </div>
    `;
  }

  return `
    <div class="modal-backdrop" id="pe-backdrop">
      <div class="modal-card modal-wide">
        <div class="modal-head">
          <div class="modal-title">${draft.isNew ? "New Scan Profile" : "Edit Scan Profile"}</div>
          <button class="btn btn-sm" id="pe-close">Close</button>
        </div>

        ${errorMsg ? `<div class="inline-error">${esc(errorMsg)}</div>` : ""}

        <div class="pe-grid" style="grid-template-columns:1fr 1.5fr">
          <div class="pe-field">
            <label>Profile Name</label>
            <input type="text" id="pe-name" placeholder="My Custom Scan" value="${esc(draft.name)}"/>
          </div>
          <div class="pe-field">
            <label>Description</label>
            <input type="text" id="pe-desc" placeholder="Short description of this profile" value="${esc(draft.description)}"/>
          </div>
        </div>

        <div class="pe-preview">
          <span class="pe-preview-label">COMMAND</span>
          <code id="pe-preview-code">${esc(preview)}</code>
        </div>

        <div class="tabs" style="border-bottom:1px solid var(--border)">
          ${tabs.map((t) => `<button class="tab-btn ${draft.activeTab === t.id ? "active" : ""}" data-pe-tab="${t.id}">${esc(t.label)}</button>`).join("")}
        </div>

        <div class="pe-body">${body}</div>

        <div class="modal-actions" style="justify-content:space-between">
          <div>
            ${!draft.isNew ? `<button class="btn btn-danger btn-sm" id="pe-delete">Delete Profile</button>` : ""}
          </div>
          <div class="row" style="gap:8px">
            <button class="btn btn-sm" id="pe-cancel">Cancel</button>
            <button class="btn btn-primary btn-sm" id="pe-save">Save Profile</button>
          </div>
        </div>
      </div>
    </div>
  `;
}
