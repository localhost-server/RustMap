export interface ProxySettings {
  enabled: boolean;
  proxy_type: "socks5" | "http" | "socks4" | string;
  host: string;
  port: number;
  proxy_dns: boolean;
  username: string;
  password: string;
  proxychains_path: string;
  concurrency: number;
  max_retries: number;
}

export interface ProxyTestResult {
  ok: boolean;
  message: string;
}

export interface ScanProfile {
  id: string;
  name: string;
  command: string;
  description: string;
  builtin?: boolean;
}

export interface NseScriptMeta {
  name: string;
  categories: string[];
  description: string;
}

export interface ScriptOutput {
  id: string;
  output: string;
}

export interface PortInfo {
  protocol: string;
  port_id: number;
  state: string;
  reason: string;
  service_name: string;
  product: string;
  version: string;
  extra_info: string;
  scripts: ScriptOutput[];
}

export interface OsMatch {
  name: string;
  accuracy: string;
}

export interface HostInfo {
  address: string;
  addr_type: string;
  hostnames: string[];
  status: string;
  status_reason: string;
  latency_ms: number | null;
  ports: PortInfo[];
  os_matches: OsMatch[];
  host_scripts: ScriptOutput[];
}

export interface ParsedScan {
  args: string;
  start_str: string;
  elapsed: string;
  summary: string;
  hosts: HostInfo[];
}

export interface ScanRecord {
  id: string;
  target: string;
  profile: string;
  command: string;
  proxy_url: string | null;
  started_at: string;
  status: "running" | "completed" | "failed" | "cancelled" | string;
  output: string;
  raw_xml?: string | null;
  parsed: ParsedScan | null;
  error: string | null;
}

export interface PortDiff {
  protocol: string;
  port_id: number;
  change: "added" | "removed" | "changed" | string;
  before: string | null;
  after: string | null;
}

export interface HostDiff {
  host_key: string;
  display_name: string;
  change: "added" | "removed" | "changed" | "unchanged" | string;
  status_before: string | null;
  status_after: string | null;
  port_diffs: PortDiff[];
}

export interface ScanDiff {
  scan_a_id: string;
  scan_b_id: string;
  scan_a_label: string;
  scan_b_label: string;
  hosts_added: number;
  hosts_removed: number;
  hosts_changed: number;
  ports_opened: number;
  ports_closed_or_removed: number;
  ports_changed: number;
  host_diffs: HostDiff[];
  text_diff: string;
}

export interface AppBootstrap {
  proxy: ProxySettings;
  profiles: ScanProfile[];
  history: ScanRecord[];
  recent_targets: string[];
  proxychains_found: boolean;
  theme: "dark" | "light" | string;
}
