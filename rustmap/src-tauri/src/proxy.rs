use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

pub const VALID_PROXY_TYPES: &[&str] = &["socks5", "http", "socks4"];
const RAW_SCANTYPE_FLAGS: &str = "SAFMWNXUOYZIb";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct ProxySettings {
    pub enabled: bool,
    pub proxy_type: String,
    pub host: String,
    pub port: u16,
    pub proxy_dns: bool,
    pub username: String,
    pub password: String,
    pub proxychains_path: String,
    pub concurrency: u32,
    pub max_retries: i32,
}

impl Default for ProxySettings {
    fn default() -> Self {
        Self {
            enabled: true,
            proxy_type: "socks5".to_string(),
            host: "192.168.31.204".to_string(),
            port: 10000,
            proxy_dns: true,
            username: String::new(),
            password: String::new(),
            proxychains_path: String::new(),
            concurrency: 50,
            max_retries: 1,
        }
    }
}

impl ProxySettings {
    pub fn display_url(&self) -> String {
        let mut scheme = self.proxy_type.trim().to_ascii_lowercase();
        if scheme == "socks5" && self.proxy_dns {
            scheme = "socks5h".to_string();
        }
        format!("{scheme}://{}:{}", self.host.trim(), self.port)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyTestResult {
    pub ok: bool,
    pub message: String,
}

fn has_forbidden_chars(s: &str) -> bool {
    s.chars()
        .any(|c| c.is_whitespace() || c == '\r' || c == '\n' || c == '\0')
}

pub fn validate_proxy_settings(settings: &ProxySettings) -> Result<(), String> {
    let ptype = settings.proxy_type.trim().to_ascii_lowercase();
    if !VALID_PROXY_TYPES.contains(&ptype.as_str()) {
        return Err(format!(
            "Unsupported proxy type '{}'. Expected socks5, http, or socks4.",
            settings.proxy_type
        ));
    }

    let host = settings.host.trim();
    if host.is_empty() || has_forbidden_chars(host) {
        return Err("Proxy host must be a non-empty hostname or IP without spaces.".to_string());
    }

    if settings.port == 0 {
        return Err("Proxy port must be between 1 and 65535.".to_string());
    }

    let has_user = !settings.username.is_empty();
    let has_pass = !settings.password.is_empty();
    if has_user != has_pass {
        return Err("Proxy authentication requires both username and password.".to_string());
    }
    if has_user && (has_forbidden_chars(&settings.username) || has_forbidden_chars(&settings.password)) {
        return Err("Proxy username and password cannot contain whitespace or newlines.".to_string());
    }

    if settings.concurrency > 1000 {
        return Err("Concurrency must be between 0 and 1000.".to_string());
    }
    if settings.max_retries < -1 || settings.max_retries > 20 {
        return Err("Max retries must be between -1 and 20.".to_string());
    }

    Ok(())
}

pub fn render_proxychains_config(settings: &ProxySettings) -> Result<String, String> {
    validate_proxy_settings(settings)?;
    let ptype = settings.proxy_type.trim().to_ascii_lowercase();
    let host = settings.host.trim();

    let mut lines = vec!["strict_chain".to_string(), "quiet_mode".to_string()];
    if settings.proxy_dns {
        lines.push("proxy_dns".to_string());
        lines.push("remote_dns_subnet 224".to_string());
    }
    lines.push("tcp_read_time_out 15000".to_string());
    lines.push("tcp_connect_time_out 8000".to_string());
    lines.push(String::new());
    lines.push("[ProxyList]".to_string());

    let mut entry = format!("{ptype} {host} {}", settings.port);
    if !settings.username.is_empty() && !settings.password.is_empty() {
        entry.push(' ');
        entry.push_str(&settings.username);
        entry.push(' ');
        entry.push_str(&settings.password);
    }
    lines.push(entry);
    lines.push(String::new());

    Ok(lines.join("\n"))
}

fn is_executable_file(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path)
            .map(|m| m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        true
    }
}

pub fn find_proxychains_binary(configured_path: &str) -> Option<PathBuf> {
    let trimmed = configured_path.trim();
    if !trimmed.is_empty() {
        let candidate = PathBuf::from(trimmed);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
        return None;
    }

    let mut search_dirs: Vec<PathBuf> = Vec::new();
    if let Some(home) = dirs::home_dir() {
        search_dirs.push(home.join(".local").join("bin"));
    }
    if let Ok(path_var) = std::env::var("PATH") {
        for p in std::env::split_paths(&path_var) {
            if !search_dirs.contains(&p) {
                search_dirs.push(p);
            }
        }
    }
    for fallback in ["/usr/local/bin", "/usr/bin"] {
        let p = PathBuf::from(fallback);
        if !search_dirs.contains(&p) {
            search_dirs.push(p);
        }
    }

    for dir in search_dirs {
        for name in ["proxychains4", "proxychains"] {
            let candidate = dir.join(name);
            if is_executable_file(&candidate) {
                return Some(candidate);
            }
        }
    }
    None
}

/// Sanitize raw Nmap argument list (excluding the leading `nmap` executable) so
/// scans work cleanly through a TCP proxy without leaking raw packets or rDNS.
pub fn adapt_nmap_args_for_proxy(
    args: &[String],
    settings: &ProxySettings,
) -> (Vec<String>, Vec<String>) {
    let mut out: Vec<String> = Vec::with_capacity(args.len() + 6);
    let mut changes: Vec<String> = Vec::new();

    let mut has_st = false;
    let mut has_sl = false;
    let mut has_sv = false;
    let mut has_sc = false;
    let mut has_pn = false;
    let mut has_n = false;
    let mut has_min_par = false;
    let mut has_max_retries = false;
    let mut expanded_a = false;

    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];

        if arg == "-A" {
            expanded_a = true;
            changes.push("Expanded -A to -sV -sC (OS detection and traceroute require raw sockets)".to_string());
            i += 1;
            continue;
        }
        if arg == "-O" || arg == "--traceroute" {
            changes.push(format!("Removed {arg} (requires raw sockets)"));
            i += 1;
            continue;
        }
        if arg == "-sI" {
            changes.push("Removed -sI (idle scan requires raw sockets)".to_string());
            i += 2; // skip zombie host argument
            continue;
        }
        if arg == "-n" {
            has_n = true;
            out.push(arg.clone());
            i += 1;
            continue;
        }
        if arg == "-Pn" || arg == "-P0" || arg == "-PN" || arg == "-PD" {
            has_pn = true;
            out.push("-Pn".to_string());
            i += 1;
            continue;
        }
        if arg.starts_with("-P") && arg != "-p" {
            changes.push(format!("Removed {arg} (proxies cannot forward ICMP/raw pings)"));
            i += 1;
            continue;
        }
        if arg == "--min-parallelism" || arg.starts_with("--min-parallelism=") {
            has_min_par = true;
            out.push(arg.clone());
            if arg == "--min-parallelism" && i + 1 < args.len() {
                out.push(args[i + 1].clone());
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if arg == "--max-retries" || arg.starts_with("--max-retries=") {
            has_max_retries = true;
            out.push(arg.clone());
            if arg == "--max-retries" && i + 1 < args.len() {
                out.push(args[i + 1].clone());
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if arg.starts_with("-s") && !arg.starts_with("--") && arg.len() > 2 {
            let suffix = &arg[2..];
            let mut kept = String::new();
            let mut removed = Vec::new();
            for ch in suffix.chars() {
                if RAW_SCANTYPE_FLAGS.contains(ch) {
                    removed.push(format!("-s{ch}"));
                } else {
                    if ch == 'T' {
                        has_st = true;
                    } else if ch == 'L' {
                        has_sl = true;
                    } else if ch == 'V' {
                        has_sv = true;
                    } else if ch == 'C' {
                        has_sc = true;
                    }
                    kept.push(ch);
                }
            }
            if !removed.is_empty() {
                changes.push(format!(
                    "Removed proxy-incompatible scan flag(s): {}",
                    removed.join(", ")
                ));
            }
            if !kept.is_empty() {
                out.push(format!("-s{kept}"));
            }
            i += 1;
            continue;
        }

        out.push(arg.clone());
        i += 1;
    }

    if expanded_a {
        if !has_sv {
            out.push("-sV".to_string());
        }
        if !has_sc {
            out.push("-sC".to_string());
        }
    }
    if !has_st && !has_sl {
        out.push("-sT".to_string());
        changes.push("Added -sT (TCP connect scan required for proxies)".to_string());
    }
    if !has_pn {
        out.push("-Pn".to_string());
        changes.push("Added -Pn (skip ICMP/raw host discovery through proxy)".to_string());
    }
    if settings.proxy_dns && !has_n {
        out.push("-n".to_string());
        changes.push("Added -n (disable reverse DNS lookups on proxied placeholder IPs)".to_string());
    }
    if settings.concurrency > 0 && !has_min_par {
        out.push("--min-parallelism".to_string());
        out.push(settings.concurrency.to_string());
        changes.push(format!(
            "Added --min-parallelism {} (proxy concurrency)",
            settings.concurrency
        ));
    }
    if settings.max_retries >= 0 && !has_max_retries {
        out.push("--max-retries".to_string());
        out.push(settings.max_retries.to_string());
        changes.push(format!(
            "Added --max-retries {} (limit stalls on slow/dead exits)",
            settings.max_retries
        ));
    }

    (out, changes)
}

pub async fn test_proxy_connection(settings: &ProxySettings) -> ProxyTestResult {
    if let Err(err) = validate_proxy_settings(settings) {
        return ProxyTestResult {
            ok: false,
            message: err,
        };
    }

    let ptype = settings.proxy_type.trim().to_ascii_lowercase();
    let addr = format!("{}:{}", settings.host.trim(), settings.port);
    let dur = Duration::from_secs(5);

    let mut stream = match timeout(dur, TcpStream::connect(&addr)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            return ProxyTestResult {
                ok: false,
                message: format!("Connection failed ({addr}): {e}"),
            };
        }
        Err(_) => {
            return ProxyTestResult {
                ok: false,
                message: format!("Timed out connecting to {addr}"),
            };
        }
    };

    if ptype == "socks5" {
        let greeting: &[u8] = if !settings.username.is_empty() && !settings.password.is_empty() {
            &[0x05, 0x02, 0x00, 0x02]
        } else {
            &[0x05, 0x01, 0x00]
        };
        if let Err(e) = timeout(dur, stream.write_all(greeting)).await {
            return ProxyTestResult {
                ok: false,
                message: format!("SOCKS5 greeting failed: {e}"),
            };
        }
        let mut resp = [0u8; 2];
        match timeout(dur, stream.read_exact(&mut resp)).await {
            Ok(Ok(_)) => {
                if resp[0] != 0x05 {
                    return ProxyTestResult {
                        ok: false,
                        message: "Server did not return a valid SOCKS5 handshake".to_string(),
                    };
                }
                if resp[1] == 0xFF {
                    return ProxyTestResult {
                        ok: false,
                        message: "SOCKS5 proxy rejected authentication methods".to_string(),
                    };
                }
                if resp[1] == 0x02 {
                    let u = settings.username.as_bytes();
                    let p = settings.password.as_bytes();
                    if u.is_empty() || p.is_empty() {
                        return ProxyTestResult {
                            ok: false,
                            message: "SOCKS5 proxy requires username/password auth".to_string(),
                        };
                    }
                    if u.len() > 255 || p.len() > 255 {
                        return ProxyTestResult {
                            ok: false,
                            message: "SOCKS5 credentials exceed 255 bytes".to_string(),
                        };
                    }
                    let mut auth_pkt = Vec::with_capacity(3 + u.len() + p.len());
                    auth_pkt.push(0x01);
                    auth_pkt.push(u.len() as u8);
                    auth_pkt.extend_from_slice(u);
                    auth_pkt.push(p.len() as u8);
                    auth_pkt.extend_from_slice(p);
                    if timeout(dur, stream.write_all(&auth_pkt)).await.is_err() {
                        return ProxyTestResult {
                            ok: false,
                            message: "Failed sending SOCKS5 credentials".to_string(),
                        };
                    }
                    let mut auth_resp = [0u8; 2];
                    match timeout(dur, stream.read_exact(&mut auth_resp)).await {
                        Ok(Ok(_)) if auth_resp[1] == 0x00 => {}
                        _ => {
                            return ProxyTestResult {
                                ok: false,
                                message: "SOCKS5 authentication failed".to_string(),
                            };
                        }
                    }
                }
                ProxyTestResult {
                    ok: true,
                    message: format!("OK ({} handshake succeeded)", settings.display_url()),
                }
            }
            _ => ProxyTestResult {
                ok: false,
                message: "Timed out waiting for SOCKS5 handshake".to_string(),
            },
        }
    } else if ptype == "http" {
        let req = b"OPTIONS * HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
        let _ = timeout(dur, stream.write_all(req)).await;
        let mut buf = [0u8; 64];
        match timeout(Duration::from_secs(3), stream.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 && buf[..n].starts_with(b"HTTP/") => {
                let text = String::from_utf8_lossy(&buf[..n]);
                let status = text.lines().next().unwrap_or("HTTP response");
                ProxyTestResult {
                    ok: true,
                    message: format!("OK (HTTP proxy: {status})"),
                }
            }
            _ => ProxyTestResult {
                ok: true,
                message: format!("OK ({} TCP reachable)", settings.display_url()),
            },
        }
    } else {
        ProxyTestResult {
            ok: true,
            message: format!("OK ({} TCP reachable)", settings.display_url()),
        }
    }
}

pub fn config_dir() -> PathBuf {
    dirs::config_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("rustmap")
}

pub fn load_proxy_settings() -> ProxySettings {
    let path = config_dir().join("config.json");
    if let Ok(content) = fs::read_to_string(&path) {
        if let Ok(settings) = serde_json::from_str::<ProxySettings>(&content) {
            return settings;
        }
    }
    ProxySettings::default()
}

pub fn save_proxy_settings(settings: &ProxySettings) -> Result<(), String> {
    let dir = config_dir();
    fs::create_dir_all(&dir).map_err(|e| format!("Failed creating config dir: {e}"))?;
    let path = dir.join("config.json");
    let json = serde_json::to_string_pretty(settings)
        .map_err(|e| format!("Failed serializing proxy config: {e}"))?;
    fs::write(&path, json).map_err(|e| format!("Failed writing proxy config: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_and_renders_proxychains_config() {
        let s = ProxySettings {
            enabled: true,
            proxy_type: "socks5".into(),
            host: "192.168.31.204".into(),
            port: 10000,
            proxy_dns: true,
            username: String::new(),
            password: String::new(),
            proxychains_path: String::new(),
            concurrency: 50,
            max_retries: 1,
        };
        let cfg = render_proxychains_config(&s).unwrap();
        assert!(cfg.contains("strict_chain"));
        assert!(cfg.contains("proxy_dns"));
        assert!(cfg.contains("[ProxyList]\nsocks5 192.168.31.204 10000\n"));
        assert_eq!(s.display_url(), "socks5h://192.168.31.204:10000");
    }

    #[test]
    fn rejects_injected_host_or_invalid_values() {
        let bad = ProxySettings {
            host: "127.0.0.1\nhttp 1.2.3.4 80".into(),
            ..ProxySettings::default()
        };
        assert!(validate_proxy_settings(&bad).is_err());

        let bad_conc = ProxySettings {
            concurrency: 2000,
            ..ProxySettings::default()
        };
        assert!(validate_proxy_settings(&bad_conc).is_err());
    }

    #[test]
    fn adapts_raw_nmap_flags_for_proxy() {
        let s = ProxySettings::default();
        let raw: Vec<String> = vec!["-T4", "-A", "-sS", "-O", "--traceroute", "-PE", "github.com"]
            .into_iter()
            .map(String::from)
            .collect();
        let (adapted, changes) = adapt_nmap_args_for_proxy(&raw, &s);

        assert!(!adapted.contains(&"-A".to_string()));
        assert!(!adapted.contains(&"-sS".to_string()));
        assert!(!adapted.contains(&"-O".to_string()));
        assert!(!adapted.contains(&"--traceroute".to_string()));
        assert!(!adapted.contains(&"-PE".to_string()));
        assert!(adapted.contains(&"-sV".to_string()));
        assert!(adapted.contains(&"-sC".to_string()));
        assert!(adapted.contains(&"-sT".to_string()));
        assert!(adapted.contains(&"-Pn".to_string()));
        assert!(adapted.contains(&"-n".to_string()));
        assert!(adapted.contains(&"--min-parallelism".to_string()));
        assert!(adapted.contains(&"50".to_string()));
        assert!(adapted.contains(&"--max-retries".to_string()));
        assert!(adapted.contains(&"1".to_string()));
        assert!(!changes.is_empty());
    }

    #[test]
    fn respects_explicit_concurrency_and_retries() {
        let s = ProxySettings {
            concurrency: 80,
            max_retries: 1,
            ..ProxySettings::default()
        };
        let raw: Vec<String> = vec![
            "-sT",
            "-Pn",
            "-n",
            "--min-parallelism",
            "25",
            "--max-retries",
            "3",
            "scanme.nmap.org",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let (adapted, changes) = adapt_nmap_args_for_proxy(&raw, &s);
        assert!(changes.is_empty());
        assert!(adapted.contains(&"25".to_string()));
        assert!(adapted.contains(&"3".to_string()));
    }
}
