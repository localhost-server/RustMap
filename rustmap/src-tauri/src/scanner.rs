use crate::proxy::{
    adapt_nmap_args_for_proxy, config_dir, find_proxychains_binary, render_proxychains_config,
    validate_proxy_settings, ProxySettings,
};
use crate::target::normalize_target;
use crate::xml_parser::{parse_nmap_xml, ParsedScan};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use tauri::{AppHandle, Emitter};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio::sync::Mutex;
use uuid::Uuid;

/// Nmap options that consume a following separate argument token.
const OPTIONS_WITH_VALUE: &[&str] = &[
    "-p",
    "-T",
    "-iL",
    "-iR",
    "-S",
    "-e",
    "-g",
    "-D",
    "-oN",
    "-oX",
    "-oG",
    "-oS",
    "-oA",
    "-sI",
    "-b",
    "--exclude",
    "--excludefile",
    "--exclude-ports",
    "--top-ports",
    "--port-ratio",
    "--script",
    "--script-args",
    "--script-args-file",
    "--min-parallelism",
    "--max-parallelism",
    "--min-rate",
    "--max-rate",
    "--max-retries",
    "--host-timeout",
    "--scan-delay",
    "--max-scan-delay",
    "--min-rtt-timeout",
    "--max-rtt-timeout",
    "--initial-rtt-timeout",
    "--min-hostgroup",
    "--max-hostgroup",
    "--mtu",
    "--data-length",
    "--ttl",
    "--source-port",
    "--spoof-mac",
    "--dns-servers",
    "--proxies",
    "--version-intensity",
    "--stats-every",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanRecord {
    pub id: String,
    pub target: String,
    pub profile: String,
    pub command: String,
    pub proxy_url: Option<String>,
    pub started_at: String,
    pub status: String, // "running" | "completed" | "failed" | "cancelled"
    pub output: String,
    #[serde(default)]
    pub raw_xml: Option<String>,
    pub parsed: Option<ParsedScan>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanOutputEvent {
    pub scan_id: String,
    pub chunk: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanFinishedEvent {
    pub record: ScanRecord,
}

#[derive(Default)]
pub struct ActiveScans {
    /// scan_id -> OS process id
    pub pids: Arc<Mutex<HashMap<String, u32>>>,
}

pub fn normalize_command_args(raw_command: &str) -> Result<(String, Vec<String>, Vec<(String, String)>), String> {
    let tokens = shell_words::split(raw_command.trim())
        .map_err(|e| format!("Invalid command syntax: {e}"))?;
    if tokens.is_empty() {
        return Err("Command cannot be empty.".to_string());
    }

    let (exe, rest) = if tokens[0] == "nmap" || tokens[0].ends_with("/nmap") {
        (tokens[0].clone(), &tokens[1..])
    } else {
        ("nmap".to_string(), &tokens[..])
    };

    let mut args: Vec<String> = Vec::with_capacity(rest.len());
    let mut changes: Vec<(String, String)> = Vec::new();
    let mut expect_value = false;

    for token in rest {
        if expect_value {
            args.push(token.clone());
            expect_value = false;
            continue;
        }
        if token.starts_with('-') {
            args.push(token.clone());
            if !token.contains('=') && OPTIONS_WITH_VALUE.contains(&token.as_str()) {
                expect_value = true;
            }
            continue;
        }
        let cleaned = normalize_target(token);
        if cleaned != *token {
            changes.push((token.clone(), cleaned.clone()));
        }
        args.push(cleaned);
    }

    Ok((exe, args, changes))
}

pub fn history_file_path() -> PathBuf {
    config_dir().join("history.json")
}

pub fn load_history() -> Vec<ScanRecord> {
    let path = history_file_path();
    if let Ok(text) = fs::read_to_string(&path) {
        if let Ok(items) = serde_json::from_str::<Vec<ScanRecord>>(&text) {
            return items;
        }
    }
    Vec::new()
}

pub fn save_history(records: &[ScanRecord]) -> Result<(), String> {
    let dir = config_dir();
    fs::create_dir_all(&dir).map_err(|e| format!("Failed creating config dir: {e}"))?;
    let trimmed: Vec<&ScanRecord> = records.iter().take(50).collect();
    let json = serde_json::to_string_pretty(&trimmed)
        .map_err(|e| format!("Failed serializing history: {e}"))?;
    fs::write(history_file_path(), json).map_err(|e| format!("Failed writing history: {e}"))
}

pub fn append_history_record(record: ScanRecord) {
    let mut items = load_history();
    items.retain(|r| r.id != record.id);
    items.insert(0, record);
    let _ = save_history(&items);
}

pub fn delete_history_record(scan_id: &str) -> Result<Vec<ScanRecord>, String> {
    let mut items = load_history();
    items.retain(|r| r.id != scan_id);
    save_history(&items)?;
    Ok(items)
}

fn targets_file_path() -> PathBuf {
    config_dir().join("targets.json")
}

pub fn load_recent_targets() -> Vec<String> {
    if let Ok(text) = fs::read_to_string(targets_file_path()) {
        if let Ok(items) = serde_json::from_str::<Vec<String>>(&text) {
            return items;
        }
    }
    Vec::new()
}

pub fn record_recent_target(target: &str) -> Vec<String> {
    let clean = target.trim();
    let mut items = load_recent_targets();
    if !clean.is_empty() && clean != "custom" {
        items.retain(|t| t != clean);
        items.insert(0, clean.to_string());
        items.truncate(40);
        let dir = config_dir();
        if fs::create_dir_all(&dir).is_ok() {
            if let Ok(json) = serde_json::to_string_pretty(&items) {
                let _ = fs::write(targets_file_path(), json);
            }
        }
    }
    items
}

pub fn import_xml_scan(filename: &str, xml_content: &str) -> Result<ScanRecord, String> {
    let parsed = parse_nmap_xml(xml_content)?;
    let target = parsed
        .hosts
        .first()
        .and_then(|h| h.hostnames.first().cloned().or_else(|| Some(h.address.clone())))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| filename.to_string());

    let mut summary_lines = vec![format!("[RustMap] Imported Nmap XML: {filename}")];
    if !parsed.args.is_empty() {
        summary_lines.push(format!("Command: {}", parsed.args));
    }
    for h in &parsed.hosts {
        let hlabel = if let Some(hn) = h.hostnames.first() {
            format!("{hn} ({})", h.address)
        } else {
            h.address.clone()
        };
        summary_lines.push(format!("\nHost: {hlabel} [{}]", h.status));
        for p in &h.ports {
            let banner = [p.product.as_str(), p.version.as_str()]
                .iter()
                .filter(|s| !s.is_empty())
                .copied()
                .collect::<Vec<_>>()
                .join(" ");
            summary_lines.push(format!(
                "{}/{}\t{}\t{}\t{}",
                p.port_id, p.protocol, p.state, p.service_name, banner
            ));
        }
    }
    if !parsed.summary.is_empty() {
        summary_lines.push(format!("\n{}", parsed.summary));
    }

    let record = ScanRecord {
        id: Uuid::new_v4().to_string(),
        target,
        profile: "Imported XML".to_string(),
        command: if parsed.args.is_empty() {
            format!("nmap (imported from {filename})")
        } else {
            parsed.args.clone()
        },
        proxy_url: None,
        started_at: Utc::now().to_rfc3339(),
        status: "completed".to_string(),
        output: summary_lines.join("\n"),
        raw_xml: Some(xml_content.to_string()),
        parsed: Some(parsed),
        error: None,
    };
    append_history_record(record.clone());
    Ok(record)
}

pub fn export_scan_to_file(record: &ScanRecord, format: &str, path: &str) -> Result<String, String> {
    let content = match format {
        "xml" => record
            .raw_xml
            .clone()
            .ok_or_else(|| "This scan has no raw Nmap XML available to export.".to_string())?,
        "json" => serde_json::to_string_pretty(record)
            .map_err(|e| format!("Failed serializing JSON: {e}"))?,
        "txt" => record.output.clone(),
        "csv" => {
            let mut rows = vec!["host,address,status,port,protocol,state,service,product,version".to_string()];
            if let Some(parsed) = &record.parsed {
                for h in &parsed.hosts {
                    let hn = h.hostnames.first().cloned().unwrap_or_default();
                    for p in &h.ports {
                        let esc = |s: &str| format!("\"{}\"", s.replace('"', "\"\""));
                        rows.push(format!(
                            "{},{},{},{},{},{},{},{},{}",
                            esc(&hn),
                            esc(&h.address),
                            esc(&h.status),
                            p.port_id,
                            esc(&p.protocol),
                            esc(&p.state),
                            esc(&p.service_name),
                            esc(&p.product),
                            esc(&p.version),
                        ));
                    }
                }
            }
            rows.join("\n")
        }
        other => return Err(format!("Unsupported export format '{other}'.")),
    };

    let dest = if path.trim().is_empty() {
        let base_dir = dirs::download_dir()
            .or_else(dirs::home_dir)
            .unwrap_or_else(|| PathBuf::from("."));
        let safe_target: String = record
            .target
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' { c } else { '_' })
            .collect();
        let ts = Utc::now().format("%Y%m%d-%H%M%S");
        base_dir.join(format!("rustmap-{safe_target}-{ts}.{format}"))
    } else {
        PathBuf::from(path.trim())
    };

    fs::write(&dest, content).map_err(|e| format!("Failed writing {}: {e}", dest.display()))?;
    Ok(dest.to_string_lossy().into_owned())
}

pub fn search_history_records(query: &str) -> Vec<ScanRecord> {
    let q = query.trim().to_ascii_lowercase();
    let items = load_history();
    if q.is_empty() {
        return items;
    }
    items
        .into_iter()
        .filter(|r| {
            if r.target.to_ascii_lowercase().contains(&q)
                || r.profile.to_ascii_lowercase().contains(&q)
                || r.command.to_ascii_lowercase().contains(&q)
                || r.output.to_ascii_lowercase().contains(&q)
            {
                return true;
            }
            if let Some(parsed) = &r.parsed {
                for h in &parsed.hosts {
                    if h.address.to_ascii_lowercase().contains(&q)
                        || h.hostnames.iter().any(|hn| hn.to_ascii_lowercase().contains(&q))
                        || h.os_matches.iter().any(|o| o.name.to_ascii_lowercase().contains(&q))
                    {
                        return true;
                    }
                    for p in &h.ports {
                        if p.port_id.to_string() == q
                            || p.service_name.to_ascii_lowercase().contains(&q)
                            || p.product.to_ascii_lowercase().contains(&q)
                            || p.version.to_ascii_lowercase().contains(&q)
                        {
                            return true;
                        }
                    }
                }
            }
            false
        })
        .collect()
}

pub fn build_command_preview(profile_cmd: &str, raw_target: &str) -> String {
    let clean_target = crate::target::normalize_target_string(raw_target).0;
    let base = profile_cmd.trim();
    if base.is_empty() {
        return if clean_target.is_empty() {
            "nmap".to_string()
        } else {
            format!("nmap {clean_target}")
        };
    }
    if clean_target.is_empty() {
        base.to_string()
    } else {
        format!("{base} {clean_target}")
    }
}

pub async fn launch_scan(
    app: AppHandle,
    active_scans: Arc<Mutex<HashMap<String, u32>>>,
    target: String,
    profile: String,
    raw_command: String,
    proxy: ProxySettings,
) -> Result<ScanRecord, String> {
    let (exe, mut nmap_args, target_changes) = normalize_command_args(&raw_command)?;

    let mut notice_lines: Vec<String> = Vec::new();
    for (old, new) in &target_changes {
        notice_lines.push(format!("[RustMap] Normalized target: {old} -> {new}"));
    }

    let scan_id = Uuid::new_v4().to_string();
    let temp_dir = std::env::temp_dir();
    let xml_path = temp_dir.join(format!("rustmap-{scan_id}.xml"));

    // Strip any existing -oX flag so we control XML output reliably, or append -oX.
    let mut final_args: Vec<String> = Vec::with_capacity(nmap_args.len() + 4);
    let mut skip_next = false;
    for arg in &nmap_args {
        if skip_next {
            skip_next = false;
            continue;
        }
        if arg == "-oX" {
            skip_next = true;
            continue;
        }
        if arg.starts_with("-oX=") {
            continue;
        }
        final_args.push(arg.clone());
    }
    nmap_args = final_args;

    let mut proxychains_cfg_path: Option<PathBuf> = None;
    let mut spawn_program = exe.clone();
    let mut spawn_args: Vec<String> = Vec::new();

    let effective_proxy_enabled = proxy.enabled && !proxy.host.trim().is_empty() && proxy.port > 0;

    if effective_proxy_enabled {
        validate_proxy_settings(&proxy)?;
        let pc_bin = find_proxychains_binary(&proxy.proxychains_path).ok_or_else(|| {
            "Proxy mode is enabled, but 'proxychains4' was not found on PATH or ~/.local/bin."
                .to_string()
        })?;
        let (adapted, proxy_changes) = adapt_nmap_args_for_proxy(&nmap_args, &proxy);
        nmap_args = adapted;

        let pc_cfg = render_proxychains_config(&proxy)?;
        let cfg_file = temp_dir.join(format!("rustmap-proxychains-{scan_id}.conf"));
        fs::write(&cfg_file, pc_cfg)
            .map_err(|e| format!("Failed writing temporary proxychains config: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&cfg_file, fs::Permissions::from_mode(0o600));
        }

        notice_lines.push(format!(
            "[RustMap Proxy] Routing scan via {} ({})",
            proxy.display_url(),
            pc_bin
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "proxychains4".into())
        ));
        for ch in proxy_changes {
            notice_lines.push(format!("[RustMap Proxy] {ch}"));
        }

        spawn_program = pc_bin.to_string_lossy().into_owned();
        spawn_args.push("-q".to_string());
        spawn_args.push("-f".to_string());
        spawn_args.push(cfg_file.to_string_lossy().into_owned());
        spawn_args.push(exe.clone());
        proxychains_cfg_path = Some(cfg_file);
    }

    // Add XML output flag for structured parsing.
    let display_cmd = format!(
        "{} {}",
        exe,
        nmap_args.join(" ")
    );
    nmap_args.push("-oX".to_string());
    nmap_args.push(xml_path.to_string_lossy().into_owned());
    spawn_args.extend(nmap_args);

    let initial_output = if notice_lines.is_empty() {
        String::new()
    } else {
        format!("{}\n\n", notice_lines.join("\n"))
    };

    let clean_target = crate::target::normalize_target_string(&target).0;
    let final_target = if clean_target.is_empty() { target } else { clean_target };
    let _ = record_recent_target(&final_target);
    let initial_record = ScanRecord {
        id: scan_id.clone(),
        target: final_target,
        profile,
        command: display_cmd,
        proxy_url: if effective_proxy_enabled {
            Some(proxy.display_url())
        } else {
            None
        },
        started_at: Utc::now().to_rfc3339(),
        status: "running".to_string(),
        output: initial_output.clone(),
        raw_xml: None,
        parsed: None,
        error: None,
    };

    let mut cmd = Command::new(&spawn_program);
    cmd.args(&spawn_args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    // Ensure ~/.local/bin is on PATH so proxychains4 and user tools are always found.
    if let Some(home) = dirs::home_dir() {
        let local_bin = home.join(".local").join("bin");
        let existing_path = std::env::var("PATH").unwrap_or_default();
        let new_path = format!("{}:{}", local_bin.display(), existing_path);
        cmd.env("PATH", new_path);
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            if let Some(cfg) = &proxychains_cfg_path {
                let _ = fs::remove_file(cfg);
            }
            return Err(format!("Failed to launch '{spawn_program}': {e}"));
        }
    };

    if let Some(pid) = child.id() {
        active_scans.lock().await.insert(scan_id.clone(), pid);
    }

    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let mut record = initial_record.clone();

    let app_clone = app.clone();
    let scans_ref = active_scans.clone();
    let sid = scan_id.clone();

    tokio::spawn(async move {
        let collected = Arc::new(Mutex::new(initial_output));

        let out_handle = stdout.map(|out| {
            let app_o = app_clone.clone();
            let sid_o = sid.clone();
            let buf_o = collected.clone();
            tokio::spawn(async move {
                let mut reader = BufReader::new(out).lines();
                while let Ok(Some(line)) = reader.next_line().await {
                    let chunk = format!("{line}\n");
                    buf_o.lock().await.push_str(&chunk);
                    let _ = app_o.emit(
                        "scan-output",
                        ScanOutputEvent {
                            scan_id: sid_o.clone(),
                            chunk,
                        },
                    );
                }
            })
        });

        let err_handle = stderr.map(|err| {
            let app_e = app_clone.clone();
            let sid_e = sid.clone();
            let buf_e = collected.clone();
            tokio::spawn(async move {
                let mut reader = BufReader::new(err).lines();
                while let Ok(Some(line)) = reader.next_line().await {
                    let chunk = format!("{line}\n");
                    buf_e.lock().await.push_str(&chunk);
                    let _ = app_e.emit(
                        "scan-output",
                        ScanOutputEvent {
                            scan_id: sid_e.clone(),
                            chunk,
                        },
                    );
                }
            })
        });

        let wait_status = child.wait().await;
        if let Some(h) = out_handle {
            let _ = h.await;
        }
        if let Some(h) = err_handle {
            let _ = h.await;
        }

        let was_cancelled = !scans_ref.lock().await.contains_key(&sid);
        scans_ref.lock().await.remove(&sid);

        record.output = collected.lock().await.clone();

        if let Ok(xml_content) = fs::read_to_string(&xml_path) {
            if !xml_content.trim().is_empty() {
                if let Ok(parsed) = parse_nmap_xml(&xml_content) {
                    record.parsed = Some(parsed);
                }
                record.raw_xml = Some(xml_content);
            }
        }

        // Cleanup temporary files.
        let _ = fs::remove_file(&xml_path);
        if let Some(cfg) = proxychains_cfg_path {
            let _ = fs::remove_file(cfg);
        }

        match wait_status {
            Ok(status) if status.success() => {
                record.status = "completed".to_string();
            }
            Ok(status) => {
                if was_cancelled {
                    record.status = "cancelled".to_string();
                } else {
                    record.status = "failed".to_string();
                    record.error = Some(format!(
                        "Scan exited with code {}",
                        status.code().unwrap_or(-1)
                    ));
                }
            }
            Err(e) => {
                record.status = "failed".to_string();
                record.error = Some(format!("Process wait error: {e}"));
            }
        }

        append_history_record(record.clone());
        let _ = app_clone.emit("scan-finished", ScanFinishedEvent { record });
    });

    Ok(initial_record)
}

pub async fn cancel_active_scan(
    active_scans: &Arc<Mutex<HashMap<String, u32>>>,
    scan_id: &str,
) -> Result<(), String> {
    let pid_opt = active_scans.lock().await.remove(scan_id);
    if let Some(pid) = pid_opt {
        #[cfg(unix)]
        {
            let _ = Command::new("kill")
                .args(["-TERM", &pid.to_string()])
                .status()
                .await;
        }
        Ok(())
    } else {
        Err("No active scan found with that ID.".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_url_inside_full_command() {
        let (exe, args, changes) =
            normalize_command_args("nmap -p 80,443 https://github.com/termux/termux-docker")
                .unwrap();
        assert_eq!(exe, "nmap");
        assert!(args.contains(&"github.com".to_string()));
        assert!(!args.contains(&"https://github.com/termux/termux-docker".to_string()));
        assert_eq!(changes.len(), 1);
    }

    #[test]
    fn preserves_option_values_and_cidr_targets() {
        let (_, args, changes) =
            normalize_command_args("nmap -p 22,80 --min-parallelism 50 192.168.1.0/24").unwrap();
        assert!(changes.is_empty());
        assert_eq!(
            args,
            vec!["-p", "22,80", "--min-parallelism", "50", "192.168.1.0/24"]
        );
    }
}
