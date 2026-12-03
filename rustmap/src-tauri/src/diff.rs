use crate::scanner::ScanRecord;
use crate::xml_parser::{HostInfo, PortInfo};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortDiff {
    pub protocol: String,
    pub port_id: u16,
    pub change: String, // "added" | "removed" | "changed"
    pub before: Option<String>,
    pub after: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostDiff {
    pub host_key: String,
    pub display_name: String,
    pub change: String, // "added" | "removed" | "changed" | "unchanged"
    pub status_before: Option<String>,
    pub status_after: Option<String>,
    pub port_diffs: Vec<PortDiff>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanDiff {
    pub scan_a_id: String,
    pub scan_b_id: String,
    pub scan_a_label: String,
    pub scan_b_label: String,
    pub hosts_added: usize,
    pub hosts_removed: usize,
    pub hosts_changed: usize,
    pub ports_opened: usize,
    pub ports_closed_or_removed: usize,
    pub ports_changed: usize,
    pub host_diffs: Vec<HostDiff>,
    pub text_diff: String,
}

fn host_key(h: &HostInfo) -> String {
    if let Some(first) = h.hostnames.first() {
        if !first.is_empty() {
            return first.to_ascii_lowercase();
        }
    }
    h.address.clone()
}

fn host_display(h: &HostInfo) -> String {
    if let Some(first) = h.hostnames.first() {
        if !first.is_empty() && !h.address.is_empty() {
            return format!("{first} ({})", h.address);
        }
        if !first.is_empty() {
            return first.clone();
        }
    }
    h.address.clone()
}

fn port_summary(p: &PortInfo) -> String {
    let mut parts = vec![p.state.clone()];
    if !p.service_name.is_empty() {
        parts.push(p.service_name.clone());
    }
    let banner = [p.product.as_str(), p.version.as_str()]
        .iter()
        .filter(|s| !s.is_empty())
        .copied()
        .collect::<Vec<_>>()
        .join(" ");
    if !banner.is_empty() {
        parts.push(banner);
    }
    parts.join(" ")
}

pub fn diff_scans(scan_a: &ScanRecord, scan_b: &ScanRecord) -> ScanDiff {
    let hosts_a: BTreeMap<String, &HostInfo> = scan_a
        .parsed
        .as_ref()
        .map(|p| p.hosts.iter().map(|h| (host_key(h), h)).collect())
        .unwrap_or_default();
    let hosts_b: BTreeMap<String, &HostInfo> = scan_b
        .parsed
        .as_ref()
        .map(|p| p.hosts.iter().map(|h| (host_key(h), h)).collect())
        .unwrap_or_default();

    let all_keys: BTreeSet<String> = hosts_a.keys().chain(hosts_b.keys()).cloned().collect();

    let mut host_diffs = Vec::new();
    let mut text_lines = vec![
        format!("--- {} ({})", scan_a.target, scan_a.started_at),
        format!("+++ {} ({})", scan_b.target, scan_b.started_at),
        String::new(),
    ];

    let mut hosts_added = 0;
    let mut hosts_removed = 0;
    let mut hosts_changed = 0;
    let mut ports_opened = 0;
    let mut ports_closed_or_removed = 0;
    let mut ports_changed = 0;

    for key in all_keys {
        match (hosts_a.get(&key), hosts_b.get(&key)) {
            (None, Some(hb)) => {
                hosts_added += 1;
                let display = host_display(hb);
                text_lines.push(format!("+ Host: {display} ({})", hb.status));
                let mut p_diffs = Vec::new();
                for p in &hb.ports {
                    let after = port_summary(p);
                    if p.state == "open" {
                        ports_opened += 1;
                    }
                    text_lines.push(format!("+   {}/{}: {after}", p.port_id, p.protocol));
                    p_diffs.push(PortDiff {
                        protocol: p.protocol.clone(),
                        port_id: p.port_id,
                        change: "added".into(),
                        before: None,
                        after: Some(after),
                    });
                }
                host_diffs.push(HostDiff {
                    host_key: key,
                    display_name: display,
                    change: "added".into(),
                    status_before: None,
                    status_after: Some(hb.status.clone()),
                    port_diffs: p_diffs,
                });
            }
            (Some(ha), None) => {
                hosts_removed += 1;
                let display = host_display(ha);
                text_lines.push(format!("- Host: {display} ({})", ha.status));
                let mut p_diffs = Vec::new();
                for p in &ha.ports {
                    let before = port_summary(p);
                    ports_closed_or_removed += 1;
                    text_lines.push(format!("-   {}/{}: {before}", p.port_id, p.protocol));
                    p_diffs.push(PortDiff {
                        protocol: p.protocol.clone(),
                        port_id: p.port_id,
                        change: "removed".into(),
                        before: Some(before),
                        after: None,
                    });
                }
                host_diffs.push(HostDiff {
                    host_key: key,
                    display_name: display,
                    change: "removed".into(),
                    status_before: Some(ha.status.clone()),
                    status_after: None,
                    port_diffs: p_diffs,
                });
            }
            (Some(ha), Some(hb)) => {
                let pa: BTreeMap<(String, u16), &PortInfo> = ha
                    .ports
                    .iter()
                    .map(|p| ((p.protocol.clone(), p.port_id), p))
                    .collect();
                let pb: BTreeMap<(String, u16), &PortInfo> = hb
                    .ports
                    .iter()
                    .map(|p| ((p.protocol.clone(), p.port_id), p))
                    .collect();

                let all_ports: BTreeSet<(String, u16)> =
                    pa.keys().chain(pb.keys()).cloned().collect();

                let mut p_diffs = Vec::new();
                for (proto, port_id) in all_ports {
                    match (pa.get(&(proto.clone(), port_id)), pb.get(&(proto.clone(), port_id))) {
                        (None, Some(b)) => {
                            let after = port_summary(b);
                            if b.state == "open" {
                                ports_opened += 1;
                            }
                            p_diffs.push(PortDiff {
                                protocol: proto,
                                port_id,
                                change: "added".into(),
                                before: None,
                                after: Some(after),
                            });
                        }
                        (Some(a), None) => {
                            let before = port_summary(a);
                            ports_closed_or_removed += 1;
                            p_diffs.push(PortDiff {
                                protocol: proto,
                                port_id,
                                change: "removed".into(),
                                before: Some(before),
                                after: None,
                            });
                        }
                        (Some(a), Some(b)) => {
                            let sa = port_summary(a);
                            let sb = port_summary(b);
                            if sa != sb {
                                if a.state != "open" && b.state == "open" {
                                    ports_opened += 1;
                                } else if a.state == "open" && b.state != "open" {
                                    ports_closed_or_removed += 1;
                                } else {
                                    ports_changed += 1;
                                }
                                p_diffs.push(PortDiff {
                                    protocol: proto,
                                    port_id,
                                    change: "changed".into(),
                                    before: Some(sa),
                                    after: Some(sb),
                                });
                            }
                        }
                        (None, None) => {}
                    }
                }

                let status_changed = ha.status != hb.status;
                let changed = status_changed || !p_diffs.is_empty();
                let display = host_display(hb);
                if changed {
                    hosts_changed += 1;
                    text_lines.push(format!("~ Host: {display}"));
                    if status_changed {
                        text_lines.push(format!("-   status: {}", ha.status));
                        text_lines.push(format!("+   status: {}", hb.status));
                    }
                    for pd in &p_diffs {
                        if let Some(ref b) = pd.before {
                            text_lines.push(format!("-   {}/{}: {b}", pd.port_id, pd.protocol));
                        }
                        if let Some(ref a) = pd.after {
                            text_lines.push(format!("+   {}/{}: {a}", pd.port_id, pd.protocol));
                        }
                    }
                }

                host_diffs.push(HostDiff {
                    host_key: key,
                    display_name: display,
                    change: if changed { "changed" } else { "unchanged" }.into(),
                    status_before: Some(ha.status.clone()),
                    status_after: Some(hb.status.clone()),
                    port_diffs: p_diffs,
                });
            }
            (None, None) => {}
        }
    }

    if hosts_added == 0 && hosts_removed == 0 && hosts_changed == 0 {
        text_lines.push("No differences found between the selected scans.".to_string());
    }

    ScanDiff {
        scan_a_id: scan_a.id.clone(),
        scan_b_id: scan_b.id.clone(),
        scan_a_label: format!("{} ({})", scan_a.target, scan_a.profile),
        scan_b_label: format!("{} ({})", scan_b.target, scan_b.profile),
        hosts_added,
        hosts_removed,
        hosts_changed,
        ports_opened,
        ports_closed_or_removed,
        ports_changed,
        host_diffs,
        text_diff: text_lines.join("\n"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xml_parser::ParsedScan;

    fn make_record(id: &str, ports: Vec<PortInfo>) -> ScanRecord {
        ScanRecord {
            id: id.into(),
            target: "scanme.nmap.org".into(),
            profile: "Quick".into(),
            command: "nmap scanme.nmap.org".into(),
            proxy_url: None,
            started_at: "2026-12-03T16:00:00Z".into(),
            status: "completed".into(),
            output: String::new(),
            raw_xml: None,
            parsed: Some(ParsedScan {
                hosts: vec![HostInfo {
                    address: "45.33.32.156".into(),
                    hostnames: vec!["scanme.nmap.org".into()],
                    status: "up".into(),
                    ports,
                    ..HostInfo::default()
                }],
                ..ParsedScan::default()
            }),
            error: None,
        }
    }

    #[test]
    fn detects_opened_closed_and_changed_ports() {
        let a = make_record(
            "a",
            vec![
                PortInfo {
                    protocol: "tcp".into(),
                    port_id: 22,
                    state: "open".into(),
                    service_name: "ssh".into(),
                    product: "OpenSSH".into(),
                    version: "8.9".into(),
                    ..PortInfo::default()
                },
                PortInfo {
                    protocol: "tcp".into(),
                    port_id: 80,
                    state: "open".into(),
                    service_name: "http".into(),
                    ..PortInfo::default()
                },
            ],
        );
        let b = make_record(
            "b",
            vec![
                PortInfo {
                    protocol: "tcp".into(),
                    port_id: 22,
                    state: "open".into(),
                    service_name: "ssh".into(),
                    product: "OpenSSH".into(),
                    version: "9.6".into(),
                    ..PortInfo::default()
                },
                PortInfo {
                    protocol: "tcp".into(),
                    port_id: 80,
                    state: "closed".into(),
                    service_name: "http".into(),
                    ..PortInfo::default()
                },
                PortInfo {
                    protocol: "tcp".into(),
                    port_id: 443,
                    state: "open".into(),
                    service_name: "https".into(),
                    ..PortInfo::default()
                },
            ],
        );

        let d = diff_scans(&a, &b);
        assert_eq!(d.hosts_changed, 1);
        assert_eq!(d.ports_opened, 1);
        assert_eq!(d.ports_closed_or_removed, 1);
        assert_eq!(d.ports_changed, 1);
        assert!(d.text_diff.contains("443/tcp"));
    }
}
