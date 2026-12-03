use crate::proxy::config_dir;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanProfile {
    pub id: String,
    pub name: String,
    pub command: String,
    pub description: String,
    #[serde(default)]
    pub builtin: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NseScriptMeta {
    pub name: String,
    pub categories: Vec<String>,
    pub description: String,
}

pub fn default_profiles() -> Vec<ScanProfile> {
    vec![
        ScanProfile {
            id: "proxy-fast".into(),
            name: "Proxy Fast TCP (Top 100)".into(),
            command: "nmap -sT -Pn -F -T3".into(),
            description: "Fast TCP connect scan of top 100 ports tuned for rotating proxies.".into(),
            builtin: true,
        },
        ScanProfile {
            id: "quick".into(),
            name: "Quick scan".into(),
            command: "nmap -T4 -F".into(),
            description: "Scans the top 100 most common ports quickly.".into(),
            builtin: true,
        },
        ScanProfile {
            id: "quick-plus".into(),
            name: "Quick scan plus".into(),
            command: "nmap -sV -T4 -O -F --version-light".into(),
            description: "Quick scan with light service/version detection.".into(),
            builtin: true,
        },
        ScanProfile {
            id: "intense".into(),
            name: "Intense scan".into(),
            command: "nmap -T4 -A -v".into(),
            description: "Comprehensive scan with version detection and default NSE scripts.".into(),
            builtin: true,
        },
        ScanProfile {
            id: "intense-udp".into(),
            name: "Intense scan plus UDP".into(),
            command: "nmap -sS -sU -T4 -A -v".into(),
            description: "Intense TCP + UDP scan (direct mode).".into(),
            builtin: true,
        },
        ScanProfile {
            id: "intense-all-tcp".into(),
            name: "Intense scan, all TCP ports".into(),
            command: "nmap -p 1-65535 -T4 -A -v".into(),
            description: "Scans all 65,535 TCP ports with scripts and version detection.".into(),
            builtin: true,
        },
        ScanProfile {
            id: "intense-no-ping".into(),
            name: "Intense scan, no ping".into(),
            command: "nmap -T4 -A -v -Pn".into(),
            description: "Intense scan skipping host discovery pings.".into(),
            builtin: true,
        },
        ScanProfile {
            id: "ping".into(),
            name: "Ping scan".into(),
            command: "nmap -sn".into(),
            description: "Host discovery only, skips port scanning.".into(),
            builtin: true,
        },
        ScanProfile {
            id: "regular".into(),
            name: "Regular scan".into(),
            command: "nmap".into(),
            description: "Standard top-1000 TCP port scan.".into(),
            builtin: true,
        },
        ScanProfile {
            id: "web-ports".into(),
            name: "Web & Infra Ports".into(),
            command: "nmap -sT -Pn -sV -p 21,22,25,53,80,110,143,443,445,3306,5432,6379,8080,8443".into(),
            description: "Targeted scan of common web, SSH, mail, and database ports with banners.".into(),
            builtin: true,
        },
    ]
}

fn profiles_path() -> PathBuf {
    config_dir().join("profiles.json")
}

pub fn load_profiles() -> Vec<ScanProfile> {
    let path = profiles_path();
    if let Ok(text) = fs::read_to_string(&path) {
        if let Ok(items) = serde_json::from_str::<Vec<ScanProfile>>(&text) {
            if !items.is_empty() {
                return items;
            }
        }
    }
    default_profiles()
}

pub fn save_profiles_list(profiles: &[ScanProfile]) -> Result<(), String> {
    let dir = config_dir();
    fs::create_dir_all(&dir).map_err(|e| format!("Failed creating config dir: {e}"))?;
    let json = serde_json::to_string_pretty(profiles)
        .map_err(|e| format!("Failed serializing profiles: {e}"))?;
    fs::write(profiles_path(), json).map_err(|e| format!("Failed writing profiles: {e}"))
}

pub fn upsert_profile(mut profile: ScanProfile) -> Result<Vec<ScanProfile>, String> {
    if profile.name.trim().is_empty() {
        return Err("Profile name cannot be empty.".to_string());
    }
    if profile.command.trim().is_empty() {
        return Err("Profile command cannot be empty.".to_string());
    }
    if profile.id.trim().is_empty() {
        profile.id = uuid::Uuid::new_v4().to_string();
    }

    let mut list = load_profiles();
    if let Some(existing) = list.iter_mut().find(|p| p.id == profile.id) {
        existing.name = profile.name.trim().to_string();
        existing.command = profile.command.trim().to_string();
        existing.description = profile.description.trim().to_string();
    } else {
        profile.name = profile.name.trim().to_string();
        profile.command = profile.command.trim().to_string();
        profile.description = profile.description.trim().to_string();
        list.push(profile);
    }
    save_profiles_list(&list)?;
    Ok(list)
}

pub fn delete_profile(profile_id: &str) -> Result<Vec<ScanProfile>, String> {
    let mut list = load_profiles();
    if list.len() <= 1 {
        return Err("Cannot delete the last remaining profile.".to_string());
    }
    list.retain(|p| p.id != profile_id);
    save_profiles_list(&list)?;
    Ok(list)
}

fn parse_nse_metadata(path: &Path) -> Option<NseScriptMeta> {
    let stem = path.file_stem()?.to_string_lossy().into_owned();
    let content = fs::read_to_string(path).ok()?;
    let head = &content[..content.len().min(3000)];

    // Parse categories = {"default", "safe", ...}
    let mut categories = Vec::new();
    if let Some(cat_idx) = head.find("categories") {
        let rest = &head[cat_idx..];
        if let (Some(open), Some(close)) = (rest.find('{'), rest.find('}')) {
            if close > open {
                let inner = &rest[open + 1..close];
                for part in inner.split(',') {
                    let cleaned = part.trim().trim_matches('"').trim_matches('\'');
                    if !cleaned.is_empty() {
                        categories.push(cleaned.to_string());
                    }
                }
            }
        }
    }

    // Parse first paragraph of description = [[ ... ]]
    let mut description = String::new();
    if let Some(desc_idx) = head.find("description") {
        let rest = &head[desc_idx..];
        if let Some(start) = rest.find("[[") {
            let after = &rest[start + 2..];
            if let Some(end) = after.find("]]") {
                let raw = after[..end].trim();
                let first_para = raw
                    .split("\n\n")
                    .next()
                    .unwrap_or(raw)
                    .lines()
                    .map(|l| l.trim())
                    .collect::<Vec<_>>()
                    .join(" ");
                description = first_para.chars().take(240).collect();
            }
        }
    }

    Some(NseScriptMeta {
        name: stem,
        categories,
        description,
    })
}

pub fn list_installed_nse_scripts() -> Vec<NseScriptMeta> {
    let mut dirs_to_check: Vec<PathBuf> = Vec::new();
    if let Ok(nmapdir) = std::env::var("NMAPDIR") {
        dirs_to_check.push(PathBuf::from(nmapdir).join("scripts"));
    }
    dirs_to_check.push(PathBuf::from("/usr/share/nmap/scripts"));
    dirs_to_check.push(PathBuf::from("/usr/local/share/nmap/scripts"));

    let mut scripts: Vec<NseScriptMeta> = Vec::new();
    for dir in dirs_to_check {
        if let Ok(entries) = fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.extension().and_then(|s| s.to_str()) == Some("nse") {
                    if let Some(meta) = parse_nse_metadata(&p) {
                        scripts.push(meta);
                    }
                }
            }
            if !scripts.is_empty() {
                break;
            }
        }
    }
    scripts.sort_by(|a, b| a.name.cmp(&b.name));
    scripts
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nse_categories_and_description() {
        let dir = std::env::temp_dir();
        let file = dir.join("rustmap-test-script.nse");
        fs::write(
            &file,
            r#"
description = [[
Checks HTTP title on web servers.

Extra details here.
]]
categories = {"default", "discovery", "safe"}
"#,
        )
        .unwrap();
        let meta = parse_nse_metadata(&file).unwrap();
        let _ = fs::remove_file(&file);
        assert_eq!(meta.name, "rustmap-test-script");
        assert_eq!(meta.categories, vec!["default", "discovery", "safe"]);
        assert_eq!(meta.description, "Checks HTTP title on web servers.");
    }
}
