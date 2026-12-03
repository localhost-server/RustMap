pub mod diff;
pub mod profiles;
pub mod proxy;
pub mod scanner;
pub mod target;
pub mod xml_parser;

use diff::{diff_scans, ScanDiff};
use profiles::{
    delete_profile, list_installed_nse_scripts, load_profiles, upsert_profile, NseScriptMeta,
    ScanProfile,
};
use proxy::{
    config_dir, load_proxy_settings, save_proxy_settings, test_proxy_connection, ProxySettings,
    ProxyTestResult,
};
use scanner::{
    build_command_preview, cancel_active_scan, delete_history_record, export_scan_to_file,
    import_xml_scan, launch_scan, load_history, load_recent_targets, search_history_records,
    ActiveScans, ScanRecord,
};
use serde::{Deserialize, Serialize};
use std::fs;
use tauri::{AppHandle, State};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UiPrefs {
    pub theme: String, // "dark" | "light"
}

impl Default for UiPrefs {
    fn default() -> Self {
        Self {
            theme: "dark".to_string(),
        }
    }
}

fn load_ui_prefs() -> UiPrefs {
    let path = config_dir().join("ui.json");
    if let Ok(text) = fs::read_to_string(path) {
        if let Ok(p) = serde_json::from_str::<UiPrefs>(&text) {
            return p;
        }
    }
    UiPrefs::default()
}

fn save_ui_prefs(prefs: &UiPrefs) -> Result<(), String> {
    let dir = config_dir();
    fs::create_dir_all(&dir).map_err(|e| format!("Failed creating config dir: {e}"))?;
    let json = serde_json::to_string_pretty(prefs).map_err(|e| format!("{e}"))?;
    fs::write(dir.join("ui.json"), json).map_err(|e| format!("{e}"))
}

#[derive(Debug, Serialize)]
pub struct AppBootstrap {
    pub proxy: ProxySettings,
    pub profiles: Vec<ScanProfile>,
    pub history: Vec<ScanRecord>,
    pub recent_targets: Vec<String>,
    pub proxychains_found: bool,
    pub theme: String,
}

#[tauri::command]
fn load_app_state() -> AppBootstrap {
    let proxy = load_proxy_settings();
    let proxychains_found = proxy::find_proxychains_binary(&proxy.proxychains_path).is_some();
    let prefs = load_ui_prefs();
    AppBootstrap {
        proxy,
        profiles: load_profiles(),
        history: load_history(),
        recent_targets: load_recent_targets(),
        proxychains_found,
        theme: prefs.theme,
    }
}

#[tauri::command]
fn save_theme(theme: String) -> Result<(), String> {
    let clean = if theme == "light" { "light" } else { "dark" };
    save_ui_prefs(&UiPrefs {
        theme: clean.to_string(),
    })
}

#[tauri::command]
fn save_proxy(settings: ProxySettings) -> Result<(), String> {
    save_proxy_settings(&settings)
}

#[tauri::command]
async fn test_proxy(settings: ProxySettings) -> ProxyTestResult {
    test_proxy_connection(&settings).await
}

#[tauri::command]
fn normalize_target_input(input: String) -> String {
    target::normalize_target_string(&input).0
}

#[tauri::command]
fn preview_command(profile_command: String, target_input: String) -> String {
    build_command_preview(&profile_command, &target_input)
}

#[tauri::command]
fn save_profile(profile: ScanProfile) -> Result<Vec<ScanProfile>, String> {
    upsert_profile(profile)
}

#[tauri::command]
fn remove_profile(profile_id: String) -> Result<Vec<ScanProfile>, String> {
    delete_profile(&profile_id)
}

#[tauri::command]
fn list_nse_scripts() -> Vec<NseScriptMeta> {
    list_installed_nse_scripts()
}

#[tauri::command]
async fn start_scan(
    app: AppHandle,
    state: State<'_, ActiveScans>,
    target: String,
    profile: String,
    command: String,
    proxy: ProxySettings,
) -> Result<ScanRecord, String> {
    let _ = save_proxy_settings(&proxy);
    launch_scan(
        app,
        state.pids.clone(),
        target,
        profile,
        command,
        proxy,
    )
    .await
}

#[tauri::command]
async fn cancel_scan(state: State<'_, ActiveScans>, scan_id: String) -> Result<(), String> {
    cancel_active_scan(&state.pids, &scan_id).await
}

#[tauri::command]
fn delete_history(scan_id: String) -> Result<Vec<ScanRecord>, String> {
    delete_history_record(&scan_id)
}

#[tauri::command]
fn search_scans(query: String) -> Vec<ScanRecord> {
    search_history_records(&query)
}

#[tauri::command]
fn import_xml(filename: String, xml_content: String) -> Result<ScanRecord, String> {
    import_xml_scan(&filename, &xml_content)
}

#[tauri::command]
fn export_scan(record: ScanRecord, format: String, path: String) -> Result<String, String> {
    export_scan_to_file(&record, &format, &path)
}

#[tauri::command]
fn compare_scans(scan_a: ScanRecord, scan_b: ScanRecord) -> ScanDiff {
    diff_scans(&scan_a, &scan_b)
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .manage(ActiveScans::default())
        .invoke_handler(tauri::generate_handler![
            load_app_state,
            save_theme,
            save_proxy,
            test_proxy,
            normalize_target_input,
            preview_command,
            save_profile,
            remove_profile,
            list_nse_scripts,
            start_scan,
            cancel_scan,
            delete_history,
            search_scans,
            import_xml,
            export_scan,
            compare_scans,
        ])
        .run(tauri::generate_context!())
        .expect("error while running RustMap");
}
