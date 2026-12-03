pub mod profiles;
pub mod proxy;
pub mod scanner;
pub mod target;
pub mod xml_parser;

use profiles::{default_profiles, ScanProfile};
use proxy::{
    load_proxy_settings, save_proxy_settings, test_proxy_connection, ProxySettings, ProxyTestResult,
};
use scanner::{
    build_command_preview, cancel_active_scan, delete_history_record, launch_scan, load_history,
    ActiveScans, ScanRecord,
};
use serde::Serialize;
use tauri::{AppHandle, State};

#[derive(Debug, Serialize)]
pub struct AppBootstrap {
    pub proxy: ProxySettings,
    pub profiles: Vec<ScanProfile>,
    pub history: Vec<ScanRecord>,
    pub proxychains_found: bool,
}

#[tauri::command]
fn load_app_state() -> AppBootstrap {
    let proxy = load_proxy_settings();
    let proxychains_found = proxy::find_proxychains_binary(&proxy.proxychains_path).is_some();
    AppBootstrap {
        proxy,
        profiles: default_profiles(),
        history: load_history(),
        proxychains_found,
    }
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

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .manage(ActiveScans::default())
        .invoke_handler(tauri::generate_handler![
            load_app_state,
            save_proxy,
            test_proxy,
            normalize_target_input,
            preview_command,
            start_scan,
            cancel_scan,
            delete_history,
        ])
        .run(tauri::generate_context!())
        .expect("error while running RustMap");
}
