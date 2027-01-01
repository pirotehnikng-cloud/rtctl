#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::fs;
use std::path::PathBuf;

use rtctl_core::{BackupSnapshot, ChangePlan, DeviceInfo, RouterTier};
use rtctl_db::RouteGroup;
use rtctl_keenetic::rci::{RciClient, RouterSnapshot};
use serde::Serialize;
use tauri::{async_runtime::Mutex, Manager, State};

struct AppState {
    client: Mutex<Option<RciClient>>,
    last_model: Mutex<Option<String>>,
    backups: Mutex<Vec<BackupSnapshot>>,
}

#[derive(Serialize)]
struct ProfileSummary {
    model: String,
    tier: String,
    route_budget: usize,
    recommendation: String,
}

#[derive(Serialize)]
struct OptimizeSummary {
    before: usize,
    after: usize,
    budget: usize,
    over_budget: bool,
    cidrs: Vec<String>,
}

#[tauri::command]
fn get_catalog() -> Vec<RouteGroup> {
    rtctl_db::builtin_catalog()
}

#[tauri::command]
fn inspect_model(model: String) -> ProfileSummary {
    let tier = rtctl_keenetic::classify_tier(&model);
    let recommendation = match tier {
        RouterTier::Low => "Слабый CPU/RAM: держите минимум статических маршрутов, включайте агрегацию CIDR и используйте политики доступа.".into(),
        RouterTier::Mid => "Сбалансированное железо: подходит выборочная маршрутизация по группам с агрегацией подсетей.".into(),
        RouterTier::High => "Мощная модель: есть запас под крупные списки маршрутов, AmneziaWG и пакеты Entware.".into(),
    };
    ProfileSummary {
        model,
        tier: format!("{tier:?}"),
        route_budget: tier.recommended_route_budget(),
        recommendation,
    }
}

#[tauri::command]
fn plan_amnezia_config(
    model: String,
    iface: String,
    raw_conf: String,
) -> Result<ChangePlan, String> {
    let cfg = rtctl_amnezia::parse_conf(&raw_conf).map_err(|e| e.to_string())?;
    let tier = rtctl_keenetic::classify_tier(&model);
    let device = DeviceInfo {
        vendor: "Keenetic".into(),
        model,
        os_version: "4.x".into(),
        tier,
    };
    Ok(rtctl_keenetic::plan_amnezia(&device, &iface, &cfg))
}

#[tauri::command]
fn optimize_routes(model: String, cidrs: Vec<String>) -> OptimizeSummary {
    let before = cidrs
        .iter()
        .filter(|l| !l.trim().is_empty() && !l.trim().starts_with('#'))
        .count();
    let summarized = rtctl_keenetic::summarize_ipv4_cidrs(&cidrs);
    let tier = rtctl_keenetic::classify_tier(&model);
    let budget = tier.recommended_route_budget();
    OptimizeSummary {
        before,
        after: summarized.len(),
        budget,
        over_budget: summarized.len() > budget,
        cidrs: summarized,
    }
}

#[tauri::command]
async fn connect_keenetic(
    host: String,
    login: String,
    password: String,
    state: State<'_, AppState>,
) -> Result<RouterSnapshot, String> {
    let client = RciClient::connect(&host, &login, &password)
        .await
        .map_err(|e| e.to_string())?;
    let snapshot = client.fetch_snapshot().await.map_err(|e| e.to_string())?;

    *state.client.lock().await = Some(client);
    *state.last_model.lock().await = Some(snapshot.device.model.clone());
    Ok(snapshot)
}

#[tauri::command]
async fn refresh_router(state: State<'_, AppState>) -> Result<RouterSnapshot, String> {
    let client = state
        .client
        .lock()
        .await
        .clone()
        .ok_or_else(|| "Роутер не подключён".to_string())?;
    let snapshot = client.fetch_snapshot().await.map_err(|e| e.to_string())?;
    *state.last_model.lock().await = Some(snapshot.device.model.clone());
    Ok(snapshot)
}

#[tauri::command]
async fn disconnect_keenetic(state: State<'_, AppState>) -> Result<(), String> {
    *state.client.lock().await = None;
    *state.last_model.lock().await = None;
    Ok(())
}

#[tauri::command]
async fn create_backup(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> Result<BackupSnapshot, String> {
    let client = state
        .client
        .lock()
        .await
        .clone()
        .ok_or_else(|| "Сначала подключитесь к роутеру".to_string())?;
    let model = state
        .last_model
        .lock()
        .await
        .clone()
        .unwrap_or_else(|| "Keenetic".into());

    let snapshot = client.fetch_backup(&model).await.map_err(|e| e.to_string())?;
    if let Some(dir) = backups_dir(&app) {
        let _ = fs::create_dir_all(&dir);
        let file = dir.join(format!("{}.txt", snapshot.id));
        let _ = fs::write(file, &snapshot.raw_config);
    }

    let mut list = state.backups.lock().await;
    list.insert(0, snapshot.clone());
    Ok(snapshot)
}

#[tauri::command]
async fn list_backups(state: State<'_, AppState>) -> Result<Vec<BackupSnapshot>, String> {
    Ok(state.backups.lock().await.clone())
}

fn backups_dir(app: &tauri::AppHandle) -> Option<PathBuf> {
    app.path()
        .app_local_data_dir()
        .ok()
        .map(|d| d.join("backups"))
}

fn main() {
    tauri::Builder::default()
        .manage(AppState {
            client: Mutex::new(None),
            last_model: Mutex::new(None),
            backups: Mutex::new(Vec::new()),
        })
        .invoke_handler(tauri::generate_handler![
            get_catalog,
            inspect_model,
            plan_amnezia_config,
            optimize_routes,
            connect_keenetic,
            refresh_router,
            disconnect_keenetic,
            create_backup,
            list_backups
        ])
        .run(tauri::generate_context!())
        .expect("error while running rtctl desktop");
}
