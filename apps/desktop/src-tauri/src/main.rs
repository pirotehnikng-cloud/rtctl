#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use rtctl_core::{ChangePlan, DeviceInfo, RouterTier};
use rtctl_db::RouteGroup;
use serde::Serialize;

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

fn main() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            get_catalog,
            inspect_model,
            plan_amnezia_config,
            optimize_routes
        ])
        .run(tauri::generate_context!())
        .expect("error while running rtctl desktop");
}
