#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;

use rtctl_core::{BackupSnapshot, ChangePlan, DeviceInfo, RouterTier};
use rtctl_db::{CatalogSnapshot, RouteGroup, ServiceItem};
use rtctl_keenetic::{
    rci::{ApplyReport, RciClient, RouterSnapshot},
    CoreServicePack, KnownServiceCidrs, OptimizerReport, OptimizerStrategy, RouteAuditReport,
};
use serde::Serialize;
use tauri::{async_runtime::Mutex, Manager, State};

struct AppState {
    client: Mutex<Option<RciClient>>,
    last_model: Mutex<Option<String>>,
    backups: Mutex<Vec<BackupSnapshot>>,
    full_catalog: Mutex<Option<CatalogSnapshot>>,
}

#[derive(Serialize)]
struct ProfileSummary {
    model: String,
    tier: String,
    route_budget: usize,
    dns_budget: usize,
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

#[derive(Serialize)]
struct SelectionPreview {
    mode: String,
    input_count: usize,
    output_count: usize,
    chunk_count: usize,
    trimmed_or_absorbed: usize,
    budget: usize,
    over_budget: bool,
    warnings: Vec<String>,
    skipped_domain_only: Vec<String>,
    entries_preview: Vec<String>,
}

#[tauri::command]
fn get_catalog() -> Vec<RouteGroup> {
    rtctl_db::builtin_catalog()
}

#[tauri::command]
async fn fetch_full_catalog(state: State<'_, AppState>) -> Result<CatalogSnapshot, String> {
    let snap = rtctl_db::fetch_unified_catalog()
        .await
        .map_err(|e| e.to_string())?;
    *state.full_catalog.lock().await = Some(snap.clone());
    Ok(snap)
}

#[tauri::command]
fn inspect_model(model: String) -> ProfileSummary {
    let tier = rtctl_keenetic::classify_tier(&model);
    let route_budget = tier.recommended_route_budget();
    let dns_budget = tier.recommended_dns_budget();
    let recommendation = match tier {
        RouterTier::Low => format!("Слабый CPU/RAM: держите статических маршрутов до {route_budget} и DNS-доменов до {dns_budget}. Не добавляйте десятки сервисов сразу — выбирайте только 2–5 нужных."),
        RouterTier::Mid => format!("Сбалансированное железо: бюджет до {route_budget} IP-маршрутов или до {dns_budget} доменов в DNS-маршрутизации."),
        RouterTier::High => format!("Мощная модель: есть запас до {route_budget} IP-маршрутов и до {dns_budget} DNS-доменов."),
    };
    ProfileSummary {
        model,
        tier: format!("{tier:?}"),
        route_budget,
        dns_budget,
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
        os_version: "5.x".into(),
        tier,
    };
    Ok(rtctl_keenetic::plan_amnezia(&device, &iface, &cfg))
}

#[tauri::command]
fn optimize_routes(model: String, cidrs: Vec<String>) -> OptimizeSummary {
    let rep = rtctl_keenetic::safe_process_ipv4_cidrs(&cidrs);
    let tier = rtctl_keenetic::classify_tier(&model);
    let budget = tier.recommended_route_budget();
    OptimizeSummary {
        before: rep.input_count,
        after: rep.output_count,
        budget,
        over_budget: rep.output_count > budget,
        cidrs: rep.cidrs,
    }
}

async fn collect_selected_items(
    state: &State<'_, AppState>,
    service_ids: &[String],
) -> Vec<ServiceItem> {
    let wanted: HashSet<&str> = service_ids.iter().map(|s| s.as_str()).collect();
    if let Some(cat) = state.full_catalog.lock().await.as_ref() {
        return cat
            .services
            .iter()
            .filter(|s| wanted.contains(s.id.as_str()))
            .cloned()
            .collect();
    }
    rtctl_db::builtin_catalog()
        .into_iter()
        .filter(|g| wanted.contains(g.id.as_str()))
        .map(|g| ServiceItem {
            id: g.id,
            name: g.name,
            group: g.category,
            source: "builtin".into(),
            has_ip: !g.cidrs.is_empty(),
            has_domains: !g.domains.is_empty(),
            cidrs: g.cidrs,
            domains: g.domains,
        })
        .collect()
}

#[tauri::command]
async fn preview_selection(
    model: String,
    service_ids: Vec<String>,
    mode: String,
    state: State<'_, AppState>,
) -> Result<SelectionPreview, String> {
    let items = collect_selected_items(&state, &service_ids).await;
    if items.is_empty() {
        return Err("Выберите хотя бы один сервис или группу".into());
    }

    let tier = rtctl_keenetic::classify_tier(&model);
    let budget = tier.recommended_route_budget();

    if mode == "dns" {
        let mut raw_domains = Vec::new();
        let mut warnings = Vec::new();
        let has_telegram = items
            .iter()
            .any(|i| i.id.contains("telegram") || i.id == "messengers");
        if has_telegram {
            warnings.push(
                "Telegram часто подключается напрямую по IP без DNS — для него рекомендуется добавить IP-маршруты или политику доступа."
                    .into(),
            );
        }
        for item in &items {
            raw_domains.extend(item.domains.clone());
        }
        let prep = rtctl_keenetic::prepare_keenetic_dns_domains(&raw_domains, 300);
        warnings.extend(prep.warnings);
        let dns_budget = tier.recommended_dns_budget();
        let over_budget = prep.output_count > dns_budget;
        if over_budget {
            warnings.push(format!(
                "Внимание: выбрано {} доменов при безопасном лимите {} для {}! Слишком большой DNS-список нагрузит CPU роутера на 100%.",
                prep.output_count, dns_budget, model
            ));
        }
        let chunk_count = prep.chunks.len();
        let entries_preview: Vec<String> = prep
            .chunks
            .into_iter()
            .flatten()
            .take(120)
            .collect();
        Ok(SelectionPreview {
            mode,
            input_count: prep.input_count,
            output_count: prep.output_count,
            chunk_count,
            trimmed_or_absorbed: prep.absorbed_subdomains,
            budget: dns_budget,
            over_budget,
            warnings,
            skipped_domain_only: Vec::new(),
            entries_preview,
        })
    } else {
        let mut raw_cidrs = Vec::new();
        let mut skipped_domain_only = Vec::new();
        for item in &items {
            if item.cidrs.is_empty() {
                skipped_domain_only.push(item.name.clone());
            } else {
                raw_cidrs.extend(item.cidrs.clone());
            }
        }
        let rep = rtctl_keenetic::safe_process_ipv4_cidrs(&raw_cidrs);
        let mut warnings = rep.broad_warnings;
        if !skipped_domain_only.is_empty() {
            warnings.push(format!(
                "Пропущено {} сервисов, доступных только в режиме DNS-маршрутов.",
                skipped_domain_only.len()
            ));
        }
        let over_budget = rep.output_count > budget;
        if over_budget {
            warnings.push(format!(
                "Итоговых IP-маршрутов ({}) больше бюджета {} ({}). Для слабой модели лучше режим DNS-маршрутов.",
                rep.output_count, model, budget
            ));
        }
        Ok(SelectionPreview {
            mode,
            input_count: rep.input_count,
            output_count: rep.output_count,
            chunk_count: rep.output_count.div_ceil(1024).max(1),
            trimmed_or_absorbed: rep.trimmed_or_dropped,
            budget,
            over_budget,
            warnings,
            skipped_domain_only,
            entries_preview: rep.cidrs.into_iter().take(120).collect(),
        })
    }
}

async fn auto_backup(
    app: &tauri::AppHandle,
    state: &State<'_, AppState>,
    client: &RciClient,
) -> Option<String> {
    let model = state
        .last_model
        .lock()
        .await
        .clone()
        .unwrap_or_else(|| "Keenetic".into());
    let snap = client.fetch_backup(&model).await.ok()?;
    if let Some(dir) = backups_dir(app) {
        let _ = fs::create_dir_all(&dir);
        let file = dir.join(format!("{}.txt", snap.id));
        let _ = fs::write(file, &snap.raw_config);
    }
    let id = snap.id.clone();
    state.backups.lock().await.insert(0, snap);
    Some(id)
}

async fn collect_db_cidrs(state: &State<'_, AppState>) -> Vec<KnownServiceCidrs> {
    if state.full_catalog.lock().await.is_none() {
        if let Ok(snap) = rtctl_db::fetch_unified_catalog().await {
            *state.full_catalog.lock().await = Some(snap);
        }
    }
    if let Some(cat) = state.full_catalog.lock().await.as_ref() {
        return cat
            .services
            .iter()
            .filter(|s| !s.cidrs.is_empty())
            .map(|s| KnownServiceCidrs {
                id: s.id.clone(),
                name: s.name.clone(),
                cidrs: s.cidrs.clone(),
                domains: s.domains.clone(),
            })
            .collect();
    }
    rtctl_db::builtin_catalog()
        .into_iter()
        .filter(|g| !g.cidrs.is_empty())
        .map(|g| KnownServiceCidrs {
            id: g.id,
            name: g.name,
            cidrs: g.cidrs,
            domains: g.domains,
        })
        .collect()
}

#[tauri::command]
async fn audit_router_routes(
    iface: String,
    state: State<'_, AppState>,
) -> Result<RouteAuditReport, String> {
    let client = state
        .client
        .lock()
        .await
        .clone()
        .ok_or_else(|| "Сначала подключитесь к роутеру".to_string())?;
    let router_cidrs = client
        .fetch_interface_static_cidrs(&iface)
        .await
        .map_err(|e| e.to_string())?;
    let db = collect_db_cidrs(&state).await;
    Ok(rtctl_keenetic::audit_routes_against_db(&iface, &router_cidrs, &db))
}

#[derive(Serialize)]
struct OptimizerApplyOutcome {
    summary: String,
    backup_id: Option<String>,
    before_cpu: Option<u64>,
    after_cpu: Option<u64>,
    before_ram: Option<u64>,
    after_ram: Option<u64>,
    before_routes: usize,
    after_routes: usize,
    snapshot: RouterSnapshot,
}

#[tauri::command]
fn get_core_service_packs() -> Vec<CoreServicePack> {
    rtctl_keenetic::core_service_packs()
}

#[tauri::command]
async fn analyze_optimizer(
    iface: String,
    selected_services: Vec<String>,
    state: State<'_, AppState>,
) -> Result<OptimizerReport, String> {
    let client = state
        .client
        .lock()
        .await
        .clone()
        .ok_or_else(|| "Сначала подключитесь к роутеру".to_string())?;
    let snap = client.fetch_snapshot().await.map_err(|e| e.to_string())?;
    let router_cidrs = client
        .fetch_interface_static_cidrs(&iface)
        .await
        .map_err(|e| e.to_string())?;
    let db = collect_db_cidrs(&state).await;
    Ok(rtctl_keenetic::build_optimizer_report(
        &snap.device,
        snap.supports_dns_routing,
        &iface,
        &router_cidrs,
        &db,
        &selected_services,
    ))
}

#[tauri::command]
async fn apply_optimizer_strategy(
    iface: String,
    strategy: OptimizerStrategy,
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> Result<OptimizerApplyOutcome, String> {
    let client = state
        .client
        .lock()
        .await
        .clone()
        .ok_or_else(|| "Сначала подключитесь к роутеру".to_string())?;

    let before_snap = client.fetch_snapshot().await.map_err(|e| e.to_string())?;
    let dns_budget = before_snap.device.tier.recommended_dns_budget();
    if !strategy.add_dns_domains.is_empty() && strategy.add_dns_domains.len() > dns_budget {
        return Err(format!(
            "Слишком много доменов ({} при лимите {} для {}). Отметьте меньше сервисов.",
            strategy.add_dns_domains.len(),
            dns_budget,
            before_snap.device.model
        ));
    }

    let backup_id = auto_backup(&app, &state, &client).await;

    if strategy.clear_rtctl_dns {
        client
            .cleanup_rtctl_dns_groups("rtctl")
            .await
            .map_err(|e| e.to_string())?;
    }

    if !strategy.add_dns_domains.is_empty() {
        client
            .apply_dns_routes("rtctl", &iface, &strategy.add_dns_domains)
            .await
            .map_err(|e| e.to_string())?;
    }

    if let Some(policy) = &strategy.policy_name {
        client
            .apply_access_policy(policy, &iface)
            .await
            .map_err(|e| e.to_string())?;
    }

    let route_rep = client
        .replace_interface_cidrs(&iface, &strategy.remove_cidrs, &strategy.add_cidrs)
        .await
        .map_err(|e| e.to_string())?;

    let after_snap = client.fetch_snapshot().await.map_err(|e| e.to_string())?;
    *state.last_model.lock().await = Some(after_snap.device.model.clone());

    Ok(OptimizerApplyOutcome {
        summary: format!("{} · {}", strategy.title, route_rep.summary),
        backup_id,
        before_cpu: before_snap.cpu_load_pct,
        after_cpu: after_snap.cpu_load_pct,
        before_ram: before_snap.memory_used_pct,
        after_ram: after_snap.memory_used_pct,
        before_routes: before_snap.static_route_count,
        after_routes: after_snap.static_route_count,
        snapshot: after_snap,
    })
}

#[tauri::command]
async fn cleanup_dns_rules(state: State<'_, AppState>) -> Result<ApplyReport, String> {
    let client = state
        .client
        .lock()
        .await
        .clone()
        .ok_or_else(|| "Сначала подключитесь к роутеру".to_string())?;
    client
        .cleanup_rtctl_dns_groups("rtctl")
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn execute_optimization_plan(
    iface: String,
    remove_cidrs: Vec<String>,
    replace_mode: String,
    dns_domains: Vec<String>,
    compressed_cidrs: Vec<String>,
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> Result<ApplyReport, String> {
    let client = state
        .client
        .lock()
        .await
        .clone()
        .ok_or_else(|| "Сначала подключитесь к роутеру".to_string())?;

    if replace_mode == "dns" {
        let model = state
            .last_model
            .lock()
            .await
            .clone()
            .unwrap_or_else(|| "Keenetic Start".into());
        let dns_budget = rtctl_keenetic::classify_tier(&model).recommended_dns_budget();
        let prep = rtctl_keenetic::prepare_keenetic_dns_domains(&dns_domains, 300);
        if prep.output_count > dns_budget {
            return Err(format!(
                "Слишком много доменов ({} при лимите {} для {}). Чтобы не перегрузить CPU роутера, выберите только 2–5 нужных сервисов во вкладке «База маршрутов».",
                prep.output_count, dns_budget, model
            ));
        }
    }

    let backup_id = auto_backup(&app, &state, &client).await;

    if replace_mode == "dns" {
        if dns_domains.is_empty() {
            return Err("Не найдено доменов для замены на DNS-маршрутизацию".into());
        }
        // Apply DNS groups first so if anything fails, static routes are preserved
        let dns_rep = client
            .apply_dns_routes("rtctl", &iface, &dns_domains)
            .await
            .map_err(|e| e.to_string())?;
        let mut removed_msg = String::new();
        if !remove_cidrs.is_empty() {
            let del_rep = client
                .replace_interface_cidrs(&iface, &remove_cidrs, &[])
                .await
                .map_err(|e| e.to_string())?;
            removed_msg = format!(" · {}", del_rep.summary);
        }
        return Ok(ApplyReport {
            summary: format!("{}{}", dns_rep.summary, removed_msg),
            applied_items: dns_rep.applied_items,
            backup_id,
        });
    }

    let to_add = if compressed_cidrs.is_empty() {
        rtctl_keenetic::safe_process_ipv4_cidrs(&remove_cidrs).cidrs
    } else {
        compressed_cidrs
    };

    let mut rep = client
        .replace_interface_cidrs(&iface, &remove_cidrs, &to_add)
        .await
        .map_err(|e| e.to_string())?;
    rep.backup_id = backup_id;
    Ok(rep)
}

#[tauri::command]
async fn apply_audit_action(
    iface: String,
    remove_cidrs: Vec<String>,
    add_cidrs: Vec<String>,
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> Result<ApplyReport, String> {
    let client = state
        .client
        .lock()
        .await
        .clone()
        .ok_or_else(|| "Сначала подключитесь к роутеру".to_string())?;
    let backup_id = auto_backup(&app, &state, &client).await;
    let mut rep = client
        .replace_interface_cidrs(&iface, &remove_cidrs, &add_cidrs)
        .await
        .map_err(|e| e.to_string())?;
    rep.backup_id = backup_id;
    Ok(rep)
}

#[tauri::command]
async fn apply_selection_to_router(
    service_ids: Vec<String>,
    mode: String,
    iface: String,
    clean_known_first: Option<bool>,
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> Result<ApplyReport, String> {
    let client = state
        .client
        .lock()
        .await
        .clone()
        .ok_or_else(|| "Сначала подключитесь к роутеру".to_string())?;
    let items = collect_selected_items(&state, &service_ids).await;
    if items.is_empty() {
        return Err("Выберите хотя бы один сервис".into());
    }

    let backup_id = auto_backup(&app, &state, &client).await;

    if clean_known_first.unwrap_or(false) {
        if let Ok(router_cidrs) = client.fetch_interface_static_cidrs(&iface).await {
            let db = collect_db_cidrs(&state).await;
            let audit = rtctl_keenetic::audit_routes_against_db(&iface, &router_cidrs, &db);
            if !audit.matched_routes.is_empty() {
                client
                    .replace_interface_cidrs(&iface, &audit.matched_routes, &[])
                    .await
                    .map_err(|e| e.to_string())?;
            }
        }
    }

    let mut report = if mode == "dns" {
        let domains: Vec<String> = items.into_iter().flat_map(|i| i.domains).collect();
        let model = state
            .last_model
            .lock()
            .await
            .clone()
            .unwrap_or_else(|| "Keenetic Start".into());
        let dns_budget = rtctl_keenetic::classify_tier(&model).recommended_dns_budget();
        let prep = rtctl_keenetic::prepare_keenetic_dns_domains(&domains, 300);
        if prep.output_count > dns_budget {
            return Err(format!(
                "Выбрано {} доменов при безопасном лимите {} для {}. Снимите лишние сервисы, чтобы не перегрузить CPU роутера.",
                prep.output_count, dns_budget, model
            ));
        }
        client
            .apply_dns_routes("rtctl", &iface, &domains)
            .await
            .map_err(|e| e.to_string())?
    } else {
        let cidrs: Vec<String> = items.into_iter().flat_map(|i| i.cidrs).collect();
        client
            .apply_cidr_routes(&iface, &cidrs)
            .await
            .map_err(|e| e.to_string())?
    };
    report.backup_id = backup_id;
    Ok(report)
}

#[tauri::command]
async fn compress_router_routes(
    iface: String,
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> Result<ApplyReport, String> {
    let client = state
        .client
        .lock()
        .await
        .clone()
        .ok_or_else(|| "Сначала подключитесь к роутеру".to_string())?;
    let backup_id = auto_backup(&app, &state, &client).await;
    let mut rep = client
        .compress_interface_routes(&iface)
        .await
        .map_err(|e| e.to_string())?;
    rep.backup_id = backup_id;
    Ok(rep)
}

#[tauri::command]
async fn clear_router_routes(
    iface: String,
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> Result<ApplyReport, String> {
    let client = state
        .client
        .lock()
        .await
        .clone()
        .ok_or_else(|| "Сначала подключитесь к роутеру".to_string())?;
    let backup_id = auto_backup(&app, &state, &client).await;
    let mut rep = client
        .clear_interface_routes(&iface)
        .await
        .map_err(|e| e.to_string())?;
    rep.backup_id = backup_id;
    Ok(rep)
}

#[tauri::command]
async fn apply_amnezia_to_router(
    iface: String,
    raw_conf: String,
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> Result<ApplyReport, String> {
    let cfg = rtctl_amnezia::parse_conf(&raw_conf).map_err(|e| e.to_string())?;
    let client = state
        .client
        .lock()
        .await
        .clone()
        .ok_or_else(|| "Сначала подключитесь к роутеру".to_string())?;
    let backup_id = auto_backup(&app, &state, &client).await;
    let mut rep = client
        .apply_amnezia_wg(&iface, &cfg)
        .await
        .map_err(|e| e.to_string())?;
    rep.backup_id = backup_id;
    Ok(rep)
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
async fn list_backups(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> Result<Vec<BackupSnapshot>, String> {
    let mut map: std::collections::BTreeMap<String, BackupSnapshot> =
        std::collections::BTreeMap::new();
    for b in state.backups.lock().await.iter() {
        map.insert(b.id.clone(), b.clone());
    }
    if let Some(dir) = backups_dir(&app) {
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) == Some("txt") {
                    if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                        if !map.contains_key(stem) {
                            if let Ok(raw_config) = fs::read_to_string(&path) {
                                map.insert(
                                    stem.to_string(),
                                    BackupSnapshot {
                                        id: stem.to_string(),
                                        device_model: "Keenetic (с диска)".into(),
                                        created_at: stem.trim_start_matches("backup-").into(),
                                        raw_config,
                                    },
                                );
                            }
                        }
                    }
                }
            }
        }
    }
    let mut items: Vec<BackupSnapshot> = map.into_values().collect();
    items.sort_by(|a, b| b.id.cmp(&a.id));
    Ok(items)
}

#[tauri::command]
async fn restore_routes_from_backup(
    backup_id: String,
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> Result<ApplyReport, String> {
    let client = state
        .client
        .lock()
        .await
        .clone()
        .ok_or_else(|| "Сначала подключитесь к роутеру".to_string())?;
    let backups = list_backups(app, state).await?;
    let target = backups
        .into_iter()
        .find(|b| b.id == backup_id)
        .ok_or_else(|| format!("Бэкап {backup_id} не найден"))?;
    client
        .restore_routes_from_raw(&target.raw_config)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn export_backup_bat(
    backup_id: String,
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> Result<String, String> {
    let backups = list_backups(app, state).await?;
    let target = backups
        .into_iter()
        .find(|b| b.id == backup_id)
        .ok_or_else(|| format!("Бэкап {backup_id} не найден"))?;
    let mut out = Vec::new();
    for line in target.raw_config.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with("ip route ") {
            continue;
        }
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if parts.len() >= 5 {
            let net = parts[2];
            let mask = parts[3];
            if net.contains('.') && mask.contains('.') {
                out.push(format!("route ADD {net} MASK {mask} 0.0.0.0"));
            }
        }
    }
    if out.is_empty() {
        return Err("В этом бэкапе не найдено строк ip route".into());
    }
    Ok(out.join("\r\n"))
}

#[tauri::command]
fn get_backups_path(app: tauri::AppHandle) -> String {
    backups_dir(&app)
        .map(|p| p.display().to_string())
        .unwrap_or_default()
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
            full_catalog: Mutex::new(None),
        })
        .invoke_handler(tauri::generate_handler![
            get_catalog,
            fetch_full_catalog,
            inspect_model,
            plan_amnezia_config,
            optimize_routes,
            get_core_service_packs,
            analyze_optimizer,
            apply_optimizer_strategy,
            preview_selection,
            audit_router_routes,
            cleanup_dns_rules,
            execute_optimization_plan,
            apply_audit_action,
            apply_selection_to_router,
            compress_router_routes,
            clear_router_routes,
            apply_amnezia_to_router,
            connect_keenetic,
            refresh_router,
            disconnect_keenetic,
            create_backup,
            list_backups,
            restore_routes_from_backup,
            export_backup_bat,
            get_backups_path
        ])
        .run(tauri::generate_context!())
        .expect("error while running rtctl desktop");
}
