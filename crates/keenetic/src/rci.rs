use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::time::{SystemTime, UNIX_EPOCH};

use md5::{Digest as _, Md5};
use reqwest::{Client, StatusCode};
use rtctl_amnezia::AmneziaConfig;
use rtctl_core::{BackupSnapshot, DeviceInfo, RouterTier, RtError};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::Sha256;

use crate::{
    classify_tier, prepare_keenetic_dns_domains, safe_process_ipv4_cidrs, summarize_ipv4_cidrs,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteEntry {
    pub destination: String,
    pub gateway: String,
    pub interface: String,
    pub metric: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InterfaceInfo {
    pub id: String,
    pub kind: String,
    pub up: bool,
    pub is_vpn: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InterfaceRouteStats {
    pub interface: String,
    pub static_count: usize,
    pub compressed_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActionSuggestion {
    pub id: String,
    pub title: String,
    pub description: String,
    pub severity: String,
    pub action_kind: String,
    pub target_interface: Option<String>,
    pub before_count: Option<usize>,
    pub after_count: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApplyReport {
    pub summary: String,
    pub applied_items: usize,
    pub backup_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouterSnapshot {
    pub device: DeviceInfo,
    pub supports_dns_routing: bool,
    pub cpu_load_pct: Option<u64>,
    pub memory_used_pct: Option<u64>,
    pub uptime_sec: Option<u64>,
    pub route_count: usize,
    pub static_route_count: usize,
    pub interfaces: Vec<InterfaceInfo>,
    pub interface_route_stats: Vec<InterfaceRouteStats>,
    pub suggestions: Vec<ActionSuggestion>,
    pub routes_preview: Vec<RouteEntry>,
    pub diagnostics: Vec<String>,
}

#[derive(Debug, Clone)]
struct StaticRouteRecord {
    network: Option<String>,
    mask: Option<String>,
    host: Option<String>,
    gateway: Option<String>,
    interface: String,
    cidr: Option<String>,
    raw_cli: Option<String>,
}

#[derive(Clone)]
pub struct RciClient {
    base_url: String,
    http: Client,
}

impl RciClient {
    /// Connects and authenticates against Keenetic's `/auth` challenge-response endpoint.
    pub async fn connect(host: &str, login: &str, password: &str) -> Result<Self, RtError> {
        let base_url = normalize_base_url(host);
        let http = Client::builder()
            .cookie_store(true)
            .danger_accept_invalid_certs(true)
            .timeout(std::time::Duration::from_secs(15))
            .build()
            .map_err(|e| RtError::Connection(format!("http client init failed: {e}")))?;

        let auth_url = format!("{base_url}/auth");
        let resp = http
            .get(&auth_url)
            .send()
            .await
            .map_err(|e| RtError::Connection(format!("cannot reach {auth_url}: {e}")))?;

        if resp.status() == StatusCode::UNAUTHORIZED {
            let realm = header_str(resp.headers(), "x-ndm-realm")
                .ok_or_else(|| RtError::Connection("missing X-NDM-Realm header".into()))?;
            let challenge = header_str(resp.headers(), "x-ndm-challenge")
                .ok_or_else(|| RtError::Connection("missing X-NDM-Challenge header".into()))?;

            let hashed = compute_ndm_password(login, &realm, password, &challenge);
            let auth_resp = http
                .post(&auth_url)
                .json(&json!({
                    "login": login,
                    "password": hashed,
                }))
                .send()
                .await
                .map_err(|e| RtError::Connection(format!("auth request failed: {e}")))?;

            if !auth_resp.status().is_success() {
                return Err(RtError::Connection(format!(
                    "authentication rejected (HTTP {})",
                    auth_resp.status()
                )));
            }
        } else if !resp.status().is_success() {
            return Err(RtError::Connection(format!(
                "unexpected /auth status: HTTP {}",
                resp.status()
            )));
        }

        Ok(Self { base_url, http })
    }

    /// Queries router telemetry, interfaces, active routes, static routes, and builds actionable suggestions.
    pub async fn fetch_snapshot(&self) -> Result<RouterSnapshot, RtError> {
        let version = self.get_json("/rci/show/version").await?;
        let system = self.get_json("/rci/show/system").await.unwrap_or(Value::Null);
        let routes_val = self.get_json("/rci/show/ip/route").await.unwrap_or(Value::Null);
        let ifaces_val = self.get_json("/rci/show/interface").await.unwrap_or(Value::Null);
        let static_records = self.fetch_all_static_routes().await.unwrap_or_default();

        let model = pick_str(&version, &["device", "model", "description"])
            .unwrap_or_else(|| "Keenetic".to_string());
        let os_version = pick_str(&version, &["title", "release", "ndw"])
            .unwrap_or_else(|| "unknown".to_string());
        let tier = classify_tier(&model);
        let supports_dns_routing = os_version.trim_start().starts_with("5.");
        let device = DeviceInfo {
            vendor: "Keenetic".into(),
            model: model.clone(),
            os_version: os_version.clone(),
            tier,
        };

        let cpu_load_pct = system.get("cpuload").and_then(|v| v.as_u64());
        let memory_used_pct = compute_mem_pct(&system);
        let uptime_sec = system
            .get("uptime")
            .and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok())));

        let routes = parse_routes(&routes_val);
        let route_count = routes.len();
        let static_route_count = static_records.len();
        let interfaces = parse_interfaces(&ifaces_val);

        let mut by_iface: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for rec in &static_records {
            if let Some(cidr) = &rec.cidr {
                by_iface
                    .entry(rec.interface.clone())
                    .or_default()
                    .push(cidr.clone());
            }
        }

        // Fallback: if `/rci/ip/route` returned empty (some firmware builds), group non-default routes from `/rci/show/ip/route`.
        if by_iface.is_empty() {
            for r in &routes {
                if r.destination != "0.0.0.0/0" && !r.interface.starts_with("FastEthernet") && !r.interface.starts_with("Bridge") {
                    by_iface
                        .entry(r.interface.clone())
                        .or_default()
                        .push(r.destination.clone());
                }
            }
        }

        let mut interface_route_stats = Vec::new();
        let mut suggestions = Vec::new();
        let budget = tier.recommended_route_budget();

        for (iface, cidrs) in &by_iface {
            let safe_rep = safe_process_ipv4_cidrs(cidrs);
            let current_count = cidrs.len();
            let compressed_count = safe_rep.output_count;
            interface_route_stats.push(InterfaceRouteStats {
                interface: iface.clone(),
                static_count: current_count,
                compressed_count,
            });

            if current_count > compressed_count && current_count > 30 {
                suggestions.push(ActionSuggestion {
                    id: format!("compress-{iface}"),
                    title: format!("Сжать маршруты на {iface} ({current_count} → {compressed_count})"),
                    description: format!(
                        "Обнаружены пересекающиеся или соседние подсети на {iface}. Сжатие уменьшит таблицу маршрутов на {} записей без потери охвата.",
                        current_count.saturating_sub(compressed_count)
                    ),
                    severity: if current_count > budget { "high" } else { "medium" }.into(),
                    action_kind: "compress_routes".into(),
                    target_interface: Some(iface.clone()),
                    before_count: Some(current_count),
                    after_count: Some(compressed_count),
                });
            }

            if current_count > budget {
                if supports_dns_routing {
                    suggestions.push(ActionSuggestion {
                        id: format!("dns-mode-{iface}"),
                        title: format!("Заменить тяжёлые IP на {iface} на DNS-маршруты (KeeneticOS {os_version})"),
                        description: format!(
                            "У вас KeeneticOS {os_version} и {current_count} статических маршрутов на {iface} (бюджет {model}: {budget}). Запустите Мастер оптимизации ниже — он сохранит ваши личные IP и переведёт нагрузку на DNS."
                        ),
                        severity: "high".into(),
                        action_kind: "open_wizard".into(),
                        target_interface: Some(iface.clone()),
                        before_count: Some(current_count),
                        after_count: Some(0),
                    });
                } else {
                    suggestions.push(ActionSuggestion {
                        id: format!("trim-{iface}"),
                        title: format!("Очистить лишние маршруты на {iface}"),
                        description: format!(
                            "На {iface} сейчас {current_count} маршрутов при бюджете {budget} для {model}. Можно заменить их на компактный набор из встроенной базы."
                        ),
                        severity: "high".into(),
                        action_kind: "clear_routes".into(),
                        target_interface: Some(iface.clone()),
                        before_count: Some(current_count),
                        after_count: Some(0),
                    });
                }
            }
        }

        let mut diagnostics = Vec::new();
        if route_count > budget {
            diagnostics.push(format!(
                "В таблице маршрутизации {route_count} записей (статических: {static_route_count}) при бюджете {budget} для {model}."
            ));
        } else {
            diagnostics.push(format!(
                "Число маршрутов ({route_count}) в пределах бюджета ({budget}) для {model}."
            ));
        }

        if let Some(ram) = memory_used_pct {
            if ram >= 70 && tier == RouterTier::Low {
                diagnostics.push(format!(
                    "Память (RAM) занята на {ram}%. На {model} это часто вызвано большими списками статических IP-маршрутов."
                ));
            }
        }

        if let Some(cpu) = cpu_load_pct {
            if cpu >= 80 {
                diagnostics.push(format!(
                    "Высокая загрузка CPU ({cpu}%). Проверьте число активных маршрутов и нагрузку VPN-туннелей."
                ));
            }
        }

        Ok(RouterSnapshot {
            device,
            supports_dns_routing,
            cpu_load_pct,
            memory_used_pct,
            uptime_sec,
            route_count,
            static_route_count,
            interfaces,
            interface_route_stats,
            suggestions,
            routes_preview: routes.into_iter().take(100).collect(),
            diagnostics,
        })
    }

    /// Downloads the active running configuration as a backup snapshot.
    pub async fn fetch_backup(&self, device_model: &str) -> Result<BackupSnapshot, RtError> {
        let txt_url = format!("{}/ci/running-config.txt", self.base_url);
        let raw_config = match self.http.get(&txt_url).send().await {
            Ok(resp) if resp.status().is_success() => resp
                .text()
                .await
                .map_err(|e| RtError::Connection(format!("failed reading backup text: {e}")))?,
            _ => {
                let json_cfg = self.get_json("/rci/show/running-config").await?;
                serde_json::to_string_pretty(&json_cfg)
                    .map_err(|e| RtError::Config(format!("failed serializing backup: {e}")))?
            }
        };

        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        Ok(BackupSnapshot {
            id: format!("backup-{ts}"),
            device_model: device_model.to_string(),
            created_at: format!("{ts}"),
            raw_config,
        })
    }

    /// Compresses all configured static IPv4 routes on `iface` via CIDR summarization.
    pub async fn compress_interface_routes(&self, iface: &str) -> Result<ApplyReport, RtError> {
        let records: Vec<StaticRouteRecord> = self
            .fetch_all_static_routes()
            .await?
            .into_iter()
            .filter(|r| r.interface.eq_ignore_ascii_case(iface))
            .collect();

        if records.is_empty() {
            return Err(RtError::Config(format!(
                "Не найдено статических маршрутов для {iface}"
            )));
        }

        let cidrs: Vec<String> = records.iter().filter_map(|r| r.cidr.clone()).collect();
        let before = cidrs.len();
        let safe_rep = safe_process_ipv4_cidrs(&cidrs);
        let summarized = safe_rep.cidrs;
        let after = summarized.len();

        let mut add_ops = Vec::with_capacity(summarized.len());
        for cidr in &summarized {
            if let Some(op) = build_cidr_add_op(cidr, iface) {
                add_ops.push(op);
            }
        }
        if add_ops.is_empty() {
            return Err(RtError::Config("После сжатия не осталось валидных маршрутов".into()));
        }

        let del_ops: Vec<Value> = records.iter().map(build_route_remove_op).collect();
        self.post_rci_batched_strict(&del_ops).await?;
        self.post_rci_batched_strict(&add_ops).await?;
        self.post_rci_batched_strict(&[json!({"parse": "system configuration save"})])
            .await?;

        Ok(ApplyReport {
            summary: format!("Маршруты на {iface} сжаты и сохранены: {before} → {after}"),
            applied_items: after,
            backup_id: None,
        })
    }

    /// Restores `ip route ...` lines extracted from a saved backup text/JSON onto the router.
    pub async fn restore_routes_from_raw(&self, raw_backup: &str) -> Result<ApplyReport, RtError> {
        let mut records = parse_running_config_routes(raw_backup);
        if records.is_empty() {
            if let Ok(val) = serde_json::from_str::<Value>(raw_backup) {
                records = parse_static_routes(&val);
            }
        }
        if records.is_empty() {
            return Err(RtError::Config(
                "В выбранном бэкапе не найдено строк `ip route ...` для восстановления".into(),
            ));
        }

        let mut ops = Vec::with_capacity(records.len());
        for rec in &records {
            if let Some(cli) = &rec.raw_cli {
                ops.push(json!({"parse": format!("{cli} auto")}));
            } else if let Some(cidr) = &rec.cidr {
                if let Some(op) = build_cidr_add_op(cidr, &rec.interface) {
                    ops.push(op);
                }
            }
        }

        let count = ops.len();
        self.post_rci_batched_strict(&ops).await?;
        self.post_rci_batched_strict(&[json!({"parse": "system configuration save"})])
            .await?;

        Ok(ApplyReport {
            summary: format!("Восстановлено {count} маршрутов из бэкапа"),
            applied_items: count,
            backup_id: None,
        })
    }

    /// Fetches all configured static IPv4 CIDRs on `iface` with RCI + running-config fallback.
    pub async fn fetch_interface_static_cidrs(&self, iface: &str) -> Result<Vec<String>, RtError> {
        let cidrs = self
            .fetch_all_static_routes()
            .await?
            .into_iter()
            .filter(|r| r.interface.eq_ignore_ascii_case(iface))
            .filter_map(|r| r.cidr)
            .collect();
        Ok(cidrs)
    }

    /// Selectively removes `remove_cidrs` on `iface` and optionally adds `add_cidrs`,
    /// keeping all other routes on `iface` untouched and skipping no-op re-adds.
    pub async fn replace_interface_cidrs(
        &self,
        iface: &str,
        remove_cidrs: &[String],
        add_cidrs: &[String],
    ) -> Result<ApplyReport, RtError> {
        let add_set: std::collections::HashSet<&str> =
            add_cidrs.iter().map(|s| s.as_str()).collect();
        let remove_set: std::collections::HashSet<&str> =
            remove_cidrs.iter().map(|s| s.as_str()).collect();

        let existing = self.fetch_all_static_routes().await?;
        let existing_set: std::collections::HashSet<String> = existing
            .iter()
            .filter(|r| r.interface.eq_ignore_ascii_case(iface))
            .filter_map(|r| r.cidr.clone())
            .collect();

        let to_remove: Vec<StaticRouteRecord> = existing
            .into_iter()
            .filter(|r| {
                r.interface.eq_ignore_ascii_case(iface)
                    && r.cidr
                        .as_deref()
                        .is_some_and(|c| remove_set.contains(c) && !add_set.contains(c))
            })
            .collect();

        let removed_count = to_remove.len();
        let mut ops = Vec::new();
        for rec in &to_remove {
            ops.push(build_route_remove_op(rec));
        }
        let mut added_count = 0usize;
        for cidr in add_cidrs {
            if !existing_set.contains(cidr) {
                if let Some(op) = build_cidr_add_op(cidr, iface) {
                    ops.push(op);
                    added_count += 1;
                }
            }
        }
        if ops.is_empty() {
            return Ok(ApplyReport {
                summary: format!("На {iface} маршруты уже в актуальном состоянии"),
                applied_items: 0,
                backup_id: None,
            });
        }
        self.post_rci_batched_strict(&ops).await?;
        self.post_rci_batched_strict(&[json!({"parse": "system configuration save"})])
            .await?;

        Ok(ApplyReport {
            summary: format!(
                "{iface}: удалено {removed_count}, добавлено {added_count}"
            ),
            applied_items: removed_count + added_count,
            backup_id: None,
        })
    }

    /// Deletes all configured static IPv4 routes on `iface`.
    pub async fn clear_interface_routes(&self, iface: &str) -> Result<ApplyReport, RtError> {
        let records: Vec<StaticRouteRecord> = self
            .fetch_all_static_routes()
            .await?
            .into_iter()
            .filter(|r| r.interface.eq_ignore_ascii_case(iface))
            .collect();

        if records.is_empty() {
            return Ok(ApplyReport {
                summary: format!("На {iface} нет статических маршрутов для очистки"),
                applied_items: 0,
                backup_id: None,
            });
        }

        let count = records.len();
        let mut ops: Vec<Value> = records.iter().map(build_route_remove_op).collect();
        ops.push(json!({"system": {"configuration": {"save": {}}}}));
        self.post_rci_batched(&ops).await?;

        Ok(ApplyReport {
            summary: format!("Удалено {count} статических маршрутов с {iface}"),
            applied_items: count,
            backup_id: None,
        })
    }

    /// Adds safely filtered and summarized IPv4 CIDR static routes onto `iface`.
    pub async fn apply_cidr_routes(
        &self,
        iface: &str,
        cidrs: &[String],
    ) -> Result<ApplyReport, RtError> {
        let safe_rep = safe_process_ipv4_cidrs(cidrs);
        let summarized = safe_rep.cidrs;
        let mut ops = Vec::with_capacity(summarized.len());
        for cidr in &summarized {
            if let Some(op) = build_cidr_add_op(cidr, iface) {
                ops.push(op);
            }
        }
        let applied = ops.len();
        if applied == 0 {
            return Err(RtError::Config("Нет валидных публичных IPv4 CIDR для применения".into()));
        }
        self.post_rci_batched_strict(&ops).await?;
        self.post_rci_batched_strict(&[json!({"parse": "system configuration save"})])
            .await?;

        Ok(ApplyReport {
            summary: format!("Добавлено {applied} безопасных сжатых IPv4-маршрутов на {iface}"),
            applied_items: applied,
            backup_id: None,
        })
    }

    /// Creates or updates a Keenetic Connection Policy (`ip policy <name> permit global <iface>`).
    pub async fn apply_access_policy(
        &self,
        policy_name: &str,
        iface: &str,
    ) -> Result<ApplyReport, RtError> {
        let cmds = vec![
            json!({"parse": format!("ip policy {policy_name}")}),
            json!({"parse": format!("permit global {iface}")}),
            json!({"parse": "exit"}),
            json!({"parse": "system configuration save"}),
        ];
        self.post_rci_batched_strict(&cmds).await?;

        Ok(ApplyReport {
            summary: format!("Создана политика доступа «{policy_name}» → {iface}"),
            applied_items: 1,
            backup_id: None,
        })
    }

    /// Removes all `rtctl-*` DNS-proxy routes and FQDN object-groups to immediately relieve CPU load.
    pub async fn cleanup_rtctl_dns_groups(&self, group_prefix: &str) -> Result<ApplyReport, RtError> {
        let mut cmds = Vec::new();
        for idx in 1..=32 {
            let name = format!("{group_prefix}-{idx}");
            cmds.push(json!({"parse": "dns-proxy"}));
            cmds.push(json!({"parse": format!("no route object-group {name}")}));
            cmds.push(json!({"parse": "exit"}));
            cmds.push(json!({"parse": format!("no object-group fqdn {name}")}));
        }
        let _ = self.post_rci_batched_lenient(&cmds).await;
        self.post_rci_batched_strict(&[json!({"parse": "system configuration save"})])
            .await?;

        Ok(ApplyReport {
            summary: format!("Очищены DNS-группы {group_prefix}-1..32 и сохранена конфигурация"),
            applied_items: 32,
            backup_id: None,
        })
    }

    /// Applies domain-based DNS routing (KeeneticOS 5.0+) split into 300-domain chunks (`object-group fqdn`).
    pub async fn apply_dns_routes(
        &self,
        group_prefix: &str,
        iface: &str,
        domains: &[String],
    ) -> Result<ApplyReport, RtError> {
        let prep = prepare_keenetic_dns_domains(domains, 300);
        if prep.chunks.is_empty() {
            return Err(RtError::Config("Список доменов пуст".into()));
        }

        // Best-effort cleanup of previous rtctl groups (allowed to fail if they didn't exist)
        let mut clean_cmds = Vec::new();
        for idx in 1..=16 {
            let name = format!("{group_prefix}-{idx}");
            clean_cmds.push(json!({"parse": "dns-proxy"}));
            clean_cmds.push(json!({"parse": format!("no route object-group {name}")}));
            clean_cmds.push(json!({"parse": "exit"}));
            clean_cmds.push(json!({"parse": format!("no object-group fqdn {name}")}));
        }
        let _ = self.post_rci_batched_lenient(&clean_cmds).await;

        for (i, chunk) in prep.chunks.iter().enumerate() {
            let name = format!("{group_prefix}-{}", i + 1);
            // Send domains in self-contained submode batches so each HTTP POST starts & exits cleanly
            for dom_batch in chunk.chunks(60) {
                let mut cmds = Vec::with_capacity(dom_batch.len() + 2);
                cmds.push(json!({"parse": format!("object-group fqdn {name}")}));
                for dom in dom_batch {
                    cmds.push(json!({"parse": format!("include {dom}")}));
                }
                cmds.push(json!({"parse": "exit"}));
                self.post_rci_batched_strict(&cmds).await?;
            }
            let bind_cmds = vec![
                json!({"parse": "dns-proxy"}),
                json!({"parse": format!("route object-group {name} {iface} auto")}),
                json!({"parse": "exit"}),
            ];
            self.post_rci_batched_strict(&bind_cmds).await?;
        }
        self.post_rci_batched_strict(&[json!({"parse": "system configuration save"})])
            .await?;

        Ok(ApplyReport {
            summary: format!(
                "Настроена DNS-маршрутизация: {} доменов в {} списк(а/ов) → {iface}",
                prep.output_count,
                prep.chunks.len()
            ),
            applied_items: prep.output_count,
            backup_id: None,
        })
    }

    /// Configures a WireGuard / AmneziaWG interface directly via Keenetic RCI CLI parser.
    pub async fn apply_amnezia_wg(
        &self,
        iface: &str,
        cfg: &AmneziaConfig,
    ) -> Result<ApplyReport, RtError> {
        let mut cmds = vec![
            format!("interface {iface}"),
            format!("interface {iface} wireguard private-key {}", cfg.private_key),
        ];
        if let Some(mtu) = cfg.mtu {
            cmds.push(format!("interface {iface} ip mtu {mtu}"));
        }
        if cfg.asc.is_present() {
            cmds.push(format!(
                "interface {iface} wireguard asc {} {} {} {} {} {} {} {} {}",
                cfg.asc.jc.unwrap_or(0),
                cfg.asc.jmin.unwrap_or(0),
                cfg.asc.jmax.unwrap_or(0),
                cfg.asc.s1.unwrap_or(0),
                cfg.asc.s2.unwrap_or(0),
                cfg.asc.h1.unwrap_or(0),
                cfg.asc.h2.unwrap_or(0),
                cfg.asc.h3.unwrap_or(0),
                cfg.asc.h4.unwrap_or(0),
            ));
        }
        cmds.push(format!("interface {iface} wireguard peer {}", cfg.public_key));
        cmds.push(format!(
            "interface {iface} wireguard peer {} endpoint {}",
            cfg.public_key, cfg.endpoint
        ));
        if let Some(ka) = cfg.persistent_keepalive {
            cmds.push(format!(
                "interface {iface} wireguard peer {} keepalive-interval {ka}",
                cfg.public_key
            ));
        }
        cmds.push(format!("interface {iface} up"));
        cmds.push("system configuration save".into());

        let count = cmds.len();
        let ops: Vec<Value> = cmds.into_iter().map(|c| json!({"parse": c})).collect();
        self.post_rci_batched(&ops).await?;

        Ok(ApplyReport {
            summary: format!("Конфиг AmneziaWG применён к {iface} и сохранён"),
            applied_items: count,
            backup_id: None,
        })
    }

    async fn fetch_all_static_routes(&self) -> Result<Vec<StaticRouteRecord>, RtError> {
        for path in ["/rci/ip/route", "/rci/show/sc/ip/route"] {
            if let Ok(val) = self.get_json(path).await {
                let parsed = parse_static_routes(&val);
                if !parsed.is_empty() {
                    return Ok(parsed);
                }
            }
        }

        // Reliable fallback across all KeeneticOS versions (works even when Wireguard0 is down):
        let txt_url = format!("{}/ci/running-config.txt", self.base_url);
        if let Ok(resp) = self.http.get(&txt_url).send().await {
            if resp.status().is_success() {
                if let Ok(text) = resp.text().await {
                    return Ok(parse_running_config_routes(&text));
                }
            }
        }

        Ok(Vec::new())
    }

    async fn post_rci_batched_strict(&self, ops: &[Value]) -> Result<(), RtError> {
        self.post_rci_batched_inner(ops, true).await
    }

    async fn post_rci_batched_lenient(&self, ops: &[Value]) -> Result<(), RtError> {
        self.post_rci_batched_inner(ops, false).await
    }

    async fn post_rci_batched(&self, ops: &[Value]) -> Result<(), RtError> {
        self.post_rci_batched_inner(ops, true).await
    }

    async fn post_rci_batched_inner(&self, ops: &[Value], strict: bool) -> Result<(), RtError> {
        let url = format!("{}/rci/", self.base_url);
        for chunk in ops.chunks(80) {
            let resp = self
                .http
                .post(&url)
                .json(chunk)
                .send()
                .await
                .map_err(|e| RtError::Connection(format!("POST /rci/ failed: {e}")))?;

            let status = resp.status();
            let text = resp
                .text()
                .await
                .map_err(|e| RtError::Connection(format!("POST /rci/ read failed: {e}")))?;

            if !status.is_success() {
                return Err(RtError::Connection(format!(
                    "POST /rci/ returned HTTP {status}: {text}"
                )));
            }

            if strict && !text.trim().is_empty() {
                if let Ok(val) = serde_json::from_str::<Value>(&text) {
                    if let Some(err_msg) = find_rci_error(&val) {
                        return Err(RtError::Config(format!("Keenetic RCI error: {err_msg}")));
                    }
                }
            }
        }
        Ok(())
    }

    async fn get_json(&self, path: &str) -> Result<Value, RtError> {
        let url = format!("{}{}", self.base_url, path);
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| RtError::Connection(format!("request {path} failed: {e}")))?;

        if !resp.status().is_success() {
            return Err(RtError::Connection(format!(
                "{path} returned HTTP {}",
                resp.status()
            )));
        }

        let body = resp
            .text()
            .await
            .map_err(|e| RtError::Connection(format!("failed reading {path}: {e}")))?;
        if body.trim().is_empty() {
            return Ok(Value::Null);
        }

        serde_json::from_str::<Value>(&body)
            .map_err(|e| RtError::Config(format!("invalid JSON from {path}: {e}")))
    }
}

fn build_route_remove_op(rec: &StaticRouteRecord) -> Value {
    if let Some(cli) = &rec.raw_cli {
        return json!({"parse": format!("no {cli}")});
    }
    let mut obj = serde_json::Map::new();
    obj.insert("no".into(), json!(true));
    if let Some(host) = &rec.host {
        obj.insert("host".into(), json!(host));
    }
    if let Some(net) = &rec.network {
        obj.insert("network".into(), json!(net));
    }
    if let Some(mask) = &rec.mask {
        obj.insert("mask".into(), json!(mask));
    }
    if let Some(gw) = &rec.gateway {
        obj.insert("gateway".into(), json!(gw));
    }
    obj.insert("interface".into(), json!(rec.interface));
    json!({"ip": {"route": Value::Object(obj)}})
}

fn build_cidr_add_op(cidr: &str, iface: &str) -> Option<Value> {
    let (ip_str, prefix_str) = cidr.split_once('/')?;
    let prefix: u32 = prefix_str.parse().ok()?;
    if prefix > 32 {
        return None;
    }
    let ip: Ipv4Addr = ip_str.parse().ok()?;
    let mask_u32 = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
    let mask = Ipv4Addr::from(mask_u32);
    Some(json!({
        "parse": format!("ip route {ip} {mask} {iface} auto")
    }))
}

fn find_rci_error(val: &Value) -> Option<String> {
    match val {
        Value::Array(arr) => {
            for item in arr {
                if let Some(e) = find_rci_error(item) {
                    return Some(e);
                }
            }
            None
        }
        Value::Object(map) => {
            if map.get("status").and_then(|v| v.as_str()) == Some("error") {
                return Some(
                    map.get("message")
                        .and_then(|v| v.as_str())
                        .unwrap_or("unknown RCI error")
                        .to_string(),
                );
            }
            for v in map.values() {
                if let Some(e) = find_rci_error(v) {
                    return Some(e);
                }
            }
            None
        }
        _ => None,
    }
}

pub fn normalize_base_url(host: &str) -> String {
    let trimmed = host.trim().trim_end_matches('/');
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        trimmed.to_string()
    } else {
        format!("http://{trimmed}")
    }
}

pub fn compute_ndm_password(login: &str, realm: &str, password: &str, challenge: &str) -> String {
    let mut md5 = Md5::new();
    md5.update(format!("{login}:{realm}:{password}").as_bytes());
    let md5_hex = hex::encode(md5.finalize());

    let mut sha = Sha256::new();
    sha.update(format!("{challenge}{md5_hex}").as_bytes());
    hex::encode(sha.finalize())
}

fn header_str(headers: &reqwest::header::HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
}

fn pick_str(val: &Value, keys: &[&str]) -> Option<String> {
    for k in keys {
        if let Some(s) = val.get(*k).and_then(|v| v.as_str()) {
            let s = s.trim();
            if !s.is_empty() {
                return Some(s.to_string());
            }
        }
    }
    None
}

fn compute_mem_pct(system: &Value) -> Option<u64> {
    let total = system.get("memtotal").and_then(|v| v.as_u64())?;
    if total == 0 {
        return None;
    }
    if let Some(free) = system.get("memfree").and_then(|v| v.as_u64()) {
        return Some(total.saturating_sub(free) * 100 / total);
    }
    if let Some(used_str) = system.get("memory").and_then(|v| v.as_str()) {
        if let Some((used, _)) = used_str.split_once('/') {
            if let Ok(used_num) = used.trim().parse::<u64>() {
                return Some(used_num.min(total) * 100 / total);
            }
        }
    }
    None
}

fn parse_interfaces(val: &Value) -> Vec<InterfaceInfo> {
    let Some(map) = val.as_object() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (id, item) in map {
        let kind = pick_str(item, &["type"]).unwrap_or_else(|| "Unknown".into());
        let state = pick_str(item, &["state"]).unwrap_or_default();
        let up = state.eq_ignore_ascii_case("up")
            || item.get("link").and_then(|v| v.as_str()) == Some("up");
        let low = id.to_ascii_lowercase();
        let is_vpn = low.contains("wireguard")
            || low.contains("openvpn")
            || low.contains("sstp")
            || low.contains("l2tp")
            || low.contains("ike");
        out.push(InterfaceInfo {
            id: id.clone(),
            kind,
            up,
            is_vpn,
        });
    }
    out.sort_by(|a, b| b.is_vpn.cmp(&a.is_vpn).then(a.id.cmp(&b.id)));
    out
}

fn parse_static_routes(val: &Value) -> Vec<StaticRouteRecord> {
    let arr = if let Some(a) = val.as_array() {
        a
    } else if let Some(a) = val.get("route").and_then(|v| v.as_array()) {
        a
    } else if let Some(a) = val
        .get("ip")
        .and_then(|ip| ip.get("route"))
        .and_then(|v| v.as_array())
    {
        a
    } else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for item in arr {
        let interface = match pick_str(item, &["interface"]) {
            Some(s) => s,
            None => continue,
        };
        let host = pick_str(item, &["host"]);
        let network = pick_str(item, &["network"]);
        let mask = pick_str(item, &["mask"]);
        let gateway = pick_str(item, &["gateway"]);

        let addr = network.as_ref().or(host.as_ref());
        let cidr = match (addr, &mask) {
            (Some(a), Some(m)) => mask_to_prefix(m).map(|p| format!("{a}/{p}")),
            (Some(a), None) => Some(if a.contains('/') {
                a.clone()
            } else {
                format!("{a}/32")
            }),
            _ => None,
        };

        out.push(StaticRouteRecord {
            network,
            mask,
            host,
            gateway,
            interface,
            cidr,
            raw_cli: None,
        });
    }
    out
}

fn parse_running_config_routes(raw_cfg: &str) -> Vec<StaticRouteRecord> {
    let mut out = Vec::new();
    for raw_line in raw_cfg.lines() {
        let line = raw_line.trim();
        if !line.starts_with("ip route ") {
            continue;
        }
        // Strip trailing comments if any (`!` or `comment`)
        let body = line.split(" comment ").next().unwrap_or(line).trim();
        let tokens: Vec<&str> = body.split_whitespace().collect();
        if tokens.len() < 4 {
            continue;
        }
        let dest = tokens[2];
        let mut idx = 3usize;
        let mut mask = None;
        if idx < tokens.len() && tokens[idx].parse::<Ipv4Addr>().is_ok() {
            // Check if token[3] is a subnet mask (starts with 255/254/252/248/240/224/192/128/0 and followed by gateway or interface)
            if is_subnet_mask(tokens[idx]) && idx + 1 < tokens.len() {
                mask = Some(tokens[idx].to_string());
                idx += 1;
            }
        }
        let mut gateway = None;
        if idx < tokens.len() && tokens[idx].parse::<Ipv4Addr>().is_ok() {
            gateway = Some(tokens[idx].to_string());
            idx += 1;
        }
        if idx >= tokens.len() {
            continue;
        }
        let interface = tokens[idx];
        if interface.eq_ignore_ascii_case("auto") || interface.eq_ignore_ascii_case("reject") {
            continue;
        }

        let cidr = match &mask {
            Some(m) => mask_to_prefix(m).map(|p| format!("{dest}/{p}")),
            None => Some(if dest.contains('/') {
                dest.to_string()
            } else {
                format!("{dest}/32")
            }),
        };

        // Keep exact CLI prefix up to interface (without `auto` / `comment`) for clean `no ip route ...`
        let cli_base = tokens[..=idx].join(" ");
        out.push(StaticRouteRecord {
            network: if mask.is_some() {
                Some(dest.to_string())
            } else {
                None
            },
            mask,
            host: if dest.parse::<Ipv4Addr>().is_ok() {
                Some(dest.to_string())
            } else {
                None
            },
            gateway,
            interface: interface.to_string(),
            cidr,
            raw_cli: Some(cli_base),
        });
    }
    out
}

fn is_subnet_mask(s: &str) -> bool {
    let Ok(ip) = s.parse::<Ipv4Addr>() else {
        return false;
    };
    let val: u32 = ip.into();
    // Valid IPv4 netmask has contiguous 1s followed by contiguous 0s (and usually >= /1 or 0.0.0.0)
    val.leading_ones() + val.trailing_zeros() == 32
}

fn mask_to_prefix(mask: &str) -> Option<u32> {
    let ip: Ipv4Addr = mask.parse().ok()?;
    let val: u32 = ip.into();
    Some(val.leading_ones())
}

fn parse_routes(val: &Value) -> Vec<RouteEntry> {
    let Some(arr) = val.as_array() else {
        return Vec::new();
    };
    arr.iter()
        .map(|item| RouteEntry {
            destination: pick_str(item, &["destination", "network", "dst"])
                .unwrap_or_else(|| "-".into()),
            gateway: pick_str(item, &["gateway", "gw"]).unwrap_or_else(|| "-".into()),
            interface: pick_str(item, &["interface", "iface"]).unwrap_or_else(|| "-".into()),
            metric: item
                .get("metric")
                .and_then(|v| v.as_u64())
                .map(|m| m as u32),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_deterministic_ndm_hash() {
        let out = compute_ndm_password("admin", "Keenetic", "secret", "0123456789abcdef");
        assert_eq!(out.len(), 64);
    }

    #[test]
    fn parses_route_array() {
        let raw = serde_json::json!([
            {"destination": "0.0.0.0/0", "gateway": "10.0.0.1", "interface": "ISP", "metric": 0},
            {"destination": "162.159.128.0/20", "interface": "Wireguard0"}
        ]);
        let parsed = parse_routes(&raw);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[1].interface, "Wireguard0");
    }

    #[test]
    fn converts_mask_to_prefix() {
        assert_eq!(mask_to_prefix("255.255.0.0"), Some(16));
        assert_eq!(mask_to_prefix("255.255.255.128"), Some(25));
    }

    #[test]
    fn parses_running_config_routes_and_nested_rci() {
        let cfg = "\
ip route 1.9.0.0 255.255.0.0 Wireguard0 auto
ip route 8.8.8.8 255.255.255.255 10.0.0.1 Wireguard0
ip route 162.159.128.0 255.255.240.0 Wireguard0 auto comment Discord
";
        let recs = parse_running_config_routes(cfg);
        assert_eq!(recs.len(), 3);
        assert_eq!(recs[0].cidr.as_deref(), Some("1.9.0.0/16"));
        assert_eq!(recs[1].cidr.as_deref(), Some("8.8.8.8/32"));
        assert_eq!(recs[2].raw_cli.as_deref(), Some("ip route 162.159.128.0 255.255.240.0 Wireguard0"));

        let nested = serde_json::json!({
            "route": [
                {"host": "1.9.0.0", "mask": "255.255.0.0", "interface": "Wireguard0"}
            ]
        });
        let parsed = parse_static_routes(&nested);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].cidr.as_deref(), Some("1.9.0.0/16"));
    }
}
