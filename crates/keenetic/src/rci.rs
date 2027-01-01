use std::time::{SystemTime, UNIX_EPOCH};

use md5::{Digest as _, Md5};
use reqwest::{Client, StatusCode};
use rtctl_core::{BackupSnapshot, DeviceInfo, RtError};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Sha256;

use crate::classify_tier;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteEntry {
    pub destination: String,
    pub gateway: String,
    pub interface: String,
    pub metric: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouterSnapshot {
    pub device: DeviceInfo,
    pub cpu_load_pct: Option<u64>,
    pub memory_used_pct: Option<u64>,
    pub uptime_sec: Option<u64>,
    pub route_count: usize,
    pub routes_preview: Vec<RouteEntry>,
    pub diagnostics: Vec<String>,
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
            .timeout(std::time::Duration::from_secs(10))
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
                .json(&serde_json::json!({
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

    /// Queries `/rci/show/version`, `/rci/show/system`, and `/rci/show/ip/route`.
    pub async fn fetch_snapshot(&self) -> Result<RouterSnapshot, RtError> {
        let version = self.get_json("/rci/show/version").await?;
        let system = self.get_json("/rci/show/system").await.unwrap_or(Value::Null);
        let routes_val = self.get_json("/rci/show/ip/route").await.unwrap_or(Value::Null);

        let model = pick_str(&version, &["device", "model", "description"])
            .unwrap_or_else(|| "Keenetic".to_string());
        let os_version = pick_str(&version, &["title", "release", "ndw"])
            .unwrap_or_else(|| "unknown".to_string());
        let tier = classify_tier(&model);
        let device = DeviceInfo {
            vendor: "Keenetic".into(),
            model: model.clone(),
            os_version,
            tier,
        };

        let cpu_load_pct = system.get("cpuload").and_then(|v| v.as_u64());
        let memory_used_pct = compute_mem_pct(&system);
        let uptime_sec = system
            .get("uptime")
            .and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok())));

        let routes = parse_routes(&routes_val);
        let route_count = routes.len();
        let budget = tier.recommended_route_budget();

        let mut diagnostics = Vec::new();
        if route_count > budget {
            diagnostics.push(format!(
                "В таблице маршрутизации {route_count} записей при бюджете {budget} для {model}. Рекомендуется сократить список или агрегировать подсети."
            ));
        } else {
            diagnostics.push(format!(
                "Число маршрутов ({route_count}) в пределах бюджета ({budget}) для {model}."
            ));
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
            cpu_load_pct,
            memory_used_pct,
            uptime_sec,
            route_count,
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

        resp.json::<Value>()
            .await
            .map_err(|e| RtError::Config(format!("invalid JSON from {path}: {e}")))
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
}
