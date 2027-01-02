pub mod rci;

use std::collections::BTreeSet;
use std::net::Ipv4Addr;

use rtctl_amnezia::AmneziaConfig;
use rtctl_core::{ChangePlan, DeviceInfo, RouterTier};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SafeIpReport {
    pub input_count: usize,
    pub output_count: usize,
    pub trimmed_or_dropped: usize,
    pub broad_warnings: Vec<String>,
    pub cidrs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomainPrepReport {
    pub input_count: usize,
    pub output_count: usize,
    pub absorbed_subdomains: usize,
    pub warnings: Vec<String>,
    pub chunks: Vec<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KnownServiceCidrs {
    pub id: String,
    pub name: String,
    pub cidrs: Vec<String>,
    pub domains: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteAuditReport {
    pub interface: String,
    pub total_routes: usize,
    pub matched_routes: Vec<String>,
    pub matched_services: Vec<String>,
    pub matched_domains: Vec<String>,
    pub matched_domain_chunks: usize,
    pub has_telegram: bool,
    pub unmatched_routes: Vec<String>,
    pub unmatched_compressed: Vec<String>,
    pub unmatched_warnings: Vec<String>,
    pub alternatives: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoreServicePack {
    pub id: String,
    pub name: String,
    pub core_domains: Vec<String>,
    pub core_cidrs: Vec<String>,
    pub ip_required: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OptimizerStrategy {
    pub id: String,
    pub title: String,
    pub badge: String,
    pub recommended: bool,
    pub summary: String,
    pub ram_impact: String,
    pub cpu_impact: String,
    pub pros: Vec<String>,
    pub cons: Vec<String>,
    pub warnings: Vec<String>,
    pub keep_custom_cidrs: Vec<String>,
    pub remove_cidrs: Vec<String>,
    pub add_cidrs: Vec<String>,
    pub add_dns_domains: Vec<String>,
    pub clear_rtctl_dns: bool,
    pub policy_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OptimizerReport {
    pub interface: String,
    pub model: String,
    pub tier: String,
    pub supports_dns_routing: bool,
    pub current_static_count: usize,
    pub custom_cidrs: Vec<String>,
    pub custom_compressed_count: usize,
    pub matched_count: usize,
    pub strategies: Vec<OptimizerStrategy>,
}

/// Classifies a Keenetic model name into a rough hardware performance tier.
pub fn classify_tier(model: &str) -> RouterTier {
    let m = model.to_ascii_lowercase();
    if ["start", "lite", "city", "air", "4g", "omni"]
        .iter()
        .any(|k| m.contains(k))
    {
        RouterTier::Low
    } else if ["ultra", "titan", "peak", "giga", "hero", "skipper"]
        .iter()
        .any(|k| m.contains(k))
    {
        RouterTier::High
    } else {
        RouterTier::Mid
    }
}

/// Builds a dry-run NDM CLI command plan for configuring an AmneziaWG / WireGuard interface.
pub fn plan_amnezia(device: &DeviceInfo, iface_name: &str, cfg: &AmneziaConfig) -> ChangePlan {
    let mut commands = Vec::new();
    let mut warnings = Vec::new();

    if device.tier == RouterTier::Low {
        warnings.push(format!(
            "{} — модель класса Low: держите статических маршрутов меньше {} и по возможности используйте DNS-маршрутизацию.",
            device.model,
            device.tier.recommended_route_budget()
        ));
    }

    commands.push(format!("interface {iface_name}"));
    commands.push(format!("wireguard private-key {}", cfg.private_key));
    if let Some(mtu) = cfg.mtu {
        commands.push(format!("ip mtu {mtu}"));
    }
    if cfg.asc.is_present() {
        commands.push(format!(
            "wireguard asc {} {} {} {} {} {} {} {} {}",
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
    commands.push(format!("wireguard peer {}", cfg.public_key));
    commands.push(format!("endpoint {}", cfg.endpoint));
    if let Some(ka) = cfg.persistent_keepalive {
        commands.push(format!("keepalive-interval {ka}"));
    }
    commands.push("exit".into());
    commands.push("up".into());
    commands.push("exit".into());

    ChangePlan {
        description: format!("Настройка {iface_name} на {} ({:?})", device.model, device.tier),
        commands,
        warnings,
    }
}

/// Safely processes IPv4 CIDRs: removes reserved/private/CGNAT overlaps via subtraction,
/// merges overlapping and adjacent ranges losslessly, and flags broad (< /8) prefixes.
pub fn safe_process_ipv4_cidrs(inputs: &[String]) -> SafeIpReport {
    let mut raw_ranges: Vec<(u32, u32)> = Vec::new();
    let mut input_count = 0usize;

    for s in inputs {
        let trimmed = s.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        input_count += 1;
        if let Some(r) = parse_cidr_range(trimmed) {
            raw_ranges.push(r);
        }
    }

    let merged_raw = merge_ranges(raw_ranges);
    let reserved = reserved_ipv4_ranges();
    let cleaned = subtract_many(&merged_raw, &reserved);
    let cidrs = ranges_to_cidrs(&cleaned);

    let mut broad_warnings = Vec::new();
    for cidr in &cidrs {
        if let Some((_, p)) = cidr.split_once('/') {
            if let Ok(prefix) = p.parse::<u32>() {
                if prefix < 8 {
                    broad_warnings.push(format!(
                        "Широкая подсеть {cidr} (меньше /8) — проверьте, не заденет ли лишний трафик."
                    ));
                }
            }
        }
    }

    let output_count = cidrs.len();
    SafeIpReport {
        input_count,
        output_count,
        trimmed_or_dropped: input_count.saturating_sub(output_count),
        broad_warnings,
        cidrs,
    }
}

/// Aggregates overlapping or adjacent IPv4 CIDRs (lossless).
pub fn summarize_ipv4_cidrs(inputs: &[String]) -> Vec<String> {
    let ranges: Vec<(u32, u32)> = inputs.iter().filter_map(|s| parse_cidr_range(s)).collect();
    let merged = merge_ranges(ranges);
    ranges_to_cidrs(&merged)
}

/// Normalizes domains for KeeneticOS 5.0+ DNS Routes, absorbs redundant subdomains,
/// emits warnings for shared CDNs, and splits into chunks of `chunk_size` (300 max per Keenetic list).
pub fn prepare_keenetic_dns_domains(inputs: &[String], chunk_size: usize) -> DomainPrepReport {
    let chunk_size = chunk_size.max(1);
    let mut normalized = BTreeSet::new();
    let mut input_count = 0usize;

    for raw in inputs {
        let s = raw
            .trim()
            .trim_start_matches("*.")
            .trim_start_matches('.')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if s.is_empty() || !s.contains('.') || s.contains(' ') || s.contains('/') {
            continue;
        }
        input_count += 1;
        normalized.insert(s);
    }

    // Absorb subdomains when a parent domain is already present (Keenetic matches subdomains automatically).
    let mut kept: Vec<String> = Vec::with_capacity(normalized.len());
    for dom in &normalized {
        let has_parent = parent_domains(dom).any(|p| normalized.contains(&p));
        if !has_parent {
            kept.push(dom.clone());
        }
    }
    let absorbed_subdomains = normalized.len().saturating_sub(kept.len());

    const SHARED_CDNS: &[&str] = &[
        "amazonaws.com",
        "googleapis.com",
        "akamai.net",
        "akamaized.net",
        "cloudflare.com",
        "githubusercontent.com",
        "google.com",
    ];
    let mut warnings = Vec::new();
    let matched_cdns: Vec<&str> = SHARED_CDNS
        .iter()
        .copied()
        .filter(|cdn| kept.iter().any(|d| d == cdn || d.ends_with(&format!(".{cdn}"))))
        .collect();
    if !matched_cdns.is_empty() {
        warnings.push(format!(
            "В список попали общие облачные/CDN-домены ({}): через VPN могут пойти и сторонние сервисы.",
            matched_cdns.join(", ")
        ));
    }

    let chunks = kept.chunks(chunk_size).map(|c| c.to_vec()).collect();
    DomainPrepReport {
        input_count,
        output_count: kept.len(),
        absorbed_subdomains,
        warnings,
        chunks,
    }
}

/// Audits existing router static CIDRs against known service CIDR ranges,
/// separating known service routes from unknown/custom routes and proposing safe alternatives.
pub fn audit_routes_against_db(
    interface: &str,
    router_cidrs: &[String],
    db_services: &[KnownServiceCidrs],
) -> RouteAuditReport {
    let mut parsed_services: Vec<(&KnownServiceCidrs, Vec<(u32, u32)>)> = Vec::new();
    for svc in db_services {
        // Ignore overly broad shared CDN/cloud supernets (< /17) during attribution
        // so one Cloudflare/AWS/Google route doesn't falsely pull 200 unrelated services.
        let ranges: Vec<(u32, u32)> = svc
            .cidrs
            .iter()
            .filter(|c| cidr_prefix_len(c).is_some_and(|p| p >= 17))
            .filter_map(|c| parse_cidr_range(c))
            .collect();
        if !ranges.is_empty() {
            parsed_services.push((svc, merge_ranges(ranges)));
        }
    }

    let mut matched_routes = Vec::new();
    let mut unmatched_routes = Vec::new();
    let mut matched_services_set = BTreeSet::new();
    let mut matched_raw_domains = Vec::new();
    let mut has_telegram = false;

    for raw in router_cidrs {
        let Some((rs, re)) = parse_cidr_range(raw) else {
            continue;
        };
        let mut found_match = false;
        for (svc, ranges) in &parsed_services {
            // Check overlap (or containment) between router CIDR and known service CIDR
            if ranges.iter().any(|&(ks, ke)| rs <= ke && re >= ks) {
                found_match = true;
                if matched_services_set.insert(svc.name.clone()) {
                    matched_raw_domains.extend(svc.domains.clone());
                    if svc.id.contains("telegram") || svc.id == "messengers" {
                        has_telegram = true;
                    }
                }
            }
        }
        if found_match {
            matched_routes.push(raw.clone());
        } else {
            unmatched_routes.push(raw.clone());
        }
    }

    let dns_prep = prepare_keenetic_dns_domains(&matched_raw_domains, 300);
    let matched_domain_chunks = dns_prep.chunks.len();
    let matched_domains: Vec<String> = dns_prep.chunks.into_iter().flatten().collect();

    let unmatched_safe = safe_process_ipv4_cidrs(&unmatched_routes);
    let mut unmatched_warnings = unmatched_safe.broad_warnings.clone();
    if unmatched_safe.trimmed_or_dropped > 0 {
        unmatched_warnings.push(format!(
            "{} неизвестных записей пересекаются с локальными/служебными сетями — безопасная обработка обрежет их.",
            unmatched_safe.trimmed_or_dropped
        ));
    }

    let mut alternatives = Vec::new();
    if !matched_routes.is_empty() {
        alternatives.push(format!(
            "Найдено {} нагружающих маршрутов из базы ({} сервисов). Их можно перевести в DNS-маршруты ({} доменов в {} списках), сохранив все ваши личные IP.",
            matched_routes.len(),
            matched_services_set.len(),
            matched_domains.len(),
            matched_domain_chunks
        ));
    }
    if unmatched_routes.is_empty() {
        alternatives.push("Все маршруты на этом интерфейсе есть в базе — неизвестных личных IP нет.".into());
    } else if unmatched_safe.output_count < unmatched_routes.len() {
        alternatives.push(format!(
            "Ваши {} личных IP останутся без изменений (или при желании их можно сжать до {} подсетей без потери адресов).",
            unmatched_routes.len(),
            unmatched_safe.output_count
        ));
    } else {
        alternatives.push(format!(
            "Ваши {} личных IP (которых нет в базе) будут полностью сохранены в маршрутизации роутера.",
            unmatched_routes.len()
        ));
    }

    RouteAuditReport {
        interface: interface.to_string(),
        total_routes: matched_routes.len() + unmatched_routes.len(),
        matched_routes,
        matched_services: matched_services_set.into_iter().collect(),
        matched_domains,
        matched_domain_chunks,
        has_telegram,
        unmatched_routes,
        unmatched_compressed: unmatched_safe.cidrs,
        unmatched_warnings,
        alternatives,
    }
}

fn parent_domains(dom: &str) -> impl Iterator<Item = String> + '_ {
    dom.match_indices('.').map(|(idx, _)| dom[idx + 1..].to_string())
}

fn reserved_ipv4_ranges() -> Vec<(u32, u32)> {
    const RESERVED: &[&str] = &[
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
    ];
    merge_ranges(
        RESERVED
            .iter()
            .filter_map(|s| parse_cidr_range(s))
            .collect(),
    )
}

fn merge_ranges(mut ranges: Vec<(u32, u32)>) -> Vec<(u32, u32)> {
    if ranges.is_empty() {
        return Vec::new();
    }
    ranges.sort_unstable();
    let mut merged: Vec<(u32, u32)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        if let Some(last) = merged.last_mut() {
            if start <= last.1.saturating_add(1) {
                if end > last.1 {
                    last.1 = end;
                }
                continue;
            }
        }
        merged.push((start, end));
    }
    merged
}

fn subtract_many(sources: &[(u32, u32)], excludes: &[(u32, u32)]) -> Vec<(u32, u32)> {
    let mut current = sources.to_vec();
    for &(ex_start, ex_end) in excludes {
        let mut next = Vec::with_capacity(current.len());
        for (s, e) in current {
            if ex_end < s || ex_start > e {
                next.push((s, e));
                continue;
            }
            if ex_start > s {
                next.push((s, ex_start - 1));
            }
            if ex_end < e {
                next.push((ex_end + 1, e));
            }
        }
        current = next;
    }
    merge_ranges(current)
}

fn ranges_to_cidrs(merged: &[(u32, u32)]) -> Vec<String> {
    let mut out = Vec::new();
    for &(mut start, end) in merged {
        while start <= end {
            let max_align = if start == 0 { 32 } else { start.trailing_zeros() };
            let remaining = (end - start) as u64 + 1;
            let mut prefix_len = 32 - max_align;
            while prefix_len < 32 {
                let block_size = 1u64 << (32 - prefix_len);
                if block_size <= remaining {
                    break;
                }
                prefix_len += 1;
            }
            let block_size = 1u64 << (32 - prefix_len);
            out.push(format!("{}/{prefix_len}", Ipv4Addr::from(start)));
            if block_size > (u32::MAX as u64) - (start as u64) {
                break;
            }
            start += block_size as u32;
        }
    }
    out
}

fn parse_cidr_range(s: &str) -> Option<(u32, u32)> {
    let s = s.trim();
    if s.is_empty() || s.starts_with('#') {
        return None;
    }
    let (ip_str, prefix) = match s.split_once('/') {
        Some((ip, p)) => (ip.trim(), p.trim().parse::<u32>().ok()?),
        None => (s, 32),
    };
    if prefix > 32 {
        return None;
    }
    let ip: u32 = ip_str.parse::<Ipv4Addr>().ok()?.into();
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    let start = ip & mask;
    let end = start | !mask;
    Some((start, end))
}

fn cidr_prefix_len(s: &str) -> Option<u32> {
    match s.trim().split_once('/') {
        Some((_, p)) => p.trim().parse::<u32>().ok(),
        None => Some(32),
    }
}

/// Curated ultra-compact service packs (minimal root domains + only unavoidable IPs like Telegram/voice).
pub fn core_service_packs() -> Vec<CoreServicePack> {
    vec![
        CoreServicePack {
            id: "youtube".into(),
            name: "YouTube".into(),
            core_domains: vec![
                "youtube.com".into(),
                "googlevideo.com".into(),
                "ytimg.com".into(),
                "youtu.be".into(),
                "ggpht.com".into(),
            ],
            core_cidrs: vec![],
            ip_required: false,
        },
        CoreServicePack {
            id: "discord".into(),
            name: "Discord".into(),
            core_domains: vec![
                "discord.com".into(),
                "discord.gg".into(),
                "discord.media".into(),
                "discordapp.com".into(),
                "discordapp.net".into(),
                "discordcdn.com".into(),
            ],
            core_cidrs: vec![
                "162.159.128.0/20".into(),
                "162.159.192.0/21".into(),
            ],
            ip_required: false,
        },
        CoreServicePack {
            id: "telegram".into(),
            name: "Telegram".into(),
            core_domains: vec!["telegram.org".into(), "t.me".into(), "tdesktop.com".into()],
            core_cidrs: vec![
                "91.108.4.0/22".into(),
                "91.108.8.0/22".into(),
                "91.108.12.0/22".into(),
                "91.108.16.0/22".into(),
                "91.108.56.0/22".into(),
                "149.154.160.0/20".into(),
            ],
            ip_required: true,
        },
        CoreServicePack {
            id: "ai".into(),
            name: "AI-сервисы".into(),
            core_domains: vec![
                "chatgpt.com".into(),
                "openai.com".into(),
                "oaistatic.com".into(),
                "oaiusercontent.com".into(),
                "claude.ai".into(),
                "anthropic.com".into(),
                "gemini.google.com".into(),
                "aistudio.google.com".into(),
                "perplexity.ai".into(),
                "cursor.com".into(),
            ],
            core_cidrs: vec![],
            ip_required: false,
        },
        CoreServicePack {
            id: "socials".into(),
            name: "Соцсети (IG/X/FB)".into(),
            core_domains: vec![
                "instagram.com".into(),
                "cdninstagram.com".into(),
                "fbcdn.net".into(),
                "facebook.com".into(),
                "x.com".into(),
                "twitter.com".into(),
                "twimg.com".into(),
            ],
            core_cidrs: vec![],
            ip_required: false,
        },
        CoreServicePack {
            id: "games".into(),
            name: "Игры и лаунчеры".into(),
            core_domains: vec![
                "nexusmods.com".into(),
                "modrinth.com".into(),
                "itch.io".into(),
                "epicgames.com".into(),
            ],
            core_cidrs: vec![],
            ip_required: false,
        },
        CoreServicePack {
            id: "video".into(),
            name: "Стриминг и кино".into(),
            core_domains: vec![
                "netflix.com".into(),
                "nflxvideo.net".into(),
                "stremio.com".into(),
                "hdrezka.ag".into(),
            ],
            core_cidrs: vec![],
            ip_required: false,
        },
        CoreServicePack {
            id: "tools".into(),
            name: "Инструменты (Notion/Proton)".into(),
            core_domains: vec![
                "notion.so".into(),
                "miro.com".into(),
                "proton.me".into(),
                "jetbrains.com".into(),
            ],
            core_cidrs: vec![],
            ip_required: false,
        },
    ]
}

/// Aggressively summarizes IPv4 CIDRs to fit within `target_max` routes, starting lossless
/// and falling back to controlled prefix grouping (`/22` down to `/16`) while always
/// carving out reserved/private/CGNAT blocks.
pub fn lossy_summarize_ipv4_cidrs(inputs: &[String], target_max: usize) -> (Vec<String>, Option<u32>) {
    let lossless = safe_process_ipv4_cidrs(inputs);
    if lossless.output_count <= target_max || target_max == 0 {
        return (lossless.cidrs, None);
    }

    let mut best = lossless.cidrs.clone();
    let mut used_prefix = None;

    for bucket_prefix in [22u32, 20, 19, 18, 17, 16] {
        let mask = u32::MAX << (32 - bucket_prefix);
        let mut bucketed = Vec::with_capacity(best.len());
        for cidr in &lossless.cidrs {
            if let Some((start, end)) = parse_cidr_range(cidr) {
                let p_existing = cidr_prefix_len(cidr).unwrap_or(32);
                if p_existing <= bucket_prefix {
                    bucketed.push((start, end));
                } else {
                    let b_start = start & mask;
                    let b_end = b_start | !mask;
                    bucketed.push((b_start, b_end));
                }
            }
        }
        let merged = merge_ranges(bucketed);
        let cleaned = subtract_many(&merged, &reserved_ipv4_ranges());
        let candidate = ranges_to_cidrs(&cleaned);
        best = candidate;
        used_prefix = Some(bucket_prefix);
        if best.len() <= target_max {
            break;
        }
    }

    (best, used_prefix)
}

/// Builds 4 concrete, hardware-aware optimization strategies from the router's actual static routes.
pub fn build_optimizer_report(
    device: &DeviceInfo,
    supports_dns_routing: bool,
    interface: &str,
    router_cidrs: &[String],
    db_services: &[KnownServiceCidrs],
    selected_pack_ids: &[String],
) -> OptimizerReport {
    let audit = audit_routes_against_db(interface, router_cidrs, db_services);
    let current_static_count = audit.total_routes;
    let custom_cidrs = audit.unmatched_routes.clone();
    let custom_compressed = audit.unmatched_compressed.clone();
    let route_budget = device.tier.recommended_route_budget();
    let dns_budget = device.tier.recommended_dns_budget();

    let packs = core_service_packs();
    let chosen_packs: Vec<&CoreServicePack> = if selected_pack_ids.is_empty() {
        packs
            .iter()
            .filter(|p| ["youtube", "discord", "telegram", "ai"].contains(&p.id.as_str()))
            .collect()
    } else {
        packs
            .iter()
            .filter(|p| selected_pack_ids.iter().any(|id| id == &p.id))
            .collect()
    };

    let mut core_domains = Vec::new();
    let mut unavoidable_cidrs = Vec::new();
    for p in &chosen_packs {
        core_domains.extend(p.core_domains.clone());
        if p.ip_required || p.id == "discord" {
            unavoidable_cidrs.extend(p.core_cidrs.clone());
        }
    }
    let dns_prep = prepare_keenetic_dns_domains(&core_domains, 300);
    let core_dns: Vec<String> = dns_prep.chunks.into_iter().flatten().collect();

    let mut hybrid_cidrs = custom_compressed.clone();
    hybrid_cidrs.extend(unavoidable_cidrs.clone());
    let hybrid_cidrs = safe_process_ipv4_cidrs(&hybrid_cidrs).cidrs;

    // Strategy 1: Smart Hybrid (Core DNS + minimal unavoidable IPs + kept custom IPs)
    let hybrid_total_ip = hybrid_cidrs.len();
    let hybrid_dns_count = core_dns.len();
    let mut hybrid_warnings = Vec::new();
    if !supports_dns_routing {
        hybrid_warnings.push(format!(
            "Ваша прошивка ({}) может не поддерживать маршруты DNS — для 4.x лучше Вариант 2 (Сжатый IP).",
            device.os_version
        ));
    }
    if hybrid_dns_count > dns_budget {
        hybrid_warnings.push(format!(
            "Выбрано {hybrid_dns_count} доменов (бюджет {dns_budget}). Уменьшите число сервисов, чтобы не нагружать CPU."
        ));
    }

    let hybrid = OptimizerStrategy {
        id: "hybrid".into(),
        title: "Вариант 1: Умный гибрид (IP + минимум DNS)".into(),
        badge: if supports_dns_routing { "Рекомендуем".into() } else { "KeeneticOS 5.x".into() },
        recommended: supports_dns_routing,
        summary: format!(
            "Было: {current_static_count} IP → Станет: {hybrid_total_ip} IP + {hybrid_dns_count} ключевых доменов"
        ),
        ram_impact: "Низкая".into(),
        cpu_impact: "Низкий (~1–5%)".into(),
        pros: vec![
            format!("Сохраняет все {} ваших личных IP без изменений", custom_cidrs.len()),
            format!("В DNS добавляется только ядро ({hybrid_dns_count} корневых доменов вместо тысяч)"),
            "Telegram и голосовые каналы работают через компактные IP-подсети".into(),
        ],
        cons: vec![
            "На устройствах должен использоваться DNS роутера (без DoH в браузере)".into(),
        ],
        warnings: hybrid_warnings,
        keep_custom_cidrs: custom_cidrs.clone(),
        remove_cidrs: router_cidrs.to_vec(),
        add_cidrs: hybrid_cidrs,
        add_dns_domains: core_dns.clone(),
        clear_rtctl_dns: false,
        policy_name: None,
    };

    // Strategy 2: Compressed IP only (0 DNS load)
    let target_ip_budget = route_budget.saturating_sub(20).max(50);
    let service_only_cidrs: Vec<String> = audit.matched_routes.clone();
    let available_for_services = target_ip_budget.saturating_sub(custom_compressed.len()).max(30);
    let (compressed_svc, agg_prefix) = if service_only_cidrs.is_empty() {
        (Vec::new(), None)
    } else {
        lossy_summarize_ipv4_cidrs(&service_only_cidrs, available_for_services)
    };
    let mut ip_only_combined = custom_compressed.clone();
    ip_only_combined.extend(compressed_svc);
    let ip_only_final = safe_process_ipv4_cidrs(&ip_only_combined).cidrs;
    let mut ip_warnings = Vec::new();
    if let Some(p) = agg_prefix {
        ip_warnings.push(format!(
            "Чтобы уложиться в бюджет {} ({target_ip_budget} маршрутов), применена группировка соседних сетей до /{p} (может затронуть соседние IP в тех же блоках).",
            device.model
        ));
    }

    let ip_compressed = OptimizerStrategy {
        id: "ip_compressed".into(),
        title: "Вариант 2: Только сжатый IP (0% нагрузки на DNS)".into(),
        badge: if !supports_dns_routing { "Рекомендуем".into() } else { "Без DNS".into() },
        recommended: !supports_dns_routing,
        summary: format!(
            "Было: {current_static_count} IP → Станет: {} IP + 0 DNS",
            ip_only_final.len()
        ),
        ram_impact: if ip_only_final.len() <= route_budget { "Средняя".into() } else { "Высокая".into() },
        cpu_impact: "Нулевая на DNS".into(),
        pros: vec![
            "Вообще не нагружает dns-proxy (CPU не зависит от DNS-запросов)".into(),
            "Работает даже если в браузере или телефоне включён Private DNS / DoH".into(),
            format!("Сохраняет {} ваших личных IP", custom_cidrs.len()),
        ],
        cons: vec![
            if agg_prefix.is_some() {
                "При сильном сжатии группирует мелкие подсети в более крупные блоки".into()
            } else {
                "При смене IP у сервисов список нужно периодически обновлять".into()
            },
        ],
        warnings: ip_warnings,
        keep_custom_cidrs: custom_cidrs.clone(),
        remove_cidrs: router_cidrs.to_vec(),
        add_cidrs: ip_only_final,
        add_dns_domains: vec![],
        clear_rtctl_dns: true,
        policy_name: None,
    };

    // Strategy 3: Minimal DNS only (custom IPs only in static table)
    let mut dns_only_warnings = Vec::new();
    if chosen_packs.iter().any(|p| p.ip_required) {
        dns_only_warnings.push(
            "Telegram подключается по IP без DNS — в чисто доменном режиме без IP-подсетей он может не работать. Для Telegram лучше Вариант 1 (Гибрид)."
                .into(),
        );
    }
    let dns_minimal = OptimizerStrategy {
        id: "dns_minimal".into(),
        title: "Вариант 3: Только ключевые домены (чистая таблица)".into(),
        badge: "Минимум IP".into(),
        recommended: false,
        summary: format!(
            "Было: {current_static_count} IP → Станет: {} личных IP + {hybrid_dns_count} доменов",
            custom_compressed.len()
        ),
        ram_impact: "Минимальная".into(),
        cpu_impact: "Низкий (~1–5%)".into(),
        pros: vec![
            "В таблице статических маршрутов остаются только ваши личные IP".into(),
            format!("Один лёгкий список из {hybrid_dns_count} корневых доменов"),
        ],
        cons: vec![
            "Сервисы, работающие напрямую по IP (например Telegram), требуют Вариант 1".into(),
        ],
        warnings: dns_only_warnings,
        keep_custom_cidrs: custom_cidrs.clone(),
        remove_cidrs: router_cidrs.to_vec(),
        add_cidrs: custom_compressed.clone(),
        add_dns_domains: core_dns,
        clear_rtctl_dns: false,
        policy_name: None,
    };

    // Strategy 4: Access Policy (0 service routes, 0 DNS rules)
    let policy_zero = OptimizerStrategy {
        id: "policy_zero".into(),
        title: "Вариант 4: Политика доступа (0 маршрутов)".into(),
        badge: "Ноль нагрузки".into(),
        recommended: false,
        summary: format!(
            "Было: {current_static_count} IP → Станет: {} личных IP + политика «rtctl_vpn» → {interface}",
            custom_compressed.len()
        ),
        ram_impact: "Минимальная".into(),
        cpu_impact: "Минимальный".into(),
        pros: vec![
            "Полностью разгружает таблицу маршрутов и dns-proxy на слабом роутере".into(),
            format!("Создаёт политику доступа для {interface} — просто перетащите туда нужный ПК/ТВ в веб-интерфейсе Keenetic"),
        ],
        cons: vec![
            "Выбранные устройства целиком идут через VPN (включая обычные сайты)".into(),
        ],
        warnings: vec![],
        keep_custom_cidrs: custom_cidrs.clone(),
        remove_cidrs: router_cidrs.to_vec(),
        add_cidrs: custom_compressed.clone(),
        add_dns_domains: vec![],
        clear_rtctl_dns: true,
        policy_name: Some("rtctl_vpn".into()),
    };

    OptimizerReport {
        interface: interface.to_string(),
        model: device.model.clone(),
        tier: format!("{:?}", device.tier),
        supports_dns_routing,
        current_static_count,
        custom_cidrs,
        custom_compressed_count: custom_compressed.len(),
        matched_count: audit.matched_routes.len(),
        strategies: vec![hybrid, ip_compressed, dns_minimal, policy_zero],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_keenetic_start_as_low() {
        assert_eq!(classify_tier("Keenetic Start (KN-1111)"), RouterTier::Low);
        assert_eq!(classify_tier("Keenetic Ultra (KN-1811)"), RouterTier::High);
    }

    #[test]
    fn summarizes_adjacent_ipv4_cidrs() {
        let input = vec!["192.0.2.0/25".to_string(), "192.0.2.128/25".to_string()];
        assert_eq!(summarize_ipv4_cidrs(&input), vec!["192.0.2.0/24"]);
    }

    #[test]
    fn safe_process_carves_out_loopback_and_private() {
        let input = vec![
            "126.0.0.0/7".to_string(),
            "192.168.1.0/24".to_string(),
            "100.64.0.0/10".to_string(),
        ];
        let rep = safe_process_ipv4_cidrs(&input);
        assert_eq!(rep.cidrs, vec!["126.0.0.0/8"]);
    }

    #[test]
    fn prepares_and_chunks_dns_domains() {
        let input = vec![
            "*.discord.com".to_string(),
            "cdn.discord.com".to_string(),
            "youtube.com".to_string(),
        ];
        let rep = prepare_keenetic_dns_domains(&input, 2);
        assert_eq!(rep.output_count, 2);
        assert_eq!(rep.absorbed_subdomains, 1);
        assert_eq!(rep.chunks.len(), 1);
    }

    #[test]
    fn audits_known_vs_custom_routes() {
        let router = vec![
            "162.159.128.0/24".to_string(),
            "203.0.113.10/32".to_string(),
            "198.51.100.1/32".to_string(),
            "8.8.8.0/24".to_string(),
        ];
        let db = vec![KnownServiceCidrs {
            id: "discord".into(),
            name: "Discord".into(),
            cidrs: vec!["162.159.128.0/20".into()],
            domains: vec!["discord.com".into()],
        }];
        let audit = audit_routes_against_db("Wireguard0", &router, &db);
        assert_eq!(audit.matched_routes, vec!["162.159.128.0/24"]);
        assert_eq!(audit.matched_services, vec!["Discord"]);
        assert_eq!(audit.unmatched_routes.len(), 3);
    }

    #[test]
    fn lossy_summarizer_reduces_count_to_budget() {
        let mut many = Vec::new();
        for third in (0..128u32).step_by(2) {
            many.push(format!("45.10.{third}.0/24"));
        }
        let (out, pref) = lossy_summarize_ipv4_cidrs(&many, 10);
        assert!(out.len() <= 10);
        assert!(pref.is_some());
    }
}
