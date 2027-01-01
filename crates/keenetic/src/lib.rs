pub mod rci;

use std::net::Ipv4Addr;

use rtctl_amnezia::AmneziaConfig;
use rtctl_core::{ChangePlan, DeviceInfo, RouterTier};

/// Classifies a Keenetic model name into a rough hardware performance tier.
pub fn classify_tier(model: &str) -> RouterTier {
    let m = model.to_ascii_lowercase();
    if ["start", "lite", "city", "air", "4g", "omni"].iter().any(|k| m.contains(k)) {
        RouterTier::Low
    } else if ["ultra", "titan", "peak", "giga", "hero", "skipper"].iter().any(|k| m.contains(k)) {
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
            "{} is a Low-tier model: keep static routes under {} entries and prefer access policies.",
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
        description: format!("Configure {iface_name} on {} ({:?} tier)", device.model, device.tier),
        commands,
        warnings,
    }
}

/// Aggregates overlapping or adjacent IPv4 CIDRs to reduce route count on low-end routers.
pub fn summarize_ipv4_cidrs(inputs: &[String]) -> Vec<String> {
    let mut ranges: Vec<(u32, u32)> = inputs
        .iter()
        .filter_map(|s| parse_cidr_range(s))
        .collect();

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

    let mut out = Vec::new();
    for (mut start, end) in merged {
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
    let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
    let start = ip & mask;
    let end = start | !mask;
    Some((start, end))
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
        let input = vec![
            "192.0.2.0/25".to_string(),
            "192.0.2.128/25".to_string(),
        ];
        assert_eq!(summarize_ipv4_cidrs(&input), vec!["192.0.2.0/24"]);
    }
}
