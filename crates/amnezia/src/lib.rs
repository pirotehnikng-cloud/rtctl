use rtctl_core::RtError;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AscParams {
    pub jc: Option<u32>,
    pub jmin: Option<u32>,
    pub jmax: Option<u32>,
    pub s1: Option<u32>,
    pub s2: Option<u32>,
    pub h1: Option<u32>,
    pub h2: Option<u32>,
    pub h3: Option<u32>,
    pub h4: Option<u32>,
}

impl AscParams {
    pub fn is_present(&self) -> bool {
        self.jc.is_some()
            || self.jmin.is_some()
            || self.jmax.is_some()
            || self.s1.is_some()
            || self.s2.is_some()
            || self.h1.is_some()
            || self.h2.is_some()
            || self.h3.is_some()
            || self.h4.is_some()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AmneziaConfig {
    pub private_key: String,
    pub address: Vec<String>,
    pub dns: Vec<String>,
    pub mtu: Option<u16>,
    pub asc: AscParams,
    pub public_key: String,
    pub preshared_key: Option<String>,
    pub endpoint: String,
    pub allowed_ips: Vec<String>,
    pub persistent_keepalive: Option<u16>,
}

/// Parses a standard WireGuard / AmneziaWG `.conf` file.
pub fn parse_conf(input: &str) -> Result<AmneziaConfig, RtError> {
    let mut section = "";
    let mut private_key = None;
    let mut address = Vec::new();
    let mut dns = Vec::new();
    let mut mtu = None;
    let mut asc = AscParams::default();
    let mut public_key = None;
    let mut preshared_key = None;
    let mut endpoint = None;
    let mut allowed_ips = Vec::new();
    let mut persistent_keepalive = None;

    for raw_line in input.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = &line[1..line.len() - 1];
            continue;
        }

        let Some((key, val)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim().to_ascii_lowercase();
        let val = val.trim();

        match section.to_ascii_lowercase().as_str() {
            "interface" => match key.as_str() {
                "privatekey" => private_key = Some(val.to_string()),
                "address" => address.extend(split_list(val)),
                "dns" => dns.extend(split_list(val)),
                "mtu" => mtu = val.parse::<u16>().ok(),
                "jc" => asc.jc = val.parse::<u32>().ok(),
                "jmin" => asc.jmin = val.parse::<u32>().ok(),
                "jmax" => asc.jmax = val.parse::<u32>().ok(),
                "s1" => asc.s1 = val.parse::<u32>().ok(),
                "s2" => asc.s2 = val.parse::<u32>().ok(),
                "h1" => asc.h1 = val.parse::<u32>().ok(),
                "h2" => asc.h2 = val.parse::<u32>().ok(),
                "h3" => asc.h3 = val.parse::<u32>().ok(),
                "h4" => asc.h4 = val.parse::<u32>().ok(),
                _ => {}
            },
            "peer" => match key.as_str() {
                "publickey" => public_key = Some(val.to_string()),
                "presharedkey" => preshared_key = Some(val.to_string()),
                "endpoint" => endpoint = Some(val.to_string()),
                "allowedips" => allowed_ips.extend(split_list(val)),
                "persistentkeepalive" => persistent_keepalive = val.parse::<u16>().ok(),
                _ => {}
            },
            _ => {}
        }
    }

    Ok(AmneziaConfig {
        private_key: private_key.ok_or_else(|| RtError::Config("missing PrivateKey".into()))?,
        address,
        dns,
        mtu,
        asc,
        public_key: public_key.ok_or_else(|| RtError::Config("missing PublicKey".into()))?,
        preshared_key,
        endpoint: endpoint.ok_or_else(|| RtError::Config("missing Endpoint".into()))?,
        allowed_ips,
        persistent_keepalive,
    })
}

fn split_list(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_amnezia_wg_config() {
        let sample = r#"
[Interface]
PrivateKey = PRIVKEY=
Address = 10.8.1.2/32
DNS = 1.1.1.1
MTU = 1320
Jc = 4
Jmin = 40
Jmax = 70
S1 = 12
S2 = 24
H1 = 100
H2 = 200
H3 = 300
H4 = 400

[Peer]
PublicKey = PUBKEY=
Endpoint = 1.2.3.4:51820
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
"#;
        let cfg = parse_conf(sample).expect("valid config");
        assert_eq!(cfg.mtu, Some(1320));
        assert!(cfg.asc.is_present());
        assert_eq!(cfg.asc.jc, Some(4));
        assert_eq!(cfg.endpoint, "1.2.3.4:51820");
    }
}
