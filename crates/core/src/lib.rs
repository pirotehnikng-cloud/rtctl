use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum RtError {
    #[error("configuration error: {0}")]
    Config(String),
    #[error("connection error: {0}")]
    Connection(String),
    #[error("verification failed: {0}")]
    Verification(String),
    #[error("unsupported operation: {0}")]
    Unsupported(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RouterTier {
    /// Entry-level routers with limited CPU/RAM (e.g., Keenetic Start, Lite, City, Air).
    Low,
    /// Mid-range routers (e.g., Speedster, Viva, Extra, Hopper).
    Mid,
    /// High-performance routers (e.g., Peak, Ultra, Titan, Giga).
    High,
}

impl RouterTier {
    /// Recommended upper bound for static IPv4 routes before suggesting policy routing or CIDR aggregation.
    pub fn recommended_route_budget(self) -> usize {
        match self {
            RouterTier::Low => 300,
            RouterTier::Mid => 1500,
            RouterTier::High => 5000,
        }
    }

    /// Recommended upper bound for DNS-proxy FQDN domains to prevent CPU overload on weak routers.
    pub fn recommended_dns_budget(self) -> usize {
        match self {
            RouterTier::Low => 150,
            RouterTier::Mid => 600,
            RouterTier::High => 1500,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceInfo {
    pub vendor: String,
    pub model: String,
    pub os_version: String,
    pub tier: RouterTier,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupSnapshot {
    pub id: String,
    pub device_model: String,
    pub created_at: String,
    pub raw_config: String,
}

/// Planned configuration change (dry-run before applying to the router).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChangePlan {
    pub description: String,
    pub commands: Vec<String>,
    pub warnings: Vec<String>,
}
