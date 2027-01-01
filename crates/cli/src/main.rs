use std::fs;
use std::path::PathBuf;

use clap::{Parser, Subcommand};
use rtctl_core::DeviceInfo;

#[derive(Parser)]
#[command(name = "rtctl", version, about = "Smart router & AmneziaWG configuration assistant")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Parse and validate an AmneziaWG / WireGuard `.conf` file.
    Parse {
        /// Path to `.conf` file
        file: PathBuf,
    },
    /// Generate a dry-run Keenetic CLI plan for an AmneziaWG config.
    Plan {
        /// Path to `.conf` file
        file: PathBuf,
        /// Router model name (e.g. "Keenetic Start", "Keenetic Ultra")
        #[arg(long, default_value = "Keenetic")]
        model: String,
        /// WireGuard interface name on Keenetic
        #[arg(long, default_value = "Wireguard0")]
        iface: String,
    },
    /// Summarize IPv4 CIDR routes to reduce CPU load on weak routers.
    OptimizeRoutes {
        /// Path to text file with one IP/CIDR per line
        file: PathBuf,
        /// Router model name for route budget warning
        #[arg(long, default_value = "Keenetic Start")]
        model: String,
    },
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Parse { file } => {
            let content = fs::read_to_string(file)?;
            let cfg = rtctl_amnezia::parse_conf(&content)?;
            println!("{}", serde_json::to_string_pretty(&cfg)?);
        }
        Commands::Plan { file, model, iface } => {
            let content = fs::read_to_string(file)?;
            let cfg = rtctl_amnezia::parse_conf(&content)?;
            let tier = rtctl_keenetic::classify_tier(&model);
            let device = DeviceInfo {
                vendor: "Keenetic".into(),
                model,
                os_version: "4.x".into(),
                tier,
            };
            let plan = rtctl_keenetic::plan_amnezia(&device, &iface, &cfg);
            println!("{}", plan.description);
            for w in &plan.warnings {
                println!("WARNING: {w}");
            }
            for cmd in &plan.commands {
                println!("  {cmd}");
            }
        }
        Commands::OptimizeRoutes { file, model } => {
            let content = fs::read_to_string(file)?;
            let lines: Vec<String> = content.lines().map(|l| l.to_string()).collect();
            let before = lines.iter().filter(|l| !l.trim().is_empty() && !l.trim().starts_with('#')).count();
            let summarized = rtctl_keenetic::summarize_ipv4_cidrs(&lines);
            let tier = rtctl_keenetic::classify_tier(&model);
            let budget = tier.recommended_route_budget();

            eprintln!("{model} ({tier:?}): {before} -> {} routes (budget: {budget})", summarized.len());
            if summarized.len() > budget {
                eprintln!("WARNING: route count exceeds recommended budget for {model}!");
            }
            for cidr in summarized {
                println!("{cidr}");
            }
        }
    }

    Ok(())
}
