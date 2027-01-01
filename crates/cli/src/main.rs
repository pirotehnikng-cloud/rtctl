use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;

use clap::{Parser, Subcommand};
use rtctl_core::DeviceInfo;

#[derive(Parser)]
#[command(name = "rtctl", version, about = "Smart router & AmneziaWG configuration assistant")]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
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
        Some(cmd) => run_command(cmd)?,
        None => run_interactive_menu()?,
    }

    Ok(())
}

fn run_command(command: Commands) -> Result<(), Box<dyn std::error::Error>> {
    match command {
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

fn prompt(label: &str) -> io::Result<String> {
    print!("{label}");
    io::stdout().flush()?;
    let mut input = String::new();
    io::stdin().read_line(&mut input)?;
    Ok(input.trim().trim_matches('"').to_string())
}

fn run_interactive_menu() -> Result<(), Box<dyn std::error::Error>> {
    println!(
        r#"
   ╭────────────────────╮
   │   ◆──╮   ╭──► VPN  │   rtctl v{}
   │      ├───┤         │   Smart router & AmneziaWG assistant
   │   ◆──╯   ╰──► ISP  │
   ╰────────────────────╯"#,
        env!("CARGO_PKG_VERSION")
    );

    loop {
        println!();
        println!("Выберите действие:");
        println!("  1) Разобрать конфиг AmneziaWG / WireGuard (.conf)");
        println!("  2) Построить план команд для Keenetic (dry-run)");
        println!("  3) Оптимизировать список маршрутов (IPv4 CIDR)");
        println!("  0) Выход");

        let choice = prompt("\n> ")?;
        let result = match choice.as_str() {
            "1" => {
                let file = prompt("Путь к .conf файлу: ")?;
                run_command(Commands::Parse { file: PathBuf::from(file) })
            }
            "2" => {
                let file = prompt("Путь к .conf файлу: ")?;
                let model = prompt("Модель роутера [Keenetic Start]: ")?;
                let iface = prompt("Имя интерфейса [Wireguard0]: ")?;
                run_command(Commands::Plan {
                    file: PathBuf::from(file),
                    model: if model.is_empty() { "Keenetic Start".into() } else { model },
                    iface: if iface.is_empty() { "Wireguard0".into() } else { iface },
                })
            }
            "3" => {
                let file = prompt("Путь к файлу со списком IP/CIDR: ")?;
                let model = prompt("Модель роутера [Keenetic Start]: ")?;
                run_command(Commands::OptimizeRoutes {
                    file: PathBuf::from(file),
                    model: if model.is_empty() { "Keenetic Start".into() } else { model },
                })
            }
            "0" | "q" | "exit" => break,
            _ => {
                println!("Неизвестный пункт меню. Введите 1, 2, 3 или 0.");
                Ok(())
            }
        };

        if let Err(err) = result {
            eprintln!("Ошибка: {err}");
        }
    }

    Ok(())
}
