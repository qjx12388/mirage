use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};
use tracing_subscriber::EnvFilter;

use mirage::config::{ClientConfig, ServerConfig, TailscaleConfig, generate_psk};
use mirage::export::{
    export_mihomo_with_options, export_sing_box_with_options, export_uri, export_xray_with_options,
};
use mirage::tailscale::TailscaleBridge;
use mirage::uri::MirageUri;
use mirage::{MirageError, client, server};
use tokio_util::sync::CancellationToken;

#[derive(Parser)]
#[command(
    name = "mirage",
    version,
    about = "Mirage v2: custom high-randomness anti-DPI TCP/UDP proxy protocol"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate a 256-bit base64url pre-shared key
    Keygen,
    /// Run the Mirage server (deploy on remote VPS)
    Server {
        #[arg(short, long)]
        config: PathBuf,
    },
    /// Run the Mirage client (system-wide TUN)
    Client {
        #[arg(short, long)]
        config: PathBuf,
        /// Override config and automatically install/cleanup IPv4 split-default routes
        #[arg(long)]
        auto_route: bool,
    },
    /// Export native Mirage v2 share URI and third-party outbound configurations
    Export {
        #[arg(short, long)]
        config: PathBuf,
        #[arg(short, long, value_enum, default_value = "all")]
        format: ExportFormat,
        /// Include sensitive Tailscale auth_key values instead of redacting them
        #[arg(long)]
        include_secrets: bool,
    },
    /// Manage the embedded Tailscale/Headscale tailnet node
    Tailscale {
        #[command(subcommand)]
        action: TailscaleAction,
    },
    /// Parse a `mirage://` share URI and emit a client.toml configuration
    Import {
        uri: String,
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum TailscaleAction {
    /// Show Tailnet backend state, self IPs, MagicDNS suffix, and accepted routes
    Status {
        #[arg(short, long)]
        config: PathBuf,
    },
    /// Start Tailnet login and print AuthURL until node reaches Running
    Login {
        #[arg(short, long)]
        config: PathBuf,
    },
    /// List peers visible in the current Tailnet
    Peers {
        #[arg(short, long)]
        config: PathBuf,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum ExportFormat {
    Uri,
    SingBox,
    Mihomo,
    Xray,
    All,
}

#[tokio::main]
async fn main() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();

    let cli = Cli::parse();
    let res = match cli.command {
        Commands::Keygen => match generate_psk() {
            Ok(psk) => {
                println!("{psk}");
                Ok(())
            }
            Err(e) => Err(e),
        },
        Commands::Server { config } => match ServerConfig::load(&config) {
            Ok(cfg) => server::run_server(cfg).await,
            Err(e) => Err(e),
        },
        Commands::Client { config, auto_route } => match ClientConfig::load(&config) {
            Ok(cfg) => client::run_client(cfg, auto_route).await,
            Err(e) => Err(e),
        },
        Commands::Export {
            config,
            format,
            include_secrets,
        } => ClientConfig::load(&config).and_then(|cfg| {
            match format {
                ExportFormat::Uri => println!("{}", export_uri(&cfg)?),
                ExportFormat::SingBox => {
                    println!("{}", export_sing_box_with_options(&cfg, include_secrets)?)
                }
                ExportFormat::Mihomo => {
                    println!("{}", export_mihomo_with_options(&cfg, include_secrets)?)
                }
                ExportFormat::Xray => {
                    println!("{}", export_xray_with_options(&cfg, include_secrets)?)
                }
                ExportFormat::All => {
                    println!("=== uri ===");
                    println!("{}", export_uri(&cfg)?);
                    println!("\n=== sing-box (native) ===");
                    println!("{}", export_sing_box_with_options(&cfg, include_secrets)?);
                    println!("\n=== mihomo (native) ===");
                    println!("{}", export_mihomo_with_options(&cfg, include_secrets)?);
                    println!("\n=== xray (native) ===");
                    println!("{}", export_xray_with_options(&cfg, include_secrets)?);
                }
            }
            Ok(())
        }),
        Commands::Tailscale { action } => run_tailscale_cli(action).await,
        Commands::Import { uri, output } => MirageUri::parse(&uri).and_then(|parsed| {
            let cfg = parsed.into_client_config();
            let rendered = toml::to_string_pretty(&cfg)
                .map_err(|e| mirage::MirageError::Config(format!("TOML serialize failed: {e}")))?;
            if let Some(path) = output {
                #[cfg(unix)]
                {
                    use std::io::Write;
                    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
                    let mut f = std::fs::OpenOptions::new()
                        .write(true)
                        .create(true)
                        .truncate(true)
                        .mode(0o600)
                        .open(&path)?;
                    f.write_all(rendered.as_bytes())?;
                    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
                }
                #[cfg(not(unix))]
                std::fs::write(&path, &rendered)?;
                println!("wrote {}", path.display());
            } else {
                print!("{rendered}");
            }
            Ok(())
        }),
    };

    if let Err(e) = res {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

fn load_tailscale_config(path: &PathBuf) -> mirage::Result<TailscaleConfig> {
    if let Ok(cfg) = ClientConfig::load(path) {
        return Ok(cfg.tailscale);
    }
    if let Ok(cfg) = ServerConfig::load(path) {
        return Ok(cfg.tailscale);
    }
    Err(MirageError::Config(format!(
        "failed to load '{}' as ClientConfig or ServerConfig",
        path.display()
    )))
}

async fn run_tailscale_cli(action: TailscaleAction) -> mirage::Result<()> {
    let config_path = match &action {
        TailscaleAction::Status { config }
        | TailscaleAction::Login { config }
        | TailscaleAction::Peers { config } => config,
    };
    let ts_cfg = load_tailscale_config(config_path)?;
    if !ts_cfg.enabled {
        return Err(MirageError::Config(format!(
            "[tailscale].enabled is false in {}",
            config_path.display()
        )));
    }
    let shutdown = CancellationToken::new();
    let bridge = TailscaleBridge::start(ts_cfg, None, shutdown.clone()).await?;
    let res = match action {
        TailscaleAction::Status { .. } => {
            let st = bridge.fetch_status().await?;
            println!("state: {}", st.backend_state);
            println!("self_ips: {}", st.self_ips.join(", "));
            if !st.magic_dns_suffix.is_empty() {
                println!("magic_dns_suffix: {}", st.magic_dns_suffix);
            }
            if !st.accepted_subnets.is_empty() {
                println!("accepted_subnets: {}", st.accepted_subnets.join(", "));
            }
            if !st.exit_node_id.is_empty() {
                println!("exit_node_id: {}", st.exit_node_id);
            }
            println!("peers: {}", st.peers.len());
            if !st.auth_url.is_empty() {
                println!("auth_url: {}", st.auth_url);
            }
            Ok(())
        }
        TailscaleAction::Peers { .. } => {
            let st = bridge.fetch_status().await?;
            for p in st.peers {
                let state = if p.online { "online" } else { "offline" };
                let exit = if p.exit_node {
                    " [exit:active]"
                } else if p.exit_node_option {
                    " [exit:available]"
                } else {
                    ""
                };
                println!(
                    "{}\t{}\t{}\t{}{}",
                    p.hostname,
                    p.dns_name,
                    p.tailscale_ips.join(","),
                    state,
                    exit
                );
            }
            Ok(())
        }
        TailscaleAction::Login { .. } => {
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(120);
            let mut printed_url = String::new();
            loop {
                let st = bridge.fetch_status().await?;
                if st.backend_state == "Running" {
                    println!("Tailscale is Running (ips: {})", st.self_ips.join(", "));
                    break Ok(());
                }
                if !st.auth_url.is_empty() && st.auth_url != printed_url {
                    println!("Open in browser to authenticate: {}", st.auth_url);
                    printed_url = st.auth_url;
                }
                if tokio::time::Instant::now() >= deadline {
                    break Err(MirageError::Routing(format!(
                        "timed out waiting for Tailscale login (state={})",
                        st.backend_state
                    )));
                }
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            }
        }
    };
    shutdown.cancel();
    bridge.shutdown().await;
    res
}
