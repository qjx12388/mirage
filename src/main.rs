use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};
use tracing_subscriber::EnvFilter;

use mirage::config::{ClientConfig, ServerConfig, generate_psk};
use mirage::export::{export_mihomo, export_sing_box, export_uri, export_xray};
use mirage::uri::MirageUri;
use mirage::{client, server};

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
    },
    /// Parse a `mirage://` share URI and emit a client.toml configuration
    Import {
        uri: String,
        #[arg(short, long)]
        output: Option<PathBuf>,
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
        Commands::Export { config, format } => ClientConfig::load(&config).and_then(|cfg| {
            match format {
                ExportFormat::Uri => println!("{}", export_uri(&cfg)?),
                ExportFormat::SingBox => println!("{}", export_sing_box(&cfg)?),
                ExportFormat::Mihomo => println!("{}", export_mihomo(&cfg)?),
                ExportFormat::Xray => println!("{}", export_xray(&cfg)?),
                ExportFormat::All => {
                    println!("=== uri ===");
                    println!("{}", export_uri(&cfg)?);
                    println!("\n=== sing-box (native) ===");
                    println!("{}", export_sing_box(&cfg)?);
                    println!("\n=== mihomo (native) ===");
                    println!("{}", export_mihomo(&cfg)?);
                    println!("\n=== xray (native) ===");
                    println!("{}", export_xray(&cfg)?);
                }
            }
            Ok(())
        }),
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
