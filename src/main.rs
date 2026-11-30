use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use iroh::SecretKey;
use iroh_proxy::client::{StatusReport, run_client};
use iroh_proxy::config::{
    default_status_socket_path, load_client_config, load_secret_key, load_server_config,
    write_secret_key,
};
use iroh_proxy::server::run_server;
use iroh_proxy::socks5::dial_via_socks5;
use std::net::SocketAddr;
use std::path::PathBuf;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "iroh-proxy",
    version,
    about = "One-way outbound SOCKS5 proxy over Iroh QUIC"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Generate a new Ed25519 secret key into a mode-0600 file and print only its public EndpointId.
    Keygen {
        /// Output path for the hex-encoded secret key (never printed to stdout).
        #[arg(long)]
        out: PathBuf,
        /// Overwrite an existing file.
        #[arg(long)]
        force: bool,
    },
    /// Print the public EndpointId for an existing secret key file.
    Pubkey {
        #[arg(long)]
        key_file: PathBuf,
    },
    /// Run the homelab gateway server.
    Server {
        #[arg(long)]
        config: PathBuf,
    },
    /// Run the local SOCKS5 + PAC client daemon.
    Client {
        #[arg(long)]
        config: PathBuf,
    },
    /// Bridge stdin/stdout to <host>:<port> through the running local SOCKS5 proxy (for SSH ProxyCommand).
    Dial {
        #[arg(long, default_value = "127.0.0.1:1080")]
        proxy: SocketAddr,
        host: String,
        port: u16,
    },
    /// Query status from the running local client daemon's Unix socket.
    Status {
        #[arg(long)]
        socket: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Command::Keygen { out, force } => {
            let key = generate_secret_key()?;
            write_secret_key(&out, &key, force)?;
            println!("{}", key.public());
            Ok(())
        }
        Command::Pubkey { key_file } => {
            let key = load_secret_key(&key_file)?;
            println!("{}", key.public());
            Ok(())
        }
        Command::Server { config } => {
            init_logging();
            let cfg = load_server_config(&config)?;
            run_server(cfg).await
        }
        Command::Client { config } => {
            init_logging();
            let cfg = load_client_config(&config)?;
            run_client(cfg).await
        }
        Command::Dial { proxy, host, port } => run_dial(proxy, &host, port).await,
        Command::Status { socket, json } => {
            let path = socket.unwrap_or_else(default_status_socket_path);
            run_status(&path, json).await
        }
    }
}

fn init_logging() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .compact()
        .init();
}

/// Generates a 32-byte Ed25519 SecretKey using Linux `getrandom(2)`.
fn generate_secret_key() -> Result<SecretKey> {
    let mut bytes = [0u8; 32];
    let mut filled = 0usize;
    while filled < bytes.len() {
        let rc = unsafe {
            libc::getrandom(
                bytes[filled..].as_mut_ptr() as *mut libc::c_void,
                bytes.len() - filled,
                0,
            )
        };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err).context("getrandom(2) failed");
        }
        filled += rc as usize;
    }
    Ok(SecretKey::from_bytes(&bytes))
}

async fn run_dial(proxy: SocketAddr, host: &str, port: u16) -> Result<()> {
    let stream = dial_via_socks5(proxy, host, port).await?;
    let (mut sock_read, mut sock_write) = stream.into_split();
    let mut stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();

    let up = async {
        let mut buf = [0u8; 16 * 1024];
        loop {
            match stdin.read(&mut buf).await {
                Ok(0) => {
                    let _ = sock_write.shutdown().await;
                    break;
                }
                Ok(n) => {
                    if sock_write.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    };

    let down = async {
        let mut buf = [0u8; 16 * 1024];
        loop {
            match sock_read.read(&mut buf).await {
                Ok(0) => {
                    let _ = stdout.flush().await;
                    break;
                }
                Ok(n) => {
                    if stdout.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                    let _ = stdout.flush().await;
                }
                Err(_) => break,
            }
        }
    };

    tokio::join!(up, down);
    Ok(())
}

async fn run_status(path: &std::path::Path, as_json: bool) -> Result<()> {
    let mut stream = UnixStream::connect(path)
        .await
        .with_context(|| format!("failed to connect to status socket {}", path.display()))?;
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await?;
    let report: StatusReport =
        serde_json::from_slice(&buf).context("failed to parse status JSON")?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("connected:      {}", report.connected);
        println!("server_id:      {}", report.server_id);
        println!("path:           {}", report.path_kind);
        if let Some(rtt) = report.rtt_ms {
            println!("rtt_ms:         {rtt}");
        }
        println!("active_streams: {}", report.active_streams);
        println!("total_streams:  {}", report.total_streams);
        println!("tx_bytes:       {}", report.tx_bytes);
        println!("rx_bytes:       {}", report.rx_bytes);
        println!("uptime_secs:    {}", report.uptime_secs);
        if let Some(err) = report.last_error {
            println!("last_error:     {err}");
        }
    }
    Ok(())
}
