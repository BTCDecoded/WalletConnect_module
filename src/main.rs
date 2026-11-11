use anyhow::{Context, Result};
use blvm_wallet_gateway::server::ElectrumServer;
use blvm_wallet_gateway::{Config, Gateway};
use std::path::PathBuf;
use std::time::Duration;

fn parse_args() -> Result<Option<PathBuf>> {
    let mut args = std::env::args().skip(1);
    let mut config = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--config" => config = Some(PathBuf::from(args.next().context("--config needs a file")?)),
            "--version" | "-V" => {
                println!("blvm-wallet-gateway {}", env!("CARGO_PKG_VERSION"));
                return Ok(None);
            }
            "--help" | "-h" => {
                println!("usage: blvm-wallet-gateway --config <file>");
                return Ok(None);
            }
            other => anyhow::bail!("unknown argument {other}"),
        }
    }
    Ok(Some(config.context("usage: blvm-wallet-gateway --config <file>")?))
}

async fn wait_for_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    let mut term = signal(SignalKind::terminate()).expect("SIGTERM handler");
    let mut int = signal(SignalKind::interrupt()).expect("SIGINT handler");
    tokio::select! {
        _ = term.recv() => {}
        _ = int.recv() => {}
    }
}

fn main() -> Result<()> {
    let Some(path) = parse_args()? else {
        return Ok(());
    };
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    let config = Config::load(&path)?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let result = runtime.block_on(async {
        let gateway = Gateway::start(config)?;
        let server = ElectrumServer::spawn(
            gateway.chain(),
            gateway.shared(),
            gateway.config().electrum.clone(),
        );
        tracing::info!("blvm-wallet-gateway {} started", env!("CARGO_PKG_VERSION"));
        wait_for_signal().await;
        tracing::info!("stopping");
        server.stop().await;
        gateway.shutdown().await;
        Ok::<(), anyhow::Error>(())
    });
    runtime.shutdown_timeout(Duration::from_secs(3));
    result
}
