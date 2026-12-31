use std::io::IsTerminal;
use std::net::SocketAddr;
use std::sync::Arc;

use ares_backend::app::{AppState, router};
use ares_backend::config::Config;
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "ares-backend", about = "ARES SOAR backend")]
struct Cli {
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create an admin account. Reads the password from a prompt or the first line of stdin.
    CreateAdmin {
        #[arg(long)]
        username: String,
        /// Create another admin even if one already exists.
        #[arg(long)]
        force: bool,
    },
}

#[tokio::main]
async fn main() {
    dotenvy::dotenv().ok();
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    if let Err(e) = run(Cli::parse()).await {
        tracing::error!("{e:#}");
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}

async fn run(cli: Cli) -> anyhow::Result<()> {
    let config = Arc::new(Config::from_env()?);
    ares_backend::db::migrate(&config.migration_database_url).await?;
    let state = AppState::connect(config.clone()).await?;

    if let Some(Cmd::CreateAdmin { username, force }) = cli.cmd {
        let password = if std::io::stdin().is_terminal() {
            rpassword::prompt_password("Password: ")?
        } else {
            let mut line = String::new();
            std::io::stdin().read_line(&mut line)?;
            line.trim_end_matches(['\r', '\n']).to_string()
        };
        let id = ares_backend::cli::create_admin(&state.db, &username, &password, force)
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        println!("created admin {username} ({id})");
        return Ok(());
    }

    let addr = SocketAddr::new(config.host, config.port);
    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::info!(%addr, "ares-backend listening");
    ares_backend::playbook_runner::spawn(state.clone());
    ares_backend::auto_incidents::spawn(state.clone());
    ares_backend::notifications::spawn(state.clone());
    axum::serve(
        listener,
        router(state).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;
    Ok(())
}
