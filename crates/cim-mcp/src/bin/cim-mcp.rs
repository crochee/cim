//! `cim-mcp` binary entry point.
//!
//! Subcommands:
//!
//! - `stdio` (default) — serve over stdin/stdout so an MCP client
//!   can launch us as a child process. Configure the upstream
//!   server with `CIM_SERVER_URL` (default `http://localhost:30050`).
//! - `streamable-http` — bind a TCP listener, mount `/mcp`, and
//!   serve the `2026-07-28` stateless Streamable HTTP transport.
//!   Args: `--addr 127.0.0.1:30060` (default) and the same env
//!   override.

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{Context as _, Result};
use cim_mcp::{CimMcpServer, McpConfig};
use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(
    name = "cim-mcp",
    version,
    about = "Model Context Protocol server for the cim identity & access management platform"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Serve over stdin/stdout (the default if no subcommand is
    /// given). Used by Claude Code / Cursor / Zed / any MCP
    /// client that launches the server as a child process.
    Stdio,
    /// Serve the 2026-07-28 stateless Streamable HTTP transport on
    /// `/mcp`. Useful when the MCP client (or a proxy in front
    /// of it) talks to the server over the network.
    StreamableHttp {
        /// Bind address — default `127.0.0.1:30060`.
        #[arg(long, default_value = "127.0.0.1:30060")]
        addr: SocketAddr,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let config = McpConfig::from_env();
    let server = Arc::new(CimMcpServer::new(config));

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("tokio runtime")?;

    match cli.command.unwrap_or(Command::Stdio) {
        Command::Stdio => {
            runtime.block_on(async move { cim_mcp::serve_stdio(server).await })
        }
        Command::StreamableHttp { addr } => runtime.block_on(async move {
            cim_mcp::serve_streamable_http(server, addr).await
        }),
    }
}
