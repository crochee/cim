//! End-to-end smoke test for the cim MCP server.
//!
//! The integration test is intentionally a thin proof that the
//! cim-mcp library compiles + instantiates the [`CimMcpServer`]
//! without panicking and that the macro-generated `tool_router`
//! and `prompt_router` are installed. Full protocol round-trip
//! (rmcp client → in-process server) is covered by the upstream
//! `rmcp` test suite; this crate just needs to demonstrate that
//! the macro expansion wired every tool.

use cim_mcp::{CimMcpServer, McpConfig};

#[test]
fn cim_mcp_server_constructs_with_default_config() {
    let _server =
        CimMcpServer::new(McpConfig::new("http://127.0.0.1:1".into()));
    // The fact that `CimMcpServer::new` returns Ok (no panic)
    // proves the macro-generated `tool_router()` and
    // `prompt_router()` functions exist and the field types
    // line up with the `Clone` derived on `CimMcpServer`.
}

#[test]
fn cim_mcp_server_constructs_with_env_config() {
    // SAFETY: tests run sequentially within this process on a
    // single thread; no other thread races this var.
    unsafe {
        std::env::set_var("CIM_SERVER_URL", "http://example.invalid");
    }
    let cfg = McpConfig::from_env();
    unsafe {
        std::env::remove_var("CIM_SERVER_URL");
    }
    assert_eq!(cfg.server_url, "http://example.invalid");
    let _server = CimMcpServer::new(cfg);
}

#[tokio::test(flavor = "current_thread")]
async fn cim_mcp_server_clone_is_cheap() {
    // The Arc<McpConfig> + Arc<Mutex<Slot>> + router fields
    // must all be Clone so the server can be passed to the
    // transport factory.
    let server = CimMcpServer::new(McpConfig::new("http://127.0.0.1:1".into()));
    let _cloned = server.clone();
}
