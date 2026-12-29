//! 호스트 측 CLI 진입점입니다. 실제 MCP 서버는 항상 OS별 격리 샌드박스 내부에서만 실행됩니다.
use workspace_mcp::host::sandbox_runner;

fn main() {
    match sandbox_runner::run_cli(std::env::args_os().skip(1)) {
        Ok(code) => std::process::exit(code),
        Err(message) => {
            // stdout은 샌드박스에서 전달되는 MCP JSON-RPC 메시지 전용으로 유지합니다.
            eprintln!("desktop-workspace-mcp: {message}");
            std::process::exit(2);
        }
    }
}
