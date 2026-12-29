//! 단일 실행 파일 진입점입니다.
//! 인자 없이 실행하면 GUI 관리 앱을 열고, `--profile-id default`로 실행하면 창 없이 MCP stdio 런처로 동작합니다.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

use std::ffi::OsString;

fn main() {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    if args.is_empty() || is_macos_launch_arg(&args) {
        desktop_workspace_mcp::desktop_app::run();
        return;
    }
    if args.as_slice() == ["--profile-id", "default"] {
        match workspace_mcp::host::sandbox_runner::run_cli(args) {
            Ok(code) => std::process::exit(code),
            Err(reason) => {
                eprintln!("desktop-workspace-mcp: {reason}");
                std::process::exit(1);
            }
        }
    }
    eprintln!("Usage: desktop-workspace-mcp [--profile-id default]\nNo arguments opens the native manager. The single accepted argument pair starts a local managed MCP stdio session.");
    if !(args.as_slice() == ["--help"] || args.as_slice() == ["-h"]) {
        std::process::exit(2);
    }
}

// macOS Finder 실행 시 전달되는 `-psn_*` 인자인지 판별합니다.
fn is_macos_launch_arg(args: &[OsString]) -> bool {
    cfg!(target_os = "macos")
        && args.len() == 1
        && args[0]
            .to_str()
            .and_then(|s| s.strip_prefix("-psn_"))
            .is_some_and(|s| !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit() || c == b'_'))
}
