//! Linux 샌드박스 전용 MCP 서버 진입점입니다.
//! WSL2 모드(`--wsl-sandbox`)에서는 Linux 네임스페이스·pivot_root·비권한 강등을 직접 수행한 뒤 MCP 서버를 실행합니다.

#[cfg(target_os = "linux")]
fn run() -> Result<(), String> {
    use std::{env, io, path::Path};
    use workspace_mcp::container::{
        file_access::FileAccess, mcp_protocol, sandbox, sandbox_check,
    };

    let mut args = env::args_os().skip(1).peekable();
    if args.peek().is_some_and(|a| a == "--wsl-sandbox") {
        args.next();
        let plan = sandbox::parse_args(args)?;
        // 승인된 폴더만 남기고 호스트 루트(/mnt/c, /mnt/d 등)와 네트워크를 완전히 차단합니다.
        sandbox::enter_sandbox(&plan)?;
        let stdin = io::stdin();
        let stdout = io::stdout();
        let output = io::BufWriter::new(stdout.lock());
        return match plan {
            sandbox::WslPlan::Legacy { writable, .. } => {
                let files = FileAccess::open(Path::new("/workspace"), writable)?;
                mcp_protocol::serve(&files, writable, stdin.lock(), output)
            }
            sandbox::WslPlan::Profile(binds) => {
                let mut scopes = Vec::with_capacity(binds.len());
                for b in binds {
                    let root = Path::new("/workspaces").join(&b.grant.id);
                    let files = FileAccess::open(&root, b.grant.writable)?;
                    scopes.push((b.grant, files));
                }
                mcp_protocol::serve_profile(&scopes, stdin.lock(), output)
            }
        }
        .map_err(|e| format!("stdio error: {e}"));
    }

    let Some(layout) = sandbox_check::Layout::parse(args)? else {
        eprintln!("{}", sandbox_check::USAGE);
        return Ok(());
    };
    sandbox_check::check(&layout)?;
    let stdin = io::stdin();
    let stdout = io::stdout();
    let output = io::BufWriter::new(stdout.lock());
    match layout {
        sandbox_check::Layout::Legacy { writable } => {
            let files = FileAccess::open(Path::new("/workspace"), writable)?;
            mcp_protocol::serve(&files, writable, stdin.lock(), output)
        }
        sandbox_check::Layout::Profile(grants) => {
            let mut scopes = Vec::with_capacity(grants.len());
            for grant in grants {
                let root = Path::new("/workspaces").join(&grant.id);
                let files = FileAccess::open(&root, grant.writable)?;
                scopes.push((grant, files));
            }
            mcp_protocol::serve_profile(&scopes, stdin.lock(), output)
        }
    }
    .map_err(|e| format!("stdio error: {e}"))
}

#[cfg(target_os = "linux")]
fn main() {
    if let Err(message) = run() {
        eprintln!("workspace-mcp-server: {message}");
        std::process::exit(1);
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("workspace-mcp-server requires a Linux WSL2 sandbox. Start workspace-mcp-manager on Windows.");
    std::process::exit(1);
}
