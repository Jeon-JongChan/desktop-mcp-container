//! Linux 호스트 전용 샌드박스 런처입니다.
//! Linux는 WSL 없이 커널 네임스페이스(unshare + pivot_root)를 직접 실행합니다.

use crate::container::file_access::FileAccess;
use crate::container::mcp_protocol;
use crate::container::sandbox::{self, WslBind, WslPlan};
use crate::container::sandbox_check::Grant;
use crate::host::folder_guard;
use crate::host::profile_store as profile;
use std::ffi::OsString;
use std::io;
use std::path::Path;

pub use crate::host::folder_guard::{verify_folder, verify_profile};

/// 실행 중인 샌드박스 세션 상태 요약입니다.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerStatus {
    pub running: bool,
    pub active_revision: Option<u64>,
    pub container: Option<String>,
    pub message: Option<String>,
}

/// Linux 호스트에서 승인된 프로필/레거시 인자를 검증하고 커널 네임스페이스 샌드박스로 MCP 서버를 실행합니다.
pub fn run_cli(args: impl IntoIterator<Item = OsString>) -> Result<i32, String> {
    let args: Vec<OsString> = args.into_iter().collect();
    let plan = if args.len() == 2 && args[0] == "--profile-id" && args[1] == "default" {
        let _session_lock = profile::session_lock()?;
        let roots = {
            let _gate = profile::gate()?;
            if !profile::manager_is_live()? {
                return Err("desktop manager is not running; open the manager to allow access".into());
            }
            let p = profile::load()?;
            if !p.enabled || p.workspaces.is_empty() {
                return Err("profile not armed; approve the folders in the desktop manager".into());
            }
            folder_guard::prepare_roots(&p)?
        };
        let binds = roots
            .into_iter()
            .map(|r| WslBind {
                host_wsl_path: r.path,
                grant: Grant {
                    id: r.id,
                    alias: r.alias,
                    writable: r.write,
                },
            })
            .collect();
        WslPlan::Profile(binds)
    } else {
        let Some(opts) = folder_guard::parse(args)? else {
            eprintln!("{}", folder_guard::USAGE);
            return Ok(0);
        };
        let home = folder_guard::home_directory()?;
        let dir = folder_guard::workspace(&opts.directory, &home)?;
        folder_guard::check_native_fs(&dir)?;
        folder_guard::scan_workspace_tree(&dir)?;
        WslPlan::Legacy {
            host_wsl_path: dir,
            writable: opts.write,
        }
    };

    sandbox::enter_sandbox(&plan)?;
    let stdin = io::stdin();
    let stdout = io::stdout();
    let output = io::BufWriter::new(stdout.lock());
    match plan {
        WslPlan::Legacy { writable, .. } => {
            let fs = FileAccess::open(Path::new("/workspace"), writable)?;
            mcp_protocol::serve(&fs, writable, stdin.lock(), output)
                .map_err(|e| format!("stdio error: {e}"))?;
        }
        WslPlan::Profile(binds) => {
            let mut scopes = Vec::with_capacity(binds.len());
            for b in binds {
                let root = Path::new("/workspaces").join(&b.grant.id);
                let fs = FileAccess::open(&root, b.grant.writable)?;
                scopes.push((b.grant, fs));
            }
            mcp_protocol::serve_profile(&scopes, stdin.lock(), output)
                .map_err(|e| format!("stdio error: {e}"))?;
        }
    }
    Ok(0)
}

/// Linux 호스트에서 실행 중인 샌드박스 상태를 조회합니다.
pub fn check_container_status() -> Result<ContainerStatus, String> {
    Ok(ContainerStatus {
        running: false,
        active_revision: None,
        container: None,
        message: None,
    })
}

/// Linux 호스트에서 실행 중인 샌드박스를 중지합니다.
pub fn stop_containers_locked() -> Result<(), String> {
    Ok(())
}
