//! Linux 호스트 전용 샌드박스 런처입니다.
//! Linux는 WSL 없이 커널 네임스페이스(unshare + pivot_root)를 직접 사용할 수 있습니다.

use std::ffi::OsString;

pub use crate::host::folder_guard::{verify_folder, verify_profile};

/// 실행 중인 샌드박스 세션 상태 요약입니다.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerStatus {
    pub running: bool,
    pub active_revision: Option<u64>,
    pub message: Option<String>,
}

// Linux 네이티브 커널 샌드박스 CLI 진입점입니다.
pub fn run_cli(_args: impl IntoIterator<Item = OsString>) -> Result<i32, String> {
    Err("Linux native namespace runner is not implemented yet; use workspace-mcp-server --wsl-sandbox inside a Linux namespace.".into())
}

// Linux 호스트에서 실행 중인 샌드박스 상태를 조회합니다.
pub fn check_container_status() -> Result<ContainerStatus, String> {
    Ok(ContainerStatus {
        running: false,
        active_revision: None,
        message: None,
    })
}

// Linux 호스트에서 실행 중인 샌드박스를 중지합니다.
pub fn stop_containers_locked() -> Result<(), String> {
    Ok(())
}
