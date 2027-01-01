//! macOS 호스트 전용 샌드박스 런처입니다.
//! 향후 Apple Virtualization.framework 또는 sandbox-exec 기반 격리 구현이 위치합니다.

use std::ffi::OsString;

pub use crate::host::folder_guard::{verify_folder, verify_profile};

/// 실행 중인 샌드박스 세션 상태 요약입니다.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerStatus {
    pub running: bool,
    pub active_revision: Option<u64>,
    pub container: Option<String>,
    pub message: Option<String>,
}

// macOS 샌드박스 CLI 진입점입니다.
pub fn run_cli(_args: impl IntoIterator<Item = OsString>) -> Result<i32, String> {
    Err("macOS sandbox runner is not implemented yet.".into())
}

// macOS 호스트에서 실행 중인 샌드박스 상태를 조회합니다.
pub fn check_container_status() -> Result<ContainerStatus, String> {
    Ok(ContainerStatus {
        running: false,
        active_revision: None,
        container: None,
        message: None,
    })
}

// macOS 호스트에서 실행 중인 샌드박스를 중지합니다.
pub fn stop_containers_locked() -> Result<(), String> {
    Ok(())
}
