//! Workspace MCP 데스크톱 관리자 라이브러리입니다.
//! 각 공유 관심사별로 단일 소유자(SPM)를 둡니다:
//! - `workspace_manager`: 공유 폴더·프로필 상태 관리
//! - `remote_tunnel`: Cloudflare Tunnel 및 로컬 HTTP 브리지 관리
//! - `language`: 다국어 사전 및 OS 언어 감지 관리
//! - `desktop_app`: Tauri 창·시스템 트레이·IPC 명령 허브

#[cfg(feature = "desktop-app")]
pub mod desktop_app;
pub mod language;
#[cfg(feature = "desktop-app")]
pub mod remote_tunnel;
pub mod workspace_manager;
