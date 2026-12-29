//! Workspace MCP 코어 라이브러리입니다.
//! 호스트 PC 실행 영역(`host`)과 Linux 컨테이너 내부 영역(`container`)을 명확히 분리합니다.

pub mod host;
#[cfg(target_os = "linux")]
pub mod container;
