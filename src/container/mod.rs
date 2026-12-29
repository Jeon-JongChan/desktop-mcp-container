//! Linux 컨테이너/WSL2 내부에서만 실행되는 샌드박스 검증·파일 접근·MCP 프로토콜 모듈입니다.

pub mod file_access;
pub mod mcp_protocol;
pub mod sandbox;
pub mod sandbox_check;
