//! Workspace MCP 코어 라이브러리입니다.
//! 호스트 PC 실행 영역(`host`)과 Linux 컨테이너 내부 영역(`container`)을 명확히 분리합니다.

pub mod host;
#[cfg(target_os = "linux")]
pub mod container;

/// 명시한 충돌 검사 조건이 문자열이 아니면 무조건 쓰기로 처리하지 않습니다.
pub fn expected_sha256(value: Option<&serde_json::Value>) -> Result<Option<&str>, String> {
    value
        .map(|v| v.as_str().ok_or_else(|| "'expected_sha256' must be a string.".to_owned()))
        .transpose()
}

/// 미리보기 옵션을 생략한 경우에만 실제 적용을 기본값으로 사용합니다.
pub fn parse_dry_run(value: Option<&serde_json::Value>) -> Result<bool, String> {
    match value {
        None => Ok(false),
        Some(v) => v.as_bool().ok_or_else(|| "'dry_run' must be a boolean.".into()),
    }
}
