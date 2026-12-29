//! 호스트 PC에서 실행되는 공통 보안 검증·프로필 저장소 및 OS별 샌드박스 런처 모듈입니다.
//! 호출자는 OS에 관계없이 `host::sandbox_runner` 공통 인터페이스를 사용합니다.

pub mod folder_guard;
pub mod os;
pub mod profile_store;

pub use os::sandbox_runner;
