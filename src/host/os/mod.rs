//! 운영체제(OS)별 샌드박스 런처 구현을 격리해 두고 현재 빌드 대상 OS 구현을 `sandbox_runner`로 재공개합니다.

#[cfg(windows)]
pub mod windows;
#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "macos")]
pub mod macos;

#[cfg(windows)]
pub use windows::wsl_runner as sandbox_runner;
#[cfg(target_os = "linux")]
pub use linux::native_runner as sandbox_runner;
#[cfg(target_os = "macos")]
pub use macos::sandbox_runner;
