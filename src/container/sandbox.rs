//! Docker 없이 WSL2(Linux 커널)에서 직접 컨테이너 수준의 격리를 구성하는 모듈입니다.
//! 1) 마운트·네트워크 네임스페이스 분리(unshare)
//! 2) 임시 tmpfs 새 루트 생성 및 승인된 폴더만 RO/RW bind-mount
//! 3) pivot_root + 기존 루트(/mnt/c, /mnt/d 포함) 완전 분리(umount2 MNT_DETACH)
//! 4) 비권한 사용자(65532:65532) 및 PR_SET_NO_NEW_PRIVS 강등

use crate::container::sandbox_check::{Grant, MAX_GRANTS};
use std::ffi::{CString, OsStr, OsString};
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

const NOBODY: u32 = 65532;
const PR_SET_NO_NEW_PRIVS: libc::c_int = 38;

/// WSL2 샌드박스에 바인드 마운트할 단일 워크스페이스 명세입니다.
#[derive(Clone, Debug)]
pub struct WslBind {
    pub host_wsl_path: PathBuf,
    pub grant: Grant,
}

/// WSL2 샌드박스 실행 모드(단일 폴더 호환 또는 멀티 프로필)입니다.
#[derive(Debug)]
pub enum WslPlan {
    Legacy { host_wsl_path: PathBuf, writable: bool },
    Profile(Vec<WslBind>),
}

// `--wsl-sandbox` 인자 목록을 파싱해 WslPlan을 생성합니다.
pub fn parse_args(args: impl IntoIterator<Item = OsString>) -> Result<WslPlan, String> {
    let mut it = args.into_iter();
    let Some(first) = it.next() else {
        return Err("missing --wsl-sandbox bind arguments".into());
    };
    if first == OsStr::new("--bind-legacy") {
        let path = it.next().ok_or("missing legacy path")?;
        let mode = it.next().ok_or("missing legacy mode")?;
        if it.next().is_some() {
            return Err("unexpected extra argument in legacy wsl mode".into());
        }
        let writable = match mode.to_str() {
            Some("ro") => false,
            Some("rw") => true,
            _ => return Err("legacy mode must be ro or rw".into()),
        };
        let p = PathBuf::from(path);
        validate_wsl_source(&p)?;
        return Ok(WslPlan::Legacy {
            host_wsl_path: p,
            writable,
        });
    }

    let mut binds: Vec<WslBind> = Vec::new();
    let mut flag = Some(first);
    while let Some(cur) = flag {
        if cur != OsStr::new("--bind") {
            return Err("expected --bind <wsl-path> <id:ro|rw:alias>".into());
        }
        if binds.len() >= MAX_GRANTS {
            return Err("at most eight workspace binds are allowed".into());
        }
        let path_os = it.next().ok_or("missing bind source path")?;
        let grant_os = it.next().ok_or("missing grant spec")?;
        let host_wsl_path = PathBuf::from(path_os);
        validate_wsl_source(&host_wsl_path)?;
        let grant = Grant::parse(grant_os.to_str().ok_or("non-utf8 grant spec")?)?;
        if binds
            .iter()
            .any(|b| b.grant.id == grant.id || b.grant.alias == grant.alias)
        {
            return Err("duplicate grant id or alias".into());
        }
        binds.push(WslBind {
            host_wsl_path,
            grant,
        });
        flag = it.next();
    }
    if binds.is_empty() {
        return Err("at least one --bind is required".into());
    }
    Ok(WslPlan::Profile(binds))
}

// 바인드 원본 경로가 절대 경로이며 `..`를 포함하지 않는지 확인합니다.
fn validate_wsl_source(path: &Path) -> Result<(), String> {
    if !path.is_absolute()
        || path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err("wsl bind source must be a clean absolute path".into());
    }
    Ok(())
}

// Linux mount(2) 시스템 콜 래퍼입니다.
fn sys_mount(
    source: Option<&str>,
    target: &Path,
    fstype: Option<&str>,
    flags: libc::c_ulong,
    data: Option<&str>,
) -> Result<(), String> {
    let c_src = source
        .map(CString::new)
        .transpose()
        .map_err(|_| "invalid mount source")?;
    let c_tgt = CString::new(target.as_os_str().as_bytes()).map_err(|_| "invalid mount target")?;
    let c_fs = fstype
        .map(CString::new)
        .transpose()
        .map_err(|_| "invalid fstype")?;
    let c_data = data
        .map(CString::new)
        .transpose()
        .map_err(|_| "invalid mount data")?;
    // SAFETY: 유효한 NUL 종료 C 문자열 포인터만 전달합니다.
    let rc = unsafe {
        libc::mount(
            c_src.as_ref().map_or(std::ptr::null(), |s| s.as_ptr()),
            c_tgt.as_ptr(),
            c_fs.as_ref().map_or(std::ptr::null(), |s| s.as_ptr()),
            flags,
            c_data
                .as_ref()
                .map_or(std::ptr::null(), |s| s.as_ptr().cast()),
        )
    };
    if rc != 0 {
        return Err(format!(
            "mount({}) failed: {}",
            target.display(),
            io::Error::last_os_error()
        ));
    }
    Ok(())
}

// 호스트 폴더를 새 루트 내부의 대상 경로에 RO 또는 RW로 bind-mount합니다.
fn bind_mount(source: &Path, target: &Path, writable: bool) -> Result<(), String> {
    fs::create_dir_all(target)
        .map_err(|e| format!("cannot create mountpoint {}: {e}", target.display()))?;
    let src_str = source.to_str().ok_or("non-utf8 bind source")?;
    sys_mount(
        Some(src_str),
        target,
        None,
        libc::MS_BIND | libc::MS_REC,
        None,
    )?;
    // MS_NOSUID | MS_NODEV | MS_NOEXEC (+ RO일 때 MS_RDONLY)로 재마운트해 권한 상승·실행을 차단합니다.
    let mut remount_flags =
        libc::MS_BIND | libc::MS_REMOUNT | libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;
    if !writable {
        remount_flags |= libc::MS_RDONLY;
    }
    sys_mount(None, target, None, remount_flags, None)?;
    Ok(())
}

// Linux 네임스페이스 분리, 새 tmpfs 루트 구성, pivot_root로 기존 루트 제거, 비권한 강등을 수행합니다.
pub fn enter_sandbox(plan: &WslPlan) -> Result<(), String> {
    // 1) 마운트·네트워크 네임스페이스 분리 (외부 네트워크 차단 및 호스트 마운트 격리)
    // SAFETY: 표준 Linux unshare 시스템 콜입니다.
    if unsafe { libc::unshare(libc::CLONE_NEWNS | libc::CLONE_NEWNET) } != 0 {
        return Err(format!(
            "cannot isolate mount/network namespace (unshare): {}",
            io::Error::last_os_error()
        ));
    }
    // 2) 마운트 전파 차단 (현재 네임스페이스의 마운트 변경이 WSL2 호스트로 전파되지 않게 함)
    sys_mount(None, Path::new("/"), None, libc::MS_REC | libc::MS_PRIVATE, None)?;

    // 3) 새 격리 루트(tmpfs) 생성
    let stage_root = PathBuf::from(format!("/tmp/wmcp-root-{}", std::process::id()));
    fs::create_dir_all(&stage_root)
        .map_err(|e| format!("cannot create sandbox root dir: {e}"))?;
    sys_mount(
        Some("tmpfs"),
        &stage_root,
        Some("tmpfs"),
        libc::MS_NOSUID | libc::MS_NODEV,
        Some("size=16m,mode=0755"),
    )?;

    // FileAccess가 /proc/self/fd를 안전하게 조회할 수 있도록 /proc 마운트
    let proc_dir = stage_root.join("proc");
    fs::create_dir_all(&proc_dir).map_err(|e| format!("cannot create /proc: {e}"))?;
    sys_mount(
        Some("proc"),
        &proc_dir,
        Some("proc"),
        libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
        None,
    )?;

    // 4) 승인된 워크스페이스 폴더만 새 루트 안에 bind-mount
    match plan {
        WslPlan::Legacy {
            host_wsl_path,
            writable,
        } => {
            bind_mount(host_wsl_path, &stage_root.join("workspace"), *writable)?;
        }
        WslPlan::Profile(binds) => {
            let ws_parent = stage_root.join("workspaces");
            fs::create_dir_all(&ws_parent)
                .map_err(|e| format!("cannot create /workspaces: {e}"))?;
            for b in binds {
                bind_mount(
                    &b.host_wsl_path,
                    &ws_parent.join(&b.grant.id),
                    b.grant.writable,
                )?;
            }
        }
    }

    // 5) pivot_root로 루트를 교체하고 기존 루트(/mnt/c, /mnt/d 등 호스트 전체)를 언마운트해 완전 차단
    let old_root = stage_root.join(".old_root");
    fs::create_dir_all(&old_root).map_err(|e| format!("cannot create old_root dir: {e}"))?;
    let c_new = CString::new(stage_root.as_os_str().as_bytes()).map_err(|_| "invalid root")?;
    let c_old = CString::new(old_root.as_os_str().as_bytes()).map_err(|_| "invalid old_root")?;
    // SAFETY: pivot_root(SYS_pivot_root)는 유효한 두 마운트 디렉터리 경로를 받습니다.
    if unsafe { libc::syscall(libc::SYS_pivot_root, c_new.as_ptr(), c_old.as_ptr()) } != 0 {
        return Err(format!(
            "pivot_root failed: {}",
            io::Error::last_os_error()
        ));
    }
    std::env::set_current_dir("/").map_err(|e| format!("chdir(/) failed: {e}"))?;
    let c_detach = CString::new("/.old_root").expect("static cstr");
    // SAFETY: 기존 루트 마운트 트리를 현재 네임스페이스에서 완전히 분리합니다.
    if unsafe { libc::umount2(c_detach.as_ptr(), libc::MNT_DETACH) } != 0 {
        return Err(format!(
            "umount2(old_root) failed: {}",
            io::Error::last_os_error()
        ));
    }
    let _ = fs::remove_dir("/.old_root");

    // 6) 루트 파일시스템 자체를 읽기 전용으로 잠그고(승인된 RW 바인드만 쓰기 가능),
    //    비권한 사용자(65532:65532) 및 NO_NEW_PRIVS로 강등합니다.
    let _ = sys_mount(
        None,
        Path::new("/"),
        None,
        libc::MS_REMOUNT | libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV,
        None,
    );
    // SAFETY: 프로세스 권한을 비권한 UID/GID(65532)로 영구 강등합니다.
    if unsafe { libc::setgid(NOBODY) } != 0 || unsafe { libc::setuid(NOBODY) } != 0 {
        return Err(format!(
            "cannot drop privileges to nobody: {}",
            io::Error::last_os_error()
        ));
    }
    if unsafe { libc::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(format!(
            "prctl(PR_SET_NO_NEW_PRIVS) failed: {}",
            io::Error::last_os_error()
        ));
    }
    Ok(())
}
