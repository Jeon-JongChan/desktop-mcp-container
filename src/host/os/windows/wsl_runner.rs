//! Docker 없이 순수 WSL2만으로 격리된 Linux MCP 샌드박스를 실행·관리하는 모듈입니다.
//! 1) 기존 WSL2 배포판(docker-desktop 제외)이 감지되면 해당 배포판에서 내장 정적 Linux 서버를 실행합니다.
//! 2) 기존 WSL2 배포판이 없으면 내장 초경량 rootfs(~330KB)를 `wsl --import desktop-workspace-mcp-sandbox`로 자동 등록해 실행합니다.
//! 3) WSL2 자체가 없으면 설치 명령(`wsl --install --no-distribution`) 안내를 반환합니다.

use crate::host::folder_guard;
use crate::host::profile_store as profile;
use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const SANDBOX_DISTRO: &str = "desktop-workspace-mcp-sandbox";
const SESSION_FILE: &str = "wsl-session.json";

#[cfg(embedded_wsl_sandbox)]
const EMBEDDED_SERVER_GZ: &[u8] = include_bytes!(env!("WMCP_LINUX_SERVER_GZ"));
#[cfg(embedded_wsl_sandbox)]
const EMBEDDED_SERVER_SHA256: &str = env!("WMCP_LINUX_SERVER_SHA256");
#[cfg(embedded_wsl_sandbox)]
const EMBEDDED_ROOTFS_GZ: &[u8] = include_bytes!(env!("WMCP_WSL_ROOTFS_GZ"));
#[cfg(embedded_wsl_sandbox)]
const EMBEDDED_ROOTFS_SHA256: &str = env!("WMCP_WSL_ROOTFS_SHA256");

type Result<T> = std::result::Result<T, String>;

/// 실행 중인 WSL2 샌드박스 세션의 상태 요약입니다.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerStatus {
    pub running: bool,
    pub active_revision: Option<u64>,
    pub container: Option<String>,
    pub message: Option<String>,
}

/// 디스크에 기록하는 현재 WSL2 세션 영수증입니다.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SessionReceipt {
    pid: u32,
    revision: u64,
    distro: String,
}

// 폴더 검증 함수를 외부 크레이트에 그대로 재공개합니다.
pub use crate::host::folder_guard::{verify_folder, verify_profile};

// CLI 인자를 파싱해 프로필 모드(`--profile-id default`) 또는 단일 폴더 모드를 실행합니다.
pub fn run_cli(args: impl IntoIterator<Item = OsString>) -> Result<i32> {
    let args: Vec<OsString> = args.into_iter().collect();
    if args.len() == 2 && args[0] == "--profile-id" && args[1] == "default" {
        return run_profile_session();
    }
    let Some(opts) = folder_guard::parse(args)? else {
        eprintln!("{}", folder_guard::USAGE);
        return Ok(0);
    };
    run_legacy_session(&opts.directory, opts.write)
}

// 단일 폴더 호환 모드(`--workspace <dir> [--write]`)를 WSL2 샌드박스로 실행합니다.
fn run_legacy_session(raw_dir: &Path, write: bool) -> Result<i32> {
    let home = folder_guard::home_directory()?;
    let dir = folder_guard::workspace(raw_dir, &home)?;
    folder_guard::check_native_fs(&dir)?;
    let held = folder_guard::hold_directory(&dir)?;
    folder_guard::scan_workspace_tree(&dir)?;
    if folder_guard::workspace(&dir, &home)? != dir
        || !folder_guard::same_directory(&held, &folder_guard::hold_directory(&dir)?)?
    {
        return Err("workspace changed during preflight".into());
    }
    let wsl_src = to_wsl_path(&dir)?;
    let target = resolve_wsl_runtime()?;
    let mut cmd = build_wsl_command(&target);
    cmd.args([
        "--wsl-sandbox",
        "--bind-legacy",
        &wsl_src,
        if write { "rw" } else { "ro" },
    ]);
    let status = cmd
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()
        .map_err(|e| format!("failed to start WSL2 sandbox: {e}"))?;
    Ok(status.code().unwrap_or(1))
}

// 승인된 프로필(`--profile-id default`)을 WSL2 샌드박스로 실행합니다.
fn run_profile_session() -> Result<i32> {
    let _session_lock = profile::session_lock()?;
    let (revision, roots) = {
        let _gate = profile::gate()?;
        if !profile::manager_is_live()? {
            return Err("desktop manager is not running; open the manager to allow access".into());
        }
        let p = profile::load()?;
        if !p.enabled || p.workspaces.is_empty() {
            return Err(
                "profile not armed; approve the folders and press Start in the desktop manager"
                    .into(),
            );
        }
        let roots = folder_guard::prepare_roots(&p)?;
        (p.revision, roots)
    };

    let target = resolve_wsl_runtime()?;
    let mut cmd = build_wsl_command(&target);
    cmd.arg("--wsl-sandbox");
    for r in &roots {
        cmd.arg("--bind");
        cmd.arg(to_wsl_path(&r.path)?);
        cmd.arg(r.server_arg());
    }

    let mut child = cmd
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| format!("failed to start WSL2 sandbox: {e}"))?;
    let child_pid = child.id();
    let _ = write_receipt(&SessionReceipt {
        pid: child_pid,
        revision,
        distro: target.distro.clone(),
    });

    // 관리 앱 종료 또는 권한 철회를 감지하면 실행 중인 WSL2 샌드박스를 즉시 종료합니다.
    let done = Arc::new(AtomicBool::new(false));
    let done_watch = Arc::clone(&done);
    let watcher = thread::spawn(move || {
        while !done_watch.load(Ordering::Acquire) {
            thread::sleep(Duration::from_millis(800));
            if done_watch.load(Ordering::Acquire) {
                break;
            }
            let still_allowed = profile::manager_is_live().unwrap_or(false)
                && profile::load()
                    .map(|p| p.enabled && p.revision == revision)
                    .unwrap_or(false);
            if !still_allowed {
                kill_pid_tree(child_pid);
                break;
            }
        }
    });

    let status = child
        .wait()
        .map_err(|e| format!("failed waiting for WSL2 sandbox: {e}"))?;
    done.store(true, Ordering::Release);
    let _ = watcher.join();
    clear_receipt();
    Ok(status.code().unwrap_or(1))
}

// 현재 실행 중인 관리 WSL2 샌드박스 상태를 조회합니다.
pub fn check_container_status() -> Result<ContainerStatus> {
    let Some(receipt) = read_receipt()? else {
        return Ok(ContainerStatus {
            running: false,
            active_revision: None,
            container: None,
            message: None,
        });
    };
    if is_pid_alive(receipt.pid) {
        let distro = receipt.distro.trim();
        let container = (!distro.is_empty()).then(|| format!("WSL2 · {distro}"));
        Ok(ContainerStatus {
            running: true,
            active_revision: Some(receipt.revision),
            container,
            message: None,
        })
    } else {
        clear_receipt();
        Ok(ContainerStatus {
            running: false,
            active_revision: None,
            container: None,
            message: None,
        })
    }
}

// 실행 중인 관리 WSL2 샌드박스 프로세스를 종료하고 영수증을 정리합니다.
pub fn stop_containers_locked() -> Result<()> {
    if let Some(receipt) = read_receipt()? {
        if is_pid_alive(receipt.pid) {
            kill_pid_tree(receipt.pid);
            thread::sleep(Duration::from_millis(200));
            if is_pid_alive(receipt.pid) {
                return Err("WSL2 sandbox process did not exit after termination request".into());
            }
        }
        clear_receipt();
    }
    Ok(())
}

/// 선택된 WSL2 배포판과 해당 배포판 내에서 실행할 서버 바이너리 경로입니다.
struct WslTarget {
    distro: String,
    server_wsl_path: String,
}

// WSL2 명령 실행기(`wsl.exe -d <distro> -u root -- <server>`)를 구성합니다.
fn build_wsl_command(target: &WslTarget) -> Command {
    let mut cmd = Command::new("wsl.exe");
    cmd.args(["-d", &target.distro, "-u", "root", "--", &target.server_wsl_path]);
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd
}

// 기존 WSL2 배포판을 우선 감지하고, 없으면 내장 초경량 rootfs를 자동 등록해 반환합니다.
fn resolve_wsl_runtime() -> Result<WslTarget> {
    let distros = list_wsl2_distros()?;
    // 1) docker-desktop 계열을 제외한 기존 일반 WSL2 배포판 우선 사용
    if let Some(existing) = distros
        .iter()
        .find(|d| !is_excluded_distro(d) && d.as_str() != SANDBOX_DISTRO)
    {
        let bin_host = extract_embedded_server()?;
        return Ok(WslTarget {
            distro: existing.clone(),
            server_wsl_path: to_wsl_path(&bin_host)?,
        });
    }
    // 2) 기존 일반 WSL2가 없으면 전용 초경량 배포판(`desktop-workspace-mcp-sandbox`) 확인 또는 자동 등록
    if !distros.iter().any(|d| d == SANDBOX_DISTRO) {
        import_minimal_sandbox_distro()?;
    }
    Ok(WslTarget {
        distro: SANDBOX_DISTRO.into(),
        server_wsl_path: "/workspace-mcp-server".into(),
    })
}

// Docker Desktop 내부 전용 배포판인지 판별합니다.
fn is_excluded_distro(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "docker-desktop" || lower == "docker-desktop-data"
}

// `wsl.exe --list --verbose` 출력을 파싱해 VERSION 2 배포판 이름 목록을 반환합니다.
fn list_wsl2_distros() -> Result<Vec<String>> {
    let mut cmd = Command::new("wsl.exe");
    cmd.args(["--list", "--verbose"]);
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    let out = cmd.output().map_err(|_| {
        "WSL2 is not installed. Run `wsl --install --no-distribution` in PowerShell and restart Windows.".to_owned()
    })?;
    let text = decode_wsl_output(&out.stdout);
    // WSL2가 설치돼 있지만 배포판이 0개일 때 wsl.exe는 종료 코드 1이나 안내 메시지를 출력할 수 있음.
    if !out.status.success() {
        let lower = text.to_ascii_lowercase();
        if lower.contains("has no installed distributions")
            || text.contains("설치된 배포가 없습니다")
            || lower.contains("no installed")
        {
            return Ok(Vec::new());
        }
        return Err(
            "WSL2 is unavailable. Run `wsl --install --no-distribution` in PowerShell and restart Windows.".into(),
        );
    }
    Ok(parse_wsl_list_v2(&text))
}

// wsl.exe가 출력하는 UTF-16LE 또는 UTF-8 바이트열을 문자열로 디코딩합니다.
fn decode_wsl_output(bytes: &[u8]) -> String {
    if bytes.len() >= 2 && bytes.iter().skip(1).step_by(2).take(16).filter(|&&b| b == 0).count() >= 4 {
        let u16s: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&u16s)
            .trim_start_matches('\u{feff}')
            .to_owned()
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    }
}

// `wsl --list --verbose` 텍스트에서 VERSION이 2인 배포판 이름만 추출합니다.
fn parse_wsl_list_v2(text: &str) -> Vec<String> {
    let mut result = Vec::new();
    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim().trim_start_matches('*').trim();
        if line.is_empty() || idx == 0 {
            continue;
        }
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 3 && cols[cols.len() - 1] == "2" {
            result.push(cols[0].to_owned());
        }
    }
    result
}

// Windows 절대 경로(`D:\Projects\Foo`)를 WSL 마운트 경로(`/mnt/d/Projects/Foo`)로 변환합니다.
fn to_wsl_path(path: &Path) -> Result<String> {
    let raw = path.to_str().ok_or("path must be valid UTF-8")?;
    let trimmed = raw.strip_prefix(r"\\?\").unwrap_or(raw);
    let bytes = trimmed.as_bytes();
    if bytes.len() < 3 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' {
        return Err("Windows drive-letter path required for WSL2 mount".into());
    }
    let drive = (bytes[0] as char).to_ascii_lowercase();
    let rest = trimmed[2..].replace('\\', "/");
    Ok(format!("/mnt/{drive}{rest}"))
}

// 바이트 배열을 소문자 16진수 문자열로 변환합니다.
fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut hex = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

// 파일의 SHA-256 해시를 계산합니다.
fn file_sha256_hex(path: &Path) -> io::Result<String> {
    let mut f = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(bytes_to_hex(&hasher.finalize()))
}

// 내장된 정적 Linux `workspace-mcp-server`를 비공개 bin 폴더에 SHA-256 검증 후 1회 추출합니다.
fn extract_embedded_server() -> Result<PathBuf> {
    #[cfg(embedded_wsl_sandbox)]
    {
        let bin_dir = profile::storage_dir()?.join("bin");
        fs::create_dir_all(&bin_dir)
            .map_err(|e| format!("cannot create sandbox bin dir: {e}"))?;
        let target = bin_dir.join("workspace-mcp-server");
        if target.is_file()
            && file_sha256_hex(&target)
                .map(|h| h == EMBEDDED_SERVER_SHA256)
                .unwrap_or(false)
        {
            return Ok(target);
        }
        let tmp = bin_dir.join(format!("workspace-mcp-server-{}.tmp", profile::new_id()?));
        let mut decoder = GzDecoder::new(EMBEDDED_SERVER_GZ);
        let mut out = File::create(&tmp).map_err(|e| format!("cannot create temp server: {e}"))?;
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = decoder
                .read(&mut buf)
                .map_err(|e| format!("cannot decompress linux server: {e}"))?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            out.write_all(&buf[..n])
                .map_err(|e| format!("cannot write linux server: {e}"))?;
        }
        out.sync_all().map_err(|e| format!("sync failed: {e}"))?;
        drop(out);
        if bytes_to_hex(&hasher.finalize()) != EMBEDDED_SERVER_SHA256 {
            let _ = fs::remove_file(&tmp);
            return Err("embedded linux server SHA-256 integrity mismatch".into());
        }
        let _ = fs::remove_file(&target);
        fs::rename(&tmp, &target).map_err(|e| format!("cannot place linux server: {e}"))?;
        Ok(target)
    }
    #[cfg(not(embedded_wsl_sandbox))]
    {
        Err("embedded Linux WSL2 server binary is missing in this build".into())
    }
}

// 기존 WSL2 배포판이 없을 때 내장 초경량 rootfs(~330KB)를 `wsl --import`로 자동 등록합니다.
fn import_minimal_sandbox_distro() -> Result<()> {
    #[cfg(embedded_wsl_sandbox)]
    {
        let wsl_dir = profile::storage_dir()?.join("wsl");
        let inst_dir = wsl_dir.join(SANDBOX_DISTRO);
        fs::create_dir_all(&inst_dir)
            .map_err(|e| format!("cannot create WSL sandbox dir: {e}"))?;
        let tar_path = wsl_dir.join("wsl-rootfs.tar.gz");
        fs::write(&tar_path, EMBEDDED_ROOTFS_GZ)
            .map_err(|e| format!("cannot write minimal WSL rootfs: {e}"))?;
        if file_sha256_hex(&tar_path).unwrap_or_default() != EMBEDDED_ROOTFS_SHA256 {
            let _ = fs::remove_file(&tar_path);
            return Err("embedded WSL rootfs SHA-256 integrity mismatch".into());
        }
        let mut cmd = Command::new("wsl.exe");
        cmd.args([
            "--import",
            SANDBOX_DISTRO,
            inst_dir.to_str().ok_or("non-utf8 WSL dir")?,
            tar_path.to_str().ok_or("non-utf8 rootfs path")?,
            "--version",
            "2",
        ]);
        #[cfg(windows)]
        cmd.creation_flags(CREATE_NO_WINDOW);
        let out = cmd
            .output()
            .map_err(|e| format!("failed to run wsl --import: {e}"))?;
        let _ = fs::remove_file(&tar_path);
        if !out.status.success() {
            let msg = decode_wsl_output(&out.stderr);
            return Err(format!(
                "WSL2 sandbox import failed. Ensure WSL2 kernel is installed (`wsl --install --no-distribution`): {}",
                msg.trim()
            ));
        }
        Ok(())
    }
    #[cfg(not(embedded_wsl_sandbox))]
    {
        Err("embedded minimal WSL2 rootfs is missing in this build".into())
    }
}

fn receipt_path() -> Result<PathBuf> {
    Ok(profile::storage_dir()?.join(SESSION_FILE))
}

fn write_receipt(r: &SessionReceipt) -> Result<()> {
    profile::atomic_write_json(&receipt_path()?, r)
}

fn read_receipt() -> Result<Option<SessionReceipt>> {
    let p = receipt_path()?;
    match fs::symlink_metadata(&p) {
        Ok(_) => profile::read_json(&p).map(Some),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("cannot read session receipt: {e}")),
    }
}

fn clear_receipt() {
    if let Ok(p) = receipt_path() {
        let _ = fs::remove_file(p);
    }
}

// 지정한 Windows 프로세스 PID가 아직 실행 중인지 확인합니다.
fn is_pid_alive(pid: u32) -> bool {
    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        extern "system" {
            fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut std::ffi::c_void;
            fn GetExitCodeProcess(handle: *mut std::ffi::c_void, code: *mut u32) -> i32;
            fn CloseHandle(handle: *mut std::ffi::c_void) -> i32;
        }
        const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
        const STILL_ACTIVE: u32 = 259;
        // SAFETY: 읽기 전용 프로세스 상태 조회 후 즉시 핸들을 닫습니다.
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                return false;
            }
            let mut code = 0u32;
            let ok = GetExitCodeProcess(h, &mut code) != 0 && code == STILL_ACTIVE;
            CloseHandle(h);
            ok
        }
    }
    #[cfg(not(windows))]
    {
        let _ = pid;
        false
    }
}

// 지정한 PID와 하위 프로세스 트리를 강제 종료합니다.
fn kill_pid_tree(pid: u32) {
    #[cfg(windows)]
    {
        let mut cmd = Command::new("taskkill.exe");
        cmd.args(["/PID", &pid.to_string(), "/T", "/F"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW);
        let _ = cmd.status();
    }
    #[cfg(not(windows))]
    {
        let _ = pid;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_windows_path_and_parses_wsl2_list() {
        assert_eq!(
            to_wsl_path(Path::new(r"D:\Projects\_Personal\Roblox")).unwrap(),
            "/mnt/d/Projects/_Personal/Roblox"
        );
        assert_eq!(
            to_wsl_path(Path::new(r"\\?\C:\Users\user\work")).unwrap(),
            "/mnt/c/Users/user/work"
        );
        let sample = "  NAME                   STATE           VERSION\r\n* docker-desktop         Running         2\r\n  Ubuntu-24.04           Stopped         2\r\n  Legacy1                Stopped         1\r\n";
        let list = parse_wsl_list_v2(sample);
        assert_eq!(list, vec!["docker-desktop", "Ubuntu-24.04"]);
        assert!(is_excluded_distro("docker-desktop"));
        assert!(!is_excluded_distro("Ubuntu-24.04"));
    }
}
