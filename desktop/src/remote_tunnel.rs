//! 로컬 MCP Streamable HTTP 브리지(127.0.0.1)와 내장 Cloudflare Tunnel(Quick/Named) 관리 모듈입니다.
//! 원격 요청은 Bearer 토큰으로 인증되며, 내부적으로 승인된 프로필 런처(--profile-id default)의 stdio와 중계됩니다.

use crate::language;
use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use workspace_mcp::host::profile_store as profile;

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const MAX_HTTP_BODY_BYTES: usize = 512 * 1024;
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const MAX_HTTP_WORKERS: usize = 8;
const DOWNLOAD_TTL_SECS: u64 = 600; // 실패·미다운로드 시 10분 후 만료 삭제
const MAX_PENDING_DOWNLOADS: usize = 4;
const MAX_DISK_ARCHIVE_FILES: usize = 10_000;
const MAX_DISK_ARCHIVE_RAW_BYTES: u64 = 1024 * 1024 * 1024; // 1 GiB
const MAX_DISK_ARCHIVE_GZ_BYTES: u64 = 1024 * 1024 * 1024; // 1 GiB

/// 디스크에 저장되는 비비밀 원격 터널 사용자 설정입니다(`named_token`은 절대 저장하지 않습니다).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TunnelPrefs {
    #[serde(default)]
    pub auto_start: bool,
    #[serde(default = "default_keep_awake")]
    pub keep_awake: bool,
    #[serde(default = "default_tunnel_mode")]
    pub mode: TunnelMode,
    #[serde(default)]
    pub named_hostname: String,
}

fn default_keep_awake() -> bool {
    true
}
fn default_tunnel_mode() -> TunnelMode {
    TunnelMode::Quick
}

impl Default for TunnelPrefs {
    fn default() -> Self {
        Self {
            auto_start: false,
            keep_awake: true,
            mode: TunnelMode::Quick,
            named_hostname: String::new(),
        }
    }
}

/// 저장된 터널 사용자 설정(`tunnel_prefs.json`)을 읽습니다(없으면 기본값 반환).
pub fn load_prefs() -> TunnelPrefs {
    let Ok(dir) = profile::storage_dir() else {
        return TunnelPrefs::default();
    };
    let path = dir.join("tunnel_prefs.json");
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str::<TunnelPrefs>(&s).ok())
        .unwrap_or_default()
}

/// 터널 사용자 설정을 비공개 저장소에 원자적으로 저장합니다.
pub fn save_prefs(prefs: &TunnelPrefs) -> Result<(), String> {
    let dir = profile::storage_dir()?;
    fs::create_dir_all(&dir).map_err(|e| format!("cannot prepare storage dir: {e}"))?;
    let mut clean = prefs.clone();
    clean.named_hostname = sanitize_log_text(&clean.named_hostname, 255);
    let data = serde_json::to_string_pretty(&clean).map_err(|e| e.to_string())?;
    let tmp = dir.join(format!("tunnel_prefs-{}.tmp", profile::new_id()?));
    fs::write(&tmp, data).map_err(|e| format!("cannot write tunnel prefs: {e}"))?;
    let dst = dir.join("tunnel_prefs.json");
    let _ = fs::remove_file(&dst);
    fs::rename(&tmp, &dst).map_err(|e| format!("cannot save tunnel prefs: {e}"))
}

/// Windows에서 원격 터널 실행 중 PC 자동 절전을 방지하거나 해제합니다.
#[cfg(windows)]
fn apply_keep_awake(enable: bool) {
    #[link(name = "kernel32")]
    extern "system" {
        fn SetThreadExecutionState(es_flags: u32) -> u32;
    }
    const ES_CONTINUOUS: u32 = 0x8000_0000;
    const ES_SYSTEM_REQUIRED: u32 = 0x0000_0001;
    let flags = if enable {
        ES_CONTINUOUS | ES_SYSTEM_REQUIRED
    } else {
        ES_CONTINUOUS
    };
    // SAFETY: Win32 SetThreadExecutionState는 단순 스레드 전원 상태 플래그 설정 호출입니다.
    unsafe {
        let _ = SetThreadExecutionState(flags);
    }
}

#[cfg(not(windows))]
fn apply_keep_awake(_enable: bool) {}

/// 120초 만료·1회용 파일 다운로드 항목을 비공개 디스크 경로로 관리합니다(RAM 점유 없음).
struct PendingDownload {
    path: PathBuf,
    size: u64,
    expires_at: Instant,
}
impl Drop for PendingDownload {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}
type DownloadStore = Arc<Mutex<HashMap<String, PendingDownload>>>;

#[cfg(embedded_cloudflared)]
const EMBEDDED_CLOUDFLARED_GZ: &[u8] = include_bytes!(env!("WMCP_CLOUDFLARED_GZ"));
#[cfg(embedded_cloudflared)]
const EMBEDDED_CLOUDFLARED_SHA256: &str = env!("WMCP_CLOUDFLARED_SHA256");

/// Cloudflare Tunnel 실행 모드를 나타냅니다.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TunnelMode {
    Quick,
    Named,
}

/// UI에 노출하는 원격 터널 및 HTTP 브리지 상태 스냅샷입니다.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TunnelStatus {
    pub embedded: bool,
    pub phase: String,
    pub mode: Option<TunnelMode>,
    pub local_url: Option<String>,
    pub public_url: Option<String>,
    pub bearer_token: Option<String>,
    pub detail: String,
}

impl TunnelStatus {
    // 중지된 기본 상태 스냅샷을 생성합니다.
    fn stopped(detail: impl Into<String>) -> Self {
        Self {
            embedded: cfg!(embedded_cloudflared),
            phase: "stopped".into(),
            mode: None,
            local_url: None,
            public_url: None,
            bearer_token: None,
            detail: detail.into(),
        }
    }
}

/// 프로필 모드 stdio 자식 프로세스(workspace-mcp-manager --profile-id default) 1개를 관리합니다.
struct StdioSession {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl StdioSession {
    // 현재 실행 파일의 --profile-id default headless 모드로 컨테이너 MCP 세션을 시작합니다.
    fn spawn(launcher: &Path) -> Result<Self, String> {
        let mut cmd = Command::new(launcher);
        cmd.args(["--profile-id", "default"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(windows)]
        cmd.creation_flags(CREATE_NO_WINDOW);
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("로컬 MCP 런처를 실행하지 못했습니다: {e}"))?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| "MCP 런처 표준 입력 연결 실패".to_owned())?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "MCP 런처 표준 출력 연결 실패".to_owned())?;
        Ok(Self {
            child,
            stdin,
            stdout: BufReader::new(stdout),
        })
    }

    // JSON-RPC 한 줄을 전송하고 필요 시(요청 id가 있는 경우) 응답 한 줄을 읽어 반환합니다.
    fn exchange(&mut self, payload: &str, expect_response: bool) -> Result<Option<String>, String> {
        if let Ok(Some(status)) = self.child.try_wait() {
            return Err(format!("MCP 세션이 종료되었습니다 ({status})."));
        }
        self.stdin
            .write_all(payload.as_bytes())
            .and_then(|_| self.stdin.write_all(b"\n"))
            .and_then(|_| self.stdin.flush())
            .map_err(|e| format!("MCP 세션 요청 전송 실패: {e}"))?;
        if !expect_response {
            return Ok(None);
        }
        let mut line = String::new();
        let n = self
            .stdout
            .read_line(&mut line)
            .map_err(|e| format!("MCP 세션 응답 수신 실패: {e}"))?;
        if n == 0 {
            let mut stderr_text = String::new();
            if let Some(err) = self.child.stderr.take() {
                let _ = err.take(512).read_to_string(&mut stderr_text);
            }
            let detail = stderr_text.trim();
            return Err(if detail.is_empty() {
                language::text("tun.session_empty").into()
            } else {
                language::format_text("tun.session_err", detail)
            });
        }
        Ok(Some(line.trim_end_matches(['\r', '\n']).to_owned()))
    }

    // 자식 프로세스를 즉시 종료하고 회수합니다.
    fn close(mut self) {
        drop(self.stdin);
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// 실행 중인 HTTP 브리지와 cloudflared 자식 프로세스 리소스를 보관합니다.
struct RunningTunnel {
    shutdown: Arc<AtomicBool>,
    bind_addr: SocketAddr,
    launcher: PathBuf,
    session: Arc<Mutex<Option<StdioSession>>>,
    cf_child: Arc<Mutex<Option<Child>>>,
    http_thread: Option<JoinHandle<()>>,
    log_thread: Option<JoinHandle<()>>,
}

/// 원격 MCP 활동(접속·변경 작업·오류)을 상위 관리자로 전달하는 콜백 타입입니다.
pub type McpEventSink = Arc<dyn Fn(&str, String, bool) + Send + Sync>;

/// 데스크톱 관리자가 소유하는 원격 터널 컨트롤러입니다.
pub struct TunnelManager {
    status: Arc<Mutex<TunnelStatus>>,
    running: Mutex<Option<RunningTunnel>>,
    aliases: Arc<Mutex<HashMap<String, String>>>,
    keep_awake: AtomicBool,
}

impl Default for TunnelManager {
    fn default() -> Self {
        Self::new()
    }
}

impl TunnelManager {
    // 중지 상태의 새 터널 컨트롤러를 생성합니다.
    pub fn new() -> Self {
        let prefs = load_prefs();
        Self {
            status: Arc::new(Mutex::new(TunnelStatus::stopped(language::text("tun.stopped")))),
            running: Mutex::new(None),
            aliases: Arc::new(Mutex::new(HashMap::new())),
            keep_awake: AtomicBool::new(prefs.keep_awake),
        }
    }

    /// MCP 활동 로그에 표시할 `workspace_id -> alias` 매핑을 최신화합니다.
    pub fn set_aliases(&self, map: HashMap<String, String>) {
        if let Ok(mut guard) = self.aliases.lock() {
            *guard = map;
        }
    }

    /// 터널 실행 중 절전 방지 여부를 갱신하고 실행 중이면 즉시 반영합니다.
    pub fn set_keep_awake(&self, enable: bool) {
        self.keep_awake.store(enable, Ordering::Release);
        let is_running = self.running.lock().ok().is_some_and(|g| g.is_some());
        apply_keep_awake(enable && is_running);
    }

    // 현재 원격 터널 상태 스냅샷을 반환합니다.
    pub fn status(&self) -> TunnelStatus {
        self.status
            .lock()
            .map(|s| s.clone())
            .unwrap_or_else(|_| TunnelStatus::stopped(language::text("tun.read_err")))
    }

    // 로컬 MCP HTTP 브리지와 Cloudflare Tunnel(Quick 또는 Named)을 시작합니다.
    // SPM 원칙에 따라 프로필 활성화 여부는 WorkspaceManager를 통해 확인된 값으로 전달받습니다.
    pub fn start(
        &self,
        access_enabled: bool,
        mode: TunnelMode,
        named_token: Option<String>,
        named_hostname: Option<String>,
        on_mcp_event: Option<McpEventSink>,
    ) -> Result<TunnelStatus, String> {
        // 기존 터널이 있으면 먼저 정리합니다.
        self.stop();

        if !access_enabled {
            return Err(language::text("tun.need_armed").into());
        }

        let validated_token = match mode {
            TunnelMode::Quick => None,
            TunnelMode::Named => {
                let raw = named_token.unwrap_or_default().trim().to_owned();
                if raw.is_empty() || raw.len() > 2048 || raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
                    return Err(language::text("tun.bad_token").into());
                }
                Some(raw)
            }
        };

        let normalized_host = match mode {
            TunnelMode::Quick => None,
            TunnelMode::Named => normalize_named_hostname(named_hostname.as_deref()),
        };

        let cf_path = resolve_cloudflared_binary()?;
        let launcher = std::env::current_exe()
            .map_err(|e| format!("현재 실행 파일 경로를 확인할 수 없습니다: {e}"))?;

        let listener = TcpListener::bind("127.0.0.1:0")
            .map_err(|e| language::format_text("tun.bind_err", e))?;
        let bind_addr = listener
            .local_addr()
            .map_err(|e| format!("로컬 포트 주소를 확인할 수 없습니다: {e}"))?;

        // 256비트(64-hex) 일회성 Bearer 토큰을 매 시작마다 새로 발급합니다.
        let bearer_token = format!("{}{}", profile::new_id()?, profile::new_id()?);
        let local_url = format!("http://127.0.0.1:{}/mcp", bind_addr.port());
        let shutdown = Arc::new(AtomicBool::new(false));
        let session: Arc<Mutex<Option<StdioSession>>> = Arc::new(Mutex::new(None));
        let downloads: DownloadStore = Arc::new(Mutex::new(HashMap::new()));

        let http_thread = {
            let shutdown = Arc::clone(&shutdown);
            let session = Arc::clone(&session);
            let status_ref = Arc::clone(&self.status);
            let downloads = Arc::clone(&downloads);
            let aliases = Arc::clone(&self.aliases);
            let token = bearer_token.clone();
            let launcher = launcher.clone();
            let on_mcp_event = on_mcp_event.clone();
            thread::spawn(move || {
                run_http_loop(
                    listener,
                    shutdown,
                    token,
                    launcher,
                    session,
                    status_ref,
                    downloads,
                    aliases,
                    on_mcp_event,
                );
            })
        };

        let mut cmd = Command::new(&cf_path);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        #[cfg(windows)]
        cmd.creation_flags(CREATE_NO_WINDOW);
        match mode {
            TunnelMode::Quick => {
                cmd.args([
                    "tunnel",
                    "--no-autoupdate",
                    "--url",
                    &format!("http://127.0.0.1:{}", bind_addr.port()),
                ]);
            }
            TunnelMode::Named => {
                // 커맨드라인 노출을 피하기 위해 TUNNEL_TOKEN 환경변수로 전달합니다.
                cmd.args(["tunnel", "--no-autoupdate", "run"]);
                if let Some(tok) = validated_token {
                    cmd.env("TUNNEL_TOKEN", tok);
                }
            }
        }

        let mut cf = cmd
            .spawn()
            .map_err(|e| language::format_text("tun.spawn_cf_err", e))?;
        let stderr = cf.stderr.take();
        let cf_child = Arc::new(Mutex::new(Some(cf)));

        {
            let mut st = self.status.lock().map_err(|_| language::text("mgr.lock_err").to_owned())?;
            st.phase = "starting".into();
            st.mode = Some(mode);
            st.local_url = Some(local_url);
            st.public_url = normalized_host.clone();
            st.bearer_token = Some(bearer_token);
            st.detail = match mode {
                TunnelMode::Quick => language::text("tun.starting_quick").into(),
                TunnelMode::Named => language::text("tun.starting_named").into(),
            };
        }

        let log_thread = {
            let status = Arc::clone(&self.status);
            let shutdown = Arc::clone(&shutdown);
            let cf_child_ref = Arc::clone(&cf_child);
            thread::spawn(move || {
                watch_cloudflared_stderr(stderr, mode, normalized_host, status, shutdown, cf_child_ref);
            })
        };

        if let Ok(mut guard) = self.running.lock() {
            *guard = Some(RunningTunnel {
                shutdown,
                bind_addr,
                launcher,
                session,
                cf_child,
                http_thread: Some(http_thread),
                log_thread: Some(log_thread),
            });
        }
        // 첫 원격 요청 시 콜드 스타트 지연을 없애기 위해 컨테이너 세션을 즉시 프리워밍합니다.
        self.prewarm_session();
        if self.keep_awake.load(Ordering::Acquire) {
            apply_keep_awake(true);
        }

        Ok(self.status())
    }

    // 실행 중인 터널의 내부 stdio/컨테이너 세션을 닫습니다(터널 URL·토큰은 유지).
    pub fn reset_session(&self) {
        if let Ok(guard) = self.running.lock() {
            if let Some(rt) = guard.as_ref() {
                if let Ok(mut sess) = rt.session.lock() {
                    if let Some(s) = sess.take() {
                        s.close();
                    }
                }
            }
        }
    }

    // 실행 중인 터널이 있으면 백그라운드에서 컨테이너 세션을 미리 띄워 첫 요청 지연을 없앱니다.
    pub fn prewarm_session(&self) {
        let target = self.running.lock().ok().and_then(|g| {
            g.as_ref().map(|rt| {
                (
                    Arc::clone(&rt.shutdown),
                    rt.launcher.clone(),
                    Arc::clone(&rt.session),
                )
            })
        });
        let Some((shutdown, launcher, session)) = target else {
            return;
        };
        thread::spawn(move || {
            if shutdown.load(Ordering::Acquire) {
                return;
            }
            if let Ok(mut guard) = session.lock() {
                if guard.is_none() && !shutdown.load(Ordering::Acquire) {
                    if let Ok(s) = StdioSession::spawn(&launcher) {
                        *guard = Some(s);
                    }
                }
            }
        });
    }

    // 실행 중인 Cloudflare Tunnel, HTTP 브리지, 내부 stdio 세션을 모두 중지합니다.
    pub fn stop(&self) -> TunnelStatus {
        apply_keep_awake(false);
        let taken = self.running.lock().ok().and_then(|mut g| g.take());
        if let Some(mut rt) = taken {
            rt.shutdown.store(true, Ordering::Release);
            // 블로킹 accept()를 깨우기 위해 로컬 포트로 짧은 더미 연결을 시도합니다.
            let _ = TcpStream::connect_timeout(&rt.bind_addr, Duration::from_millis(200));
            if let Ok(mut child_guard) = rt.cf_child.lock() {
                if let Some(mut c) = child_guard.take() {
                    let _ = c.kill();
                    let _ = c.wait();
                }
            }
            if let Ok(mut sess_guard) = rt.session.lock() {
                if let Some(s) = sess_guard.take() {
                    s.close();
                }
            }
            if let Some(h) = rt.http_thread.take() {
                let _ = h.join();
            }
            if let Some(h) = rt.log_thread.take() {
                let _ = h.join();
            }
        }
        if let Ok(mut st) = self.status.lock() {
            *st = TunnelStatus::stopped(language::text("tun.stopped_done"));
            return st.clone();
        }
        TunnelStatus::stopped(language::text("tun.stopped_done"))
    }
}

impl Drop for TunnelManager {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

// Named Tunnel에서 사용자가 입력한 선택적 도메인을 https://<host>/mcp 형태로 정규화합니다.
fn normalize_named_hostname(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim();
    if trimmed.is_empty() || trimmed.len() > 255 || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let without_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed)
        .trim_end_matches('/');
    let host_only = without_scheme.strip_suffix("/mcp").unwrap_or(without_scheme);
    if host_only.is_empty() {
        None
    } else {
        Some(format!("https://{host_only}/mcp"))
    }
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

// 파일의 SHA-256 16진수 해시를 계산합니다.
fn file_sha256_hex(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(bytes_to_hex(&hasher.finalize()))
}

// 내장된 cloudflared.exe를 비공개 저장소 하위 bin 폴더에 SHA-256 검증 후 1회 추출합니다.
fn resolve_cloudflared_binary() -> Result<PathBuf, String> {
    // 같은 폴더에 사용자가 별도로 배치한 cloudflared.exe가 있으면 우선 허용합니다.
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let local_cf = dir.join("cloudflared.exe");
            if local_cf.is_file() {
                return Ok(local_cf);
            }
        }
    }

    #[cfg(embedded_cloudflared)]
    {
        let bin_dir = profile::storage_dir()?.join("bin");
        fs::create_dir_all(&bin_dir)
            .map_err(|e| format!("내장 cloudflared 폴더를 만들지 못했습니다: {e}"))?;
        let target = bin_dir.join("cloudflared.exe");
        if target.is_file() {
            if let Ok(existing) = file_sha256_hex(&target) {
                if existing == EMBEDDED_CLOUDFLARED_SHA256 {
                    return Ok(target);
                }
            }
        }
        let temp = bin_dir.join(format!("cloudflared-{}.tmp", profile::new_id()?));
        let mut decoder = GzDecoder::new(EMBEDDED_CLOUDFLARED_GZ);
        let mut out = File::create(&temp)
            .map_err(|e| format!("내장 cloudflared 임시 파일 생성 실패: {e}"))?;
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = decoder
                .read(&mut buf)
                .map_err(|e| format!("내장 cloudflared 압축 해제 실패: {e}"))?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            out.write_all(&buf[..n])
                .map_err(|e| format!("내장 cloudflared 쓰기 실패: {e}"))?;
        }
        out.sync_all()
            .map_err(|e| format!("내장 cloudflared 디스크 동기화 실패: {e}"))?;
        drop(out);

        let actual_hex = bytes_to_hex(&hasher.finalize());
        if actual_hex != EMBEDDED_CLOUDFLARED_SHA256 {
            let _ = fs::remove_file(&temp);
            return Err(language::text("tun.sha_mismatch").into());
        }
        let _ = fs::remove_file(&target);
        fs::rename(&temp, &target)
            .map_err(|e| format!("cloudflared rename failed: {e}"))?;
        Ok(target)
    }

    #[cfg(not(embedded_cloudflared))]
    {
        Err(language::text("tun.no_embedded").into())
    }
}

// cloudflared의 stderr 로그에서 Quick Tunnel URL 또는 Named Tunnel 연결 상태를 실시간 파싱합니다.
fn watch_cloudflared_stderr(
    stderr: Option<std::process::ChildStderr>,
    mode: TunnelMode,
    named_url: Option<String>,
    status: Arc<Mutex<TunnelStatus>>,
    shutdown: Arc<AtomicBool>,
    cf_child: Arc<Mutex<Option<Child>>>,
) {
    if let Some(err) = stderr {
        let reader = BufReader::new(err);
        for line in reader.lines().map_while(Result::ok) {
            if shutdown.load(Ordering::Acquire) {
                return;
            }
            if mode == TunnelMode::Quick {
                if let Some(url) = extract_trycloudflare_url(&line) {
                    if let Ok(mut st) = status.lock() {
                        st.phase = "running".into();
                        st.public_url = Some(format!("{url}/mcp"));
                        st.detail = language::text("tun.running_quick").into();
                    }
                }
            } else if line.contains("Registered tunnel connection") {
                if let Ok(mut st) = status.lock() {
                    st.phase = "running".into();
                    if st.public_url.is_none() {
                        st.public_url = named_url.clone();
                    }
                    st.detail = language::text("tun.running_named").into();
                }
            }
        }
    }
    if !shutdown.load(Ordering::Acquire) {
        let exit_desc = cf_child
            .lock()
            .ok()
            .and_then(|mut g| g.as_mut().and_then(|c| c.try_wait().ok().flatten()))
            .map(|s| format!("{s}"))
            .unwrap_or_else(|| "exit".into());
        if let Ok(mut st) = status.lock() {
            if st.phase != "stopped" {
                st.phase = "error".into();
                st.detail = language::format_text("tun.exited", exit_desc);
            }
        }
    }
}

// 로그 줄에서 https://<subdomain>.trycloudflare.com 주소를 안전하게 추출합니다.
fn extract_trycloudflare_url(line: &str) -> Option<String> {
    let start = line.find("https://")?;
    let rest = &line[start..];
    let end = rest
        .find(|c: char| c.is_whitespace() || matches!(c, '|' | '"' | '\'' | ')' | ']'))
        .unwrap_or(rest.len());
    let candidate = rest[..end].trim_end_matches('/');
    if candidate.ends_with(".trycloudflare.com") && candidate.len() > "https://.trycloudflare.com".len() {
        Some(candidate.to_owned())
    } else {
        None
    }
}

// 상수 시간 바이트 비교로 Bearer 토큰 타이밍 누출을 방지합니다.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

// 127.0.0.1 로컬 MCP Streamable HTTP 서버 루프를 실행합니다.
// 연결마다 상한(MAX_HTTP_WORKERS) 내 워커 스레드를 띄워 /download·/health가 /mcp에 막히지 않게 합니다.
#[allow(clippy::too_many_arguments)]
fn run_http_loop(
    listener: TcpListener,
    shutdown: Arc<AtomicBool>,
    expected_token: String,
    launcher: PathBuf,
    session: Arc<Mutex<Option<StdioSession>>>,
    status: Arc<Mutex<TunnelStatus>>,
    downloads: DownloadStore,
    aliases: Arc<Mutex<HashMap<String, String>>>,
    on_mcp_event: Option<McpEventSink>,
) {
    let active_workers = Arc::new(AtomicUsize::new(0));
    for incoming in listener.incoming() {
        if shutdown.load(Ordering::Acquire) {
            break;
        }
        let Ok(mut stream) = incoming else { continue };
        let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
        if active_workers.fetch_add(1, Ordering::AcqRel) >= MAX_HTTP_WORKERS {
            active_workers.fetch_sub(1, Ordering::Release);
            let _ = write_http_response(
                &mut stream,
                "503 Service Unavailable",
                "application/json",
                r#"{"error":"too many concurrent connections"}"#,
            );
            continue;
        }
        let expected_token = expected_token.clone();
        let launcher = launcher.clone();
        let session = Arc::clone(&session);
        let status = Arc::clone(&status);
        let downloads = Arc::clone(&downloads);
        let aliases = Arc::clone(&aliases);
        let on_mcp_event = on_mcp_event.clone();
        let workers = Arc::clone(&active_workers);
        thread::spawn(move || {
            handle_http_connection(
                stream,
                &expected_token,
                &launcher,
                &session,
                &status,
                &downloads,
                &aliases,
                on_mcp_event.as_ref(),
            );
            workers.fetch_sub(1, Ordering::Release);
        });
    }
}

/// 디스크 스트리밍 `.tar.gz` 생성 결과를 담습니다.
struct DiskArchiveMeta {
    token: String,
    files: usize,
    raw_bytes: u64,
    gz_bytes: u64,
    sha256: String,
}

/// 비공개 저장소 `downloads/`에 승인된 워크스페이스(또는 하위 경로)를 64 KiB 스트리밍으로 `.tar.gz` 압축합니다.
/// 최대 1 GiB / 10,000개 파일까지 RAM 2 MB 미만으로 안전하게 처리하며, 심볼릭 링크·경로 탈출을 차단합니다.
fn build_disk_archive(
    workspace_id: Option<&str>,
    rel_path: &str,
    downloads: &DownloadStore,
) -> Result<DiskArchiveMeta, String> {
    let p = profile::load()?;
    if !p.enabled {
        return Err("workspace access is currently disabled".into());
    }
    let ws = match workspace_id {
        Some(id) => p
            .workspaces
            .iter()
            .find(|w| w.id == id && w.active)
            .ok_or_else(|| "unknown or disabled workspace_id".to_owned())?,
        None => p
            .workspaces
            .iter()
            .find(|w| w.active)
            .ok_or_else(|| "no active workspace".to_owned())?,
    };
    let clean_rel = rel_path.trim().trim_matches('/');
    if !clean_rel.is_empty() && !clean_rel.split('/').all(is_safe_archive_component) {
        return Err("invalid archive path".into());
    }
    let target_root = if clean_rel.is_empty() {
        ws.path.clone()
    } else {
        ws.path.join(clean_rel)
    };
    let meta = fs::symlink_metadata(&target_root)
        .map_err(|e| format!("cannot access archive target: {e}"))?;
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return Err("archive target must be a real directory".into());
    }

    let dl_dir = profile::storage_dir()?.join("downloads");
    fs::create_dir_all(&dl_dir).map_err(|e| format!("cannot create downloads dir: {e}"))?;
    // 이전 실행에서 남은 10분 초과 임시 압축 파일을 정리합니다.
    cleanup_stale_downloads(&dl_dir);
    let token = profile::new_id()?;
    let out_path = dl_dir.join(format!("{token}.tar.gz"));
    let out_file = File::create(&out_path).map_err(|e| format!("cannot create archive file: {e}"))?;

    // 스트리밍 압축과 동시에 SHA-256 해시를 계산하는 래퍼입니다.
    struct HashingWriter<W: Write> {
        inner: W,
        hasher: Sha256,
        written: u64,
    }
    impl<W: Write> Write for HashingWriter<W> {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let n = self.inner.write(buf)?;
            self.hasher.update(&buf[..n]);
            self.written += n as u64;
            if self.written > MAX_DISK_ARCHIVE_GZ_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::FileTooLarge,
                    "compressed archive exceeds 1 GiB limit",
                ));
            }
            Ok(n)
        }
        fn flush(&mut self) -> io::Result<()> {
            self.inner.flush()
        }
    }

    let hw = HashingWriter {
        inner: io::BufWriter::with_capacity(64 * 1024, out_file),
        hasher: Sha256::new(),
        written: 0,
    };
    let mut encoder = flate2::write::GzEncoder::new(hw, flate2::Compression::fast());
    let mut files = 0usize;
    let mut raw_bytes = 0u64;
    let mut buf = vec![0u8; 64 * 1024];

    let walk_res = walk_disk_archive(
        &target_root,
        "",
        0,
        &mut encoder,
        &mut buf,
        &mut files,
        &mut raw_bytes,
    );
    if let Err(err) = walk_res {
        drop(encoder);
        let _ = fs::remove_file(&out_path);
        return Err(err);
    }
    if let Err(e) = encoder.write_all(&[0u8; 1024]) {
        drop(encoder);
        let _ = fs::remove_file(&out_path);
        return Err(format!("cannot finalize archive: {e}"));
    }
    let hw = match encoder.finish() {
        Ok(h) => h,
        Err(e) => {
            let _ = fs::remove_file(&out_path);
            return Err(format!("cannot finish gzip stream: {e}"));
        }
    };
    let gz_bytes = hw.written;
    let sha256 = bytes_to_hex(&hw.hasher.finalize());
    drop(hw.inner);

    if let Ok(mut map) = downloads.lock() {
        let now = Instant::now();
        map.retain(|_, v| v.expires_at > now);
        while map.len() >= MAX_PENDING_DOWNLOADS {
            if let Some(oldest) = map
                .iter()
                .min_by_key(|(_, v)| v.expires_at)
                .map(|(k, _)| k.clone())
            {
                map.remove(&oldest);
            } else {
                break;
            }
        }
        map.insert(
            token.clone(),
            PendingDownload {
                path: out_path,
                size: gz_bytes,
                expires_at: now + Duration::from_secs(DOWNLOAD_TTL_SECS),
            },
        );
    }
    Ok(DiskArchiveMeta {
        token,
        files,
        raw_bytes,
        gz_bytes,
        sha256,
    })
}

fn is_safe_archive_component(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && name != ".mcp-trash"
        && !name.starts_with(".workspace-mcp-stage-")
        && !name.contains('\\')
        && !name.contains('\0')
}

fn is_ignored_archive_dir(name: &str) -> bool {
    matches!(
        name,
        ".git"
            | "node_modules"
            | "target"
            | ".tools"
            | "dist"
            | "build"
            | "__pycache__"
            | ".venv"
            | ".mcp-trash"
    )
}

/// 디스크 스트리밍으로 디렉터리를 재귀 순회하며 POSIX ustar 엔트리를 기록합니다(심볼릭 링크 차단).
fn walk_disk_archive(
    dir: &Path,
    prefix: &str,
    depth: usize,
    out: &mut impl Write,
    buf: &mut [u8],
    files: &mut usize,
    raw_bytes: &mut u64,
) -> Result<(), String> {
    if depth > 12 {
        return Ok(());
    }
    let mut entries: Vec<_> = fs::read_dir(dir)
        .map_err(|e| format!("cannot read directory: {e}"))?
        .filter_map(Result::ok)
        .collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !is_safe_archive_component(&name) {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let rel = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        if meta.is_dir() {
            if is_ignored_archive_dir(&name) {
                continue;
            }
            walk_disk_archive(&path, &rel, depth + 1, out, buf, files, raw_bytes)?;
        } else if meta.is_file() {
            let len = meta.len();
            if *files >= MAX_DISK_ARCHIVE_FILES || *raw_bytes + len > MAX_DISK_ARCHIVE_RAW_BYTES {
                return Err("archive exceeds 1 GiB or 10,000 files limit; narrow 'path'".into());
            }
            let (tar_prefix, tar_name) = if rel.len() <= 100 {
                ("", rel.as_str())
            } else if let Some((p, n)) = rel.rsplit_once('/') {
                if p.len() <= 155 && n.len() <= 100 {
                    (p, n)
                } else {
                    continue;
                }
            } else {
                continue;
            };
            let mut header = [0u8; 512];
            header[..tar_name.len()].copy_from_slice(tar_name.as_bytes());
            header[100..108].copy_from_slice(b"0000644\0");
            header[108..116].copy_from_slice(b"0000000\0");
            header[116..124].copy_from_slice(b"0000000\0");
            let size_str = format!("{len:011o}\0");
            header[124..136].copy_from_slice(size_str.as_bytes());
            header[136..148].copy_from_slice(b"00000000000\0");
            header[148..156].copy_from_slice(b"        ");
            header[156] = b'0';
            header[257..263].copy_from_slice(b"ustar\0");
            header[263..265].copy_from_slice(b"00");
            if !tar_prefix.is_empty() {
                header[345..345 + tar_prefix.len()].copy_from_slice(tar_prefix.as_bytes());
            }
            let chk: u32 = header.iter().map(|&b| b as u32).sum();
            let chk_str = format!("{chk:06o}\0 ");
            header[148..156].copy_from_slice(chk_str.as_bytes());
            out.write_all(&header)
                .map_err(|e| format!("tar header write error: {e}"))?;

            let mut f = File::open(&path).map_err(|e| format!("cannot open file: {e}"))?;
            let mut remaining = len;
            while remaining > 0 {
                let want = (remaining as usize).min(buf.len());
                let n = f
                    .read(&mut buf[..want])
                    .map_err(|e| format!("cannot read file: {e}"))?;
                if n == 0 {
                    break;
                }
                out.write_all(&buf[..n])
                    .map_err(|e| format!("tar body write error: {e}"))?;
                remaining -= n as u64;
            }
            let pad = ((512 - (len % 512)) % 512) as usize;
            if pad > 0 {
                out.write_all(&vec![0u8; pad])
                    .map_err(|e| format!("tar padding error: {e}"))?;
            }
            *files += 1;
            *raw_bytes += len;
        }
    }
    Ok(())
}

/// `workspace_archive`의 `delivery == "url"` 또는 2 MiB 초과 자동 폴백을 디스크 스트리밍 응답으로 생성합니다.
fn build_url_archive_rpc_reply(
    req: &serde_json::Value,
    status: &Arc<Mutex<TunnelStatus>>,
    downloads: &DownloadStore,
) -> Option<String> {
    let id = req.get("id")?.clone();
    let args = req.pointer("/params/arguments");
    let ws_id = args.and_then(|a| a.get("workspace_id")).and_then(|v| v.as_str());
    let path = args.and_then(|a| a.get("path")).and_then(|v| v.as_str()).unwrap_or("");
    let outcome = match build_disk_archive(ws_id, path, downloads) {
        Ok(meta) => {
            let base_url = status
                .lock()
                .ok()
                .and_then(|st| st.public_url.clone().or_else(|| st.local_url.clone()))
                .unwrap_or_default();
            let base_origin = base_url.strip_suffix("/mcp").unwrap_or(&base_url);
            let download_url = format!("{base_origin}/download/{}", meta.token);
            let text = serde_json::json!({
                "format": "tar.gz",
                "delivery": "url",
                "downloadUrl": download_url,
                "expiresInSeconds": DOWNLOAD_TTL_SECS,
                "reusableWithinTtl": true,
                "files": meta.files,
                "rawBytes": meta.raw_bytes,
                "gzBytes": meta.gz_bytes,
                "sha256": meta.sha256,
                "authNote": "Send the same Authorization: Bearer header to download this .tar.gz file. Cached for 10 minutes for zero-cost retries, then auto-deleted."
            })
            .to_string();
            serde_json::json!({"jsonrpc":"2.0","id":id,"result":{"content":[{"type":"text","text":text}],"isError":false}})
        }
        Err(err) => {
            serde_json::json!({"jsonrpc":"2.0","id":id,"result":{"content":[{"type":"text","text":err}],"isError":true}})
        }
    };
    serde_json::to_string(&outcome).ok()
}

/// `downloads/` 폴더에서 수정 시각이 10분(`DOWNLOAD_TTL_SECS`) 지난 `.tar.gz` 파일을 정리합니다.
fn cleanup_stale_downloads(dl_dir: &Path) {
    let Ok(entries) = fs::read_dir(dl_dir) else {
        return;
    };
    let ttl = Duration::from_secs(DOWNLOAD_TTL_SECS);
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("gz") {
            continue;
        }
        if let Ok(meta) = entry.metadata() {
            if let Ok(modified) = meta.modified() {
                if modified.elapsed().is_ok_and(|age| age >= ttl) {
                    let _ = fs::remove_file(&path);
                }
            }
        }
    }
}

/// 디스크에 저장된 `.tar.gz` 파일을 64 KiB 청크로 스트리밍 전송합니다(RAM 점유 < 128 KB).
fn stream_http_file_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    filename: &str,
    file_path: &Path,
    size: u64,
) -> io::Result<()> {
    let mut file = File::open(file_path)?;
    let header = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Disposition: attachment; filename=\"{filename}\"\r\n\
         Content-Length: {size}\r\n\
         Cache-Control: no-store\r\n\
         Connection: close\r\n\r\n"
    );
    stream.write_all(header.as_bytes())?;
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        stream.write_all(&buf[..n])?;
    }
    stream.flush()
}

/// 로그 요약 문자열에서 제어 문자를 제거하고 길이를 안전하게 제한합니다.
fn sanitize_log_text(raw: &str, max_chars: usize) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(max_chars)
        .collect();
    cleaned.trim().to_owned()
}

/// MCP JSON-RPC 요청/응답을 검사해 접속(`initialize`), 변경 작업(`write`/`patch`/`mkdir`/`move`/`trash`),
/// 또는 실패·거부된 호출만 선별하여 활동 이력으로 기록합니다(단순 조회 성공은 제외).
fn record_selective_mcp_event(
    sink: Option<&McpEventSink>,
    aliases: &Arc<Mutex<HashMap<String, String>>>,
    req: &serde_json::Value,
    reply_raw: Option<&str>,
) {
    let Some(sink) = sink else { return };
    let Some(method) = req.get("method").and_then(|v| v.as_str()) else {
        return;
    };
    let reply_json = reply_raw.and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok());
    let rpc_err = reply_json
        .as_ref()
        .and_then(|v| v.pointer("/error/message"))
        .and_then(|v| v.as_str());
    let tool_err = reply_json
        .as_ref()
        .and_then(|v| v.pointer("/result/isError"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let ok = rpc_err.is_none() && !tool_err;
    let err_detail = rpc_err
        .or_else(|| {
            if tool_err {
                reply_json
                    .as_ref()
                    .and_then(|v| v.pointer("/result/content/0/text"))
                    .and_then(|v| v.as_str())
            } else {
                None
            }
        })
        .map(|s| sanitize_log_text(s, 100));

    match method {
        "initialize" => {
            let name = req
                .pointer("/params/clientInfo/name")
                .and_then(|v| v.as_str())
                .map(|s| sanitize_log_text(s, 48))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "unknown-client".into());
            let ver = req
                .pointer("/params/clientInfo/version")
                .and_then(|v| v.as_str())
                .map(|s| sanitize_log_text(s, 24))
                .unwrap_or_default();
            let mut summary = if ver.is_empty() {
                name
            } else {
                format!("{name} ({ver})")
            };
            if let Some(err) = err_detail {
                summary.push_str(&format!(" · {err}"));
            }
            sink("connect", summary, ok);
        }
        "tools/call" => {
            let tool = req
                .pointer("/params/name")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown");
            let is_mutating = matches!(
                tool,
                "workspace_write"
                    | "workspace_patch"
                    | "workspace_mkdir"
                    | "workspace_move"
                    | "workspace_trash"
            );
            // 단순 조회(list/read/catalog/tree/search)는 성공 시 기록하지 않고, 변경 작업과 실패 호출만 기록합니다.
            if !is_mutating && ok {
                return;
            }
            let args = req.pointer("/params/arguments");
            let ws_prefix = args
                .and_then(|a| a.get("workspace_id"))
                .and_then(|v| v.as_str())
                .and_then(|id| aliases.lock().ok().and_then(|m| m.get(id).cloned()))
                .map(|alias| format!("[{alias}] "))
                .unwrap_or_default();
            let kind = match tool {
                "workspace_write" => "write",
                "workspace_patch" => "patch",
                "workspace_mkdir" => "mkdir",
                "workspace_move" => "move",
                "workspace_trash" => "trash",
                _ => "error",
            };
            let target = match tool {
                "workspace_write" => {
                    let mode = args.and_then(|a| a.get("mode")).and_then(|v| v.as_str()).unwrap_or("write");
                    let path = args
                        .and_then(|a| a.get("path"))
                        .and_then(|v| v.as_str())
                        .map(|s| sanitize_log_text(s, 80))
                        .unwrap_or_default();
                    format!("{ws_prefix}{tool} ({mode}): {path}")
                }
                "workspace_move" => {
                    let from = args
                        .and_then(|a| a.get("from"))
                        .and_then(|v| v.as_str())
                        .map(|s| sanitize_log_text(s, 60))
                        .unwrap_or_default();
                    let to = args
                        .and_then(|a| a.get("to"))
                        .and_then(|v| v.as_str())
                        .map(|s| sanitize_log_text(s, 60))
                        .unwrap_or_default();
                    format!("{ws_prefix}{tool}: {from} -> {to}")
                }
                _ => {
                    let path = args
                        .and_then(|a| a.get("path"))
                        .and_then(|v| v.as_str())
                        .map(|s| sanitize_log_text(s, 80))
                        .unwrap_or_default();
                    if path.is_empty() {
                        format!("{ws_prefix}{tool}")
                    } else {
                        format!("{ws_prefix}{tool}: {path}")
                    }
                }
            };
            let summary = match err_detail {
                Some(err) => format!("{target} · {err}"),
                None => target,
            };
            sink(kind, summary, ok);
        }
        _ if !ok => {
            let summary = match err_detail {
                Some(err) => format!("{method} · {err}"),
                None => method.to_owned(),
            };
            sink("error", summary, false);
        }
        _ => {}
    }
}

// 단일 HTTP/1.1 요청을 파싱하고 Bearer 인증 후 MCP JSON-RPC 또는 1회용 다운로드를 처리합니다.
#[allow(clippy::too_many_arguments)]
fn handle_http_connection(
    mut stream: TcpStream,
    expected_token: &str,
    launcher: &Path,
    session: &Arc<Mutex<Option<StdioSession>>>,
    status: &Arc<Mutex<TunnelStatus>>,
    downloads: &DownloadStore,
    aliases: &Arc<Mutex<HashMap<String, String>>>,
    on_mcp_event: Option<&McpEventSink>,
) {
    let Ok((method, path, auth_header, body)) = read_http_request(&mut stream) else {
        let _ = write_http_response(&mut stream, "400 Bad Request", "application/json", r#"{"error":"invalid request"}"#);
        return;
    };

    if method == "OPTIONS" {
        let _ = write_http_response(&mut stream, "204 No Content", "text/plain", "");
        return;
    }

    if path == "/health" && method == "GET" {
        let _ = write_http_response(&mut stream, "200 OK", "application/json", r#"{"ok":true}"#);
        return;
    }

    let is_download = path.starts_with("/download/");
    if path != "/mcp" && !is_download {
        let _ = write_http_response(&mut stream, "404 Not Found", "application/json", r#"{"error":"use /mcp endpoint"}"#);
        return;
    }

    let expected_header = format!("Bearer {expected_token}");
    let authorized = auth_header
        .as_deref()
        .is_some_and(|h| constant_time_eq(h.trim().as_bytes(), expected_header.as_bytes()));
    if !authorized {
        if let Some(sink) = on_mcp_event {
            sink("auth_denied", "401 Unauthorized".into(), false);
        }
        let _ = write_http_response(
            &mut stream,
            "401 Unauthorized",
            "application/json",
            r#"{"error":"missing or invalid Bearer token"}"#,
        );
        return;
    }

    if is_download {
        if method != "GET" {
            let _ = write_http_response(&mut stream, "405 Method Not Allowed", "application/json", r#"{"error":"GET required"}"#);
            return;
        }
        let token = path.trim_start_matches("/download/");
        let entry = downloads.lock().ok().and_then(|mut map| {
            let now = Instant::now();
            map.retain(|_, v| v.expires_at > now);
            map.get(token).map(|dl| (dl.path.clone(), dl.size))
        });
        match entry {
            Some((dl_path, dl_size)) => {
                match stream_http_file_response(
                    &mut stream,
                    "200 OK",
                    "application/gzip",
                    "workspace.tar.gz",
                    &dl_path,
                    dl_size,
                ) {
                    Ok(()) => {
                        // 재시도 시 재압축 비용을 없애기 위해 10분 TTL 동안 유지 후 자동 삭제합니다.
                        if let Some(sink) = on_mcp_event {
                            sink("download", format!("workspace.tar.gz ({dl_size} B)"), true);
                        }
                    }
                    Err(err) => {
                        // 전송 실패 시 10분 TTL 내 재시도할 수 있도록 파일을 유지합니다.
                        if let Some(sink) = on_mcp_event {
                            sink(
                                "download",
                                format!("workspace.tar.gz retryable error: {}", sanitize_log_text(&err.to_string(), 80)),
                                false,
                            );
                        }
                    }
                }
            }
            None => {
                let _ = write_http_response(
                    &mut stream,
                    "404 Not Found",
                    "application/json",
                    r#"{"error":"download token expired or already used"}"#,
                );
            }
        }
        return;
    }

    if method == "DELETE" {
        if let Ok(mut guard) = session.lock() {
            if let Some(s) = guard.take() {
                s.close();
            }
        }
        if let Some(sink) = on_mcp_event {
            sink("disconnect", "DELETE /mcp".into(), true);
        }
        let _ = write_http_response(&mut stream, "200 OK", "application/json", r#"{"closed":true}"#);
        return;
    }

    if method != "POST" {
        let _ = write_http_response(
            &mut stream,
            "405 Method Not Allowed",
            "application/json",
            r#"{"error":"POST /mcp required"}"#,
        );
        return;
    }

    let Ok(json_val) = serde_json::from_slice::<serde_json::Value>(&body) else {
        let _ = write_http_response(
            &mut stream,
            "400 Bad Request",
            "application/json",
            r#"{"jsonrpc":"2.0","error":{"code":-32700,"message":"parse error"},"id":null}"#,
        );
        return;
    };
    let is_archive_call = json_val.get("method").and_then(|v| v.as_str()) == Some("tools/call")
        && json_val.pointer("/params/name").and_then(|v| v.as_str()) == Some("workspace_archive");
    let archive_delivery = json_val
        .pointer("/params/arguments/delivery")
        .and_then(|v| v.as_str())
        .unwrap_or("auto");
    // delivery == "url" 요청은 샌드박스 파이프를 거치지 않고 디스크 스트리밍(최대 1 GiB)으로 즉시 처리합니다.
    if is_archive_call && archive_delivery == "url" {
        if let Some(reply) = build_url_archive_rpc_reply(&json_val, status, downloads) {
            record_selective_mcp_event(on_mcp_event, aliases, &json_val, Some(&reply));
            let _ = write_http_response(&mut stream, "200 OK", "application/json", &reply);
            return;
        }
    }

    let expect_response = json_val.get("id").is_some();
    let Ok(compact_line) = serde_json::to_string(&json_val) else {
        let _ = write_http_response(&mut stream, "400 Bad Request", "application/json", r#"{"error":"encode failed"}"#);
        return;
    };

    let Ok(mut guard) = session.lock() else {
        let _ = write_http_response(&mut stream, "500 Internal Server Error", "application/json", r#"{"error":"session lock failed"}"#);
        return;
    };
    if guard.is_none() {
        match StdioSession::spawn(launcher) {
            Ok(s) => *guard = Some(s),
            Err(err) => {
                if let Some(sink) = on_mcp_event {
                    sink("error", format!("sandbox spawn: {}", sanitize_log_text(&err, 100)), false);
                }
                let msg = serde_json::json!({"error": err}).to_string();
                let _ = write_http_response(&mut stream, "502 Bad Gateway", "application/json", &msg);
                return;
            }
        }
    }

    let result = guard
        .as_mut()
        .expect("session initialized")
        .exchange(&compact_line, expect_response);
    match result {
        Ok(Some(reply)) => {
            drop(guard);
            // delivery == "auto"에서 2 MiB 인라인 한도를 초과하면 자동으로 1 GiB 디스크 스트리밍 URL로 폴백합니다.
            let final_reply = if is_archive_call
                && archive_delivery == "auto"
                && (reply.contains("exceeds") || reply.contains("archive budget exceeded"))
            {
                build_url_archive_rpc_reply(&json_val, status, downloads).unwrap_or(reply)
            } else {
                reply
            };
            record_selective_mcp_event(on_mcp_event, aliases, &json_val, Some(&final_reply));
            let _ = write_http_response(&mut stream, "200 OK", "application/json", &final_reply);
        }
        Ok(None) => {
            record_selective_mcp_event(on_mcp_event, aliases, &json_val, None);
            let _ = write_http_response(&mut stream, "202 Accepted", "text/plain", "");
        }
        Err(err) => {
            if let Some(sink) = on_mcp_event {
                sink("error", format!("bridge: {}", sanitize_log_text(&err, 100)), false);
            }
            // 오류 발생 시 깨진 세션을 닫고 다음 요청에서 새 세션을 시작할 수 있게 합니다.
            if let Some(s) = guard.take() {
                s.close();
            }
            let msg = serde_json::json!({"error": err}).to_string();
            let _ = write_http_response(&mut stream, "502 Bad Gateway", "application/json", &msg);
        }
    }
}

// HTTP/1.1 요청 라인, 헤더(Authorization/Content-Length) 및 본문을 크기 제한 내에서 읽습니다.
fn read_http_request(stream: &mut TcpStream) -> Result<(String, String, Option<String>, Vec<u8>), String> {
    let mut header_buf = Vec::with_capacity(1024);
    let mut byte = [0u8; 1];
    while !header_buf.ends_with(b"\r\n\r\n") {
        if header_buf.len() >= MAX_HTTP_HEADER_BYTES {
            return Err("header too large".into());
        }
        let n = stream.read(&mut byte).map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("unexpected eof".into());
        }
        header_buf.push(byte[0]);
    }
    let header_str = std::str::from_utf8(&header_buf).map_err(|_| "non-utf8 header".to_owned())?;
    let mut lines = header_str.split("\r\n");
    let request_line = lines.next().ok_or("missing request line")?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().ok_or("missing method")?.to_owned();
    let raw_target = parts.next().ok_or("missing path")?;
    let path = raw_target.split('?').next().unwrap_or(raw_target).to_owned();

    let mut content_length = 0usize;
    let mut auth_header = None;
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse::<usize>().map_err(|_| "invalid content-length")?;
                if content_length > MAX_HTTP_BODY_BYTES {
                    return Err("body too large".into());
                }
            } else if k.eq_ignore_ascii_case("authorization") {
                auth_header = Some(v.trim().to_owned());
            }
        }
    }

    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        stream.read_exact(&mut body).map_err(|e| e.to_string())?;
    }
    Ok((method, path, auth_header, body))
}

// CORS 헤더를 포함한 HTTP/1.1 응답을 전송합니다.
fn write_http_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &str,
) -> io::Result<()> {
    let response = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Access-Control-Allow-Origin: *\r\n\
         Access-Control-Allow-Headers: Authorization, Content-Type, Accept, Mcp-Session-Id\r\n\
         Access-Control-Allow-Methods: POST, GET, DELETE, OPTIONS\r\n\
         Connection: close\r\n\r\n{}",
        body.len(),
        body
    );
    stream.write_all(response.as_bytes())?;
    stream.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_quick_tunnel_url_and_normalizes_named_host() {
        let line = "2026-12-29 INF |  https://bright-fox-1234.trycloudflare.com  |";
        assert_eq!(
            extract_trycloudflare_url(line).as_deref(),
            Some("https://bright-fox-1234.trycloudflare.com")
        );
        assert_eq!(extract_trycloudflare_url("https://example.com"), None);
        assert_eq!(
            normalize_named_hostname(Some("mcp.example.com")).as_deref(),
            Some("https://mcp.example.com/mcp")
        );
        assert_eq!(
            normalize_named_hostname(Some("https://mcp.example.com/mcp/")).as_deref(),
            Some("https://mcp.example.com/mcp")
        );
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
    }
}
