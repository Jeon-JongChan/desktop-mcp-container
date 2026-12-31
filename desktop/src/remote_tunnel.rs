//! 로컬 MCP Streamable HTTP 브리지(127.0.0.1)와 내장 Cloudflare Tunnel(Quick/Named) 관리 모듈입니다.
//! 원격 요청은 Bearer 토큰으로 인증되며, 내부적으로 승인된 프로필 런처(--profile-id default)의 stdio와 중계됩니다.

use crate::language;
use flate2::read::{DeflateDecoder, GzDecoder};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use workspace_mcp::host::profile_store::{self as profile, Mode};

#[cfg(windows)]
use std::os::windows::fs::MetadataExt as _;
#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const MAX_HTTP_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const MAX_HTTP_WORKERS: usize = 64;
const DOWNLOAD_TTL_SECS: u64 = 600; // 실패·미다운로드 시 10분 후 만료 삭제
const MAX_PENDING_DOWNLOADS: usize = 4;
const MAX_PENDING_UPLOADS: usize = 8;
const MAX_PENDING_ARCHIVE_APPLIES: usize = 8;
const MAX_DISK_ARCHIVE_FILES: usize = 10_000;
const MAX_DISK_ARCHIVE_RAW_BYTES: u64 = 1024 * 1024 * 1024; // 1 GiB
const MAX_DISK_ARCHIVE_GZ_BYTES: u64 = 1024 * 1024 * 1024; // 1 GiB
const MAX_DISK_UPLOAD_BYTES: u64 = 1024 * 1024 * 1024; // 1 GiB
const MAX_APPLY_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024; // 아카이브 일괄 적용 업로드 상한 256 MiB
const MAX_APPLY_ARCHIVE_FILES: usize = 5_000;
const MAX_APPLY_ARCHIVE_RAW_BYTES: u64 = 512 * 1024 * 1024; // 해제 총 크기 상한 512 MiB
static HOST_BATCH_SEQ: AtomicU64 = AtomicU64::new(1);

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

/// 10분 만료 대용량 파일 업로드 티켓(`rw` 워크스페이스 전용, 청크 재개 및 조건부 SHA-256 지원)을 보관합니다.
#[derive(Clone)]
struct PendingUpload {
    workspace_id: String,
    workspace_path: PathBuf,
    rel_path: String,
    replace: bool,
    expected_sha256: Option<String>,
    stage_path: PathBuf,
    alias: String,
    expires_at: Instant,
    write_lock: Arc<Mutex<()>>,
}
type UploadStore = Arc<Mutex<HashMap<String, PendingUpload>>>;

/// 10분 만료 아카이브 일괄 적용(`workspace_apply_archive`) 업로드 티켓입니다.
#[derive(Clone)]
struct PendingArchiveApply {
    workspace_id: String,
    workspace_path: PathBuf,
    alias: String,
    format: String, // "zip" | "tar.gz"
    dry_run: bool,
    expected_hashes: HashMap<String, String>,
    expected_post_hashes: HashMap<String, String>,
    idempotency_key: Option<String>,
    expires_at: Instant,
}
type ArchiveApplyStore = Arc<Mutex<HashMap<String, PendingArchiveApply>>>;

/// 비동기/장기 아카이브 일괄 적용 작업의 단계·진행률·바이트 수·취소 플래그를 보관합니다.
#[derive(Clone)]
struct ApplyJob {
    job_id: String,
    batch_id: Option<String>,
    status: String, // "running" | "completed" | "failed" | "cancelled" | "conflict"
    phase: String,  // "parsing" | "preflight" | "applying" | "verifying" | "rolling_back" | "done"
    dry_run: bool,
    applied: usize,
    total: usize,
    applied_bytes: u64,
    total_bytes: u64,
    started_at: Instant,
    conflicts: Vec<String>,
    error: Option<String>,
    cancel: Arc<AtomicBool>,
    result: Option<serde_json::Value>,
}
type JobStore = Arc<Mutex<HashMap<String, ApplyJob>>>;

/// 아카이브 일괄 적용의 `idempotency_key -> 결과 JSON` 중복 방지 캐시입니다.
type IdempotencyStore = Arc<Mutex<HashMap<String, serde_json::Value>>>;

/// `file_access.rs`의 `UndoEntry`와 동일한 JSON 스키마로 수동 롤백(`workspace_rollback`)과 호환됩니다.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct HostUndoEntry {
    kind: String,
    path: String,
    from: Option<String>,
    backup_file: Option<String>,
}

/// HTTP/1.1 요청 헤더 파싱 결과입니다.
struct HttpHead {
    method: String,
    path: String,
    auth_header: Option<String>,
    session_id: Option<String>,
    content_length: u64,
    has_transfer_encoding: bool,
    upload_offset: Option<u64>,
    upload_final: Option<bool>,
    body_prefix: Vec<u8>,
}

#[cfg(embedded_cloudflared)]
const EMBEDDED_CLOUDFLARED_GZ: &[u8] = include_bytes!(env!("WMCP_CLOUDFLARED_GZ"));
#[cfg(embedded_cloudflared)]
const EMBEDDED_CLOUDFLARED_SHA256: &str = env!("WMCP_CLOUDFLARED_SHA256");

/// 원격 터널 실행 모드를 나타냅니다.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TunnelMode {
    Quick,
    LocalhostRun,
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
/// 다중 원격 클라이언트(Dot 여러 대)가 동시에 접속할 수 있도록 최초 `initialize` 응답과 `ready` 상태를 캐시합니다.
struct StdioSession {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    initialized_result: Option<serde_json::Value>,
    ready: bool,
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
            initialized_result: None,
            ready: false,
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
            TunnelMode::Quick | TunnelMode::LocalhostRun => None,
            TunnelMode::Named => {
                let raw = named_token.unwrap_or_default().trim().to_owned();
                if raw.is_empty() || raw.len() > 2048 || raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
                    return Err(language::text("tun.bad_token").into());
                }
                Some(raw)
            }
        };

        let normalized_host = match mode {
            TunnelMode::Quick | TunnelMode::LocalhostRun => None,
            TunnelMode::Named => normalize_named_hostname(named_hostname.as_deref()),
        };

        let cf_path = if mode == TunnelMode::LocalhostRun {
            None
        } else {
            Some(resolve_cloudflared_binary()?)
        };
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
        let uploads: UploadStore = Arc::new(Mutex::new(HashMap::new()));
        let archive_applies: ArchiveApplyStore = Arc::new(Mutex::new(HashMap::new()));
        let jobs: JobStore = Arc::new(Mutex::new(HashMap::new()));
        let idempotency: IdempotencyStore = Arc::new(Mutex::new(HashMap::new()));

        let http_thread = {
            let shutdown = Arc::clone(&shutdown);
            let session = Arc::clone(&session);
            let status_ref = Arc::clone(&self.status);
            let downloads = Arc::clone(&downloads);
            let uploads = Arc::clone(&uploads);
            let archive_applies = Arc::clone(&archive_applies);
            let jobs = Arc::clone(&jobs);
            let idempotency = Arc::clone(&idempotency);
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
                    uploads,
                    archive_applies,
                    jobs,
                    idempotency,
                    aliases,
                    on_mcp_event,
                );
            })
        };

        let mut cmd = match mode {
            TunnelMode::LocalhostRun => {
                let ssh_bin = if cfg!(windows) { "ssh.exe" } else { "ssh" };
                let null_hosts = if cfg!(windows) { "NUL" } else { "/dev/null" };
                let mut c = Command::new(ssh_bin);
                c.stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::null())
                    .args([
                        "-T",
                        "-o",
                        "StrictHostKeyChecking=no",
                        "-o",
                        &format!("UserKnownHostsFile={null_hosts}"),
                        "-o",
                        "BatchMode=yes",
                        "-o",
                        "ServerAliveInterval=30",
                        "-o",
                        "ExitOnForwardFailure=yes",
                        "-R",
                        &format!("80:127.0.0.1:{}", bind_addr.port()),
                        "nokey@localhost.run",
                    ]);
                c
            }
            TunnelMode::Quick => {
                let mut c = Command::new(cf_path.as_ref().expect("cloudflared path"));
                c.stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::piped())
                    .args([
                        "tunnel",
                        "--no-autoupdate",
                        "--url",
                        &format!("http://127.0.0.1:{}", bind_addr.port()),
                    ]);
                c
            }
            TunnelMode::Named => {
                let mut c = Command::new(cf_path.as_ref().expect("cloudflared path"));
                c.stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::piped())
                    // 커맨드라인 노출을 피하기 위해 TUNNEL_TOKEN 환경변수로 전달합니다.
                    .args(["tunnel", "--no-autoupdate", "run"]);
                if let Some(tok) = validated_token {
                    c.env("TUNNEL_TOKEN", tok);
                }
                c
            }
        };
        #[cfg(windows)]
        cmd.creation_flags(CREATE_NO_WINDOW);

        let mut cf = cmd.spawn().map_err(|e| {
            if mode == TunnelMode::LocalhostRun {
                language::format_text("tun.spawn_ssh_err", e)
            } else {
                language::format_text("tun.spawn_cf_err", e)
            }
        })?;
        let lhr_stdout = cf.stdout.take();
        let cf_stderr = cf.stderr.take();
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
                TunnelMode::LocalhostRun => language::text("tun.starting_lhr").into(),
                TunnelMode::Named => language::text("tun.starting_named").into(),
            };
        }

        let log_thread = {
            let status = Arc::clone(&self.status);
            let shutdown = Arc::clone(&shutdown);
            let cf_child_ref = Arc::clone(&cf_child);
            thread::spawn(move || {
                if mode == TunnelMode::LocalhostRun {
                    watch_localhost_run_stdout(lhr_stdout, status, shutdown, cf_child_ref);
                } else {
                    watch_cloudflared_stderr(cf_stderr, mode, normalized_host, status, shutdown, cf_child_ref);
                }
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
    // 같은 폴더에 사용자가 별도로 배치한 cloudflared 바이너리가 있으면 우선 허용합니다.
    let bin_name = if cfg!(windows) { "cloudflared.exe" } else { "cloudflared" };
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let local_cf = dir.join(bin_name);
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
        let target = bin_dir.join(bin_name);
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
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&temp, fs::Permissions::from_mode(0o700));
        }
        let _ = fs::remove_file(&target);
        fs::rename(&temp, &target)
            .map_err(|e| format!("cloudflared rename failed: {e}"))?;
        Ok(target)
    }

    #[cfg(all(not(embedded_cloudflared), not(windows)))]
    {
        // 내장 바이너리 없이 빌드된 Linux/macOS는 PATH의 cloudflared를 폴백으로 사용합니다.
        Ok(PathBuf::from("cloudflared"))
    }

    #[cfg(all(not(embedded_cloudflared), windows))]
    {
        Err(language::text("tun.no_embedded").into())
    }
}

/// 호스트명의 DNS 등록 여부를 확인합니다.
fn check_host_dns(url: &str) -> bool {
    let host = url.trim_start_matches("https://").trim_end_matches('/');
    (host, 443)
        .to_socket_addrs()
        .is_ok_and(|mut it| it.next().is_some())
}

/// Quick Tunnel 호스트명의 DNS 전파를 최대 약 10초간 확인합니다.
fn wait_for_quick_tunnel_dns(url: &str, shutdown: &AtomicBool) -> bool {
    for _ in 0..5 {
        if shutdown.load(Ordering::Acquire) {
            return false;
        }
        if check_host_dns(url) {
            return true;
        }
        thread::sleep(Duration::from_secs(2));
    }
    false
}

/// `localhost.run` SSH 출력에서 `https://<id>.lhr.life` 주소를 추출합니다.
fn extract_lhr_url(line: &str) -> Option<String> {
    let start = line.find("https://")?;
    let rest = &line[start..];
    let end = rest
        .find(|c: char| c.is_whitespace() || matches!(c, '|' | '"' | '\'' | ')' | ']' | ','))
        .unwrap_or(rest.len());
    let candidate = rest[..end].trim_end_matches('/');
    if candidate.ends_with(".lhr.life") && candidate.len() > "https://.lhr.life".len() {
        Some(candidate.to_owned())
    } else {
        None
    }
}

/// `localhost.run` SSH 프로세스의 stdout에서 발급된 HTTPS 주소를 실시간 파싱합니다.
fn watch_localhost_run_stdout(
    stdout: Option<std::process::ChildStdout>,
    status: Arc<Mutex<TunnelStatus>>,
    shutdown: Arc<AtomicBool>,
    cf_child: Arc<Mutex<Option<Child>>>,
) {
    if let Some(out) = stdout {
        let reader = BufReader::new(out);
        for line in reader.lines().map_while(Result::ok) {
            if shutdown.load(Ordering::Acquire) {
                return;
            }
            if let Some(url) = extract_lhr_url(&line) {
                if let Ok(mut st) = status.lock() {
                    st.phase = "running".into();
                    st.public_url = Some(format!("{url}/mcp"));
                    st.detail = language::text("tun.running_lhr").into();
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

// cloudflared의 stderr 로그에서 Quick Tunnel URL 또는 Named Tunnel 연결 상태를 실시간 파싱합니다.
// Quick Tunnel DNS가 미등록 상태면 재시작하지 않고 상태를 'warning'(DNS 미등록)으로 표시하며,
// 백그라운드에서 DNS 전파를 주기적으로 재확인해 등록되는 즉시 'running'으로 전환합니다.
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
                    if wait_for_quick_tunnel_dns(&url, &shutdown) {
                        if let Ok(mut st) = status.lock() {
                            st.phase = "running".into();
                            st.public_url = Some(format!("{url}/mcp"));
                            st.detail = language::text("tun.running_quick").into();
                        }
                    } else if !shutdown.load(Ordering::Acquire) {
                        if let Ok(mut st) = status.lock() {
                            st.phase = "warning".into();
                            st.public_url = Some(format!("{url}/mcp"));
                            st.detail = language::text("tun.dns_unregistered").into();
                        }
                        // 백그라운드에서 10초마다 DNS 등록 여부를 재확인해 등록되면 자동으로 'running'으로 전환합니다.
                        let st_ref = Arc::clone(&status);
                        let sd_ref = Arc::clone(&shutdown);
                        let check_url = url.clone();
                        thread::spawn(move || {
                            while !sd_ref.load(Ordering::Acquire) {
                                thread::sleep(Duration::from_secs(10));
                                if sd_ref.load(Ordering::Acquire) {
                                    break;
                                }
                                if check_host_dns(&check_url) {
                                    if let Ok(mut st) = st_ref.lock() {
                                        if st.phase == "warning" {
                                            st.phase = "running".into();
                                            st.detail = language::text("tun.running_quick").into();
                                        }
                                    }
                                    break;
                                }
                            }
                        });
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
    uploads: UploadStore,
    archive_applies: ArchiveApplyStore,
    jobs: JobStore,
    idempotency: IdempotencyStore,
    aliases: Arc<Mutex<HashMap<String, String>>>,
    on_mcp_event: Option<McpEventSink>,
) {
    let active_workers = Arc::new(AtomicUsize::new(0));
    for incoming in listener.incoming() {
        if shutdown.load(Ordering::Acquire) {
            break;
        }
        let Ok(mut stream) = incoming else { continue };
        // 헤더 대기 타임아웃은 짧게(10초) 두어 유휴 풀링 연결이 워커 슬롯을 오래 점유하지 않게 합니다.
        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(60)));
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
        struct WorkerGuard(Arc<AtomicUsize>);
        impl Drop for WorkerGuard {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::Release);
            }
        }
        let expected_token = expected_token.clone();
        let launcher = launcher.clone();
        let session = Arc::clone(&session);
        let status = Arc::clone(&status);
        let downloads = Arc::clone(&downloads);
        let uploads = Arc::clone(&uploads);
        let archive_applies = Arc::clone(&archive_applies);
        let jobs = Arc::clone(&jobs);
        let idempotency = Arc::clone(&idempotency);
        let aliases = Arc::clone(&aliases);
        let on_mcp_event = on_mcp_event.clone();
        let workers = Arc::clone(&active_workers);
        thread::spawn(move || {
            let _guard = WorkerGuard(workers);
            handle_http_connection(
                stream,
                &expected_token,
                &launcher,
                &session,
                &status,
                &downloads,
                &uploads,
                &archive_applies,
                &jobs,
                &idempotency,
                &aliases,
                on_mcp_event.as_ref(),
            );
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

/// 비공개 저장소 `downloads/`에 승인된 워크스페이스(또는 하위 경로·선별 `paths`)를 64 KiB 스트리밍으로 `.tar.gz` 압축합니다.
/// 최대 1 GiB / 10,000개 파일까지 RAM 2 MB 미만으로 안전하게 처리하며, 심볼릭 링크·경로 탈출을 차단합니다.
fn build_disk_archive(
    workspace_id: Option<&str>,
    rel_path: &str,
    selected_paths: Option<&[String]>,
    include_ignored: bool,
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
        resolve_confined_host_path(&ws.path, clean_rel)?
    };
    if selected_paths.is_none() {
        let meta = fs::symlink_metadata(&target_root)
            .map_err(|e| format!("cannot access archive target: {e}"))?;
        if !meta.is_dir() || is_host_reparse_or_link(&meta) {
            return Err("archive target must be a real directory".into());
        }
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

    let walk_res = if let Some(list) = selected_paths {
        write_selected_disk_archive(
            &ws.path,
            list,
            &mut encoder,
            &mut buf,
            &mut files,
            &mut raw_bytes,
        )
    } else {
        walk_disk_archive(
            &target_root,
            "",
            0,
            include_ignored,
            &mut encoder,
            &mut buf,
            &mut files,
            &mut raw_bytes,
        )
    };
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

/// Windows NTFS 정션·리파스 포인트와 Unix 심볼릭 링크를 모두 판별합니다.
fn is_host_reparse_or_link(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

/// 호스트 경로를 워크스페이스 루트 내부로 엄격히 가둡니다.
/// `rel_path`의 모든 중간 디렉터리·최종 컴포넌트를 한 단계씩 검사해
/// 심볼릭 링크·정션(`FILE_ATTRIBUTE_REPARSE_POINT`) 경유 및 경로 탈출을 차단합니다.
fn resolve_confined_host_path(ws_root: &Path, rel_path: &str) -> Result<PathBuf, String> {
    let clean = rel_path.trim_matches('/');
    if clean.is_empty() || clean.len() > 4095 {
        return Err("invalid relative path".into());
    }
    let root_meta = fs::symlink_metadata(ws_root)
        .map_err(|e| format!("cannot inspect workspace root: {e}"))?;
    if !root_meta.is_dir() || is_host_reparse_or_link(&root_meta) {
        return Err("workspace root is not a real directory".into());
    }
    let mut cur = ws_root.to_path_buf();
    let comps: Vec<&str> = clean.split('/').collect();
    for (idx, comp) in comps.iter().enumerate() {
        if !is_safe_archive_component(comp) {
            return Err(format!("unsafe path component '{comp}' in '{rel_path}'"));
        }
        cur.push(comp);
        let is_last = idx + 1 == comps.len();
        match fs::symlink_metadata(&cur) {
            Ok(m) => {
                if is_host_reparse_or_link(&m) {
                    return Err(format!(
                        "path '{rel_path}' traverses or targets a symlink/junction (blocked)"
                    ));
                }
                if !is_last && !m.is_dir() {
                    return Err(format!("parent component '{comp}' is not a directory"));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                // 아직 생성되지 않은 하위 경로는 나머지 컴포넌트의 이름 안전성만 계속 검증합니다.
                for rest in &comps[idx + 1..] {
                    if !is_safe_archive_component(rest) {
                        return Err(format!("unsafe path component '{rest}' in '{rel_path}'"));
                    }
                    cur.push(rest);
                }
                break;
            }
            Err(e) => return Err(format!("cannot inspect '{rel_path}': {e}")),
        }
    }
    if !cur.starts_with(ws_root) {
        return Err(format!("resolved path escapes workspace root: '{rel_path}'"));
    }
    Ok(cur)
}

/// 업로드·아카이브 경로의 단일 컴포넌트가 호스트 파일시스템에서 안전한지 검증합니다.
/// `.git`, 드라이브/ADS 콜론(`:`), Windows 예약 장치명, 제어 문자를 모두 차단합니다.
fn is_safe_archive_component(name: &str) -> bool {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.eq_ignore_ascii_case(".git")
        || name.eq_ignore_ascii_case(".mcp-trash")
        || name.eq_ignore_ascii_case(".mcp-lock")
        || name.starts_with(".workspace-mcp-stage-")
        || name.ends_with(['.', ' '])
        || name.chars().any(|c| {
            c.is_control() || matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*')
        })
    {
        return false;
    }
    let base = name.split('.').next().unwrap_or("").to_ascii_uppercase();
    let reserved = matches!(
        base.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) || ["COM", "LPT"].iter().any(|p| {
        base.strip_prefix(p).is_some_and(|n| {
            matches!(
                n,
                "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9"
                    | "\u{00B9}" | "\u{00B2}" | "\u{00B3}"
            )
        })
    });
    !reserved
}

/// 명시적으로 선별된 상대 경로(`paths`) 목록만 중간 정션/심볼릭 링크 차단 후 POSIX ustar 스트림에 기록합니다.
fn write_selected_disk_archive(
    ws_root: &Path,
    paths: &[String],
    out: &mut impl Write,
    buf: &mut [u8],
    files: &mut usize,
    raw_bytes: &mut u64,
) -> Result<(), String> {
    if paths.len() > MAX_DISK_ARCHIVE_FILES {
        return Err("selected paths exceed 10,000 files limit".into());
    }
    for raw in paths {
        let rel = raw.trim().trim_matches('/');
        let full = resolve_confined_host_path(ws_root, rel)?;
        let meta = fs::symlink_metadata(&full)
            .map_err(|e| format!("cannot access '{rel}': {e}"))?;
        if !meta.is_file() || is_host_reparse_or_link(&meta) {
            return Err(format!("'{rel}' must be a regular file"));
        }
        write_ustar_file_stream(&full, rel, meta.len(), out, buf, files, raw_bytes)?;
    }
    Ok(())
}

/// 단일 일반 파일을 64 KiB 스트리밍으로 POSIX ustar 헤더+본문으로 기록합니다.
fn write_ustar_file_stream(
    path: &Path,
    rel: &str,
    len: u64,
    out: &mut impl Write,
    buf: &mut [u8],
    files: &mut usize,
    raw_bytes: &mut u64,
) -> Result<(), String> {
    if *files >= MAX_DISK_ARCHIVE_FILES || *raw_bytes + len > MAX_DISK_ARCHIVE_RAW_BYTES {
        return Err("archive exceeds 1 GiB or 10,000 files limit; narrow 'path'".into());
    }
    let (tar_prefix, tar_name) = if rel.len() <= 100 {
        ("", rel)
    } else if let Some((p, n)) = rel.rsplit_once('/') {
        if p.len() <= 155 && n.len() <= 100 {
            (p, n)
        } else {
            return Ok(());
        }
    } else {
        return Ok(());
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

    let mut f = File::open(path).map_err(|e| format!("cannot open file: {e}"))?;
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
    Ok(())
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
#[allow(clippy::too_many_arguments)]
fn walk_disk_archive(
    dir: &Path,
    prefix: &str,
    depth: usize,
    include_ignored: bool,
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
        if is_host_reparse_or_link(&meta) {
            continue;
        }
        let rel = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        if meta.is_dir() {
            if matches!(name.as_str(), ".git" | ".mcp-trash")
                || (!include_ignored && is_ignored_archive_dir(&name))
            {
                continue;
            }
            walk_disk_archive(&path, &rel, depth + 1, include_ignored, out, buf, files, raw_bytes)?;
        } else if meta.is_file() {
            write_ustar_file_stream(&path, &rel, meta.len(), out, buf, files, raw_bytes)?;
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
    let selected_paths: Option<Vec<String>> = args
        .and_then(|a| a.get("paths"))
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        });
    let include_ignored = args
        .and_then(|a| a.get("include_ignored"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let outcome = match build_disk_archive(ws_id, path, selected_paths.as_deref(), include_ignored, downloads) {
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

/// `downloads/` 폴더에서 수정 시각이 10분(`DOWNLOAD_TTL_SECS`) 지난 `.tar.gz` 및 임시 스테이징(`.tmp`) 파일을 정리합니다.
fn cleanup_stale_downloads(dl_dir: &Path) {
    let Ok(entries) = fs::read_dir(dl_dir) else {
        return;
    };
    let ttl = Duration::from_secs(DOWNLOAD_TTL_SECS);
    for entry in entries.flatten() {
        let path = entry.path();
        let ext = path.extension().and_then(|e| e.to_str());
        if !matches!(ext, Some("gz") | Some("tmp")) {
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

/// 호스트 경로의 기존 파일 SHA-256을 조건부 쓰기(`expected_sha256`) 기준과 비교합니다.
fn check_host_expected_sha256(dst: &Path, rel_path: &str, expected: Option<&str>) -> Result<(), String> {
    let Some(exp) = expected else {
        return Ok(());
    };
    let exists = dst.exists();
    if exp.is_empty() {
        if exists {
            return Err(format!(
                "conflict on '{rel_path}': expected missing file, but file already exists"
            ));
        }
        return Ok(());
    }
    let exp_norm = exp.trim().to_ascii_lowercase();
    if !exists {
        return Err(format!(
            "conflict on '{rel_path}': expected_sha256={exp_norm}, actual=missing"
        ));
    }
    let actual = file_sha256_hex(dst).map_err(|e| format!("cannot hash '{rel_path}': {e}"))?;
    if actual != exp_norm {
        return Err(format!(
            "conflict on '{rel_path}': expected_sha256={exp_norm}, actual={actual}"
        ));
    }
    Ok(())
}

/// `workspace_upload(delivery="url")` 요청에 대해 10분 만료·최대 1 GiB 스트리밍/청크 업로드 URL을 발급합니다.
/// 반드시 승인·활성화된 `rw` 워크스페이스와 안전한 상대 경로만 허용하며 `expected_sha256` 사전 검증을 수행합니다.
fn build_url_upload_rpc_reply(
    req: &serde_json::Value,
    status: &Arc<Mutex<TunnelStatus>>,
    uploads: &UploadStore,
) -> Option<String> {
    let id = req.get("id")?.clone();
    let args = req.pointer("/params/arguments");
    let ws_id = args.and_then(|a| a.get("workspace_id")).and_then(|v| v.as_str());
    let rel_path = args.and_then(|a| a.get("path")).and_then(|v| v.as_str()).unwrap_or("").trim();
    let mode_str = args.and_then(|a| a.get("mode")).and_then(|v| v.as_str()).unwrap_or("create");
    let expected_sha256 = args
        .and_then(|a| a.get("expected_sha256"))
        .and_then(|v| v.as_str())
        .map(str::to_owned);
    let outcome: Result<serde_json::Value, String> = (|| {
        let replace = match mode_str {
            "create" => false,
            "replace" => true,
            _ => return Err("Set 'mode' to 'create' or 'replace'.".into()),
        };
        if rel_path.is_empty() || rel_path.len() > 4095 || !rel_path.split('/').all(is_safe_archive_component) {
            return Err("invalid upload path".into());
        }
        let p = profile::load()?;
        if !p.enabled {
            return Err("workspace access is currently disabled".into());
        }
        let ws = match ws_id {
            Some(wid) => p
                .workspaces
                .iter()
                .find(|w| w.id == wid && w.active)
                .ok_or_else(|| "unknown or disabled workspace_id".to_owned())?,
            None => p
                .workspaces
                .iter()
                .find(|w| w.active)
                .ok_or_else(|| "no active workspace".to_owned())?,
        };
        if ws.mode != Mode::Rw {
            return Err("The selected workspace is read-only.".into());
        }
        let dst = resolve_confined_host_path(&ws.path, rel_path)?;
        let parent = dst.parent().ok_or_else(|| "invalid parent directory".to_owned())?;
        let pmeta = fs::symlink_metadata(parent)
            .map_err(|e| format!("destination parent directory does not exist: {e}"))?;
        if !pmeta.is_dir() || is_host_reparse_or_link(&pmeta) {
            return Err("destination parent must be a real directory".into());
        }
        if !replace && dst.exists() {
            return Err("create requires a new filename; entry already exists".into());
        }
        if replace {
            if let Ok(m) = fs::symlink_metadata(&dst) {
                if !m.is_file() || is_host_reparse_or_link(&m) {
                    return Err("cannot replace non-regular file or symlink".into());
                }
            }
        }
        check_host_expected_sha256(&dst, rel_path, expected_sha256.as_deref())?;
        let token = profile::new_id()?;
        // 청크 업로드 스테이징은 비공개 저장소 downloads/에 격리해 비정상 종료 시에도 워크스페이스에 임시 파일이 남지 않게 합니다.
        let dl_dir = profile::storage_dir()?.join("downloads");
        fs::create_dir_all(&dl_dir).map_err(|e| format!("cannot create downloads dir: {e}"))?;
        cleanup_stale_downloads(&dl_dir);
        let stage_path = dl_dir.join(format!("stage-{token}.tmp"));
        if let Ok(mut map) = uploads.lock() {
            let now = Instant::now();
            map.retain(|_, v| {
                let alive = v.expires_at > now;
                if !alive {
                    let _ = fs::remove_file(&v.stage_path);
                }
                alive
            });
            while map.len() >= MAX_PENDING_UPLOADS {
                if let Some(oldest) = map
                    .iter()
                    .min_by_key(|(_, v)| v.expires_at)
                    .map(|(k, _)| k.clone())
                {
                    if let Some(removed) = map.remove(&oldest) {
                        let _ = fs::remove_file(&removed.stage_path);
                    }
                } else {
                    break;
                }
            }
            map.insert(
                token.clone(),
                PendingUpload {
                    workspace_id: ws.id.clone(),
                    workspace_path: ws.path.clone(),
                    rel_path: rel_path.to_owned(),
                    replace,
                    expected_sha256,
                    stage_path,
                    alias: ws.alias.clone(),
                    expires_at: now + Duration::from_secs(DOWNLOAD_TTL_SECS),
                    write_lock: Arc::new(Mutex::new(())),
                },
            );
        }
        let base_url = status
            .lock()
            .ok()
            .and_then(|st| st.public_url.clone().or_else(|| st.local_url.clone()))
            .unwrap_or_default();
        let base_origin = base_url.strip_suffix("/mcp").unwrap_or(&base_url);
        let upload_url = format!("{base_origin}/upload/{token}");
        Ok(serde_json::json!({
            "delivery": "url",
            "uploadUrl": upload_url,
            "method": "PUT",
            "maxBytes": MAX_DISK_UPLOAD_BYTES,
            "expiresInSeconds": DOWNLOAD_TTL_SECS,
            "mode": mode_str,
            "path": rel_path,
            "supportsChunked": true,
            "authNote": "Send raw bytes via HTTP PUT/POST with Authorization: Bearer and Content-Length. For resumable chunks, send X-Upload-Offset: <byte_offset> and X-Upload-Final: false|true."
        }))
    })();
    let rpc = match outcome {
        Ok(val) => {
            serde_json::json!({"jsonrpc":"2.0","id":id,"result":{"content":[{"type":"text","text":val.to_string()}],"isError":false}})
        }
        Err(err) => {
            serde_json::json!({"jsonrpc":"2.0","id":id,"result":{"content":[{"type":"text","text":err}],"isError":true}})
        }
    };
    serde_json::to_string(&rpc).ok()
}

/// 단일/청크 업로드 결과를 표현합니다.
enum UploadOutcome {
    Partial { received_bytes: u64 },
    Committed { bytes: u64, sha256: String },
}

/// HTTP `PUT/POST /upload/<token>` 본문을 64 KiB 청크로 스테이징 파일에 기록하고,
/// 최종 청크(또는 단일 요청)일 때 `expected_sha256` 재검증 후 원자적으로 교체합니다.
fn stream_http_upload(
    stream: &mut impl Read,
    content_length: u64,
    upload_offset: Option<u64>,
    upload_final: Option<bool>,
    ticket: &PendingUpload,
) -> Result<UploadOutcome, String> {
    // 동일 토큰에 대한 동시 재시도 요청이 같은 스테이징 파일을 덮어쓰지 않도록 직렬화합니다.
    let _write_guard = ticket
        .write_lock
        .lock()
        .map_err(|_| "upload write lock poisoned".to_owned())?;
    if content_length > MAX_DISK_UPLOAD_BYTES {
        return Err("upload exceeds 1 GiB limit".into());
    }
    // 커밋 직전에도 프로필이 여전히 활성화·rw 상태인지 재확인합니다.
    let p = profile::load()?;
    if !p.enabled
        || !p
            .workspaces
            .iter()
            .any(|w| w.id == ticket.workspace_id && w.active && w.mode == Mode::Rw)
    {
        return Err("workspace write access was revoked".into());
    }
    let dst = resolve_confined_host_path(&ticket.workspace_path, &ticket.rel_path)?;
    let parent = dst.parent().ok_or_else(|| "invalid destination parent".to_owned())?;
    let pmeta = fs::symlink_metadata(parent).map_err(|e| format!("parent missing: {e}"))?;
    if !pmeta.is_dir() || is_host_reparse_or_link(&pmeta) {
        return Err("destination parent is not a real directory".into());
    }
    if !ticket.replace && dst.exists() {
        return Err("destination already exists".into());
    }

    let is_chunked = upload_offset.is_some() || upload_final.is_some();
    let is_final = upload_final.unwrap_or(true);
    let stage_path = &ticket.stage_path;

    let mut stage_file = if let Some(offset) = upload_offset {
        let existing_len = fs::metadata(stage_path).map(|m| m.len()).unwrap_or(0);
        if offset != existing_len {
            return Err(format!(
                "chunk offset mismatch: expected X-Upload-Offset={existing_len}, got {offset}"
            ));
        }
        if existing_len.saturating_add(content_length) > MAX_DISK_UPLOAD_BYTES {
            return Err("chunked upload exceeds 1 GiB limit".into());
        }
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(stage_path)
            .map_err(|e| format!("cannot open staging file: {e}"))?;
        let _ = f.seek(SeekFrom::End(0));
        f
    } else {
        File::create(stage_path).map_err(|e| format!("cannot create staging file: {e}"))?
    };

    let mut buf = [0u8; 64 * 1024];
    let mut remaining = content_length;
    while remaining > 0 {
        let want = (remaining as usize).min(buf.len());
        match stream.read(&mut buf[..want]) {
            Ok(0) => {
                drop(stage_file);
                if !is_chunked {
                    let _ = fs::remove_file(stage_path);
                }
                return Err("unexpected EOF before Content-Length completed".into());
            }
            Ok(n) => {
                if let Err(e) = stage_file.write_all(&buf[..n]) {
                    drop(stage_file);
                    if !is_chunked {
                        let _ = fs::remove_file(stage_path);
                    }
                    return Err(format!("staging write failed: {e}"));
                }
                remaining -= n as u64;
            }
            Err(e) => {
                drop(stage_file);
                if !is_chunked {
                    let _ = fs::remove_file(stage_path);
                }
                return Err(format!("upload read failed: {e}"));
            }
        }
    }
    if let Err(e) = stage_file.sync_all() {
        drop(stage_file);
        if !is_chunked {
            let _ = fs::remove_file(stage_path);
        }
        return Err(format!("staging flush failed: {e}"));
    }
    let total_len = stage_file.metadata().map(|m| m.len()).unwrap_or(content_length);
    drop(stage_file);

    if !is_final {
        return Ok(UploadOutcome::Partial {
            received_bytes: total_len,
        });
    }

    // 최종 커밋 직전 expected_sha256을 재검증해 동시 변경 충돌(TOCTOU)을 방지합니다.
    if let Err(e) = check_host_expected_sha256(&dst, &ticket.rel_path, ticket.expected_sha256.as_deref()) {
        let _ = fs::remove_file(stage_path);
        return Err(e);
    }
    let sha256 = file_sha256_hex(stage_path).map_err(|e| {
        let _ = fs::remove_file(stage_path);
        format!("cannot hash staged file: {e}")
    })?;

    if ticket.replace {
        if let Ok(m) = fs::symlink_metadata(&dst) {
            if !m.is_file() || is_host_reparse_or_link(&m) {
                let _ = fs::remove_file(stage_path);
                return Err("refusing to replace non-regular target".into());
            }
        }
    } else if dst.exists() {
        let _ = fs::remove_file(stage_path);
        return Err("destination already exists".into());
    }
    // 원본 파일을 먼저 삭제하지 않고, 대상 폴더 내 임시 파일 준비 완료 후에만 교체합니다(데이터 유실 방지).
    let commit_res: io::Result<()> = if !dst.exists() && fs::rename(stage_path, &dst).is_ok() {
        Ok(())
    } else {
        let id = profile::new_id().map_err(|e| format!("cannot allocate stage id: {e}"))?;
        let local_tmp = parent.join(format!(".workspace-mcp-stage-{id}"));
        let prepared: io::Result<()> = fs::rename(stage_path, &local_tmp).or_else(|_| {
            fs::copy(stage_path, &local_tmp)?;
            let _ = fs::remove_file(stage_path);
            Ok(())
        });
        if let Err(e) = prepared {
            let _ = fs::remove_file(&local_tmp);
            let _ = fs::remove_file(stage_path);
            return Err(format!("staging copy failed: {e}"));
        }
        if dst.exists() {
            let bak = parent.join(format!(".workspace-mcp-stage-bak-{id}"));
            if let Err(e) = fs::rename(&dst, &bak) {
                let _ = fs::remove_file(&local_tmp);
                return Err(format!("cannot swap existing target: {e}"));
            }
            match fs::rename(&local_tmp, &dst) {
                Ok(()) => {
                    let _ = fs::remove_file(&bak);
                    Ok(())
                }
                Err(e) => {
                    // 새 파일 교체 실패 시 원본 백업을 즉시 복원합니다.
                    let _ = fs::rename(&bak, &dst);
                    let _ = fs::remove_file(&local_tmp);
                    Err(e)
                }
            }
        } else {
            let res = fs::rename(&local_tmp, &dst);
            if res.is_err() {
                let _ = fs::remove_file(&local_tmp);
            }
            res
        }
    };
    if let Err(e) = commit_res {
        return Err(format!("atomic commit failed: {e}"));
    }
    Ok(UploadOutcome::Committed {
        bytes: total_len,
        sha256,
    })
}

/// `workspace_apply_archive` MCP 요청에 대해 10분 만료 `.zip`/`.tar.gz` 일괄 적용 업로드 URL을 발급합니다.
/// `idempotency_key`가 이미 완료된 경우 즉시 캐시된 결과를 반환합니다.
fn build_apply_archive_rpc_reply(
    req: &serde_json::Value,
    status: &Arc<Mutex<TunnelStatus>>,
    applies: &ArchiveApplyStore,
    idempotency: &IdempotencyStore,
) -> Option<String> {
    let id = req.get("id")?.clone();
    let args = req.pointer("/params/arguments");
    let ws_id = args.and_then(|a| a.get("workspace_id")).and_then(|v| v.as_str());
    let format = args
        .and_then(|a| a.get("format"))
        .and_then(|v| v.as_str())
        .unwrap_or("zip");
    let dry_run = args
        .and_then(|a| a.get("dry_run"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let idem_key = args
        .and_then(|a| a.get("idempotency_key"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    if let Some(ref key) = idem_key {
        if let Ok(cache) = idempotency.lock() {
            if let Some(cached) = cache.get(key) {
                let rpc = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [{"type": "text", "text": cached.to_string()}],
                        "isError": false
                    }
                });
                return serde_json::to_string(&rpc).ok();
            }
        }
    }

    let outcome: Result<serde_json::Value, String> = (|| {
        if format != "zip" && format != "tar.gz" {
            return Err("'format' must be 'zip' or 'tar.gz'.".into());
        }
        let mut expected_hashes = HashMap::new();
        if let Some(obj) = args.and_then(|a| a.get("expected_hashes")).and_then(|v| v.as_object()) {
            if obj.len() > MAX_APPLY_ARCHIVE_FILES {
                return Err("expected_hashes exceeds 5,000 entries".into());
            }
            for (k, v) in obj {
                let s = v
                    .as_str()
                    .ok_or_else(|| format!("expected_hashes['{k}'] must be a string"))?;
                let norm = k.trim().trim_matches('/').replace('\\', "/");
                if norm.is_empty() || !norm.split('/').all(is_safe_archive_component) {
                    return Err(format!("invalid path in expected_hashes: '{k}'"));
                }
                expected_hashes.insert(norm, s.trim().to_ascii_lowercase());
            }
        }
        let mut expected_post_hashes = HashMap::new();
        if let Some(obj) = args.and_then(|a| a.get("expected_post_hashes")).and_then(|v| v.as_object()) {
            if obj.len() > MAX_APPLY_ARCHIVE_FILES {
                return Err("expected_post_hashes exceeds 5,000 entries".into());
            }
            for (k, v) in obj {
                let s = v
                    .as_str()
                    .ok_or_else(|| format!("expected_post_hashes['{k}'] must be a string"))?;
                let norm = k.trim().trim_matches('/').replace('\\', "/");
                if norm.is_empty() || !norm.split('/').all(is_safe_archive_component) {
                    return Err(format!("invalid path in expected_post_hashes: '{k}'"));
                }
                expected_post_hashes.insert(norm, s.trim().to_ascii_lowercase());
            }
        }
        let p = profile::load()?;
        if !p.enabled {
            return Err("workspace access is currently disabled".into());
        }
        let ws = match ws_id {
            Some(wid) => p
                .workspaces
                .iter()
                .find(|w| w.id == wid && w.active)
                .ok_or_else(|| "unknown or disabled workspace_id".to_owned())?,
            None => p
                .workspaces
                .iter()
                .find(|w| w.active)
                .ok_or_else(|| "no active workspace".to_owned())?,
        };
        if ws.mode != Mode::Rw {
            return Err("The selected workspace is read-only.".into());
        }
        let token = profile::new_id()?;
        if let Ok(mut map) = applies.lock() {
            let now = Instant::now();
            map.retain(|_, v| v.expires_at > now);
            while map.len() >= MAX_PENDING_ARCHIVE_APPLIES {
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
                PendingArchiveApply {
                    workspace_id: ws.id.clone(),
                    workspace_path: ws.path.clone(),
                    alias: ws.alias.clone(),
                    format: format.to_owned(),
                    dry_run,
                    expected_hashes,
                    expected_post_hashes,
                    idempotency_key: idem_key,
                    expires_at: now + Duration::from_secs(DOWNLOAD_TTL_SECS),
                },
            );
        }
        let base_url = status
            .lock()
            .ok()
            .and_then(|st| st.public_url.clone().or_else(|| st.local_url.clone()))
            .unwrap_or_default();
        let base_origin = base_url.strip_suffix("/mcp").unwrap_or(&base_url);
        let apply_url = format!("{base_origin}/apply-archive/{token}");
        Ok(serde_json::json!({
            "delivery": "url",
            "applyUrl": apply_url,
            "method": "PUT",
            "format": format,
            "dryRun": dry_run,
            "maxArchiveBytes": MAX_APPLY_ARCHIVE_BYTES,
            "maxFiles": MAX_APPLY_ARCHIVE_FILES,
            "expiresInSeconds": DOWNLOAD_TTL_SECS,
            "authNote": "Upload the .zip or .tar.gz payload via HTTP PUT/POST with the same Authorization: Bearer header and Content-Length. Returns jobId, batchId, applied count, and conflicts."
        }))
    })();
    let rpc = match outcome {
        Ok(val) => {
            serde_json::json!({"jsonrpc":"2.0","id":id,"result":{"content":[{"type":"text","text":val.to_string()}],"isError":false}})
        }
        Err(err) => {
            serde_json::json!({"jsonrpc":"2.0","id":id,"result":{"content":[{"type":"text","text":err}],"isError":true}})
        }
    };
    serde_json::to_string(&rpc).ok()
}

/// `workspace_job_status` MCP 요청을 처리해 아카이브 적용 작업의 상태 조회 또는 안전 취소를 수행합니다.
fn build_job_status_rpc_reply(req: &serde_json::Value, jobs: &JobStore) -> Option<String> {
    let id = req.get("id")?.clone();
    let args = req.pointer("/params/arguments");
    let job_id = args.and_then(|a| a.get("job_id")).and_then(|v| v.as_str()).unwrap_or("");
    let action = args
        .and_then(|a| a.get("action"))
        .and_then(|v| v.as_str())
        .unwrap_or("status");
    let outcome: Result<serde_json::Value, String> = (|| {
        if job_id.is_empty() {
            return Err("'job_id' is required.".into());
        }
        let map = jobs.lock().map_err(|_| "job store lock error".to_owned())?;
        let Some(job) = map.get(job_id) else {
            return Err(format!("unknown job_id '{job_id}'"));
        };
        if action == "cancel" {
            job.cancel.store(true, Ordering::Release);
        } else if action != "status" {
            return Err("'action' must be 'status' or 'cancel'.".into());
        }
        Ok(serde_json::json!({
            "jobId": job.job_id,
            "status": job.status,
            "phase": job.phase,
            "cancelRequested": job.cancel.load(Ordering::Acquire),
            "dryRun": job.dry_run,
            "batchId": job.batch_id,
            "applied": job.applied,
            "total": job.total,
            "appliedBytes": job.applied_bytes,
            "totalBytes": job.total_bytes,
            "elapsedMs": job.started_at.elapsed().as_millis() as u64,
            "conflicts": job.conflicts,
            "error": job.error,
            "result": job.result
        }))
    })();
    let rpc = match outcome {
        Ok(val) => {
            serde_json::json!({"jsonrpc":"2.0","id":id,"result":{"content":[{"type":"text","text":val.to_string()}],"isError":false}})
        }
        Err(err) => {
            serde_json::json!({"jsonrpc":"2.0","id":id,"result":{"content":[{"type":"text","text":err}],"isError":true}})
        }
    };
    serde_json::to_string(&rpc).ok()
}

/// 아카이브에서 추출된 단일 일반 파일 항목입니다.
struct ArchiveEntry {
    rel_path: String,
    data: Vec<u8>,
}

/// `.zip` Central Directory에서 파싱한 단일 파일 인덱스 메타데이터입니다(전체 파일을 RAM에 올리지 않음).
struct ZipEntryMeta {
    rel_path: String,
    method: u16,
    comp_size: u64,
    uncomp_size: u64,
    local_offset: u64,
}

/// `File + Seek` 기반으로 `.zip` 파일 끝(EOCD)과 Central Directory만 읽어 파일 인덱스를 추출합니다.
/// 256 MiB ZIP 파일 전체를 RAM에 올리지 않고 엔트리별 스트리밍 추출이 가능합니다.
fn parse_zip_index(file: &mut File) -> Result<(Vec<ZipEntryMeta>, u64), String> {
    let file_len = file
        .metadata()
        .map_err(|e| format!("cannot stat zip archive: {e}"))?
        .len();
    if file_len < 22 {
        return Err("invalid zip archive (too small)".into());
    }
    let tail_len = file_len.min(65_557) as usize;
    let tail_start = file_len - tail_len as u64;
    file.seek(SeekFrom::Start(tail_start))
        .map_err(|e| format!("zip seek eocd failed: {e}"))?;
    let mut tail = vec![0u8; tail_len];
    file.read_exact(&mut tail)
        .map_err(|e| format!("zip read eocd failed: {e}"))?;

    let mut eocd_rel = None;
    for pos in (0..=tail.len() - 22).rev() {
        if &tail[pos..pos + 4] == b"PK\x05\x06" {
            eocd_rel = Some(pos);
            break;
        }
    }
    let eocd = eocd_rel.ok_or_else(|| "invalid zip: EOCD signature not found".to_owned())?;
    let total_entries = u16::from_le_bytes([tail[eocd + 10], tail[eocd + 11]]) as usize;
    let cd_size = u32::from_le_bytes([tail[eocd + 12], tail[eocd + 13], tail[eocd + 14], tail[eocd + 15]]) as u64;
    let cd_offset = u32::from_le_bytes([tail[eocd + 16], tail[eocd + 17], tail[eocd + 18], tail[eocd + 19]]) as u64;
    if cd_offset.saturating_add(cd_size) > file_len || cd_size > 32 * 1024 * 1024 {
        return Err("invalid zip: central directory out of bounds".into());
    }

    file.seek(SeekFrom::Start(cd_offset))
        .map_err(|e| format!("zip seek central directory failed: {e}"))?;
    let mut cd = vec![0u8; cd_size as usize];
    file.read_exact(&mut cd)
        .map_err(|e| format!("zip read central directory failed: {e}"))?;

    let mut metas = Vec::new();
    let mut total_raw = 0u64;
    let mut cursor = 0usize;
    for _ in 0..total_entries {
        if cursor + 46 > cd.len() || &cd[cursor..cursor + 4] != b"PK\x01\x02" {
            return Err("invalid zip: malformed central directory entry".into());
        }
        let method = u16::from_le_bytes([cd[cursor + 10], cd[cursor + 11]]);
        let comp_size = u32::from_le_bytes([cd[cursor + 20], cd[cursor + 21], cd[cursor + 22], cd[cursor + 23]]) as u64;
        let uncomp_size = u32::from_le_bytes([cd[cursor + 24], cd[cursor + 25], cd[cursor + 26], cd[cursor + 27]]) as u64;
        let name_len = u16::from_le_bytes([cd[cursor + 28], cd[cursor + 29]]) as usize;
        let extra_len = u16::from_le_bytes([cd[cursor + 30], cd[cursor + 31]]) as usize;
        let comment_len = u16::from_le_bytes([cd[cursor + 32], cd[cursor + 33]]) as usize;
        let ext_attr = u32::from_le_bytes([cd[cursor + 38], cd[cursor + 39], cd[cursor + 40], cd[cursor + 41]]);
        let local_offset = u32::from_le_bytes([cd[cursor + 42], cd[cursor + 43], cd[cursor + 44], cd[cursor + 45]]) as u64;
        let name_start = cursor + 46;
        let name_end = name_start + name_len;
        if name_end + extra_len + comment_len > cd.len() {
            return Err("invalid zip: central directory name out of bounds".into());
        }
        let raw_name = std::str::from_utf8(&cd[name_start..name_end])
            .map_err(|_| "invalid zip: non-UTF-8 entry name".to_owned())?;
        cursor = name_end + extra_len + comment_len;

        if raw_name.ends_with('/') {
            continue;
        }
        // Unix 심볼릭 링크(0o120000) 차단
        let unix_mode = (ext_attr >> 16) & 0o170000;
        if unix_mode == 0o120000 {
            return Err(format!("symlinks are not allowed in archive: '{raw_name}'"));
        }
        let norm = raw_name.trim_start_matches("./").replace('\\', "/");
        if norm.is_empty() || !norm.split('/').all(is_safe_archive_component) {
            return Err(format!("unsafe path in zip archive: '{raw_name}'"));
        }
        if metas.len() >= MAX_APPLY_ARCHIVE_FILES || total_raw.saturating_add(uncomp_size) > MAX_APPLY_ARCHIVE_RAW_BYTES {
            return Err("archive exceeds 5,000 files or 512 MiB extracted limit".into());
        }
        if local_offset.saturating_add(30) > file_len {
            return Err("invalid zip: local header offset out of bounds".into());
        }
        total_raw += uncomp_size;
        metas.push(ZipEntryMeta {
            rel_path: norm,
            method,
            comp_size,
            uncomp_size,
            local_offset,
        });
    }
    Ok((metas, total_raw))
}

/// `.zip` 파일에서 단일 `ZipEntryMeta`의 로컬 헤더를 확인하고 해당 파일 바이트만 압축 해제합니다.
fn read_zip_entry_bytes(file: &mut File, meta: &ZipEntryMeta, remaining_budget: u64) -> Result<Vec<u8>, String> {
    file.seek(SeekFrom::Start(meta.local_offset))
        .map_err(|e| format!("zip seek local header failed: {e}"))?;
    let mut lh = [0u8; 30];
    file.read_exact(&mut lh)
        .map_err(|e| format!("zip read local header failed: {e}"))?;
    if &lh[0..4] != b"PK\x03\x04" {
        return Err("invalid zip: malformed local file header".into());
    }
    let lh_name_len = u16::from_le_bytes([lh[26], lh[27]]) as u64;
    let lh_extra_len = u16::from_le_bytes([lh[28], lh[29]]) as u64;
    let data_start = meta.local_offset + 30 + lh_name_len + lh_extra_len;
    file.seek(SeekFrom::Start(data_start))
        .map_err(|e| format!("zip seek entry data failed: {e}"))?;
    let mut data = Vec::with_capacity((meta.uncomp_size as usize).min(4 * 1024 * 1024));
    match meta.method {
        0 => {
            if meta.comp_size > remaining_budget {
                return Err("archive exceeds 512 MiB extracted limit".into());
            }
            let mut limited = file.take(meta.comp_size);
            limited
                .read_to_end(&mut data)
                .map_err(|e| format!("zip stored read error on '{}': {e}", meta.rel_path))?;
            if data.len() as u64 != meta.comp_size {
                return Err("invalid zip: truncated stored entry".into());
            }
        }
        8 => {
            let limited = file.take(meta.comp_size);
            let mut dec = DeflateDecoder::new(limited);
            (&mut dec)
                .take(remaining_budget.saturating_add(1))
                .read_to_end(&mut data)
                .map_err(|e| format!("zip deflate error on '{}': {e}", meta.rel_path))?;
            if data.len() as u64 > remaining_budget {
                return Err("archive exceeds 512 MiB extracted limit".into());
            }
        }
        other => {
            return Err(format!(
                "unsupported zip compression method {other} on '{}' (only Stored=0 and Deflate=8 supported)",
                meta.rel_path
            ));
        }
    }
    Ok(data)
}

/// 외부 크레이트 없이 순수 Rust로 `.zip`(Stored=0, Deflate=8) 아카이브의 일반 파일 엔트리를 파싱합니다(테스트·호환 래퍼).
#[cfg(test)]
fn parse_zip_entries(archive_path: &Path) -> Result<Vec<ArchiveEntry>, String> {
    let mut file = File::open(archive_path).map_err(|e| format!("cannot open zip archive: {e}"))?;
    let (metas, _) = parse_zip_index(&mut file)?;
    let mut entries = Vec::with_capacity(metas.len());
    let mut used = 0u64;
    for meta in &metas {
        let data = read_zip_entry_bytes(&mut file, meta, MAX_APPLY_ARCHIVE_RAW_BYTES.saturating_sub(used))?;
        used += data.len() as u64;
        entries.push(ArchiveEntry {
            rel_path: meta.rel_path.clone(),
            data,
        });
    }
    Ok(entries)
}

/// `.tar.gz`(POSIX ustar) 아카이브의 일반 파일 엔트리를 안전하게 파싱합니다(심볼릭 링크·경로 탈출 차단).
/// PAX 확장 헤더(`typeflag == 'x'`)에서 `path=` 값을 추출합니다.
fn parse_pax_path(raw: &[u8]) -> Option<String> {
    let mut pos = 0usize;
    while pos < raw.len() {
        let sp = raw[pos..].iter().position(|&b| b == b' ')?;
        let len_str = std::str::from_utf8(&raw[pos..pos + sp]).ok()?;
        let rec_len = len_str.parse::<usize>().ok()?;
        if rec_len == 0 || pos + rec_len > raw.len() {
            break;
        }
        let rec = &raw[pos + sp + 1..pos + rec_len];
        let trimmed = rec.strip_suffix(b"\n").unwrap_or(rec);
        if let Some(val) = trimmed.strip_prefix(b"path=") {
            return std::str::from_utf8(val).ok().map(str::to_owned);
        }
        pos += rec_len;
    }
    None
}

fn parse_tar_gz_entries(archive_path: &Path) -> Result<Vec<ArchiveEntry>, String> {
    let file = File::open(archive_path).map_err(|e| format!("cannot open tar.gz: {e}"))?;
    let mut dec = GzDecoder::new(BufReader::new(file));
    let mut entries = Vec::new();
    let mut total_raw = 0u64;
    let mut header = [0u8; 512];
    let mut pending_long_path: Option<String> = None;
    loop {
        match dec.read_exact(&mut header) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(format!("tar.gz read error: {e}")),
        }
        if header.iter().all(|&b| b == 0) {
            break;
        }
        let name_raw = std::str::from_utf8(&header[0..100])
            .unwrap_or("")
            .trim_end_matches('\0');
        let prefix_raw = std::str::from_utf8(&header[345..500])
            .unwrap_or("")
            .trim_end_matches('\0');
        let full_raw = if prefix_raw.is_empty() {
            name_raw.to_owned()
        } else {
            format!("{prefix_raw}/{name_raw}")
        };
        let size_str = std::str::from_utf8(&header[124..136])
            .unwrap_or("")
            .trim_matches(|c: char| c == '\0' || c.is_ascii_whitespace());
        let size = u64::from_str_radix(size_str, 8)
            .map_err(|_| format!("invalid tar entry size for '{full_raw}'"))?;
        let typeflag = header[156];
        let pad = ((512 - (size % 512)) % 512) as usize;

        if matches!(typeflag, b'x' | b'L') {
            // PAX 확장 헤더('x') 또는 GNU LongLink('L')에서 100바이트 초과/유니코드 경로를 복원합니다.
            if size > 64 * 1024 {
                return Err("tar extended header exceeds 64 KiB limit".into());
            }
            let mut ext = vec![0u8; size as usize];
            dec.read_exact(&mut ext)
                .map_err(|e| format!("tar.gz extended header error: {e}"))?;
            if pad > 0 {
                let mut skip = [0u8; 512];
                dec.read_exact(&mut skip[..pad])
                    .map_err(|e| format!("tar.gz padding error: {e}"))?;
            }
            pending_long_path = if typeflag == b'x' {
                parse_pax_path(&ext)
            } else {
                std::str::from_utf8(&ext)
                    .ok()
                    .map(|s| s.trim_end_matches('\0').to_owned())
            };
            continue;
        }
        let resolved_raw = pending_long_path.take().unwrap_or(full_raw);

        if matches!(typeflag, b'1' | b'2') {
            return Err(format!("links are not allowed in archive: '{resolved_raw}'"));
        }
        if matches!(typeflag, b'0' | 0) {
            let norm = resolved_raw.trim_start_matches("./").replace('\\', "/");
            if norm.is_empty() || !norm.split('/').all(is_safe_archive_component) {
                return Err(format!("unsafe path in tar.gz archive: '{resolved_raw}'"));
            }
            if entries.len() >= MAX_APPLY_ARCHIVE_FILES || total_raw.saturating_add(size) > MAX_APPLY_ARCHIVE_RAW_BYTES {
                return Err("archive exceeds 5,000 files or 512 MiB extracted limit".into());
            }
            let mut data = vec![0u8; size as usize];
            dec.read_exact(&mut data)
                .map_err(|e| format!("tar.gz payload error on '{norm}': {e}"))?;
            if pad > 0 {
                let mut skip = [0u8; 512];
                dec.read_exact(&mut skip[..pad])
                    .map_err(|e| format!("tar.gz padding error: {e}"))?;
            }
            total_raw += size;
            entries.push(ArchiveEntry { rel_path: norm, data });
        } else {
            // 디렉터리('5')나 글로벌 PAX('g') 등은 본문을 건너뜁니다.
            let mut to_skip = size + pad as u64;
            let mut sink = [0u8; 4096];
            while to_skip > 0 {
                let want = (to_skip as usize).min(sink.len());
                dec.read_exact(&mut sink[..want])
                    .map_err(|e| format!("tar.gz skip error: {e}"))?;
                to_skip -= want as u64;
            }
        }
    }
    Ok(entries)
}

/// 호스트 워크스페이스에 아카이브 엔트리를 2-Phase(충돌 사전 검사 → `.mcp-trash/batch-<id>/` 백업 → 반영 → 사후 해시 검증 → 실패/취소 시 자동 원복)로 적용합니다.
fn execute_archive_apply(
    archive_path: &Path,
    ticket: &PendingArchiveApply,
    job_id: &str,
    cancel: &Arc<AtomicBool>,
    jobs: &JobStore,
    idempotency: &IdempotencyStore,
) -> Result<serde_json::Value, String> {
    execute_archive_apply_core(archive_path, ticket, job_id, cancel, jobs, idempotency, true)
}

/// 아카이브 일괄 적용 핵심 엔진입니다(`verify_profile=false`는 단위·회귀 테스트 전용).
fn execute_archive_apply_core(
    archive_path: &Path,
    ticket: &PendingArchiveApply,
    job_id: &str,
    cancel: &Arc<AtomicBool>,
    jobs: &JobStore,
    idempotency: &IdempotencyStore,
    verify_profile: bool,
) -> Result<serde_json::Value, String> {
    if let Some(ref key) = ticket.idempotency_key {
        if let Ok(cache) = idempotency.lock() {
            if let Some(cached) = cache.get(key) {
                return Ok(cached.clone());
            }
        }
    }

    let started = Instant::now();
    enum ArchiveSource {
        Zip { file: File, metas: Vec<ZipEntryMeta> },
        Tar { entries: Vec<ArchiveEntry> },
    }
    let (mut source, rel_paths, total_bytes): (ArchiveSource, Vec<String>, u64) =
        if ticket.format == "zip" {
            let mut f = File::open(archive_path)
                .map_err(|e| format!("cannot open zip archive: {e}"))?;
            let (metas, raw_sum) = parse_zip_index(&mut f)?;
            let paths = metas.iter().map(|m| m.rel_path.clone()).collect();
            (ArchiveSource::Zip { file: f, metas }, paths, raw_sum)
        } else {
            let entries = parse_tar_gz_entries(archive_path)?;
            let raw_sum = entries.iter().map(|e| e.data.len() as u64).sum();
            let paths = entries.iter().map(|e| e.rel_path.clone()).collect();
            (ArchiveSource::Tar { entries }, paths, raw_sum)
        };
    let total = rel_paths.len();
    if let Ok(mut map) = jobs.lock() {
        if let Some(j) = map.get_mut(job_id) {
            j.phase = "preflight".into();
            j.total = total;
            j.total_bytes = total_bytes;
        }
    }

    // 1단계: 모든 중간 정션/심볼릭 링크 경유 차단 + expected_hashes 및 기존 대상 안전성 사전 검사
    let mut conflicts = Vec::new();
    for rel_path in &rel_paths {
        let dst = match resolve_confined_host_path(&ticket.workspace_path, rel_path) {
            Ok(p) => p,
            Err(err) => {
                conflicts.push(err);
                continue;
            }
        };
        if let Ok(m) = fs::symlink_metadata(&dst) {
            if is_host_reparse_or_link(&m) || m.is_dir() {
                conflicts.push(format!(
                    "{rel_path}: target is a symlink/junction or directory, refusing overwrite"
                ));
                continue;
            }
        }
        if let Some(exp) = ticket.expected_hashes.get(rel_path) {
            if let Err(err) = check_host_expected_sha256(&dst, rel_path, Some(exp.as_str())) {
                conflicts.push(err);
            }
        }
    }

    if ticket.dry_run || !conflicts.is_empty() {
        let ok = conflicts.is_empty();
        let val = serde_json::json!({
            "ok": ok,
            "jobId": job_id,
            "dryRun": ticket.dry_run,
            "batchId": null,
            "applied": 0,
            "total": total,
            "appliedBytes": 0,
            "totalBytes": total_bytes,
            "elapsedMs": started.elapsed().as_millis() as u64,
            "conflicts": conflicts
        });
        if let Ok(mut map) = jobs.lock() {
            if let Some(j) = map.get_mut(job_id) {
                j.status = if ok { "completed" } else { "conflict" }.into();
                j.phase = "done".into();
                j.conflicts = conflicts;
                j.result = Some(val.clone());
            }
        }
        return Ok(val);
    }

    // 커밋 직전 프로필 활성·rw 권한 재검증
    if verify_profile {
        let p = profile::load()?;
        if !p.enabled
            || !p
                .workspaces
                .iter()
                .any(|w| w.id == ticket.workspace_id && w.active && w.mode == Mode::Rw)
        {
            return Err("workspace write access was revoked".into());
        }
    }

    // 2단계: `.mcp-trash/batch-<ts>-<seq>/` 백업 폴더 생성 및 순차 반영
    if let Ok(mut map) = jobs.lock() {
        if let Some(j) = map.get_mut(job_id) {
            j.phase = "applying".into();
        }
    }
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let seq = HOST_BATCH_SEQ.fetch_add(1, Ordering::Relaxed);
    let batch_id = format!("batch-{ts}-{seq}");
    let batch_dir = ticket.workspace_path.join(".mcp-trash").join(&batch_id);
    fs::create_dir_all(&batch_dir).map_err(|e| format!("cannot create batch backup dir: {e}"))?;

    let mut undo_log: Vec<HostUndoEntry> = Vec::with_capacity(total);
    let mut applied_hashes: serde_json::Map<String, serde_json::Value> = serde_json::Map::with_capacity(total);
    let mut applied_bytes = 0u64;
    for idx in 0..total {
        if cancel.load(Ordering::Acquire) {
            if let Ok(mut map) = jobs.lock() {
                if let Some(j) = map.get_mut(job_id) {
                    j.phase = "rolling_back".into();
                }
            }
            let rb_errs = unwind_host_entries(&ticket.workspace_path, &batch_dir, &undo_log);
            let msg = if rb_errs.is_empty() {
                "archive apply cancelled; all prior changes rolled back safely".to_owned()
            } else {
                format!("cancelled; rollback warnings: {}", rb_errs.join("; "))
            };
            if let Ok(mut map) = jobs.lock() {
                if let Some(j) = map.get_mut(job_id) {
                    j.status = "cancelled".into();
                    j.phase = "done".into();
                    j.error = Some(msg.clone());
                }
            }
            return Err(msg);
        }

        let step_res: Result<(String, String, u64), String> = (|| {
            let (rel_path, data): (String, Vec<u8>) = match &mut source {
                ArchiveSource::Zip { file, metas } => {
                    let meta = &metas[idx];
                    let bytes = read_zip_entry_bytes(
                        file,
                        meta,
                        MAX_APPLY_ARCHIVE_RAW_BYTES.saturating_sub(applied_bytes),
                    )?;
                    (meta.rel_path.clone(), bytes)
                }
                ArchiveSource::Tar { entries } => {
                    let e = &entries[idx];
                    (e.rel_path.clone(), e.data.clone())
                }
            };
            // 쓰기 직전 중간 정션/심볼릭 링크 경유를 재검증합니다(TOCTOU 방어).
            let dst = resolve_confined_host_path(&ticket.workspace_path, &rel_path)?;
            let parent = dst.parent().ok_or_else(|| "invalid parent".to_owned())?;
            fs::create_dir_all(parent).map_err(|e| format!("mkdir failed for '{rel_path}': {e}"))?;
            // create_dir_all 이후에도 부모가 실제 디렉터리인지 재확인합니다.
            let pmeta = fs::symlink_metadata(parent).map_err(|e| format!("parent stat failed: {e}"))?;
            if !pmeta.is_dir() || is_host_reparse_or_link(&pmeta) {
                return Err(format!("parent for '{rel_path}' is a symlink/junction"));
            }
            let existed = dst.exists();
            let backup_file = if existed {
                let bak_name = format!("{idx}.bak");
                fs::copy(&dst, batch_dir.join(&bak_name))
                    .map_err(|e| format!("backup failed for '{rel_path}': {e}"))?;
                Some(bak_name)
            } else {
                None
            };
            let stage = parent.join(format!(".workspace-mcp-stage-{job_id}-{idx}"));
            let mut f = File::create(&stage).map_err(|e| format!("stage create failed: {e}"))?;
            f.write_all(&data)
                .map_err(|e| format!("stage write failed: {e}"))?;
            let _ = f.sync_data();
            drop(f);
            if existed {
                let _ = fs::remove_file(&dst);
            }
            if let Err(e) = fs::rename(&stage, &dst) {
                let _ = fs::remove_file(&stage);
                return Err(format!("commit failed for '{rel_path}': {e}"));
            }
            undo_log.push(HostUndoEntry {
                kind: if existed { "restore" } else { "remove_new" }.into(),
                path: rel_path.clone(),
                from: None,
                backup_file,
            });
            let sha = bytes_to_hex(&Sha256::digest(&data));
            let written = data.len() as u64;
            Ok((rel_path, sha, written))
        })();

        match step_res {
            Ok((rel_path, sha, written)) => {
                applied_bytes += written;
                applied_hashes.insert(rel_path, serde_json::Value::String(sha));
            }
            Err(err) => {
                if let Ok(mut map) = jobs.lock() {
                    if let Some(j) = map.get_mut(job_id) {
                        j.phase = "rolling_back".into();
                    }
                }
                let rb_errs = unwind_host_entries(&ticket.workspace_path, &batch_dir, &undo_log);
                let msg = if rb_errs.is_empty() {
                    format!("archive apply failed at #{idx} ({err}); all prior changes rolled back safely")
                } else {
                    format!(
                        "archive apply failed at #{idx} ({err}); rollback warnings: {}",
                        rb_errs.join("; ")
                    )
                };
                if let Ok(mut map) = jobs.lock() {
                    if let Some(j) = map.get_mut(job_id) {
                        j.status = "failed".into();
                        j.phase = "done".into();
                        j.error = Some(msg.clone());
                    }
                }
                return Err(msg);
            }
        }

        if let Ok(mut map) = jobs.lock() {
            if let Some(j) = map.get_mut(job_id) {
                j.applied = idx + 1;
                j.applied_bytes = applied_bytes;
            }
        }
    }

    // 2.5단계: 선택적 사후 해시 검증(expected_post_hashes) — 불일치 시 자동 롤백
    if !ticket.expected_post_hashes.is_empty() {
        if let Ok(mut map) = jobs.lock() {
            if let Some(j) = map.get_mut(job_id) {
                j.phase = "verifying".into();
            }
        }
        let mut mismatches = Vec::new();
        for (rel, exp) in &ticket.expected_post_hashes {
            let dst = match resolve_confined_host_path(&ticket.workspace_path, rel) {
                Ok(p) => p,
                Err(err) => {
                    mismatches.push(err);
                    continue;
                }
            };
            if let Err(err) = check_host_expected_sha256(&dst, rel, Some(exp.as_str())) {
                mismatches.push(err);
            }
        }
        if !mismatches.is_empty() {
            if let Ok(mut map) = jobs.lock() {
                if let Some(j) = map.get_mut(job_id) {
                    j.phase = "rolling_back".into();
                }
            }
            let rb_errs = unwind_host_entries(&ticket.workspace_path, &batch_dir, &undo_log);
            let msg = if rb_errs.is_empty() {
                format!(
                    "post-apply hash verification failed ({}); all changes rolled back safely",
                    mismatches.join("; ")
                )
            } else {
                format!(
                    "post-apply hash verification failed ({}); rollback warnings: {}",
                    mismatches.join("; "),
                    rb_errs.join("; ")
                )
            };
            if let Ok(mut map) = jobs.lock() {
                if let Some(j) = map.get_mut(job_id) {
                    j.status = "failed".into();
                    j.phase = "done".into();
                    j.error = Some(msg.clone());
                }
            }
            return Err(msg);
        }
    }

    // 수동 롤백(`workspace_rollback`)과 100% 호환되는 manifest.json 저장
    let manifest = serde_json::json!({
        "batchId": batch_id,
        "entries": undo_log
    });
    if let Ok(text) = serde_json::to_string_pretty(&manifest) {
        let _ = fs::write(batch_dir.join("manifest.json"), text);
    }

    let result_val = serde_json::json!({
        "ok": true,
        "jobId": job_id,
        "dryRun": false,
        "batchId": batch_id,
        "applied": total,
        "total": total,
        "appliedBytes": applied_bytes,
        "totalBytes": total_bytes,
        "elapsedMs": started.elapsed().as_millis() as u64,
        "verified": !ticket.expected_post_hashes.is_empty(),
        "appliedHashes": applied_hashes,
        "conflicts": []
    });
    if let Some(ref key) = ticket.idempotency_key {
        if let Ok(mut cache) = idempotency.lock() {
            if cache.len() >= 128 {
                cache.clear();
            }
            cache.insert(key.clone(), result_val.clone());
        }
    }
    if let Ok(mut map) = jobs.lock() {
        if let Some(j) = map.get_mut(job_id) {
            j.status = "completed".into();
            j.phase = "done".into();
            j.batch_id = Some(batch_id);
            j.applied = total;
            j.applied_bytes = applied_bytes;
            j.result = Some(result_val.clone());
        }
    }
    Ok(result_val)
}

/// 호스트 측 아카이브 일괄 적용 실패·취소 시 기록된 `HostUndoEntry`를 역순으로 원복합니다.
fn unwind_host_entries(ws_root: &Path, batch_dir: &Path, entries: &[HostUndoEntry]) -> Vec<String> {
    let mut errors = Vec::new();
    for entry in entries.iter().rev() {
        let dst = ws_root.join(&entry.path);
        let res = match entry.kind.as_str() {
            "remove_new" => {
                if dst.exists() {
                    fs::remove_file(&dst).map_err(|e| e.to_string())
                } else {
                    Ok(())
                }
            }
            "restore" => {
                if let Some(ref bak) = entry.backup_file {
                    if let Some(p) = dst.parent() {
                        let _ = fs::create_dir_all(p);
                    }
                    fs::copy(batch_dir.join(bak), &dst)
                        .map(|_| ())
                        .map_err(|e| e.to_string())
                } else {
                    Ok(())
                }
            }
            _ => Ok(()),
        };
        if let Err(e) = res {
            errors.push(format!("{}: {e}", entry.path));
        }
    }
    errors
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

/// `Mcp-Session-Id`에서 안전한 앞 6자리 영숫자를 추출해 활동 로그용 세션 태그(`"[#a1b2c3] "`)를 만듭니다.
fn short_session_tag(session_id: Option<&str>) -> String {
    let Some(raw) = session_id else {
        return String::new();
    };
    let short: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(6)
        .collect();
    if short.is_empty() {
        String::new()
    } else {
        format!("[#{short}] ")
    }
}

/// MCP JSON-RPC 요청/응답을 검사해 접속(`initialize`), 변경 작업(`write`/`patch`/`mkdir`/`move`/`trash`),
/// 또는 실패·거부된 호출만 선별하여 활동 이력으로 기록합니다(단순 조회 성공은 제외, 세션 ID 태그 포함).
fn record_selective_mcp_event(
    sink: Option<&McpEventSink>,
    aliases: &Arc<Mutex<HashMap<String, String>>>,
    session_id: Option<&str>,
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

    let sid_prefix = short_session_tag(session_id);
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
                format!("{sid_prefix}{name}")
            } else {
                format!("{sid_prefix}{name} ({ver})")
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
                    | "workspace_upload"
                    | "workspace_apply_batch"
                    | "workspace_apply_archive"
                    | "workspace_rollback"
                    | "workspace_mkdir"
                    | "workspace_move"
                    | "workspace_trash"
            ) || (tool == "workspace_lock"
                && req
                    .pointer("/params/arguments/action")
                    .and_then(|v| v.as_str())
                    .unwrap_or("status")
                    != "status");
            // 단순 조회(list/read/catalog/tree/search/hash_manifest/lock status)는 성공 시 기록하지 않고, 변경 작업과 실패 호출만 기록합니다.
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
                "workspace_upload" => "upload",
                "workspace_apply_batch" | "workspace_apply_archive" => "batch",
                "workspace_rollback" => "rollback",
                "workspace_lock" => "lock",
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
                Some(err) => format!("{sid_prefix}{target} · {err}"),
                None => format!("{sid_prefix}{target}"),
            };
            sink(kind, summary, ok);
        }
        _ if !ok => {
            let summary = match err_detail {
                Some(err) => format!("{sid_prefix}{method} · {err}"),
                None => format!("{sid_prefix}{method}"),
            };
            sink("error", summary, false);
        }
        _ => {}
    }
}

// 단일 HTTP/1.1 요청을 파싱하고 Bearer 인증 후 MCP JSON-RPC, 다운로드, 대용량 업로드, 아카이브 일괄 적용을 처리합니다.
#[allow(clippy::too_many_arguments)]
fn handle_http_connection(
    mut stream: TcpStream,
    expected_token: &str,
    launcher: &Path,
    session: &Arc<Mutex<Option<StdioSession>>>,
    status: &Arc<Mutex<TunnelStatus>>,
    downloads: &DownloadStore,
    uploads: &UploadStore,
    archive_applies: &ArchiveApplyStore,
    jobs: &JobStore,
    idempotency: &IdempotencyStore,
    aliases: &Arc<Mutex<HashMap<String, String>>>,
    on_mcp_event: Option<&McpEventSink>,
) {
    let head = match read_http_head(&mut stream) {
        Ok(h) => h,
        // cloudflared 유휴 풀링 소켓이 바이트 없이 닫히거나 타임아웃된 경우 조용히 종료합니다.
        Err(ref e) if e == "idle eof" => return,
        Err(_) => {
            let _ = write_http_response(&mut stream, "400 Bad Request", "application/json", r#"{"error":"invalid request"}"#);
            return;
        }
    };
    let HttpHead {
        method,
        path,
        auth_header,
        session_id: req_session_id,
        content_length,
        has_transfer_encoding,
        upload_offset,
        upload_final,
        body_prefix,
    } = head;
    // 유효한 요청 헤더 수신 후에는 대용량 스트리밍을 위해 읽기 타임아웃을 120초로 확장합니다.
    let _ = stream.set_read_timeout(Some(Duration::from_secs(120)));

    if has_transfer_encoding {
        let _ = write_http_response(
            &mut stream,
            "411 Length Required",
            "application/json",
            r#"{"error":"Transfer-Encoding is not supported; send Content-Length"}"#,
        );
        return;
    }

    if method == "OPTIONS" {
        let _ = write_http_response(&mut stream, "204 No Content", "text/plain", "");
        return;
    }

    if path == "/health" && method == "GET" {
        let _ = write_http_response(&mut stream, "200 OK", "application/json", r#"{"ok":true}"#);
        return;
    }

    let is_download = path.starts_with("/download/");
    let is_upload = path.starts_with("/upload/");
    let is_apply_archive = path.starts_with("/apply-archive/");
    if path != "/mcp" && !is_download && !is_upload && !is_apply_archive {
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

    if is_apply_archive {
        if method != "PUT" && method != "POST" {
            let _ = write_http_response(&mut stream, "405 Method Not Allowed", "application/json", r#"{"error":"PUT or POST required"}"#);
            return;
        }
        if content_length > MAX_APPLY_ARCHIVE_BYTES {
            let _ = write_http_response(&mut stream, "413 Payload Too Large", "application/json", r#"{"error":"archive exceeds 256 MiB limit"}"#);
            return;
        }
        let token = path.trim_start_matches("/apply-archive/");
        let ticket = archive_applies.lock().ok().and_then(|mut map| {
            let now = Instant::now();
            map.retain(|_, v| v.expires_at > now);
            map.remove(token)
        });
        let Some(ticket) = ticket else {
            let _ = write_http_response(
                &mut stream,
                "404 Not Found",
                "application/json",
                r#"{"error":"apply-archive token expired or invalid"}"#,
            );
            return;
        };
        let Ok(dl_dir) = profile::storage_dir().map(|d| d.join("downloads")) else {
            let _ = write_http_response(&mut stream, "500 Internal Server Error", "application/json", r#"{"error":"storage dir unavailable"}"#);
            return;
        };
        let _ = fs::create_dir_all(&dl_dir);
        let tmp_archive = dl_dir.join(format!("apply-{token}.tmp"));
        let mut out = match File::create(&tmp_archive) {
            Ok(f) => f,
            Err(e) => {
                let err_body = serde_json::json!({"error": format!("cannot create temp archive: {e}")}).to_string();
                let _ = write_http_response(&mut stream, "500 Internal Server Error", "application/json", &err_body);
                return;
            }
        };
        let mut buf = [0u8; 64 * 1024];
        let mut remaining = content_length;
        let mut body_reader = io::Cursor::new(body_prefix).chain(&mut stream);
        while remaining > 0 {
            let want = (remaining as usize).min(buf.len());
            match body_reader.read(&mut buf[..want]) {
                Ok(0) => {
                    drop(body_reader);
                    drop(out);
                    let _ = fs::remove_file(&tmp_archive);
                    let _ = write_http_response(&mut stream, "400 Bad Request", "application/json", r#"{"error":"unexpected EOF before Content-Length completed"}"#);
                    return;
                }
                Ok(n) => {
                    if let Err(e) = out.write_all(&buf[..n]) {
                        drop(body_reader);
                        drop(out);
                        let _ = fs::remove_file(&tmp_archive);
                        let err_body = serde_json::json!({"error": format!("temp write failed: {e}")}).to_string();
                        let _ = write_http_response(&mut stream, "500 Internal Server Error", "application/json", &err_body);
                        return;
                    }
                    remaining -= n as u64;
                }
                Err(e) => {
                    drop(body_reader);
                    drop(out);
                    let _ = fs::remove_file(&tmp_archive);
                    let err_body = serde_json::json!({"error": format!("read failed: {e}")}).to_string();
                    let _ = write_http_response(&mut stream, "400 Bad Request", "application/json", &err_body);
                    return;
                }
            }
        }
        drop(body_reader);
        drop(out);

        let job_id = format!("job-{}", &token[..token.len().min(12)]);
        let cancel = Arc::new(AtomicBool::new(false));
        if let Ok(mut map) = jobs.lock() {
            if map.len() >= 64 {
                map.retain(|_, j| j.status == "running");
            }
            map.insert(
                job_id.clone(),
                ApplyJob {
                    job_id: job_id.clone(),
                    batch_id: None,
                    status: "running".into(),
                    phase: "parsing".into(),
                    dry_run: ticket.dry_run,
                    applied: 0,
                    total: 0,
                    applied_bytes: 0,
                    total_bytes: 0,
                    started_at: Instant::now(),
                    conflicts: Vec::new(),
                    error: None,
                    cancel: Arc::clone(&cancel),
                    result: None,
                },
            );
        }
        let outcome = execute_archive_apply(&tmp_archive, &ticket, &job_id, &cancel, jobs, idempotency);
        let _ = fs::remove_file(&tmp_archive);
        match outcome {
            Ok(val) => {
                let applied = val.get("applied").and_then(|v| v.as_u64()).unwrap_or(0);
                let ok = val.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
                if let Some(sink) = on_mcp_event {
                    let label = if ticket.dry_run { "dry-run" } else { "apply" };
                    sink(
                        "batch",
                        format!("[{}] archive {label} ({applied} files)", ticket.alias),
                        ok,
                    );
                }
                let _ = write_http_response(&mut stream, "200 OK", "application/json", &val.to_string());
            }
            Err(err) => {
                if let Some(sink) = on_mcp_event {
                    sink(
                        "batch",
                        format!("[{}] archive apply · {}", ticket.alias, sanitize_log_text(&err, 80)),
                        false,
                    );
                }
                let err_body = serde_json::json!({"ok": false, "jobId": job_id, "error": err}).to_string();
                let _ = write_http_response(&mut stream, "400 Bad Request", "application/json", &err_body);
            }
        }
        return;
    }

    if is_upload {
        if method != "PUT" && method != "POST" {
            let _ = write_http_response(&mut stream, "405 Method Not Allowed", "application/json", r#"{"error":"PUT or POST required"}"#);
            return;
        }
        let token = path.trim_start_matches("/upload/");
        let ticket = uploads.lock().ok().and_then(|mut map| {
            let now = Instant::now();
            map.retain(|_, v| {
                let alive = v.expires_at > now;
                if !alive {
                    let _ = fs::remove_file(&v.stage_path);
                }
                alive
            });
            map.get(token).cloned()
        });
        let Some(ticket) = ticket else {
            let _ = write_http_response(
                &mut stream,
                "404 Not Found",
                "application/json",
                r#"{"error":"upload token expired or invalid"}"#,
            );
            return;
        };
        let upload_res = {
            let mut body_reader = io::Cursor::new(body_prefix).chain(&mut stream);
            stream_http_upload(&mut body_reader, content_length, upload_offset, upload_final, &ticket)
        };
        match upload_res {
            Ok(UploadOutcome::Partial { received_bytes }) => {
                let ok_body = serde_json::json!({
                    "ok": true,
                    "partial": true,
                    "path": ticket.rel_path,
                    "receivedBytes": received_bytes
                })
                .to_string();
                let _ = write_http_response(&mut stream, "200 OK", "application/json", &ok_body);
            }
            Ok(UploadOutcome::Committed { bytes, sha256 }) => {
                if let Ok(mut map) = uploads.lock() {
                    map.remove(token);
                }
                if let Some(sink) = on_mcp_event {
                    sink(
                        "upload",
                        format!("[{}] {} ({bytes} B)", ticket.alias, ticket.rel_path),
                        true,
                    );
                }
                let ok_body = serde_json::json!({
                    "ok": true,
                    "partial": false,
                    "path": ticket.rel_path,
                    "bytes": bytes,
                    "sha256": sha256
                })
                .to_string();
                let _ = write_http_response(&mut stream, "200 OK", "application/json", &ok_body);
            }
            Err(err) => {
                if let Some(sink) = on_mcp_event {
                    sink(
                        "upload",
                        format!("[{}] {} · {}", ticket.alias, ticket.rel_path, sanitize_log_text(&err, 80)),
                        false,
                    );
                }
                let err_body = serde_json::json!({"error": err}).to_string();
                let _ = write_http_response(&mut stream, "400 Bad Request", "application/json", &err_body);
            }
        }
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
        // 다중 원격 클라이언트(Dot 여러 대)가 공유 컨테이너를 동시에 사용할 수 있으므로
        // 단일 클라이언트의 DELETE /mcp는 공유 컨테이너를 종료하지 않고 논리 세션 종료만 기록합니다.
        if let Some(sink) = on_mcp_event {
            let sid_tag = short_session_tag(req_session_id.as_deref());
            sink("disconnect", format!("{sid_tag}DELETE /mcp"), true);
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

    if content_length > MAX_HTTP_BODY_BYTES as u64 {
        let _ = write_http_response(&mut stream, "413 Payload Too Large", "application/json", r#"{"error":"body too large"}"#);
        return;
    }
    let mut body = vec![0u8; content_length as usize];
    if content_length > 0 {
        let mut body_reader = io::Cursor::new(body_prefix).chain(&mut stream);
        if body_reader.read_exact(&mut body).is_err() {
            drop(body_reader);
            let _ = write_http_response(&mut stream, "400 Bad Request", "application/json", r#"{"error":"incomplete body"}"#);
            return;
        }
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
            record_selective_mcp_event(on_mcp_event, aliases, req_session_id.as_deref(), &json_val, Some(&reply));
            let _ = write_http_response(&mut stream, "200 OK", "application/json", &reply);
            return;
        }
    }
    let is_upload_call = json_val.get("method").and_then(|v| v.as_str()) == Some("tools/call")
        && json_val.pointer("/params/name").and_then(|v| v.as_str()) == Some("workspace_upload");
    let upload_delivery = json_val
        .pointer("/params/arguments/delivery")
        .and_then(|v| v.as_str())
        .unwrap_or("url");
    if is_upload_call && upload_delivery == "url" {
        if let Some(reply) = build_url_upload_rpc_reply(&json_val, status, uploads) {
            record_selective_mcp_event(on_mcp_event, aliases, req_session_id.as_deref(), &json_val, Some(&reply));
            let _ = write_http_response(&mut stream, "200 OK", "application/json", &reply);
            return;
        }
    }
    let is_apply_archive_call = json_val.get("method").and_then(|v| v.as_str()) == Some("tools/call")
        && json_val.pointer("/params/name").and_then(|v| v.as_str()) == Some("workspace_apply_archive");
    if is_apply_archive_call {
        if let Some(reply) = build_apply_archive_rpc_reply(&json_val, status, archive_applies, idempotency) {
            record_selective_mcp_event(on_mcp_event, aliases, req_session_id.as_deref(), &json_val, Some(&reply));
            let _ = write_http_response(&mut stream, "200 OK", "application/json", &reply);
            return;
        }
    }
    let is_job_status_call = json_val.get("method").and_then(|v| v.as_str()) == Some("tools/call")
        && json_val.pointer("/params/name").and_then(|v| v.as_str()) == Some("workspace_job_status");
    if is_job_status_call {
        if let Some(reply) = build_job_status_rpc_reply(&json_val, jobs) {
            let _ = write_http_response(&mut stream, "200 OK", "application/json", &reply);
            return;
        }
    }

    let rpc_method = json_val.get("method").and_then(|v| v.as_str()).unwrap_or("");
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

    // 멀티 클라이언트 지원: 이미 초기화된 컨테이너 세션에 두 번째 이후 클라이언트가
    // `initialize` 또는 `notifications/initialized`를 보내면 중복 전달하지 않고 즉시 응답합니다.
    if rpc_method == "initialize" {
        if let Some(reply) = guard
            .as_ref()
            .and_then(|s| s.initialized_result.as_ref())
            .and_then(|cached| build_cached_initialize_reply(&json_val, cached))
        {
            drop(guard);
            let logical_sid = profile::new_id().ok();
            record_selective_mcp_event(on_mcp_event, aliases, logical_sid.as_deref(), &json_val, Some(&reply));
            let _ = write_http_response_with_session(
                &mut stream,
                "200 OK",
                "application/json",
                &reply,
                logical_sid.as_deref(),
            );
            return;
        }
    } else if rpc_method == "notifications/initialized"
        && !expect_response
        && guard.as_ref().is_some_and(|s| s.ready)
    {
        drop(guard);
        record_selective_mcp_event(on_mcp_event, aliases, req_session_id.as_deref(), &json_val, None);
        let _ = write_http_response(&mut stream, "202 Accepted", "text/plain", "");
        return;
    }

    let result = guard
        .as_mut()
        .expect("session initialized")
        .exchange(&compact_line, expect_response);
    match result {
        Ok(Some(reply)) => {
            let mut issued_sid = None;
            if rpc_method == "initialize" {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&reply) {
                    if let Some(res) = v.get("result") {
                        if let Some(s) = guard.as_mut() {
                            s.initialized_result = Some(res.clone());
                        }
                        issued_sid = profile::new_id().ok();
                    }
                }
            }
            drop(guard);
            let is_status_call = json_val.get("method").and_then(|v| v.as_str()) == Some("tools/call")
                && json_val.pointer("/params/name").and_then(|v| v.as_str()) == Some("workspace_status");
            // delivery == "auto"에서 2 MiB 인라인 한도 초과 오류(`isError: true`)일 때만 1 GiB 디스크 스트리밍 URL로 폴백합니다.
            let is_archive_limit_err = is_archive_call
                && archive_delivery == "auto"
                && serde_json::from_str::<serde_json::Value>(&reply)
                    .ok()
                    .is_some_and(|v| {
                        v.pointer("/result/isError").and_then(|b| b.as_bool()) == Some(true)
                            && v.pointer("/result/content/0/text")
                                .and_then(|t| t.as_str())
                                .is_some_and(|t| {
                                    t.contains("exceeds") || t.contains("archive budget exceeded")
                                })
                    });
            let final_reply = if is_archive_limit_err {
                build_url_archive_rpc_reply(&json_val, status, downloads).unwrap_or(reply)
            } else if is_status_call {
                enrich_status_reply_with_jobs(&reply, jobs).unwrap_or(reply)
            } else {
                reply
            };
            let log_sid = issued_sid.as_deref().or(req_session_id.as_deref());
            record_selective_mcp_event(on_mcp_event, aliases, log_sid, &json_val, Some(&final_reply));
            let _ = write_http_response_with_session(
                &mut stream,
                "200 OK",
                "application/json",
                &final_reply,
                issued_sid.as_deref(),
            );
        }
        Ok(None) => {
            if rpc_method == "notifications/initialized" {
                if let Some(s) = guard.as_mut() {
                    s.ready = true;
                }
            }
            drop(guard);
            record_selective_mcp_event(on_mcp_event, aliases, req_session_id.as_deref(), &json_val, None);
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

// HTTP/1.1 요청 라인과 헤더(Authorization/Content-Length/Transfer-Encoding/X-Upload-Offset/X-Upload-Final)를 청크 버퍼로 읽습니다.
// 헤더 뒤에 함께 읽힌 본문 앞부분은 `body_prefix`로 반환해 호출자가 `Read::chain`으로 이어 읽습니다.
fn read_http_head(stream: &mut impl Read) -> Result<HttpHead, String> {
    let mut raw_buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 2048];
    let header_end = loop {
        if let Some(pos) = raw_buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if raw_buf.len() >= MAX_HTTP_HEADER_BYTES {
            return Err("header too large".into());
        }
        let max_read = (MAX_HTTP_HEADER_BYTES - raw_buf.len()).min(chunk.len());
        let n = match stream.read(&mut chunk[..max_read]) {
            Ok(0) if raw_buf.is_empty() => return Err("idle eof".into()),
            Ok(0) => return Err("unexpected eof".into()),
            Ok(n) => n,
            Err(e) if raw_buf.is_empty() && matches!(e.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock) => {
                return Err("idle eof".into());
            }
            Err(e) => return Err(e.to_string()),
        };
        raw_buf.extend_from_slice(&chunk[..n]);
    };
    let body_prefix = raw_buf.split_off(header_end);
    let header_str = std::str::from_utf8(&raw_buf).map_err(|_| "non-utf8 header".to_owned())?;
    let mut lines = header_str.split("\r\n");
    let request_line = lines.next().ok_or("missing request line")?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().ok_or("missing method")?.to_owned();
    let raw_target = parts.next().ok_or("missing path")?;
    let path = raw_target.split('?').next().unwrap_or(raw_target).to_owned();

    let mut content_length = 0u64;
    let mut has_transfer_encoding = false;
    let mut auth_header = None;
    let mut session_id = None;
    let mut upload_offset = None;
    let mut upload_final = None;
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse::<u64>().map_err(|_| "invalid content-length")?;
            } else if k.eq_ignore_ascii_case("transfer-encoding") {
                has_transfer_encoding = true;
            } else if k.eq_ignore_ascii_case("authorization") {
                auth_header = Some(v.trim().to_owned());
            } else if k.eq_ignore_ascii_case("mcp-session-id") {
                let s = v.trim();
                if !s.is_empty() && s.len() <= 128 {
                    session_id = Some(s.to_owned());
                }
            } else if k.eq_ignore_ascii_case("x-upload-offset") {
                upload_offset = Some(v.trim().parse::<u64>().map_err(|_| "invalid x-upload-offset")?);
            } else if k.eq_ignore_ascii_case("x-upload-final") {
                upload_final = Some(v.trim().eq_ignore_ascii_case("true") || v.trim() == "1");
            }
        }
    }
    Ok(HttpHead {
        method,
        path,
        auth_header,
        session_id,
        content_length,
        has_transfer_encoding,
        upload_offset,
        upload_final,
        body_prefix,
    })
}

/// 컨테이너 `workspace_status` 응답 JSON에 원격 브리지의 최근 아카이브 적용 작업 목록(`recentJobs`)을 병합합니다.
fn enrich_status_reply_with_jobs(reply_raw: &str, jobs: &JobStore) -> Option<String> {
    let mut rpc: serde_json::Value = serde_json::from_str(reply_raw).ok()?;
    let text = rpc.pointer("/result/content/0/text")?.as_str()?;
    let mut status_obj: serde_json::Value = serde_json::from_str(text).ok()?;
    let recent: Vec<serde_json::Value> = jobs
        .lock()
        .ok()
        .map(|map| {
            let mut list: Vec<_> = map.values().collect();
            list.sort_by_key(|j| std::cmp::Reverse(j.started_at));
            list.into_iter()
                .take(5)
                .map(|j| {
                    serde_json::json!({
                        "jobId": j.job_id,
                        "batchId": j.batch_id,
                        "status": j.status,
                        "phase": j.phase,
                        "applied": j.applied,
                        "total": j.total,
                        "appliedBytes": j.applied_bytes,
                        "totalBytes": j.total_bytes
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    if let Some(obj) = status_obj.as_object_mut() {
        obj.insert("recentJobs".into(), serde_json::Value::Array(recent));
    }
    if let Some(slot) = rpc.pointer_mut("/result/content/0/text") {
        *slot = serde_json::Value::String(status_obj.to_string());
    }
    serde_json::to_string(&rpc).ok()
}

/// 이미 초기화된 컨테이너 세션에 대해 두 번째 이후 클라이언트의 `initialize` 요청 응답을 합성합니다.
fn build_cached_initialize_reply(
    req: &serde_json::Value,
    cached_result: &serde_json::Value,
) -> Option<String> {
    let id = req.get("id")?;
    let reply = serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": cached_result
    });
    serde_json::to_string(&reply).ok()
}

// CORS 헤더를 포함한 HTTP/1.1 응답을 전송합니다.
fn write_http_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &str,
) -> io::Result<()> {
    write_http_response_with_session(stream, status, content_type, body, None)
}

// 선택적 `Mcp-Session-Id` 헤더와 CORS 헤더를 포함한 HTTP/1.1 응답을 전송합니다.
fn write_http_response_with_session(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &str,
    session_id: Option<&str>,
) -> io::Result<()> {
    let sid_line = match session_id {
        Some(sid) => format!("Mcp-Session-Id: {sid}\r\n"),
        None => String::new(),
    };
    let response = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         {sid_line}\
         Access-Control-Allow-Origin: *\r\n\
         Access-Control-Allow-Headers: Authorization, Content-Type, Accept, Mcp-Session-Id, X-Upload-Offset, X-Upload-Final\r\n\
         Access-Control-Expose-Headers: Mcp-Session-Id\r\n\
         Access-Control-Allow-Methods: POST, PUT, GET, DELETE, OPTIONS\r\n\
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
        assert_eq!(
            extract_lhr_url("edab87041c9747.app.lhr.life tunneled with tls termination, https://edab87041c9747.app.lhr.life").as_deref(),
            Some("https://edab87041c9747.app.lhr.life")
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

    #[test]
    fn parses_pure_rust_zip_stored_and_deflate_and_blocks_traversal() {
        use flate2::write::DeflateEncoder;
        let tmp = std::env::temp_dir().join(format!("wmcp-zip-test-{}.zip", std::process::id()));
        // Stored(0) 파일 1개 + Deflate(8) 파일 1개로 구성된 최소 유효 ZIP 생성
        let name1 = b"dir/a.txt";
        let data1 = b"hello stored";
        let name2 = b"dir/b.txt";
        let plain2 = b"hello deflate compressed payload payload payload";
        let mut enc = DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(plain2).unwrap();
        let data2 = enc.finish().unwrap();

        let mut zip = Vec::new();
        let mut cd = Vec::new();
        for (name, comp, uncomp_len, method) in [
            (name1.as_slice(), data1.as_slice(), data1.len(), 0u16),
            (name2.as_slice(), data2.as_slice(), plain2.len(), 8u16),
        ] {
            let lh_off = zip.len() as u32;
            zip.extend_from_slice(b"PK\x03\x04");
            zip.extend_from_slice(&20u16.to_le_bytes());
            zip.extend_from_slice(&0u16.to_le_bytes());
            zip.extend_from_slice(&method.to_le_bytes());
            zip.extend_from_slice(&0u32.to_le_bytes()); // time/date
            zip.extend_from_slice(&0u32.to_le_bytes()); // crc
            zip.extend_from_slice(&(comp.len() as u32).to_le_bytes());
            zip.extend_from_slice(&(uncomp_len as u32).to_le_bytes());
            zip.extend_from_slice(&(name.len() as u16).to_le_bytes());
            zip.extend_from_slice(&0u16.to_le_bytes());
            zip.extend_from_slice(name);
            zip.extend_from_slice(comp);

            cd.extend_from_slice(b"PK\x01\x02");
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&method.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&(comp.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(uncomp_len as u32).to_le_bytes());
            cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&lh_off.to_le_bytes());
            cd.extend_from_slice(name);
        }
        let cd_off = zip.len() as u32;
        let cd_len = cd.len() as u32;
        zip.extend_from_slice(&cd);
        zip.extend_from_slice(b"PK\x05\x06");
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&2u16.to_le_bytes());
        zip.extend_from_slice(&2u16.to_le_bytes());
        zip.extend_from_slice(&cd_len.to_le_bytes());
        zip.extend_from_slice(&cd_off.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());

        fs::write(&tmp, &zip).unwrap();
        let entries = parse_zip_entries(&tmp).unwrap();
        let _ = fs::remove_file(&tmp);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].rel_path, "dir/a.txt");
        assert_eq!(entries[0].data, data1);
        assert_eq!(entries[1].rel_path, "dir/b.txt");
        assert_eq!(entries[1].data, plain2);
    }

    #[test]
    fn archive_apply_conflict_dry_run_post_verify_rollback_and_idempotency() {
        let ws = std::env::temp_dir().join(format!("wmcp-apply-reg-{}", std::process::id()));
        let _ = fs::remove_dir_all(&ws);
        fs::create_dir_all(&ws).unwrap();
        fs::write(ws.join("keep.txt"), b"original-v1").unwrap();
        let orig_sha = file_sha256_hex(&ws.join("keep.txt")).unwrap();

        // 2개 파일(keep.txt 교체 + added/new.txt 신규)이 담긴 최소 Stored ZIP 생성
        let build_zip = |files: &[(&[u8], &[u8])]| -> Vec<u8> {
            let mut zip = Vec::new();
            let mut cd = Vec::new();
            for (name, data) in files {
                let lh_off = zip.len() as u32;
                zip.extend_from_slice(b"PK\x03\x04");
                zip.extend_from_slice(&20u16.to_le_bytes());
                zip.extend_from_slice(&0u16.to_le_bytes());
                zip.extend_from_slice(&0u16.to_le_bytes());
                zip.extend_from_slice(&0u32.to_le_bytes());
                zip.extend_from_slice(&0u32.to_le_bytes());
                zip.extend_from_slice(&(data.len() as u32).to_le_bytes());
                zip.extend_from_slice(&(data.len() as u32).to_le_bytes());
                zip.extend_from_slice(&(name.len() as u16).to_le_bytes());
                zip.extend_from_slice(&0u16.to_le_bytes());
                zip.extend_from_slice(name);
                zip.extend_from_slice(data);

                cd.extend_from_slice(b"PK\x01\x02");
                cd.extend_from_slice(&20u16.to_le_bytes());
                cd.extend_from_slice(&20u16.to_le_bytes());
                cd.extend_from_slice(&0u16.to_le_bytes());
                cd.extend_from_slice(&0u16.to_le_bytes());
                cd.extend_from_slice(&0u32.to_le_bytes());
                cd.extend_from_slice(&0u32.to_le_bytes());
                cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
                cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
                cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
                cd.extend_from_slice(&0u16.to_le_bytes());
                cd.extend_from_slice(&0u16.to_le_bytes());
                cd.extend_from_slice(&0u16.to_le_bytes());
                cd.extend_from_slice(&0u16.to_le_bytes());
                cd.extend_from_slice(&0u32.to_le_bytes());
                cd.extend_from_slice(&lh_off.to_le_bytes());
                cd.extend_from_slice(name);
            }
            let cd_off = zip.len() as u32;
            let cd_len = cd.len() as u32;
            let cnt = files.len() as u16;
            zip.extend_from_slice(&cd);
            zip.extend_from_slice(b"PK\x05\x06");
            zip.extend_from_slice(&0u16.to_le_bytes());
            zip.extend_from_slice(&0u16.to_le_bytes());
            zip.extend_from_slice(&cnt.to_le_bytes());
            zip.extend_from_slice(&cnt.to_le_bytes());
            zip.extend_from_slice(&cd_len.to_le_bytes());
            zip.extend_from_slice(&cd_off.to_le_bytes());
            zip.extend_from_slice(&0u16.to_le_bytes());
            zip
        };
        let zip_path = ws.join("patch.zip");
        fs::write(
            &zip_path,
            build_zip(&[(b"keep.txt", b"updated-v2"), (b"added/new.txt", b"brand-new")]),
        )
        .unwrap();

        let jobs: JobStore = Arc::new(Mutex::new(HashMap::new()));
        let idem: IdempotencyStore = Arc::new(Mutex::new(HashMap::new()));
        let cancel = Arc::new(AtomicBool::new(false));
        let make_ticket = |dry_run, exp: HashMap<String, String>, post: HashMap<String, String>, key: Option<&str>| {
            PendingArchiveApply {
                workspace_id: "0".repeat(32),
                workspace_path: ws.clone(),
                alias: "test".into(),
                format: "zip".into(),
                dry_run,
                expected_hashes: exp,
                expected_post_hashes: post,
                idempotency_key: key.map(str::to_owned),
                expires_at: Instant::now() + Duration::from_secs(60),
            }
        };

        // 1. expected_hashes 충돌 시 디스크 무변경 확인
        let mut bad_exp = HashMap::new();
        bad_exp.insert("keep.txt".into(), "f".repeat(64));
        let r = execute_archive_apply_core(
            &zip_path,
            &make_ticket(false, bad_exp, HashMap::new(), None),
            "job-conflict",
            &cancel,
            &jobs,
            &idem,
            false,
        )
        .unwrap();
        assert_eq!(r["ok"], false);
        assert_eq!(r["conflicts"].as_array().unwrap().len(), 1);
        assert_eq!(fs::read(ws.join("keep.txt")).unwrap(), b"original-v1");
        assert!(!ws.join("added/new.txt").exists());

        // 2. 사후 해시 검증 실패(장애 주입) 시 자동 롤백으로 원본 복원 및 신규 파일 제거 확인
        let mut bad_post = HashMap::new();
        bad_post.insert("keep.txt".into(), "0".repeat(64));
        let err = execute_archive_apply_core(
            &zip_path,
            &make_ticket(false, HashMap::new(), bad_post, None),
            "job-post-fail",
            &cancel,
            &jobs,
            &idem,
            false,
        )
        .unwrap_err();
        assert!(err.contains("rolled back"));
        assert_eq!(fs::read(ws.join("keep.txt")).unwrap(), b"original-v1");
        assert!(!ws.join("added/new.txt").exists());

        // 3. 취소 플래그(cancel=true) 주입 시 즉시 롤백 확인
        cancel.store(true, Ordering::Release);
        let err_c = execute_archive_apply_core(
            &zip_path,
            &make_ticket(false, HashMap::new(), HashMap::new(), None),
            "job-cancel",
            &cancel,
            &jobs,
            &idem,
            false,
        )
        .unwrap_err();
        assert!(err_c.contains("cancelled"));
        assert_eq!(fs::read(ws.join("keep.txt")).unwrap(), b"original-v1");
        cancel.store(false, Ordering::Release);

        // 4. 정상 적용 + appliedHashes 검증 + idempotency_key 재시도 무변경 확인
        let mut good_exp = HashMap::new();
        good_exp.insert("keep.txt".into(), orig_sha);
        let mut good_post = HashMap::new();
        good_post.insert("keep.txt".into(), bytes_to_hex(&Sha256::digest(b"updated-v2")));
        let t_ok = make_ticket(false, good_exp, good_post, Some("idem-zip-1"));
        let r1 = execute_archive_apply_core(&zip_path, &t_ok, "job-ok", &cancel, &jobs, &idem, false).unwrap();
        assert_eq!(r1["ok"], true);
        assert_eq!(r1["applied"], 2);
        assert_eq!(r1["verified"], true);
        assert_eq!(
            r1["appliedHashes"]["added/new.txt"],
            bytes_to_hex(&Sha256::digest(b"brand-new"))
        );
        assert_eq!(fs::read(ws.join("keep.txt")).unwrap(), b"updated-v2");
        assert_eq!(fs::read(ws.join("added/new.txt")).unwrap(), b"brand-new");
        let batch_id = r1["batchId"].as_str().unwrap();
        assert!(ws.join(".mcp-trash").join(batch_id).join("manifest.json").is_file());

        // 같은 idempotency_key로 재시도 시 캐시 결과 반환(expected_hashes가 이제는 달라도 재실행 안 함)
        let r2 = execute_archive_apply_core(&zip_path, &t_ok, "job-ok-2", &cancel, &jobs, &idem, false).unwrap();
        assert_eq!(r2["batchId"], r1["batchId"]);

        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn host_path_confinement_blocks_intermediate_symlink_or_junction() {
        let base = std::env::temp_dir().join(format!("wmcp-junc-sec-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let ws = base.join("ws");
        let outside = base.join("outside_secret");
        fs::create_dir_all(ws.join(".agents")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("secret.txt"), b"top-secret").unwrap();

        let link_path = ws.join(".agents").join("skills");
        #[cfg(windows)]
        {
            let status = Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    link_path.to_str().unwrap(),
                    outside.to_str().unwrap(),
                ])
                .output()
                .unwrap();
            assert!(status.status.success(), "mklink /J failed");
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside, &link_path).unwrap();
        }

        // 중간 정션/심볼릭 링크를 경유하는 읽기·쓰기 경로 모두 차단되어야 합니다.
        let err_read = resolve_confined_host_path(&ws, ".agents/skills/secret.txt").unwrap_err();
        assert!(err_read.contains("symlink/junction"), "unexpected: {err_read}");
        let err_write = resolve_confined_host_path(&ws, ".agents/skills/nested/pwn.txt").unwrap_err();
        assert!(err_write.contains("symlink/junction"), "unexpected: {err_write}");

        // 일반 내부 경로는 정상 통과해야 합니다.
        assert!(resolve_confined_host_path(&ws, ".agents/normal.txt").is_ok());

        // 정션 자체만 삭제한 뒤 임시 폴더 정리(Windows에서 remove_dir_all이 정션을 안전하게 제거)
        #[cfg(windows)]
        let _ = Command::new("cmd")
            .args(["/C", "rmdir", link_path.to_str().unwrap()])
            .output();
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn cached_initialize_reply_supports_multiple_remote_clients() {
        let cached = serde_json::json!({
            "protocolVersion": "2025-11-25",
            "capabilities": { "tools": { "listChanged": false } },
            "serverInfo": { "name": "desktop-workspace-mcp", "version": "0.2.0" }
        });
        let req2 = serde_json::json!({
            "jsonrpc": "2.0",
            "id": "dot-client-2",
            "method": "initialize",
            "params": { "protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": { "name": "dot-2", "version": "1" } }
        });
        let raw = build_cached_initialize_reply(&req2, &cached).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(parsed["id"], "dot-client-2");
        assert_eq!(parsed["result"]["serverInfo"]["name"], "desktop-workspace-mcp");
        assert_eq!(short_session_tag(Some("a1b2c3d4e5f6")), "[#a1b2c3] ");
        assert_eq!(short_session_tag(None), "");
    }

    #[test]
    fn host_path_confinement_blocks_drive_prefix_git_ads_and_reserved_names() {
        let base = std::env::temp_dir().join(format!(
            "wmcp-path-sec-{}",
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
        ));
        fs::create_dir_all(&base).unwrap();
        for bad in [
            "D:/evil.txt",
            "C:",
            ".git/hooks/pre-commit",
            ".GIT/config",
            "file.txt:ads",
            "sub/CON.txt",
            "sub/NUL",
            "trailing.",
            "trailing ",
        ] {
            assert!(
                resolve_confined_host_path(&base, bad).is_err(),
                "expected '{bad}' to be rejected"
            );
        }
        assert!(resolve_confined_host_path(&base, "assets/image_001.png").is_ok());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn read_http_head_preserves_body_prefix_and_flags_transfer_encoding() {
        let raw = b"PUT /upload/abc HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhello";
        let mut cursor = io::Cursor::new(&raw[..]);
        let head = read_http_head(&mut cursor).unwrap();
        assert_eq!(head.method, "PUT");
        assert_eq!(head.path, "/upload/abc");
        assert_eq!(head.content_length, 5);
        assert!(!head.has_transfer_encoding);
        let mut body = Vec::new();
        io::Cursor::new(head.body_prefix)
            .chain(cursor)
            .read_to_end(&mut body)
            .unwrap();
        assert_eq!(body, b"hello");

        let chunked = b"PUT /upload/abc HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
        let head2 = read_http_head(&mut io::Cursor::new(&chunked[..])).unwrap();
        assert!(head2.has_transfer_encoding);
    }

    #[test]
    fn parse_tar_gz_supports_pax_extended_long_paths() {
        use flate2::write::GzEncoder;
        use flate2::Compression;

        let long_path = format!("deep/{}/final_image.png", "segment_0123456789".repeat(7));
        assert!(long_path.len() > 120);

        let mut tar_bytes = Vec::new();
        // PAX record: "<len> path=<long_path>\n"
        let payload_suffix = format!(" path={long_path}\n");
        let mut rec_len = payload_suffix.len() + 2;
        loop {
            let s = format!("{rec_len}{payload_suffix}");
            if s.len() == rec_len {
                let mut hdr = [0u8; 512];
                hdr[0..7].copy_from_slice(b"PaxHead");
                let sz = format!("{:011o}\0", s.len());
                hdr[124..136].copy_from_slice(sz.as_bytes());
                hdr[156] = b'x';
                tar_bytes.extend_from_slice(&hdr);
                tar_bytes.extend_from_slice(s.as_bytes());
                let pad = (512 - (s.len() % 512)) % 512;
                tar_bytes.extend(std::iter::repeat_n(0u8, pad));
                break;
            }
            rec_len = s.len();
        }
        // Regular file entry following PAX header
        let body = b"PNGDATA";
        let mut fhdr = [0u8; 512];
        fhdr[0..9].copy_from_slice(b"truncated");
        let fsz = format!("{:011o}\0", body.len());
        fhdr[124..136].copy_from_slice(fsz.as_bytes());
        fhdr[156] = b'0';
        tar_bytes.extend_from_slice(&fhdr);
        tar_bytes.extend_from_slice(body);
        tar_bytes.extend(std::iter::repeat_n(0u8, 512 - body.len()));
        tar_bytes.extend(std::iter::repeat_n(0u8, 1024));

        let tmp = std::env::temp_dir().join(format!(
            "wmcp-pax-{}.tar.gz",
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
        ));
        let mut enc = GzEncoder::new(File::create(&tmp).unwrap(), Compression::fast());
        enc.write_all(&tar_bytes).unwrap();
        enc.finish().unwrap();

        let entries = parse_tar_gz_entries(&tmp).unwrap();
        let _ = fs::remove_file(&tmp);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].rel_path, long_path);
        assert_eq!(entries[0].data, body);
    }
}
