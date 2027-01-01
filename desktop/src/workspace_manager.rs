//! Drafts are NOT a launch authority. Only the separately stored, native-
//! confirmed profile is read by the local MCP launcher. No shell or HTTP IPC.
use crate::language;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};
use workspace_mcp::host::{
    folder_guard::{workspace_scan_timeout_error, WORKSPACE_SCAN_MINUTES},
    profile_store::{self as profile, Mode, Profile, Workspace, MAX_WORKSPACES},
    sandbox_runner,
};

type Result<T> = std::result::Result<T, String>;
const MAX_JS: u64 = 9_007_199_254_740_991;
// 현재 활성 언어에 맞는 백엔드 공통 오류 문구를 반환하는 헬퍼 함수들입니다.
fn stale_err() -> &'static str {
    language::text("mgr.stale")
}
fn draft_err() -> &'static str {
    language::text("mgr.draft_err")
}
fn store_err() -> &'static str {
    language::text("mgr.store_err")
}
fn scope_err() -> &'static str {
    language::text("mgr.scope_err")
}
fn stop_err() -> &'static str {
    language::text("mgr.stop_err")
}
fn disarm_err() -> &'static str {
    language::text("mgr.disarm_err")
}
fn status_err() -> &'static str {
    language::text("mgr.runtime_err")
}

fn safe_char(c: char) -> bool {
    !c.is_control()
        && !matches!(c, '\u{00ad}' | '\u{061c}' | '\u{180e}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{fff9}'..='\u{fffb}')
}
fn good_label(s: &str) -> bool {
    s.chars().count() <= 60 && s.chars().all(safe_char)
}
fn visible_path(p: &Path) -> Result<&str> {
    p.to_str()
        .filter(|s| s.chars().all(safe_char) && s.chars().count() <= 512)
        .ok_or_else(|| language::text("mgr.unsafe_path").into())
}
fn step(n: u64) -> Result<u64> {
    n.checked_add(1)
        .filter(|v| *v <= MAX_JS)
        .ok_or_else(|| language::text("mgr.ver_limit").into())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Choice {
    workspace: Workspace,
    label: String,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Draft {
    schema: u32,
    base_revision: u64,
    version: u64,
    entries: Vec<Choice>,
    applied_labels: BTreeMap<String, String>,
}
impl Draft {
    fn base(p: &Profile, labels: BTreeMap<String, String>, version: u64) -> Self {
        Self {
            schema: 1,
            base_revision: p.revision,
            version,
            entries: p
                .workspaces
                .iter()
                .map(|w| Choice {
                    workspace: w.clone(),
                    label: labels.get(&w.id).cloned().unwrap_or_default(),
                })
                .collect(),
            applied_labels: labels,
        }
    }
    fn profile(&self, revision: u64) -> Profile {
        Profile {
            schema_version: 2,
            revision,
            enabled: false,
            workspaces: self.entries.iter().map(|c| c.workspace.clone()).collect(),
        }
    }
    fn labels(&self) -> BTreeMap<String, String> {
        self.entries
            .iter()
            .filter(|c| !c.label.is_empty())
            .map(|c| (c.workspace.id.clone(), c.label.clone()))
            .collect()
    }
    fn dirty(&self, p: &Profile) -> bool {
        self.entries != Self::base(p, self.applied_labels.clone(), self.version).entries
    }
    fn validate(&self, p: &Profile) -> Result<()> {
        if self.schema != 1
            || self.version > MAX_JS
            || self.base_revision != p.revision
            || self.applied_labels.len() > MAX_WORKSPACES
            || self
                .applied_labels
                .iter()
                .any(|(id, label)| !good_label(label) || !p.workspaces.iter().any(|w| &w.id == id))
        {
            return Err(draft_err().into());
        }
        profile::validate(&self.profile(p.revision))
            .map_err(|_| language::text("mgr.unique_max8").to_owned())?;
        for c in &self.entries {
            visible_path(&c.workspace.path)?;
            if !good_label(&c.label)
                || p.workspaces
                    .iter()
                    .find(|w| w.id == c.workspace.id)
                    .is_some_and(|w| {
                        w.path != c.workspace.path || w.identity != c.workspace.identity
                    })
            {
                return Err(draft_err().into());
            }
            // The path-string check is immediate UX feedback. The launcher also
            // verifies aliases using physical identities before every launch.
            if self.entries.iter().any(|o| {
                o.workspace.id != c.workspace.id && c.workspace.path.starts_with(&o.workspace.path)
            }) {
                return Err(language::text("mgr.overlap").into());
            }
        }
        Ok(())
    }
}

pub struct Observed {
    pub running: bool,
    pub revision: Option<u64>,
    pub container: Option<String>,
    pub uncertain: bool,
}
/// The only adapter touching settings or the container. Tests inject a bounded
/// in-memory adapter to force specific failure/ordering cases.
pub trait Backend {
    type Gate;
    fn gate(&self) -> Result<Self::Gate>;
    fn load(&self) -> Result<Profile>;
    fn save(&self, p: &Profile) -> Result<()>;
    fn read_draft(&self) -> Result<Option<Draft>>;
    fn save_draft(&self, d: &Draft) -> Result<()>;
    fn select(&self, path: &Path) -> Result<(PathBuf, String)>;
    fn check(&self, p: &Profile) -> Result<()>;
    fn stop(&self) -> Result<()>;
    fn status(&self) -> Result<Observed>;
}
#[derive(Default)]
pub struct Native;
impl Backend for Native {
    type Gate = std::fs::File;
    fn gate(&self) -> Result<Self::Gate> {
        profile::gate().map_err(|_| store_err().into())
    }
    fn load(&self) -> Result<Profile> {
        profile::load().map_err(|_| store_err().into())
    }
    fn save(&self, p: &Profile) -> Result<()> {
        profile::save(p).map_err(|_| store_err().into())
    }
    fn read_draft(&self) -> Result<Option<Draft>> {
        let p = profile::storage_dir()
            .map_err(|_| draft_err().to_owned())?
            .join("manager-draft.json");
        match std::fs::symlink_metadata(&p) {
            Ok(_) => profile::read_json(&p)
                .map(Some)
                .map_err(|_| draft_err().into()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(_) => Err(draft_err().into()),
        }
    }
    fn save_draft(&self, d: &Draft) -> Result<()> {
        profile::atomic_write_json(&profile::storage_dir()?.join("manager-draft.json"), d)
            .map_err(|_| draft_err().into())
    }
    fn select(&self, path: &Path) -> Result<(PathBuf, String)> {
        sandbox_runner::verify_folder(path).map_err(|_| scope_err().into())
    }
    /// 검사 시간 초과만 별도로 안내하고 내부 경로를 포함할 수 있는 나머지 오류는 숨깁니다.
    fn check(&self, p: &Profile) -> Result<()> {
        if p.workspaces.is_empty() {
            Ok(())
        } else {
            sandbox_runner::verify_profile(p).map_err(|err| {
                if err == workspace_scan_timeout_error() {
                    language::format_text("mgr.scan_timeout", WORKSPACE_SCAN_MINUTES)
                } else {
                    scope_err().into()
                }
            })
        }
    }
    fn stop(&self) -> Result<()> {
        sandbox_runner::stop_containers_locked()
    }
    fn status(&self) -> Result<Observed> {
        let s = sandbox_runner::check_container_status()?;
        Ok(Observed {
            running: s.running,
            revision: s.active_revision,
            container: s.container,
            uncertain: s.message.is_some(),
        })
    }
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Row {
    pub id: String,
    pub alias: String,
    pub label: String,
    pub path: String,
    pub mode: Mode,
    pub active: bool,
}
impl From<Choice> for Row {
    fn from(c: Choice) -> Row {
        Row {
            id: c.workspace.id,
            alias: c.workspace.alias,
            label: c.label,
            path: c.workspace.path.to_string_lossy().into_owned(),
            mode: c.workspace.mode,
            active: c.workspace.active,
        }
    }
}
/// 원격 MCP 클라이언트의 접속·변경 작업·오류 호출을 별도로 기록하는 이벤트 항목입니다.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct McpEvent {
    pub time: u64,
    pub kind: String,
    pub summary: String,
    pub ok: bool,
}
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Event {
    pub time: u64,
    pub action: &'static str,
    pub detail: String,
}
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Runtime {
    pub phase: &'static str,
    pub detail: &'static str,
    pub revision: Option<u64>,
    pub container: Option<String>,
    pub enabled: bool,
}
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientConfig {
    pub command: String,
    pub args: [&'static str; 2],
}
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Snapshot {
    pub draft_version: u64,
    pub revision: u64,
    pub dirty: bool,
    pub folders: Vec<Row>,
    pub applied: Vec<Row>,
    pub runtime: Runtime,
    pub client_config: Option<ClientConfig>,
    pub events: Vec<Event>,
    pub mcp_events: Vec<McpEvent>,
    pub draft_warning: Option<&'static str>,
}
fn runtime(p: &Profile, s: Result<Observed>) -> Runtime {
    let (phase, detail, revision, container) = match s {
        Ok(v) if !v.uncertain && v.running && p.enabled && v.revision == Some(p.revision) => (
            "running",
            language::text("mgr.rt_running"),
            v.revision,
            v.container,
        ),
        Ok(v) if v.running => (
            "error",
            language::text("mgr.rt_mismatch"),
            v.revision,
            v.container,
        ),
        Ok(v) if !v.uncertain && !v.running && p.enabled => {
            ("armed", language::text("mgr.rt_armed"), None, None)
        }
        Ok(v) if !v.uncertain && !v.running && !p.enabled => {
            ("stopped", language::text("mgr.rt_stopped"), None, None)
        }
        _ => ("error", status_err(), None, None),
    };
    Runtime {
        phase,
        detail,
        revision,
        container,
        enabled: p.enabled,
    }
}
fn config() -> Option<ClientConfig> {
    // No PATH lookup, command from disk, frontend-supplied executable, daemon,
    // sidecar, secret, network address, or shell string. macOS bundle binaries
    // and clients use this actual absolute executable and two literal arguments.
    let p = std::env::current_exe().ok()?;
    if !p.is_absolute() || !p.is_file() {
        return None;
    }
    Some(ClientConfig {
        command: p.to_str()?.to_owned(),
        args: ["--profile-id", "default"],
    })
}
#[derive(Clone)]
pub struct Approval {
    profile: Profile,
    draft: Draft,
}
impl Approval {
    /// All selected physical paths and RO/RW modes appear in *native* dialogs.
    /// Split large sets so a single oversized OS message can't hide the scope.
    pub fn pages(&self) -> Vec<String> {
        let header = language::text("mgr.approval_header");
        if self.draft.entries.is_empty() {
            return vec![language::text("mgr.approval_empty").into()];
        }
        let mut pages = Vec::<String>::new();
        let mut page = String::from(header);
        for c in &self.draft.entries {
            let w = &c.workspace;
            let line = format!(
                "\n[{}] {}\n{}\n",
                if w.mode == Mode::Rw {
                    language::text("mode.rw")
                } else {
                    language::text("mode.ro")
                },
                w.alias,
                w.path.display()
            );
            if page.chars().count() + line.chars().count() > 680 && page != header {
                pages.push(page);
                page = String::from(header);
            }
            page.push_str(&line);
        }
        pages.push(page);
        pages
    }
}

pub struct WorkspaceManager<B: Backend = Native> {
    backend: B,
    // `gate` supplies cross-process mutex, `serial` also protects local UI
    // operations/exit ordering on all supported platforms.
    serial: Mutex<()>,
    events: Mutex<VecDeque<Event>>,
    mcp_events: std::sync::Arc<Mutex<VecDeque<McpEvent>>>,
    closing: AtomicBool,
}
impl WorkspaceManager<Native> {
    /// Take the inter-process gate *before* publishing a new manager lease.
    /// A previously crashed process may have left enabled=true on disk. A fast
    /// restart must never silently re-arm it while the stdio client is waiting.
    /// An already-live manager retains its state; its lease cannot be stolen.
    pub fn open_exclusive() -> Result<(Self, std::fs::File)> {
        let backend = Native;
        let _gate = backend.gate()?;
        let lease = profile::manager_lock()
            .map_err(|_| language::text("mgr.already_open").to_owned())?;
        let mut approved = match backend.load() {
            Ok(p) => p,
            Err(_) => {
                let _ = backend.stop();
                return Err(disarm_err().into());
            }
        };
        if approved.enabled {
            approved.enabled = false;
            if backend.save(&approved).is_err() {
                let _ = backend.stop();
                // `lease` is dropped before `_gate`; old permissions cannot be
                // used during this failed startup.
                return Err(disarm_err().into());
            }
        }
        let stopped = backend.stop();
        let manager = Self::new(backend);
        if stopped.is_err() {
            manager.log("stop_unverified", String::new());
        }
        // New launches remain disabled even if an old daemon is unavailable;
        // leave the GUI usable so the operator can retry the verified Stop.
        Ok((manager, lease))
    }
}
impl<B: Backend> WorkspaceManager<B> {
    pub fn new(b: B) -> Self {
        Self {
            backend: b,
            serial: Mutex::new(()),
            events: Mutex::new(VecDeque::new()),
            mcp_events: std::sync::Arc::new(Mutex::new(VecDeque::new())),
            closing: AtomicBool::new(false),
        }
    }
    fn serial(&self) -> Result<MutexGuard<'_, ()>> {
        self.serial
            .lock()
            .map_err(|_| language::text("mgr.lock_err").into())
    }
    pub fn closing(&self, yes: bool) {
        self.closing.store(yes, Ordering::SeqCst);
    }
    fn open(&self) -> Result<()> {
        if self.closing.load(Ordering::SeqCst) {
            Err(language::text("mgr.closing").into())
        } else {
            Ok(())
        }
    }
    /// 원격 MCP 브리지에서 접속·변경·오류 이벤트를 별도 링버퍼(최대 100건)에 기록하기 위한 콜백을 반환합니다.
    pub fn mcp_event_sink(&self) -> std::sync::Arc<dyn Fn(&str, String, bool) + Send + Sync> {
        let store = std::sync::Arc::clone(&self.mcp_events);
        std::sync::Arc::new(move |kind: &str, summary: String, ok: bool| {
            if let Ok(mut list) = store.lock() {
                if list.len() >= 100 {
                    list.pop_back();
                }
                let time = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_millis()
                    .min(u64::MAX as u128) as u64;
                list.push_front(McpEvent {
                    time,
                    kind: kind.to_owned(),
                    summary,
                    ok,
                });
            }
        })
    }
    /// MCP 활동 이벤트를 직접 기록합니다(테스트 및 내부 호출용).
    pub fn log_mcp(&self, kind: &str, summary: String, ok: bool) {
        (self.mcp_event_sink())(kind, summary, ok);
    }
    fn log(&self, action: &'static str, detail: String) {
        if let Ok(mut e) = self.events.lock() {
            if e.len() >= 40 {
                e.pop_back();
            }
            let time = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis()
                .min(u64::MAX as u128) as u64;
            e.push_front(Event {
                time,
                action,
                detail,
            })
        }
    }
    fn draft(&self, p: &Profile) -> Result<Draft> {
        let Some(d) = self.backend.read_draft()? else {
            return Ok(Draft::base(p, BTreeMap::new(), p.revision));
        };
        if d.base_revision != p.revision {
            // Settings and labels are two atomic files. After interruption, only
            // cosmetic labels for the EXACT approved list can be recovered.
            let labels = if d.schema == 1
                && d.base_revision.checked_add(1) == Some(p.revision)
                && d.profile(p.revision).workspaces == p.workspaces
                && d.entries.iter().all(|c| good_label(&c.label))
            {
                d.labels()
            } else {
                BTreeMap::new()
            };
            return Ok(Draft::base(p, labels, p.revision));
        }
        d.validate(p).map_err(|_| draft_err().to_owned())?;
        Ok(d)
    }
    pub fn get_status(&self) -> Result<Snapshot> {
        let (p, d, warning) = {
            let _gate = self.backend.gate()?;
            let p = self.backend.load()?;
            let (d, w) = match self.draft(&p) {
                Ok(d) => (d, None),
                Err(_) => (
                    Draft::base(&p, BTreeMap::new(), p.revision),
                    Some(draft_err()),
                ),
            };
            (p, d, w)
        };
        // A Docker check may block; never hold the mutation gate during polling.
        let observation = self.backend.status();
        let observation = if self.backend.load().as_ref() == Ok(&p) {
            observation
        } else {
            Err(stale_err().into())
        };
        let dirty = d.dirty(&p);
        let applied = Draft::base(&p, d.applied_labels, d.version)
            .entries
            .into_iter()
            .map(Row::from)
            .collect();
        Ok(Snapshot {
            revision: p.revision,
            draft_version: d.version,
            dirty,
            folders: d.entries.into_iter().map(Row::from).collect(),
            applied,
            runtime: runtime(&p, observation),
            client_config: config(),
            events: self
                .events
                .lock()
                .map(|e| e.iter().cloned().collect())
                .unwrap_or_default(),
            mcp_events: self
                .mcp_events
                .lock()
                .map(|e| e.iter().cloned().collect())
                .unwrap_or_default(),
            draft_warning: warning,
        })
    }
    fn mutate(
        &self,
        action: &'static str,
        edit: impl FnOnce(&mut Draft) -> Result<String>,
    ) -> Result<()> {
        let _serial = self.serial()?;
        self.open()?;
        let _gate = self.backend.gate()?;
        let p = self.backend.load()?;
        let mut d = self.draft(&p)?;
        let detail = edit(&mut d)?;
        d.version = step(d.version)?;
        d.validate(&p)?;
        self.backend.save_draft(&d)?;
        self.log(action, detail);
        Ok(())
    }
    /// Called ONLY with paths obtained from the native picker. Never registered
    /// as a Tauri command and never takes paths from JS or the MCP client.
    pub fn add_folders(&self, paths: Vec<PathBuf>) -> Result<()> {
        if paths.is_empty() {
            return Ok(());
        }
        self.mutate("folders_picked", |d| {
            if paths.len() > MAX_WORKSPACES.saturating_sub(d.entries.len()) {
                return Err(language::text("mgr.max8").into());
            }
            let count = paths.len();
            for path in paths {
                visible_path(&path)?;
                let (path, identity) = self.backend.select(&path)?;
                visible_path(&path)?;
                if d.entries
                    .iter()
                    .any(|x| x.workspace.identity == identity || x.workspace.path == path)
                {
                    return Err(language::text("mgr.dup_folder").into());
                }
                let alias = derive_alias_from_path(&path, &d.entries)?;
                d.entries.push(Choice {
                    workspace: Workspace {
                        id: profile::new_id()?,
                        path,
                        alias,
                        identity,
                        mode: Mode::Rw,
                        active: true,
                    },
                    label: String::new(),
                });
            }
            Ok(format!("{count}"))
        })
    }
    pub fn update_folder(&self, id: String, alias: String, label: String, mode: Mode) -> Result<()> {
        if !profile::valid_id(&id) || !profile::valid_alias(&alias) {
            return Err(language::text("mgr.bad_alias").into());
        }
        if !good_label(&label) {
            return Err(language::text("mgr.bad_label").into());
        }
        self.mutate("folder_edited", |d| {
            let c = d
                .entries
                .iter_mut()
                .find(|c| c.workspace.id == id)
                .ok_or_else(stale_err)?;
            // 별도 표시 이름(label) 수정은 차단하고 별칭(alias)과 권한(mode)만 관리합니다.
            c.workspace.alias = alias.clone();
            c.workspace.mode = mode;
            c.label.clear();
            d.applied_labels.remove(&id);
            Ok(alias)
        })
    }
    // 지정한 폴더의 권한 모드(읽기·쓰기 / 읽기 전용)와 활성 상태를 한 번에 갱신합니다.
    pub fn set_folder_permission(&self, id: String, mode: Option<Mode>, active: bool) -> Result<()> {
        if !profile::valid_id(&id) {
            return Err(stale_err().into());
        }
        self.mutate("folder_toggled", |d| {
            let c = d
                .entries
                .iter_mut()
                .find(|c| c.workspace.id == id)
                .ok_or_else(stale_err)?;
            if let Some(m) = mode {
                c.workspace.mode = m;
            }
            c.workspace.active = active;
            Ok(c.workspace.alias.clone())
        })
    }
    // 지정한 폴더의 공유 활성/비활성 상태를 전환합니다.
    pub fn toggle_folder_active(&self, id: String, active: bool) -> Result<()> {
        self.set_folder_permission(id, None, active)
    }
    pub fn remove_folder(&self, id: String) -> Result<()> {
        self.mutate("folder_removed", |d| {
            let i = d
                .entries
                .iter()
                .position(|c| c.workspace.id == id)
                .ok_or_else(stale_err)?;
            Ok(d.entries.remove(i).workspace.alias)
        })
    }
    pub fn reset_draft(&self) -> Result<()> {
        let _serial = self.serial()?;
        self.open()?;
        let _gate = self.backend.gate()?;
        let p = self.backend.load()?;
        let (labels, v) = self
            .draft(&p)
            .map(|d| (d.applied_labels, d.version))
            .unwrap_or((BTreeMap::new(), p.revision));
        self.backend
            .save_draft(&Draft::base(&p, labels, step(v)?))?;
        self.log("draft_discarded", String::new());
        Ok(())
    }
    pub fn prepare_apply(&self, version: u64) -> Result<Approval> {
        self.open()?;
        let _gate = self.backend.gate()?;
        let p = self.backend.load()?;
        let d = self.draft(&p)?;
        if version != d.version || !d.dirty(&p) {
            return Err(stale_err().into());
        }
        d.validate(&p)?;
        Ok(Approval {
            profile: p,
            draft: d,
        })
    }
    fn revoke_locked(&self, mut p: Profile) -> Result<()> {
        // Always try stopping the exact managed container, even if saving the
        // durable deny failed. Never certify revocation unless both succeeded.
        let persisted = if p.enabled {
            p.enabled = false;
            self.backend.save(&p)
        } else {
            Ok(())
        };
        let stopped = self.backend.stop();
        if persisted.is_err() {
            return Err(disarm_err().into());
        }
        stopped.map_err(|_| stop_err().into())
    }
    /// Only a positive response to EVERY native page can reach this method.
    pub fn commit_apply(&self, ok: Approval) -> Result<()> {
        let _serial = self.serial()?;
        self.open()?;
        let _gate = self.backend.gate()?;
        let p = self.backend.load()?;
        let d = self.draft(&p)?;
        if p != ok.profile || d != ok.draft {
            return Err(stale_err().into());
        }
        let result = (|| {
            self.revoke_locked(p.clone())?;
            let approved = d.profile(step(p.revision)?);
            self.backend.check(&approved)?;
            profile::validate(&approved).map_err(|_| scope_err().to_owned())?;
            self.backend.save(&approved)?;
            // This write is cosmetic/draft-only. The committed policy above is
            // disabled even if the process dies before the sidecar is saved.
            self.backend
                .save_draft(&Draft::base(&approved, d.labels(), step(d.version)?))
                .map_err(|_| language::text("mgr.draft_partial").to_owned())?;
            Ok(())
        })();
        self.log(
            if result.is_ok() {
                "profile_applied"
            } else {
                "apply_blocked"
            },
            String::new(),
        );
        result
    }
    pub fn enable_access(&self, revision: u64) -> Result<()> {
        let _serial = self.serial()?;
        self.open()?;
        let _gate = self.backend.gate()?;
        let mut p = self.backend.load()?;
        if revision != p.revision
            || p.revision == 0
            || !p.workspaces.iter().any(|w| w.active)
            || self.draft(&p)?.dirty(&p)
        {
            return Err(language::text("mgr.arm_need_approved").into());
        }
        let result = (|| {
            if p.enabled {
                return match self.backend.status() {
                    Ok(s) if !s.uncertain && (!s.running || s.revision == Some(p.revision)) => {
                        Ok(())
                    }
                    _ => Err(status_err().into()),
                };
            }
            // Resolve any old receipt first; failure leaves the profile disabled.
            self.backend.stop().map_err(|_| stop_err().to_owned())?;
            self.backend.check(&p)?;
            p.enabled = true;
            self.backend.save(&p)
        })();
        self.log(
            if result.is_ok() {
                "profile_armed"
            } else {
                "arm_blocked"
            },
            String::new(),
        );
        result
    }
    pub fn stop_access(&self) -> Result<()> {
        let _serial = self.serial()?;
        let _gate = self.backend.gate()?;
        let result = match self.backend.load() {
            Ok(p) => self.revoke_locked(p),
            Err(_) => {
                let _ = self.backend.stop();
                Err(disarm_err().into())
            }
        };
        self.log(
            if result.is_ok() {
                "profile_disarmed"
            } else {
                "stop_unverified"
            },
            String::new(),
        );
        result
    }
}

/// 선택한 폴더의 실제 이름에서 MCP 별칭(`a-z0-9-`, 최대 32자)을 자동 생성합니다.
/// 영문으로 시작하는 유효한 이름을 만들 수 없으면 `folder-N`으로 폴백하며, 중복 시 `-2`, `-3` 접미사를 붙입니다.
fn derive_alias_from_path(path: &Path, existing: &[Choice]) -> Result<String> {
    let raw_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    let mut slug = String::new();
    let mut last_dash = false;
    for ch in raw_name.chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_alphanumeric() {
            slug.push(lower);
            last_dash = false;
        } else if !slug.is_empty() && !last_dash {
            slug.push('-');
            last_dash = true;
        }
    }
    let trimmed = slug.trim_matches('-');
    let base = if trimmed.chars().next().is_some_and(|c| c.is_ascii_lowercase()) {
        let cut: String = trimmed.chars().take(28).collect();
        cut.trim_end_matches('-').to_owned()
    } else {
        String::new()
    };
    let taken = |cand: &str| existing.iter().any(|r| r.workspace.alias == cand);
    if !base.is_empty() && profile::valid_alias(&base) && !taken(&base) {
        return Ok(base);
    }
    if !base.is_empty() {
        for n in 2..100 {
            let cand = format!("{base}-{n}");
            if profile::valid_alias(&cand) && !taken(&cand) {
                return Ok(cand);
            }
        }
    }
    (1..100)
        .map(|n| format!("folder-{n}"))
        .find(|a| !taken(a))
        .ok_or_else(|| language::text("mgr.no_alias").into())
}

#[cfg(test)]
#[path = "workspace_manager_tests.rs"]
mod tests;
