//! The webview gets eight local-only commands. There is deliberately no command
//! for arbitrary paths, shell, Docker flags, URLs, client-provided config, or
//! host file content. Native dialogs and blocking I/O run away from the UI loop.
#[cfg(all(test, feature = "native-ipc-test"))]
use crate::workspace_manager::Native;
use crate::language::{self, LanguageSetting, LanguageStatus};
use crate::remote_tunnel::{self, TunnelManager, TunnelMode, TunnelPrefs, TunnelStatus};
use crate::workspace_manager::{Snapshot, WorkspaceManager};
use serde::Serialize;
use std::collections::HashMap;
use std::fs::{self, File};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::time::UNIX_EPOCH;
use tauri::{
    menu::{Menu, MenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    AppHandle, Manager, Runtime,
};
use tauri_plugin_dialog::{DialogExt, FilePath, MessageDialogButtons, MessageDialogKind};
#[cfg(all(test, feature = "native-ipc-test"))]
use workspace_mcp::host::profile_store as profile;
use workspace_mcp::host::profile_store::Mode;

type Result<T> = std::result::Result<T, String>;
struct Context {
    controller: WorkspaceManager,
    tunnel: TunnelManager,
    _exclusive: File,
    modal: AtomicBool,
    exit_phase: AtomicU8,
    tray_notified: AtomicBool,
}
fn context<R: Runtime>(app: &AppHandle<R>) -> Result<tauri::State<'_, Context>> {
    app.try_state::<Context>()
        .ok_or_else(|| language::text("app.no_ctx").into())
}
fn window<R: Runtime>(app: &AppHandle<R>) -> Result<tauri::WebviewWindow<R>> {
    app.get_webview_window("main")
        .ok_or_else(|| language::text("app.win_closed").into())
}
struct Modal<'a>(&'a AtomicBool);
impl Drop for Modal<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release)
    }
}
fn modal(ctx: &Context) -> Result<Modal<'_>> {
    if ctx.exit_phase.load(Ordering::Acquire) != 0 {
        return Err(language::text("app.exiting").into());
    }
    ctx.modal
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .map_err(|_| language::text("app.modal_open").to_owned())?;
    Ok(Modal(&ctx.modal))
}
async fn work<T: Send + 'static>(f: impl FnOnce() -> Result<T> + Send + 'static) -> Result<T> {
    tauri::async_runtime::spawn_blocking(f)
        .await
        .map_err(|_| language::text("app.work_aborted").to_owned())?
}
#[tauri::command]
async fn manager_state<R: Runtime>(app: AppHandle<R>) -> Result<Snapshot> {
    work(move || context(&app)?.controller.get_status()).await
}
// 폴더 추가·수정·제외 후 별도 승인 팝업 없이 즉시 프로필 확정 및 연결 허용까지 반영합니다.
fn apply_and_arm_immediately(c: &Context) -> Result<Snapshot> {
    let snap = c.controller.get_status()?;
    if !snap.dirty {
        return Ok(snap);
    }
    // 기존 원격 세션 컨테이너가 마운트를 잡고 있을 수 있으므로 먼저 닫습니다.
    c.tunnel.reset_session();
    let ticket = match c.controller.prepare_apply(snap.draft_version) {
        Ok(t) => t,
        Err(err) => {
            // 검증에 실패한 초안(예: 정션 포함 폴더)은 자동 롤백해 상태를 깨끗하게 유지합니다.
            let _ = c.controller.reset_draft();
            return Err(err);
        }
    };
    c.controller.commit_apply(ticket)?;
    let committed = c.controller.get_status()?;
    if !committed.applied.iter().any(|f| f.active) {
        let _ = c.tunnel.stop();
        return Ok(committed);
    }
    c.controller.enable_access(committed.revision)?;
    // 원격 터널이 켜져 있으면 새 폴더 목록으로 컨테이너를 즉시 다시 띄웁니다.
    c.tunnel.prewarm_session();
    c.controller.get_status()
}

#[tauri::command]
async fn pick_folders<R: Runtime>(app: AppHandle<R>) -> Result<Snapshot> {
    work(move || {
        let c = context(&app)?;
        let _modal = modal(&c)?;
        let picked = app
            .dialog()
            .file()
            .set_parent(&window(&app)?)
            .set_title(language::text("app.pick_title"))
            .blocking_pick_folders();
        if let Some(files) = picked {
            let paths = files
                .into_iter()
                .map(|f| match f.simplified() {
                    FilePath::Path(p) => Ok(p),
                    _ => Err(language::text("app.local_only").to_owned()),
                })
                .collect::<Result<Vec<_>>>()?;
            c.controller.add_folders(paths)?;
            return apply_and_arm_immediately(&c);
        }
        c.controller.get_status()
    })
    .await
}
#[tauri::command]
async fn edit_folder<R: Runtime>(
    app: AppHandle<R>,
    id: String,
    alias: String,
    label: String,
    mode: Mode,
) -> Result<Snapshot> {
    work(move || {
        let c = context(&app)?;
        c.controller.update_folder(id, alias, label, mode)?;
        apply_and_arm_immediately(&c)
    })
    .await
}
// 특정 폴더의 공유 권한(읽기·쓰기 -> 읽기 전용 -> 비활성)을 즉시 전환합니다.
#[tauri::command]
async fn toggle_folder<R: Runtime>(
    app: AppHandle<R>,
    id: String,
    mode: Option<Mode>,
    active: bool,
) -> Result<Snapshot> {
    work(move || {
        let c = context(&app)?;
        c.controller.set_folder_permission(id, mode, active)?;
        apply_and_arm_immediately(&c)
    })
    .await
}
#[tauri::command]
async fn remove_folder<R: Runtime>(app: AppHandle<R>, id: String) -> Result<Snapshot> {
    work(move || {
        let c = context(&app)?;
        c.controller.remove_folder(id)?;
        apply_and_arm_immediately(&c)
    })
    .await
}
#[tauri::command]
async fn discard_draft<R: Runtime>(app: AppHandle<R>) -> Result<Snapshot> {
    work(move || {
        let c = context(&app)?;
        c.controller.reset_draft()?;
        c.controller.get_status()
    })
    .await
}
#[tauri::command]
async fn apply_profile<R: Runtime>(app: AppHandle<R>, draft_version: u64) -> Result<Snapshot> {
    work(move || {
        let c = context(&app)?;
        let _modal = modal(&c)?;
        let ticket = c.controller.prepare_apply(draft_version)?;
        let pages = ticket.pages();
        let win = window(&app)?;
        for (i, page) in pages.iter().enumerate() {
            let yes = if i + 1 == pages.len() {
                language::text("app.approve_yes")
            } else {
                language::text("app.approve_next")
            };
            let accepted = app
                .dialog()
                .message(page)
                .title(language::format_text(
                    "app.approve_title",
                    format!("{}/{}", i + 1, pages.len()),
                ))
                .parent(&win)
                .kind(MessageDialogKind::Warning)
                .buttons(MessageDialogButtons::OkCancelCustom(
                    yes.into(),
                    language::text("app.cancel").into(),
                ))
                .blocking_show();
            if !accepted {
                return c.controller.get_status();
            }
        }
        // The reviewed snapshot, including native path + directory identity, is
        // rechecked under the same OS mutation gate as the launcher invokes.
        c.controller.commit_apply(ticket)?;
        c.controller.get_status()
    })
    .await
}
#[tauri::command]
async fn start_session<R: Runtime>(app: AppHandle<R>, revision: u64) -> Result<Snapshot> {
    work(move || {
        let c = context(&app)?;
        c.controller.enable_access(revision)?;
        c.controller.get_status()
    })
    .await
}
#[tauri::command]
async fn stop_session<R: Runtime>(app: AppHandle<R>) -> Result<Snapshot> {
    work(move || {
        let c = context(&app)?;
        let _ = c.tunnel.stop();
        c.controller.stop_access()?;
        c.controller.get_status()
    })
    .await
}
/// `.mcp-trash` 폴더 내 개별 항목 메타데이터입니다.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TrashItem {
    pub name: String,
    pub size: u64,
    pub modified: u64,
    pub original_hint: String,
}

/// 스냅샷의 승인된 폴더 목록에서 `workspace_id -> alias` 매핑을 생성합니다.
fn alias_map(snap: &Snapshot) -> HashMap<String, String> {
    snap.applied
        .iter()
        .map(|r| (r.id.clone(), r.alias.clone()))
        .collect()
}

/// 등록된 폴더 ID로 실제 로컬 워크스페이스 루트 경로를 안전하게 조회합니다.
fn find_workspace_path(c: &Context, id: &str) -> Result<PathBuf> {
    let snap = c.controller.get_status()?;
    snap.folders
        .iter()
        .chain(snap.applied.iter())
        .find(|r| r.id == id)
        .map(|r| PathBuf::from(&r.path))
        .ok_or_else(|| "등록된 폴더를 찾을 수 없습니다.".to_owned())
}

/// `.mcp-trash` 파일명(`<secs>-<seq>-<orig__path>`)에서 복구용 상대 경로 힌트를 추출합니다.
fn parse_trash_restore_path(name: &str) -> Result<PathBuf> {
    if name.is_empty()
        || name.contains('/')
        || name.contains('\\')
        || name == "."
        || name == ".."
    {
        return Err("잘못된 휴지통 파일명입니다.".into());
    }
    let mut parts = name.splitn(3, '-');
    let _secs = parts.next();
    let _seq = parts.next();
    let encoded = parts.next().unwrap_or(name);
    let rel = encoded.replace("__", "/");
    let p = Path::new(&rel);
    if p.is_absolute()
        || p.components()
            .any(|c| matches!(c, Component::ParentDir | Component::RootDir | Component::Prefix(_)))
        || rel.is_empty()
    {
        return Err("복구 경로가 안전하지 않습니다.".into());
    }
    Ok(p.to_path_buf())
}

// 현재 원격 터널(Cloudflare Tunnel + HTTP 브리지) 상태를 조회합니다.
#[tauri::command]
async fn tunnel_status<R: Runtime>(app: AppHandle<R>) -> Result<TunnelStatus> {
    work(move || Ok(context(&app)?.tunnel.status())).await
}
// 선택한 모드(Quick 또는 Named)로 원격 터널과 로컬 MCP HTTP 브리지를 시작합니다.
#[tauri::command]
async fn start_tunnel<R: Runtime>(
    app: AppHandle<R>,
    mode: TunnelMode,
    named_token: Option<String>,
    named_hostname: Option<String>,
) -> Result<TunnelStatus> {
    work(move || {
        let c = context(&app)?;
        let status = c.controller.get_status()?;
        let access_enabled = status.runtime.enabled && status.applied.iter().any(|r| r.active);
        c.tunnel.set_aliases(alias_map(&status));
        let sink = c.controller.mcp_event_sink();
        c.tunnel
            .start(access_enabled, mode, named_token, named_hostname, Some(sink))
    })
    .await
}
// 실행 중인 원격 터널과 로컬 MCP HTTP 브리지를 중지합니다.
#[tauri::command]
async fn stop_tunnel<R: Runtime>(app: AppHandle<R>) -> Result<TunnelStatus> {
    work(move || Ok(context(&app)?.tunnel.stop())).await
}
// 저장된 원격 터널 설정(절전 방지·자동 시작·모드·호스트명)을 조회합니다.
#[tauri::command]
async fn get_tunnel_prefs() -> Result<TunnelPrefs> {
    Ok(remote_tunnel::load_prefs())
}
// 원격 터널 설정을 저장하고 절전 방지 옵션을 즉시 반영합니다.
#[tauri::command]
async fn set_tunnel_prefs<R: Runtime>(
    app: AppHandle<R>,
    prefs: TunnelPrefs,
) -> Result<TunnelPrefs> {
    work(move || {
        remote_tunnel::save_prefs(&prefs)?;
        if let Ok(c) = context(&app) {
            c.tunnel.set_keep_awake(prefs.keep_awake);
        }
        Ok(prefs)
    })
    .await
}
// 지정한 워크스페이스의 `.mcp-trash` 목록을 조회합니다.
#[tauri::command]
async fn list_trash<R: Runtime>(app: AppHandle<R>, id: String) -> Result<Vec<TrashItem>> {
    work(move || {
        let c = context(&app)?;
        let root = find_workspace_path(&c, &id)?;
        let trash_dir = root.join(".mcp-trash");
        if !trash_dir.is_dir() {
            return Ok(Vec::new());
        }
        let mut items = Vec::new();
        for entry in fs::read_dir(&trash_dir).map_err(|e| format!("휴지통 조회 실패: {e}"))? {
            let Ok(entry) = entry else { continue };
            let Ok(ft) = entry.file_type() else { continue };
            if !ft.is_file() || ft.is_symlink() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let meta = entry.metadata().ok();
            let size = meta.as_ref().map(|m| m.len()).unwrap_or(0);
            let modified = meta
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            let original_hint = parse_trash_restore_path(&name)
                .map(|p| p.to_string_lossy().replace('\\', "/"))
                .unwrap_or_else(|_| name.clone());
            items.push(TrashItem {
                name,
                size,
                modified,
                original_hint,
            });
        }
        items.sort_by(|a, b| b.modified.cmp(&a.modified));
        Ok(items)
    })
    .await
}
// `.mcp-trash`의 파일 하나를 원래 상대 경로로 복구합니다(기존 파일이 있으면 덮어쓰지 않음).
#[tauri::command]
async fn restore_trash<R: Runtime>(
    app: AppHandle<R>,
    id: String,
    name: String,
) -> Result<String> {
    work(move || {
        let c = context(&app)?;
        let root = find_workspace_path(&c, &id)?;
        let rel = parse_trash_restore_path(&name)?;
        let src = root.join(".mcp-trash").join(&name);
        let meta = fs::symlink_metadata(&src).map_err(|e| format!("휴지통 파일 없음: {e}"))?;
        if !meta.is_file() || meta.file_type().is_symlink() {
            return Err("일반 파일만 복구할 수 있습니다.".into());
        }
        let dst = root.join(&rel);
        if dst.exists() {
            return Err(format!(
                "대상 경로에 이미 파일이 존재합니다: {}",
                rel.to_string_lossy().replace('\\', "/")
            ));
        }
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("복구 폴더 생성 실패: {e}"))?;
        }
        fs::rename(&src, &dst).map_err(|e| format!("복구 실패: {e}"))?;
        Ok(rel.to_string_lossy().replace('\\', "/"))
    })
    .await
}
// 지정한 워크스페이스의 `.mcp-trash` 내 일반 파일을 모두 삭제하고 삭제된 파일 수를 반환합니다.
#[tauri::command]
async fn empty_trash<R: Runtime>(app: AppHandle<R>, id: String) -> Result<usize> {
    work(move || {
        let c = context(&app)?;
        let root = find_workspace_path(&c, &id)?;
        let trash_dir = root.join(".mcp-trash");
        if !trash_dir.is_dir() {
            return Ok(0);
        }
        let mut removed = 0usize;
        for entry in fs::read_dir(&trash_dir).map_err(|e| format!("휴지통 비우기 실패: {e}"))? {
            let Ok(entry) = entry else { continue };
            let Ok(ft) = entry.file_type() else { continue };
            if ft.is_file() && !ft.is_symlink() && fs::remove_file(entry.path()).is_ok() {
                removed += 1;
            }
        }
        Ok(removed)
    })
    .await
}
// 현재 활성 언어 및 시스템 감지 언어 정보를 조회합니다.
#[tauri::command]
async fn get_locale() -> Result<LanguageStatus> {
    Ok(language::get_status())
}
// 언어를 변경하고 트레이 메뉴 라벨을 즉시 갱신합니다.
#[tauri::command]
async fn set_locale<R: Runtime>(
    app: AppHandle<R>,
    locale: LanguageSetting,
) -> Result<LanguageStatus> {
    let info = language::set_setting(locale);
    refresh_tray_menu(&app);
    Ok(info)
}

// 현재 언어에 맞게 트레이 아이콘 컨텍스트 메뉴를 갱신합니다.
fn refresh_tray_menu<R: Runtime>(app: &AppHandle<R>) {
    if let Some(tray) = app.tray_by_id("main-tray") {
        if let (Ok(open_item), Ok(quit_item)) = (
            MenuItem::with_id(app, "open", language::text("tray.open"), true, None::<&str>),
            MenuItem::with_id(app, "quit", language::text("tray.quit"), true, None::<&str>),
        ) {
            if let Ok(menu) = Menu::with_items(app, &[&open_item, &quit_item]) {
                let _ = tray.set_menu(Some(menu));
            }
        }
    }
}

// 숨겨진 메인 창을 다시 표시하고 포커스를 복원합니다.
fn show_main_window<R: Runtime>(app: &AppHandle<R>) {
    if let Ok(win) = window(app) {
        let _ = win.unminimize();
        let _ = win.show();
        let _ = win.set_focus();
    }
}

// 오른쪽 하단 시스템 트레이 아이콘과 열기/종료 메뉴를 구성합니다.
fn setup_tray(app: &tauri::App) -> tauri::Result<()> {
    let open_item = MenuItem::with_id(app, "open", language::text("tray.open"), true, None::<&str>)?;
    let quit_item = MenuItem::with_id(app, "quit", language::text("tray.quit"), true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&open_item, &quit_item])?;
    let mut builder = TrayIconBuilder::with_id("main-tray")
        .menu(&menu)
        .tooltip("Desktop-Workspace-mcp")
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id.as_ref() {
            "open" => show_main_window(app),
            "quit" => request_exit(app.clone()),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_main_window(tray.app_handle());
            }
        });
    if let Some(icon) = app.default_window_icon().cloned() {
        builder = builder.icon(icon);
    }
    builder.build(app)?;
    Ok(())
}

fn request_exit(app: AppHandle) {
    let Ok(ctx) = context(&app) else { return };
    if ctx
        .exit_phase
        .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    ctx.controller.closing(true);
    drop(ctx);
    tauri::async_runtime::spawn_blocking(move || {
        let Ok(c) = context(&app) else { return };
        let _ = c.tunnel.stop();
        if c.controller.stop_access().is_err() {
            // Keep the window alive if verification fails. Only an explicit
            // native acknowledgement can quit in this uncertain condition.
            let mut dlg = app
                .dialog()
                .message(language::text("app.stop_unverified_msg"))
                .kind(MessageDialogKind::Warning)
                .title(language::text("app.stop_unverified_title"))
                .buttons(MessageDialogButtons::OkCancelCustom(
                    language::text("app.quit_anyway").into(),
                    language::text("app.keep_open").into(),
                ));
            if let Ok(w) = window(&app) {
                let _ = w.unminimize();
                let _ = w.show();
                let _ = w.set_focus();
                dlg = dlg.parent(&w)
            }
            if !dlg.blocking_show() {
                c.controller.closing(false);
                c.exit_phase.store(0, Ordering::Release);
                return;
            }
        }
        c.exit_phase.store(2, Ordering::Release);
        app.exit(0);
    });
}
fn commands<R: Runtime>(builder: tauri::Builder<R>) -> tauri::Builder<R> {
    let dispatch: Box<tauri::ipc::InvokeHandler<R>> = Box::new(tauri::generate_handler![
        manager_state,
        pick_folders,
        edit_folder,
        toggle_folder,
        remove_folder,
        discard_draft,
        apply_profile,
        start_session,
        stop_session,
        tunnel_status,
        start_tunnel,
        stop_tunnel,
        get_tunnel_prefs,
        set_tunnel_prefs,
        list_trash,
        restore_trash,
        empty_trash,
        get_locale,
        set_locale
    ]);
    builder.invoke_handler(move |invoke| {
        // Tauri's typed arguments normally ignore extra object fields. Refuse
        // them here: an accidental or stale client cannot believe an unhandled
        // path, revision, Docker flag, or extra key was ever accepted.
        let allowed: Option<&[&str]> = match invoke.message.command() {
            "manager_state" | "pick_folders" | "discard_draft" | "stop_session"
            | "tunnel_status" | "stop_tunnel" | "get_tunnel_prefs" | "get_locale" => Some(&[]),
            "edit_folder" => Some(&["id", "alias", "label", "mode"]),
            "toggle_folder" => Some(&["id", "mode", "active"]),
            "remove_folder" | "list_trash" | "empty_trash" => Some(&["id"]),
            "restore_trash" => Some(&["id", "name"]),
            "apply_profile" => Some(&["draftVersion"]),
            "start_session" => Some(&["revision"]),
            "start_tunnel" => Some(&["mode", "namedToken", "namedHostname"]),
            "set_tunnel_prefs" => Some(&["prefs"]),
            "set_locale" => Some(&["locale"]),
            _ => None,
        };
        if let Some(keys) = allowed {
            let valid = match invoke.message.payload() {
                tauri::ipc::InvokeBody::Json(serde_json::Value::Object(obj)) => {
                    obj.len() == keys.len() && keys.iter().all(|k| obj.contains_key(*k))
                }
                tauri::ipc::InvokeBody::Json(serde_json::Value::Null) => keys.is_empty(),
                _ => false,
            };
            if !valid {
                invoke.resolver.reject(language::text("app.bad_args"));
                return true;
            }
        }
        dispatch(invoke)
    })
}
/// Normal close and OS Quit both perform disarm + verified removal. Like any
/// desktop program this callback cannot be guaranteed after forced termination.
pub fn run() {
    let local_navigation = tauri::plugin::Builder::<tauri::Wry, ()>::new("local-navigation")
        .on_navigation(|view, url| {
            view.label() == "main"
                && url.username().is_empty()
                && url.password().is_none()
                && url.port().is_none()
                && matches!(
                    (url.scheme(), url.host_str()),
                    ("tauri", Some("localhost")) | ("http" | "https", Some("tauri.localhost"))
                )
        })
        .build();
    let app = commands(tauri::Builder::default())
        .plugin(tauri_plugin_dialog::init())
        .plugin(local_navigation)
        .setup(|app| {
            match WorkspaceManager::open_exclusive() {
                Ok((controller, lease)) => {
                    app.manage(Context {
                        controller,
                        tunnel: TunnelManager::new(),
                        _exclusive: lease,
                        modal: AtomicBool::new(false),
                        exit_phase: AtomicU8::new(0),
                        tray_notified: AtomicBool::new(false),
                    });
                    setup_tray(app)?;
                    // 사용자가 자동 시작을 켜둔 경우(Quick 또는 localhost.run), 활성 폴더가 있으면 백그라운드에서 즉시 연결 허용 및 터널 시작
                    let prefs = remote_tunnel::load_prefs();
                    if prefs.auto_start
                        && matches!(prefs.mode, TunnelMode::Quick | TunnelMode::LocalhostRun)
                    {
                        let auto_mode = prefs.mode;
                        let handle = app.handle().clone();
                        std::thread::spawn(move || {
                            if let Ok(c) = context(&handle) {
                                if let Ok(st) = c.controller.get_status() {
                                    if !st.dirty && st.applied.iter().any(|r| r.active) {
                                        let _ = c.controller.enable_access(st.revision);
                                        if let Ok(armed) = c.controller.get_status() {
                                            c.tunnel.set_aliases(alias_map(&armed));
                                            let sink = c.controller.mcp_event_sink();
                                            let _ = c.tunnel.start(
                                                armed.runtime.enabled,
                                                auto_mode,
                                                None,
                                                None,
                                                Some(sink),
                                            );
                                        }
                                    }
                                }
                            }
                        });
                    }
                }
                Err(reason) => {
                    let handle = app.handle().clone();
                    app.dialog()
                        .message(reason)
                        .title(language::text("app.open_err_title"))
                        .kind(MessageDialogKind::Error)
                        .show(move |_| handle.exit(2));
                }
            }
            Ok(())
        })
        .on_window_event(|w, e| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = e {
                if w.label() == "main"
                    && w.try_state::<Context>()
                        .is_some_and(|c| c.exit_phase.load(Ordering::Acquire) != 2)
                {
                    // 창 X 버튼 클릭 시 종료하지 않고 백그라운드로 숨겨 트레이에서 계속 동작합니다.
                    api.prevent_close();
                    let _ = w.hide();
                    // 최초 1회 닫기 시 트레이 백그라운드 실행 안내 팝업을 표시합니다.
                    if let Some(c) = w.try_state::<Context>() {
                        if c.tray_notified
                            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                            .is_ok()
                        {
                            w.app_handle()
                                .dialog()
                                .message(language::text("tray.hidden_msg"))
                                .title(language::text("tray.hidden_title"))
                                .kind(MessageDialogKind::Info)
                                .show(|_| {});
                        }
                    }
                }
            }
        })
        .build(tauri::generate_context!())
        .expect("start native Desktop-Workspace-mcp manager");
    app.run(|app, event| {
        if let tauri::RunEvent::ExitRequested { api, .. } = event {
            if app
                .try_state::<Context>()
                .is_some_and(|c| c.exit_phase.load(Ordering::Acquire) != 2)
            {
                api.prevent_exit();
                request_exit(app.clone());
            }
        }
    });
}

#[cfg(all(test, feature = "native-ipc-test"))]
mod ipc_test {
    use super::*;
    use serde_json::{json, Value};
    use tauri::test::{get_ipc_response, mock_builder, MockRuntime, INVOKE_KEY};
    fn invoke(
        view: &tauri::WebviewWindow<MockRuntime>,
        url: &str,
        cmd: &str,
        body: Value,
    ) -> std::result::Result<Value, Value> {
        let req = tauri::webview::InvokeRequest {
            cmd: cmd.into(),
            callback: tauri::ipc::CallbackFn(0),
            error: tauri::ipc::CallbackFn(1),
            url: url.parse().unwrap(),
            body: tauri::ipc::InvokeBody::Json(body),
            headers: Default::default(),
            invoke_key: INVOKE_KEY.into(),
        };
        get_ipc_response(view, req).map(|b| b.deserialize().unwrap())
    }
    #[test]
    fn production_ipc_and_capabilities_on_mock_event_loop() {
        // Run real profile I/O only inside a child with an isolated OS-user
        // directory. The Wry webview and visual OS dialogs aren't invoked.
        if std::env::var_os("WMCP_TEST_IPC_HOME").is_none() {
            let root = std::fs::canonicalize(std::env::temp_dir())
                .unwrap()
                .join(format!("wmcp-ipc-{}", profile::new_id().unwrap()));
            std::fs::create_dir(&root).unwrap();
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "desktop_app::ipc_test::production_ipc_and_capabilities_on_mock_event_loop",
                    "--nocapture",
                ])
                .env("HOME", &root)
                .env("XDG_DATA_HOME", root.join("desktop-data"))
                .env("XDG_CONFIG_HOME", root.join("desktop-config"))
                .env("XDG_CACHE_HOME", root.join("desktop-cache"))
                .env("USERPROFILE", &root)
                .env("LOCALAPPDATA", &root)
                .env("WMCP_TEST_IPC_HOME", &root)
                .output()
                .unwrap();
            let _ = std::fs::remove_dir_all(&root);
            assert!(
                out.status.success(),
                "{}\n{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            return;
        }
        let app = commands(mock_builder())
            .manage(Context {
                controller: Controller::new(Native),
                _exclusive: profile::manager_lock().unwrap(),
                modal: AtomicBool::new(false),
                exit_phase: AtomicU8::new(0),
            })
            .build(tauri::generate_context!())
            .unwrap();
        let web = tauri::WebviewWindowBuilder::new(&app, "main", Default::default())
            .build()
            .unwrap();
        let local = if cfg!(windows) {
            "http://tauri.localhost"
        } else {
            "tauri://localhost"
        };
        assert!(invoke(&web, local, "manager_state", json!({"extra":true})).is_err());
        let s = invoke(&web, local, "manager_state", json!({})).unwrap();
        assert_eq!(s["revision"], 0);
        assert_eq!(s["runtime"]["phase"], "stopped");
        assert!(s["folders"].as_array().unwrap().is_empty());
        // Native-selected path reaches Rust through its adapter, not through a
        // test-only path command. The real commands perform all subsequent
        // edits, validation, and discard, dispatched by their production names.
        let p = std::path::PathBuf::from(std::env::var_os("WMCP_TEST_IPC_HOME").unwrap())
            .join("selected-directory");
        std::fs::create_dir(&p).unwrap();
        app.state::<Context>()
            .controller
            .add_folders(vec![p])
            .unwrap();
        let s = invoke(&web, local, "manager_state", json!({})).unwrap();
        let id = &s["folders"][0]["id"];
        assert!(invoke(
            &web,
            local,
            "edit_folder",
            json!({"id":id,"alias":"source","label":"자료","mode":"no-mode"})
        )
        .is_err());
        let s = invoke(
            &web,
            local,
            "edit_folder",
            json!({"id":id,"alias":"source","label":"자료","mode":"ro"}),
        )
        .unwrap();
        assert_eq!(s["folders"][0]["mode"], "ro");
        assert_eq!(s["applied"], json!([]));
        assert!(invoke(&web, local, "start_session", json!({"revision":0})).is_err());
        assert!(invoke(&web, local, "apply_profile", json!({"draftVersion":0})).is_err());
        assert!(invoke(&web, local, "remove_folder", json!({"id":id})).is_ok());
        assert!(invoke(&web, local, "discard_draft", json!({})).is_ok());
        assert!(invoke(&web, local, "stop_session", json!({})).is_ok());
        assert!(invoke(&web, "https://example.invalid/", "manager_state", json!({})).is_err());
        assert!(invoke(&web, local, "pick_path_from_webview", json!({})).is_err());
        assert!(invoke(&web, local, "plugin:dialog|open", json!({})).is_err());
        let other = tauri::WebviewWindowBuilder::new(&app, "not-authorized", Default::default())
            .build()
            .unwrap();
        assert!(invoke(&other, local, "manager_state", json!({})).is_err());
    }
}
