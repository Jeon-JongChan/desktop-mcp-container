//! Real on-disk native controller and actual packaged-binary CLI entry. No
//! external Docker, OS dialog, or permission to read the caller's data needed.
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    thread,
    time::{Duration, Instant},
};
use workspace_mcp::host::profile_store::{self as profile, Mode};
use desktop_workspace_mcp::workspace_manager::{Native, WorkspaceManager};
struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let p = fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!("wmcp-native-{}", profile::new_id().unwrap()));
        fs::create_dir(&p).unwrap();
        Fixture(p)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn run_limited(mut cmd: Command) -> Output {
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("headless entry unexpectedly blocked");
        }
        thread::sleep(Duration::from_millis(20));
    }
    child.wait_with_output().unwrap()
}
fn private(cmd: &mut Command, home: &Path) {
    cmd.env("HOME", home)
        .env("LOCALAPPDATA", home)
        .env("USERPROFILE", home);
}
#[test]
fn file_backed_native_flow() {
    if std::env::var_os("WMCP_PRIVATE_NATIVE_TEST_CHILD").is_none() {
        let f = Fixture::new();
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        private(&mut cmd, &f.0);
        cmd.env("WMCP_PRIVATE_NATIVE_TEST_CHILD", &f.0).args([
            "--exact",
            "file_backed_native_flow",
            "--nocapture",
        ]);
        let out = run_limited(cmd);
        assert!(
            out.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        return;
    }
    let base = PathBuf::from(std::env::var_os("WMCP_PRIVATE_NATIVE_TEST_CHILD").unwrap());
    let a = base.join("chosen-source");
    let b = base.join("chosen-notes");
    let outside = base.join("not-shared");
    for p in [&a, &b, &outside] {
        fs::create_dir(p).unwrap();
    }
    fs::write(outside.join("keep.txt"), b"outside sentinel").unwrap();
    let (m, exclusive) = WorkspaceManager::open_exclusive().unwrap();
    assert!(profile::manager_lock().is_err());

    assert_eq!(m.get_status().unwrap().runtime.phase, "stopped");
    m.add_folders(vec![a.clone(), b.clone()]).unwrap();
    let initial = m.get_status().unwrap();
    assert!(initial.dirty && initial.applied.is_empty());
    assert!(!profile::load().unwrap().enabled);
    let source = initial.folders[0].id.clone();
    let notes = initial.folders[1].id.clone();
    m.update_folder(
        notes.clone(),
        "ref-docs".into(),
        "참고 자료".into(),
        Mode::Ro,
    )
    .unwrap();
    let ticket = m.prepare_apply(m.get_status().unwrap().draft_version).unwrap();
    let pages = ticket.pages().join("\n");
    assert!(pages.contains(a.to_str().unwrap()) && pages.contains(b.to_str().unwrap()));
    m.commit_apply(ticket).unwrap();
    let saved = profile::load().unwrap();
    assert_eq!(saved.workspaces.len(), 2);
    assert!(!saved.enabled);
    assert_eq!(saved.workspaces[1].mode, Mode::Ro);
    let restarted = Manager::new(Native);
    assert_eq!(restarted.get_status().unwrap().applied[1].label, "참고 자료");
    restarted.enable_access(saved.revision).unwrap();
    assert!(profile::load().unwrap().enabled);
    assert_eq!(restarted.get_status().unwrap().runtime.phase, "armed");
    // A second open must NOT disarm this live manager. A fresh open AFTER its
    // lease dies must disarm stale permission before publishing a new lease.
    assert!(WorkspaceManager::open_exclusive().is_err());
    assert!(profile::load().unwrap().enabled);
    drop(exclusive);
    assert!(!profile::manager_is_live().unwrap());
    let (restarted, exclusive) = WorkspaceManager::open_exclusive().unwrap();
    assert!(!profile::load().unwrap().enabled);
    assert_eq!(restarted.get_status().unwrap().runtime.phase, "stopped");
    restarted.enable_access(saved.revision).unwrap();
    restarted
        .update_folder(source.clone(), "source".into(), String::new(), Mode::Ro)
        .unwrap();
    let change = restarted
        .prepare_apply(restarted.get_status().unwrap().draft_version)
        .unwrap();
    fs::rename(&a, base.join("previous-directory")).unwrap();
    fs::create_dir(&a).unwrap();
    assert!(restarted.commit_apply(change).is_err());
    assert!(!profile::load().unwrap().enabled);
    assert_eq!(profile::load().unwrap().revision, 1);
    restarted.remove(source).unwrap();
    restarted.remove(notes).unwrap();
    restarted
        .commit_apply(
            restarted
                .prepare_apply(restarted.get_status().unwrap().draft_version)
                .unwrap(),
        )
        .unwrap();
    assert!(profile::load().unwrap().workspaces.is_empty());
    assert!(a.is_dir() && b.is_dir());
    assert_eq!(
        fs::read(outside.join("keep.txt")).unwrap(),
        b"outside sentinel"
    );
    drop(exclusive);
}
#[test]
#[cfg(feature = "desktop-app")]
fn installed_binary_managed_stdio_refuses_disabled_missing_or_extra_options() {
    let f = Fixture::new();
    let bin = env!("CARGO_BIN_EXE_desktop-workspace-mcp");
    for (args, code) in [
        (&["--profile-id", "default"][..], 1),
        (&["--profile-id", "other"][..], 2),
        (&["--profile-id", "default", "--write"][..], 2),
        (&["--workspace", "not-allowed"][..], 2),
    ] {
        let mut cmd = Command::new(bin);
        private(&mut cmd, &f.0);
        cmd.args(args);
        let out = run_limited(cmd);
        assert_eq!(out.status.code(), Some(code));
        assert!(out.stdout.is_empty());
        assert!(!out.stderr.is_empty());
    }
}
