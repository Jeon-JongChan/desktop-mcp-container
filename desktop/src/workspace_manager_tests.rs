//! Policy transition and failure tests; fake I/O here is test-only. The actual
//! local profile store + native launcher entry are tested in tests/native.rs.
use super::*;
use std::cell::RefCell;
#[derive(Default)]
struct Data {
    profile: Profile,
    draft: Option<Draft>,
    stop_fails: bool,
    save_fails: bool,
    check_fails: bool,
    broken_draft: bool,
    reads_fail: bool,
    running: Option<u64>,
    calls: Vec<String>,
}
#[derive(Default)]
struct TestBackend(RefCell<Data>);
impl Backend for TestBackend {
    type Gate = ();
    fn gate(&self) -> Result<()> {
        Ok(())
    }
    fn load(&self) -> Result<Profile> {
        let b = self.0.borrow();
        if b.reads_fail {
            Err(store_err().into())
        } else {
            Ok(b.profile.clone())
        }
    }
    fn save(&self, p: &Profile) -> Result<()> {
        let mut b = self.0.borrow_mut();
        b.calls.push(format!("save:{}:{}", p.revision, p.enabled));
        if b.save_fails {
            return Err(store_err().into());
        }
        b.profile = p.clone();
        Ok(())
    }
    fn read_draft(&self) -> Result<Option<Draft>> {
        let b = self.0.borrow();
        if b.broken_draft {
            Err(draft_err().into())
        } else {
            Ok(b.draft.clone())
        }
    }
    fn save_draft(&self, d: &Draft) -> Result<()> {
        let mut b = self.0.borrow_mut();
        b.draft = Some(d.clone());
        b.broken_draft = false;
        Ok(())
    }
    fn select(&self, p: &Path) -> Result<(PathBuf, String)> {
        Ok((
            p.to_path_buf(),
            format!("detector:{}", p.file_name().unwrap().to_string_lossy()),
        ))
    }
    fn check(&self, _: &Profile) -> Result<()> {
        let mut b = self.0.borrow_mut();
        b.calls.push("check".into());
        if b.check_fails {
            Err(scope_err().into())
        } else {
            Ok(())
        }
    }
    fn stop(&self) -> Result<()> {
        let mut b = self.0.borrow_mut();
        b.calls.push("stop".into());
        if b.stop_fails {
            return Err(stop_err().into());
        }
        b.running = None;
        Ok(())
    }
    fn status(&self) -> Result<Observed> {
        let r = self.0.borrow().running;
        Ok(Observed {
            running: r.is_some(),
            revision: r,
            container: r.map(|_| "WSL2 · Ubuntu-24.04".into()),
            uncertain: false,
        })
    }
}
fn path(n: &str) -> PathBuf {
    let base = if cfg!(windows) {
        Path::new(r"C:\McpTest")
    } else {
        Path::new("/tmp/mcp-test")
    };
    base.join(n)
}
fn setup() -> WorkspaceManager<TestBackend> {
    WorkspaceManager::new(TestBackend::default())
}
fn approved(m: &WorkspaceManager<TestBackend>) {
    m.add_folders(vec![path("A"), path("B")]).unwrap();
    let s = m.get_status().unwrap();
    let id = s.folders[1].id.clone();
    m.update_folder(id, "reference".into(), "참고 폴더".into(), Mode::Ro)
        .unwrap();
    let t = m.prepare_apply(m.get_status().unwrap().draft_version).unwrap();
    m.commit_apply(t).unwrap();
}
fn change(m: &WorkspaceManager<TestBackend>) {
    let id = m.get_status().unwrap().folders[0].id.clone();
    m.update_folder(id, "source".into(), "소스".into(), Mode::Ro)
        .unwrap();
}
#[test]
fn selected_is_not_approved_or_armed_and_confirmation_includes_real_scope() {
    let m = setup();
    m.add_folders(vec![path("A"), path("B")]).unwrap();
    let s = m.get_status().unwrap();
    assert!(s.applied.is_empty() && s.dirty && !s.runtime.enabled);
    assert!(s.folders.iter().all(|r| r.mode == Mode::Rw));
    let id = s.folders[1].id.clone();
    m.update_folder(id, "reference".into(), "참고".into(), Mode::Ro)
        .unwrap();
    let s = m.get_status().unwrap();
    let dialog = m.prepare_apply(s.draft_version).unwrap().pages().join("\n");
    assert!(
        dialog.contains(&path("A").display().to_string())
            && dialog.contains(&path("B").display().to_string())
            && dialog.contains(crate::language::text("mode.ro"))
            && dialog.contains(crate::language::text("mode.rw"))
    );
    assert!(m.enable_access(0).is_err());
    assert!(m.backend.0.borrow().profile.workspaces.is_empty());
}
#[test]
fn approved_revision_is_disabled_until_explicit_arm_and_stop_prevents_new_sessions() {
    let m = setup();
    approved(&m);
    let s = m.get_status().unwrap();
    assert_eq!(
        (s.revision, s.runtime.phase, s.dirty),
        (1, "stopped", false)
    );
    assert_eq!(s.applied[1].label, "");
    assert!(m.enable_access(0).is_err());
    m.enable_access(1).unwrap();
    assert_eq!(m.get_status().unwrap().runtime.phase, "armed");
    m.backend.0.borrow_mut().running = Some(1);
    assert_eq!(m.get_status().unwrap().runtime.phase, "running");
    m.stop_access().unwrap();
    assert_eq!(m.get_status().unwrap().runtime.phase, "stopped");
}
#[test]
fn consent_ticket_rejects_later_changes_and_replay() {
    let m = setup();
    approved(&m);
    change(&m);
    let t = m.prepare_apply(m.get_status().unwrap().draft_version).unwrap();
    let old = t.clone();
    let id = m.get_status().unwrap().folders[0].id.clone();
    m.update_folder(id, "changed".into(), String::new(), Mode::Rw)
        .unwrap();
    assert!(m.commit_apply(t).is_err());
    assert!(m.commit_apply(old).is_err());
    let current = m.prepare_apply(m.get_status().unwrap().draft_version).unwrap();
    let copied = current.clone();
    m.commit_apply(current).unwrap();
    assert!(m.commit_apply(copied).is_err());
}
#[test]
fn failed_revocation_does_not_commit_or_restore_old_write_access() {
    let m = setup();
    approved(&m);
    m.enable_access(1).unwrap();
    change(&m);
    m.backend.0.borrow_mut().running = Some(1);
    m.backend.0.borrow_mut().stop_fails = true;
    m.backend.0.borrow_mut().calls.clear();
    let t = m.prepare_apply(m.get_status().unwrap().draft_version).unwrap();
    assert_eq!(m.commit_apply(t).unwrap_err(), stop_err());
    let b = m.backend.0.borrow();
    assert_eq!(b.calls, ["save:1:false", "stop"]);
    assert_eq!(b.profile.revision, 1);
    assert!(!b.profile.enabled);
    drop(b);
    assert_eq!(m.get_status().unwrap().runtime.phase, "error");
    assert!(m.enable_access(1).is_err());
}
#[test]
fn invalid_new_identity_after_approval_stops_and_stays_disarmed() {
    let m = setup();
    approved(&m);
    m.enable_access(1).unwrap();
    change(&m);
    m.backend.0.borrow_mut().check_fails = true;
    m.backend.0.borrow_mut().calls.clear();
    let t = m.prepare_apply(m.get_status().unwrap().draft_version).unwrap();
    assert!(m.commit_apply(t).is_err());
    let b = m.backend.0.borrow();
    assert_eq!(b.calls, ["save:1:false", "stop", "check"]);
    assert_eq!(b.profile.revision, 1);
    assert!(!b.profile.enabled);
}
#[test]
fn urgent_stop_attempted_even_when_store_fails_or_draft_is_corrupt() {
    let m = setup();
    approved(&m);
    m.enable_access(1).unwrap();
    {
        let mut b = m.backend.0.borrow_mut();
        b.save_fails = true;
        b.broken_draft = true;
        b.running = Some(1);
        b.calls.clear();
    }
    assert_eq!(m.stop_access().unwrap_err(), disarm_err());
    {
        let b = m.backend.0.borrow();
        assert_eq!(b.calls, ["save:1:false", "stop"]);
        assert!(b.profile.enabled);
        assert_eq!(b.running, None);
    }
    m.backend.0.borrow_mut().save_fails = false;
    m.stop_access().unwrap();
    assert!(m.get_status().unwrap().draft_warning.is_some());
    m.reset_draft().unwrap();
    assert!(m.get_status().unwrap().draft_warning.is_none());
    m.backend.0.borrow_mut().reads_fail = true;
    assert_eq!(m.stop_access().unwrap_err(), disarm_err());
}
#[test]
fn closing_blocks_delayed_native_ticket_and_new_arm() {
    let m = setup();
    approved(&m);
    change(&m);
    let t = m.prepare_apply(m.get_status().unwrap().draft_version).unwrap();
    m.closing(true);
    assert!(m.commit_apply(t).is_err());
    assert!(m.enable_access(1).is_err());
    assert!(m.add_folders(vec![path("C")]).is_err());
    m.stop_access().unwrap();
    assert!(!m.backend.0.borrow().profile.enabled);
}
#[test]
fn hidden_chars_duplicate_scopes_and_oversize_picker_are_denied_atomically() {
    let m = setup();
    assert!(m.add_folders(vec![path("A"), path("A")]).is_err());
    assert!(m
        .add_folders(vec![path("A"), path("A").join("child")])
        .is_err());
    assert!(m
        .add_folders((0..9).map(|n| path(&format!("p{n}"))).collect())
        .is_err());
    assert!(m.add_folders(vec![path("a\u{202e}b")]).is_err());
    assert!(m.get_status().unwrap().folders.is_empty());
    approved(&m);
    let s = m.get_status().unwrap();
    assert!(m
        .update_folder(
            s.folders[0].id.clone(),
            s.folders[1].alias.clone(),
            String::new(),
            Mode::Rw
        )
        .is_err());
    assert!(m
        .update_folder(
            s.folders[0].id.clone(),
            "safe".into(),
            "숨김\u{2066}".into(),
            Mode::Ro
        )
        .is_err());
}
#[test]
fn deletion_is_unsharing_and_reregistration_gets_new_id() {
    let m = setup();
    approved(&m);
    m.enable_access(1).unwrap();
    let before = m.get_status().unwrap().folders;
    for w in &before {
        m.remove_folder(w.id.clone()).unwrap();
    }
    m.commit_apply(m.prepare_apply(m.get_status().unwrap().draft_version).unwrap())
        .unwrap();
    let s = m.get_status().unwrap();
    assert_eq!(s.revision, 2);
    assert!(s.applied.is_empty());
    assert!(!s.runtime.enabled);
    assert!(m.enable_access(2).is_err());
    m.add_folders(vec![path("A")]).unwrap();
    assert_ne!(m.get_status().unwrap().folders[0].id, before[0].id);
}
#[test]
fn no_host_path_or_secret_in_events_and_no_physical_identity_in_ui() {
    let m = setup();
    approved(&m);
    let s = m.get_status().unwrap();
    let events = serde_json::to_string(&s.events).unwrap();
    assert!(!events.contains("mcp-test") && !events.contains("detector:"));
    let json = serde_json::to_string(&s).unwrap();
    assert!(!json.contains("identity") && !json.contains("detector:"));
}
#[test]
fn no_healthy_state_for_unknown_mismatched_or_old_container() {
    let mut p = Profile {
        revision: 1,
        enabled: true,
        ..Default::default()
    };
    assert_eq!(runtime(&p, Err("lookup failed".into())).phase, "error");
    assert_eq!(
        runtime(
            &p,
            Ok(Observed {
                running: false,
                revision: None,
                container: None,
                uncertain: true
            })
        )
        .phase,
        "error"
    );
    let running_ok = runtime(
        &p,
        Ok(Observed {
            running: true,
            revision: Some(1),
            container: Some("WSL2 · Ubuntu-24.04".into()),
            uncertain: false,
        }),
    );
    assert_eq!(running_ok.phase, "running");
    assert_eq!(running_ok.container.as_deref(), Some("WSL2 · Ubuntu-24.04"));
    assert_eq!(
        runtime(
            &p,
            Ok(Observed {
                running: true,
                revision: Some(2),
                container: Some("WSL2 · Ubuntu-24.04".into()),
                uncertain: false
            })
        )
        .phase,
        "error"
    );
    p.enabled = false;
    assert_eq!(
        runtime(
            &p,
            Ok(Observed {
                running: true,
                revision: Some(1),
                container: Some("WSL2 · Ubuntu-24.04".into()),
                uncertain: false
            })
        )
        .phase,
        "error"
    );
}
/// 폴더 권한 활성/비활성 토글 시 초안 반영 및 전체 비활성 시 접근 허용 거부 동작을 검증합니다.
#[test]
fn toggle_folder_active_disables_and_reenables_access() {
    let m = setup();
    approved(&m);
    let s = m.get_status().unwrap();
    let id0 = s.folders[0].id.clone();
    let id1 = s.folders[1].id.clone();
    assert!(s.folders.iter().all(|r| r.active));

    // 첫 번째 폴더만 비활성화하고 승인하면 두 번째 폴더가 남아 있어 접근 허용 가능
    m.toggle_folder_active(id0.clone(), false).unwrap();
    let after_one_off = m.get_status().unwrap();
    assert!(!after_one_off.folders[0].active && after_one_off.folders[1].active);
    let t1 = m.prepare_apply(after_one_off.draft_version).unwrap();
    m.commit_apply(t1).unwrap();
    let s1 = m.get_status().unwrap();
    assert!(!s1.applied[0].active && s1.applied[1].active);
    m.enable_access(s1.revision).unwrap();

    // 모든 폴더를 비활성화하고 승인하면 접근 허용(enable_access)은 거부되어야 함
    m.toggle_folder_active(id1.clone(), false).unwrap();
    let after_all_off = m.get_status().unwrap();
    let t2 = m.prepare_apply(after_all_off.draft_version).unwrap();
    m.commit_apply(t2).unwrap();
    let s2 = m.get_status().unwrap();
    assert!(s2.applied.iter().all(|r| !r.active));
    assert!(m.enable_access(s2.revision).is_err());

    // 다시 활성화하면 정상적으로 접근 허용 가능
    m.toggle_folder_active(id0, true).unwrap();
    let after_on = m.get_status().unwrap();
    assert!(after_on.folders[0].active);
    let t3 = m.prepare_apply(after_on.draft_version).unwrap();
    m.commit_apply(t3).unwrap();
    let s3 = m.get_status().unwrap();
    m.enable_access(s3.revision).unwrap();
    assert_eq!(m.get_status().unwrap().runtime.phase, "armed");
}
/// MCP 활동 이력이 관리 설정 이력과 분리 저장되고 상한(100건)을 유지하는지 검증합니다.
#[test]
fn mcp_events_are_stored_separately_from_manager_events() {
    let m = setup();
    approved(&m);
    let mgr_count_before = m.get_status().unwrap().events.len();
    assert!(mgr_count_before > 0);
    let sink = m.mcp_event_sink();
    for i in 0..105 {
        sink("write", format!("workspace_write (replace): file-{i}.txt"), true);
    }
    let s = m.get_status().unwrap();
    assert_eq!(s.events.len(), mgr_count_before);
    assert_eq!(s.mcp_events.len(), 100);
    assert_eq!(s.mcp_events[0].kind, "write");
    assert_eq!(s.mcp_events[0].summary, "workspace_write (replace): file-104.txt");
    assert!(s.mcp_events[0].ok);
}
/// 폴더 추가 시 실제 폴더명 기반 별칭이 자동 생성되고,
/// 폴더 수정 시 별칭·권한 외의 표시 이름(label) 변경은 차단(무시)되는지 검증합니다.
#[test]
fn folder_edit_ignores_custom_label_and_derives_alias_from_folder_name() {
    let m = setup();
    let sample = PathBuf::from(if cfg!(windows) {
        r"C:\work\Godot-Projects"
    } else {
        "/work/Godot-Projects"
    });
    m.add_folders(vec![sample]).unwrap();
    let s = m.get_status().unwrap();
    assert_eq!(s.folders[0].alias, "godot-projects");
    let id = s.folders[0].id.clone();

    m.update_folder(id.clone(), "my-godot".into(), "커스텀표시이름".into(), Mode::Ro)
        .unwrap();
    let after = m.get_status().unwrap();
    assert_eq!(after.folders[0].alias, "my-godot");
    assert_eq!(after.folders[0].mode, Mode::Ro);
    assert_eq!(after.folders[0].label, "");
}
