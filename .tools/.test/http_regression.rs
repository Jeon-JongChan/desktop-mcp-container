/// 외부 터널이나 실제 사용자 프로필 없이 로컬 브리지에 요청을 한 번 보냅니다.
fn http_call(name: &str, args: serde_json::Value) -> serde_json::Value {
    http_request("POST /mcp", &rpc_body(name, args), &Default::default(), &Default::default())
}

/// 도구 요청을 HTTP 본문으로 직렬화합니다.
fn rpc_body(name: &str, args: serde_json::Value) -> String {
    serde_json::json!({
        "jsonrpc":"2.0","id":1,"method":"tools/call",
        "params":{"name":name,"arguments":args}
    }).to_string()
}

/// 전송과 상태 조회가 같은 브리지의 작업 기록을 공유하도록 요청을 전달합니다.
fn http_request(target: &str, body: &str, applies: &ArchiveApplyStore, jobs: &JobStore) -> serde_json::Value {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (server, _) = listener.accept().unwrap();
    write!(client, "{target} HTTP/1.1\r\nAuthorization: Bearer test\r\nContent-Length: {}\r\n\r\n{body}", body.len()).unwrap();
    client.shutdown(std::net::Shutdown::Write).unwrap();
    handle_http_connection(
        server, "test", Path::new(""), &Default::default(),
        &Arc::new(Mutex::new(TunnelStatus::stopped(""))),
        &Default::default(), &Default::default(), applies,
        jobs, &Default::default(), &Default::default(), None,
    );
    let mut reply = String::new();
    client.read_to_string(&mut reply).unwrap();
    serde_json::from_str(reply.split_once("\r\n\r\n").unwrap().1).unwrap()
}

/// 업로드한 ZIP을 열 수 없으면 작업 조회에도 최종 실패가 표시돼야 합니다.
#[cfg(windows)]
#[test]
fn invalid_zip_finishes_job() {
    // 별도 프로세스의 전용 임시 폴더에서만 프로필을 생성합니다.
    if std::env::var_os("WMCP_ARCHIVE_TEST_CHILD").is_none() {
        let dir = PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap())
            .join(format!("wmcp-archive-{}", profile::new_id().unwrap()));
        fs::create_dir(&dir).unwrap();
        let child = Command::new(std::env::current_exe().unwrap())
            .env("WMCP_ARCHIVE_TEST_CHILD", &dir)
            .env("LOCALAPPDATA", &dir)
            .args(["--exact", "remote_tunnel::tests::invalid_zip_finishes_job", "--nocapture"])
            .status().unwrap();
        fs::remove_dir_all(&dir).unwrap();
        assert!(child.success());
        return;
    }
    let home = PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap());
    assert_eq!(std::env::var_os("WMCP_ARCHIVE_TEST_CHILD").unwrap(), home.as_os_str());
    assert!(home.file_name().unwrap().to_string_lossy().starts_with("wmcp-archive-"));
    assert!(!home.join("desktop-workspace-mcp").exists());
    let root = home.join("project");
    fs::create_dir(&root).unwrap();
    let id = profile::new_id().unwrap();
    profile::save(&profile::Profile {
        enabled: true, revision: 1,
        workspaces: vec![profile::Workspace {
            id: id.clone(), alias: "proj".into(), path: root,
            identity: "test".into(), mode: Mode::Rw, active: true,
        }],
        ..Default::default()
    }).unwrap();
    let applies = Default::default();
    let jobs = Default::default();
    let req = rpc_body("workspace_apply_archive", serde_json::json!({"workspace_id":id}));
    let rpc = http_request("POST /mcp", &req, &applies, &jobs);
    let info: serde_json::Value = serde_json::from_str(rpc["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let target = format!("PUT {}", info["applyUrl"].as_str().unwrap());
    let result = http_request(&target, "invalid zip", &applies, &jobs);
    assert_eq!(result["ok"], false);
    let req = rpc_body("workspace_job_status", serde_json::json!({"job_id":result["jobId"]}));
    let rpc = http_request("POST /mcp", &req, &applies, &jobs);
    let job: serde_json::Value = serde_json::from_str(rpc["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(job["status"], "failed");
    assert_eq!(job["phase"], "done");
    assert_eq!(job["error"], result["error"]);
}

/// 미리보기 옵션이 잘못되면 프로필 조회나 URL 발급 전에 오류를 알립니다.
#[test]
fn http_invalid_dry_run_is_rejected() {
    let rpc = http_call("workspace_apply_archive", serde_json::json!({
        "workspace_id": "a".repeat(32), "dry_run":"true"
    }));
    assert_eq!(rpc["result"]["isError"], true);
    assert!(rpc["result"]["content"][0]["text"].as_str().unwrap().contains("dry_run"), "{rpc}");
}

/// 원격 전송 도구는 폴더 ID를 생략해도 임의의 폴더를 선택하지 않습니다.
#[test]
fn http_transfers_require_workspace_id() {
    for name in ["workspace_archive", "workspace_upload", "workspace_apply_archive"] {
        let args = match name {
            "workspace_archive" => serde_json::json!({"delivery":"url"}),
            "workspace_upload" => serde_json::json!({"path":"a.txt"}),
            _ => serde_json::json!({}),
        };
        let rpc = http_call(name, args);
        assert_eq!(rpc["result"]["isError"], true);
        let reason = rpc["result"]["content"][0]["text"].as_str().unwrap();
        assert!(reason.contains("workspace_id"), "{name}: {reason}");
    }
}

/// 원격 업로드에서도 잘못된 해시 조건을 생략한 것으로 처리하지 않습니다.
#[test]
fn http_rejects_malformed_write_conditions() {
    for (name, field) in [
        ("workspace_upload", "expected_sha256"),
        ("workspace_apply_archive", "expected_hashes"),
        ("workspace_apply_archive", "expected_post_hashes"),
    ] {
        let mut args = serde_json::json!({"workspace_id":"a".repeat(32)});
        if name == "workspace_upload" {
            args["path"] = serde_json::json!("a.txt");
        }
        args[field] = serde_json::json!(false);
        let rpc = http_call(name, args);
        assert_eq!(rpc["result"]["isError"], true);
        let reason = rpc["result"]["content"][0]["text"].as_str().unwrap();
        assert!(reason.contains(field), "{name}: {reason}");
    }
}
