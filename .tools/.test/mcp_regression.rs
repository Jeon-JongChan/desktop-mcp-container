/// 미리보기 값이 잘못된 요청은 작업을 실행하지 않고 오류를 반환해야 합니다.
#[test]
fn invalid_dry_run_never_writes() {
    let f = Fixture::new(true);
    let replies = run_profile(
        &[row(&f, A, "proj", true)],
        vec![
            scoped_tool(2, "workspace_apply_batch", A, json!({
                "dry_run": "true",
                "operations": [{"op":"write","path":"a.txt","content":"new","mode":"create"}]
            })),
            scoped_tool(3, "workspace_read", A, json!({"path":"a.txt"})),
        ],
    );
    assert_eq!(replies[1]["result"]["isError"], true, "{replies:?}");
    assert_eq!(replies[0]["result"]["isError"], true);
    assert!(out_text(&replies[0]).contains("dry_run"));
}

/// 같은 재시도 키를 쓰는 두 폴더의 작업을 각각 한 번씩 적용합니다.
#[test]
fn retry_key_is_local_to_workspace() {
    let a = Fixture::new(true);
    let b = Fixture::new(true);
    let args = json!({
        "idempotency_key":"sync-1",
        "operations":[{"op":"write","path":"a.txt","content":"new","mode":"create"}]
    });
    let replies = run_profile(
        &[row(&a, A, "alpha", true), row(&b, B, "beta", true)],
        vec![
            scoped_tool(2, "workspace_apply_batch", A, args.clone()),
            scoped_tool(3, "workspace_apply_batch", B, args),
            scoped_tool(4, "workspace_read", B, json!({"path":"a.txt"})),
        ],
    );
    assert_eq!(out_text(&replies[2]), "new");
}

/// 잘못된 Base64 패딩이 있는 파일로 원본을 덮어쓰지 않습니다.
#[test]
fn corrupted_inline_upload_preserves_original() {
    let f = Fixture::new(true);
    let replies = run_profile(
        &[row(&f, A, "proj", true)],
        vec![
            scoped_write(2, A, "a.txt", "old", "create"),
            scoped_tool(3, "workspace_upload", A, json!({
                "path":"a.txt","mode":"replace","delivery":"inline","base64":"YQ=A"
            })),
            scoped_tool(4, "workspace_read", A, json!({"path":"a.txt"})),
        ],
    );
    assert_eq!(out_text(&replies[2]), "old");
    assert_eq!(replies[1]["result"]["isError"], true);
}

/// 배치의 후속 작업이 실패하면 인라인 업로드 한도보다 큰 원본도 되돌립니다.
#[test]
fn failed_batch_restores_large_original() {
    let f = Fixture::new(true);
    fs::write(f.path.join("large.bin"), vec![7u8; 2 * 1024 * 1024 + 1]).unwrap();
    let rows = [row(&f, A, "proj", true)];
    let query = json!({"paths":["large.bin"]});
    let replies = run_profile(&rows, vec![
        scoped_tool(2, "workspace_hash_manifest", A, query.clone()),
        scoped_tool(3, "workspace_apply_batch", A, json!({"operations":[
            {"op":"trash","path":"large.bin"},
            {"op":"move","from":"missing.txt","to":"new.txt"}
        ]})),
        scoped_tool(4, "workspace_hash_manifest", A, query),
    ]);
    assert_eq!(replies[1]["result"]["isError"], true);
    let before: Value = serde_json::from_str(out_text(&replies[0])).unwrap();
    let after: Value = serde_json::from_str(out_text(&replies[2])).unwrap();
    assert!(before["treeSha256"].is_string());
    assert_eq!(after["treeSha256"], before["treeSha256"], "{}", out_text(&replies[1]));
}

/// 조건부 쓰기에서 잘못된 해시 형식이 무조건 교체로 바뀌지 않아야 합니다.
#[test]
fn non_string_write_condition_preserves_original() {
    let f = Fixture::new(true);
    let replies = run_profile(
        &[row(&f, A, "proj", true)],
        vec![
            scoped_write(2, A, "a.txt", "old", "create"),
            scoped_tool(3, "workspace_write", A, json!({
                "path":"a.txt","mode":"replace","content":"new","expected_sha256":false
            })),
            scoped_tool(4, "workspace_read", A, json!({"path":"a.txt"})),
        ],
    );
    assert_eq!(out_text(&replies[2]), "old");
    assert_eq!(replies[1]["result"]["isError"], true);
}
