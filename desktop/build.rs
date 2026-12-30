// Tauri 2 권한 매니페스트 생성 및 포터블 내장 cloudflared 바이너리 경로를 빌드 환경에 전달합니다.
fn main() {
    println!("cargo::rustc-check-cfg=cfg(embedded_cloudflared)");
    let manifest_dir = std::path::PathBuf::from(
        std::env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"),
    );
    let cf_dir = manifest_dir.join("..").join(".tools").join(".build").join("cloudflared");
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let (gz_name, sha_name) = if target_os == "linux" {
        ("cloudflared-linux-amd64.gz", "cloudflared-linux-amd64.sha256")
    } else {
        ("cloudflared-windows-amd64.exe.gz", "cloudflared.sha256")
    };
    let gz_path = cf_dir.join(gz_name);
    let sha_path = cf_dir.join(sha_name);
    println!("cargo:rerun-if-changed={}", gz_path.display());
    println!("cargo:rerun-if-changed={}", sha_path.display());
    if gz_path.is_file() && sha_path.is_file() {
        let sha = std::fs::read_to_string(&sha_path)
            .expect("read cloudflared.sha256")
            .trim()
            .to_ascii_lowercase();
        let abs_gz = std::fs::canonicalize(&gz_path).expect("canonicalize cloudflared gz");
        println!("cargo:rustc-cfg=embedded_cloudflared");
        println!("cargo:rustc-env=WMCP_CLOUDFLARED_GZ={}", abs_gz.display());
        println!("cargo:rustc-env=WMCP_CLOUDFLARED_SHA256={sha}");
    }

    #[cfg(feature = "desktop-app")]
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(
        tauri_build::AppManifest::new().commands(&[
            "manager_state",
            "pick_folders",
            "edit_folder",
            "toggle_folder",
            "remove_folder",
            "discard_draft",
            "apply_profile",
            "start_session",
            "stop_session",
            "tunnel_status",
            "start_tunnel",
            "stop_tunnel",
            "get_tunnel_prefs",
            "set_tunnel_prefs",
            "list_trash",
            "restore_trash",
            "empty_trash",
            "get_locale",
            "set_locale",
        ]),
    ))
    .expect("validate local Tauri capabilities and build native resources");
}
