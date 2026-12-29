// 포터블 빌드된 Linux 정적 workspace-mcp-server.gz와 초경량 wsl-rootfs.tar.gz를
// 단일 실행 파일에 내장할 수 있도록 컴파일 타임 환경 변수를 설정합니다.
fn main() {
    println!("cargo::rustc-check-cfg=cfg(embedded_wsl_sandbox)");
    let manifest_dir = std::path::PathBuf::from(
        std::env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"),
    );
    let dir = manifest_dir.join(".tools").join(".build").join("wsl-sandbox");
    let srv_gz = dir.join("workspace-mcp-server.gz");
    let srv_sha = dir.join("workspace-mcp-server.sha256");
    let rfs_gz = dir.join("wsl-rootfs.tar.gz");
    let rfs_sha = dir.join("wsl-rootfs.sha256");
    for p in [&srv_gz, &srv_sha, &rfs_gz, &rfs_sha] {
        println!("cargo:rerun-if-changed={}", p.display());
    }
    if srv_gz.is_file() && srv_sha.is_file() && rfs_gz.is_file() && rfs_sha.is_file() {
        let s_sha = std::fs::read_to_string(&srv_sha)
            .expect("read server sha256")
            .trim()
            .to_ascii_lowercase();
        let r_sha = std::fs::read_to_string(&rfs_sha)
            .expect("read rootfs sha256")
            .trim()
            .to_ascii_lowercase();
        let abs_srv = std::fs::canonicalize(&srv_gz).expect("canonicalize server gz");
        let abs_rfs = std::fs::canonicalize(&rfs_gz).expect("canonicalize rootfs gz");
        println!("cargo:rustc-cfg=embedded_wsl_sandbox");
        println!("cargo:rustc-env=WMCP_LINUX_SERVER_GZ={}", abs_srv.display());
        println!("cargo:rustc-env=WMCP_LINUX_SERVER_SHA256={s_sha}");
        println!("cargo:rustc-env=WMCP_WSL_ROOTFS_GZ={}", abs_rfs.display());
        println!("cargo:rustc-env=WMCP_WSL_ROOTFS_SHA256={r_sha}");
    }
}
