# Workspace MCP Manager · 네이티브 관리자

**HTML 시안이나 로컬 웹 서버가 아닙니다.** Tauri 2가 앱에 포함된 `ui/`를 OS WebView로 표시합니다. 폴더 선택과 범위 승인은 Rust가 OS 대화상자로 직접 수행합니다. 웹페이지로 `ui/index.html`만 열면 공유를 켤 수 없습니다.

## 사용 순서

1. 같은 PC의 Linux Docker 엔진과 `workspace-mcp:0.2` 이미지를 **[상위 README](../README.md)**에 따라 준비합니다. 관리자 자체는 Docker 없이도 열어서 초안을 편집할 수 있습니다.
2. `workspace-mcp-manager`를 인자 없이 실행합니다. **폴더 추가**에서 원하는 전용 폴더만 선택하고 별칭·권한을 확인합니다. 새 항목은 초안에서 RW로 제안되지만 접근 허용은 아직 없습니다. 서로 겹치지 않는 폴더 최대 8개입니다. `표시 이름`은 GUI 전용입니다.
3. **승인**에서 실제 경로와 RO/RW가 나오는 네이티브 확인 창을 검토하세요. 승인하면 기존 세션을 차단한 뒤 새 revision을 **연결 차단 상태**로 저장합니다. **로컬 연결 허용**을 따로 눌러 같은 PC의 stdio 클라이언트 실행을 허용합니다.
4. 관리자가 보여주는 `command`·`args`를 로컬 MCP 클라이언트에 입력합니다. **같은 실행 파일**이 정확히 `--profile-id default` 인자로 호출되었을 때만 창 없이 stdio 런처가 됩니다. 두 번째 클라이언트는 동시에 붙을 수 없습니다. 관리 창을 열어 두세요. `연결 허용`은 실행 중이 아니며, `컨테이너 실행`도 MCP 초기화 성공 표시가 아닙니다.
5. **접근 중지**는 먼저 새 연결을 영구 차단하고 확인된 관리 컨테이너만 종료합니다. 상태를 확인할 수 없으면 성공으로 표시하지 않습니다. **폴더 제거**는 공유만 해제하며 원본을 지우지 않습니다. 제거·RO 하향은 승인 전까지 초안입니다. 즉시 멈출 때는 접근 중지를 사용하세요.

정상적인 관리자 종료는 차단·정리 후 끝납니다. 강제 종료에는 정상 종료 콜백이 없으므로 런처가 관리자 잠금을 재확인하고 끊긴 세션을 정리합니다. Docker나 런처도 함께 실패하면 잔여 컨테이너 종료까지 보장할 수 없습니다. 다음 실행은 먼저 이전 허용을 해제하고 정확한 세션을 정리합니다. 정리를 확인할 수 없으면 새로 허용하지 말고 관리자가 표시하는 상태를 확인하세요. **원격 연결·터널·Dot 연결은 이 앱에서 설정하거나 검증하지 않습니다.**

## 소스 빌드 · 테스트

Rust 1.90 이상과 해당 OS의 [Tauri 2 공식 빌드 사전 요구사항](https://v2.tauri.app/start/prerequisites/)이 필요합니다. Linux는 WebKitGTK 4.1/GTK 3 개발 패키지, Windows는 Microsoft C++ Build Tools와 WebView2, macOS는 Xcode Command Line Tools가 필요합니다. `Cargo.lock`을 유지하세요. 프런트엔드 빌드를 위한 Node나 개발 HTTP 서버는 필요하지 않습니다.

프로젝트 최상위에서:

```sh
cargo build --locked --release --manifest-path desktop/Cargo.toml
cargo test --locked --manifest-path desktop/Cargo.toml --features native-ipc-test
```

기본 빌드 경로는 `desktop/target/release/workspace-mcp-manager` (Windows `.exe`)입니다. 시스템 SDK 없이 정책 로직만 시험하려면 `cargo test --locked --manifest-path desktop/Cargo.toml --no-default-features`를 사용합니다. 네이티브 패키징을 하려면 해당 OS에서 Tauri 2 CLI를 준비하고 `desktop` 폴더에서 `cargo tauri build`를 실행하세요. 서명·공증·실기기 설치 여부는 빌드 성공과 별개이며 이번 검증 범위는 [검증 문서](../docs/VALIDATION.md)를 확인하세요.

## 로컬 보안 경계

- `capabilities/manager-local.json`은 번들에 포함된 `main` 창에만 8개의 앱 명령을 허용합니다. WebView에는 일반 파일·셸·HTTP·외부 URL·클립보드·dialog 플러그인 권한이 없습니다. 임의 경로·실행 인자·마운트 옵션을 전달할 GUI 명령이 없습니다. [Tauri 권한 범위](https://v2.tauri.app/security/capabilities/) · [네이티브 대화상자](https://v2.tauri.app/plugin/dialog/)
- 수정 가능한 초안은 사용자 전용 `manager-draft.json`, 실제 런처가 읽는 승인은 별도 `profile.json`입니다. 전체 경로는 현 사용자 관리 화면과 승인 창에만 사용되며 이벤트 로그·MCP 카탈로그에는 들어가지 않습니다. 이벤트는 현재 관리자 프로세스의 최근 40개만 메모리에 유지합니다.
- OS 확인을 마친 동일 초안·동일 revision만 적용합니다. 다른 변경이 끼어들면 거부하고 다시 검토합니다. 하나의 관리자 잠금, 별도의 단일 stdio 세션 잠금 및 승인 변경 잠금이 역할을 분리합니다. 권한 축소·검증 실패 뒤 예전 쓰기 권한으로 복원하지 않습니다.
