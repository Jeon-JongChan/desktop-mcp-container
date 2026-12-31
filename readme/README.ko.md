# Desktop-Workspace-mcp

[English](../README.md) | **한국어** | [日本語](README.ja.md) | [中文](README.zh.md) | [Español](README.es.md)

**Desktop-Workspace-mcp**는 **WSL2 Linux 커널 격리**만으로 로컬·원격 AI 클라이언트(Dot 등)가 사용자가 명시적으로 허용한 프로젝트 폴더만 안전하게 읽고 수정할 수 있게 해주는 단일 실행 파일(`.exe`) 데스크톱 관리자 + MCP 서버입니다.

---

## 실행 화면

| 워크스페이스 및 폴더별 권한 토글 | MCP 연결 (로컬 stdio · Cloudflare Tunnel) |
|---|---|
| ![Workspaces](workspaces.png) | ![MCP Connection](connections.png) |

| 활동 기록 (전체 / MCP 활동 / 관리 설정 구분) |
|---|
| ![Activity Log](activity.png) |

---

## 아키텍처

```mermaid
flowchart LR
    Remote["원격 AI 클라이언트 (Dot / 클라우드 MCP)"] -->|"HTTPS + Bearer 토큰"| CF["내장 Cloudflare Tunnel\n(Quick / Named)"]
    CF -->|"127.0.0.1 Streamable HTTP"| App["Desktop-Workspace-mcp\n단일 실행 파일 (.exe)"]
    Local["로컬 MCP 클라이언트 (stdio)"] -->|"--profile-id default"| App
    App -->|"WSL2 (기존 배포판 또는 내장 초경량 배포판)"| Sandbox["Linux 커널 샌드박스\nunshare + pivot_root + uid 65532"]
    Sandbox -->|"활성화된 승인 폴더만 RO / RW 마운트"| Folders["선택한 로컬 프로젝트 폴더"]
```

---

## 단일 실행 파일(`.exe`) 내장 구성 요소

`desktop-workspace-mcp.exe` (~29 MB) 1개 안에 실행에 필요한 모든 구성 요소가 포함되어 있어 별도 설치 프로그램이 필요 없습니다.

| 내장 구성 요소 | 설명 |
|---|---|
| **Tauri 2 데스크톱 관리자 & 시스템 트레이** | OS 네이티브 폴더 선택, 추가·수정·제외 즉시 반영, 목록의 **적용 권한 클릭 토글**(제거 없이 일시 비활성화/재활성화), 창 `X` 닫기 시 트레이 백그라운드 유지 및 최초 닫기 안내 |
| **내장 Cloudflare Tunnel (`cloudflared`)** | 공식 `cloudflared`(Apache-2.0) 압축 내장 및 추출 시 SHA-256 무결성 검증. **Quick Tunnel**(기본, 시작마다 임시 HTTPS 주소 자동 발급)과 **Named Tunnel**(고정 도메인, 메모리 전용 `TUNNEL_TOKEN`) 모두 지원 |
| **로컬 MCP Streamable HTTP 브리지** | `127.0.0.1` HTTP 브리지, 매 시작마다 256비트 랜덤 `Authorization: Bearer` 토큰 발급·검증, 터널 시작 즉시 샌드박스 프리워밍, 원격 MCP 선별 활동 기록 |
| **내장 Linux MCP 서버 (`workspace-mcp-server`, ~336 KB)** | 정적 musl Linux 바이너리. `unshare(CLONE_NEWNS \| CLONE_NEWNET)`(네트워크 차단) → `tmpfs` 새 루트 → 승인된 폴더만 RO/RW 바인드 → `pivot_root` + `umount2`(호스트 `/mnt/c`, `/mnt/d` 완전 제거) → `65532:65532` 비권한 강등을 커널 시스템 콜로 직접 수행 |
| **내장 초경량 WSL2 배포판 (`wsl-rootfs.tar.gz`, ~338 KB)** | PC에 기존 WSL2 배포판이 하나도 없을 경우 `wsl --import desktop-workspace-mcp-sandbox`로 자동 1회 등록해 즉시 실행 |
| **활동 기록 분리 저장** | 관리 설정 변경과 원격 MCP 선별 활동(클라이언트 접속, `write`/`move`/`trash`, 오류·인증 거부 — 단순 조회 성공 및 파일 본문 제외)을 별도 버퍼에 저장하고 **전체 / MCP 활동 / 관리 설정**으로 구분 조회 |
| **글로벌 다국어 (`desktop/ui/lang/`)** | **한국어·영어·일본어·중국어·스페인어** 5개 언어 지원, 기본값은 OS 시스템 언어 자동 추적(`자동`), UI·에러·다이얼로그·트레이 메뉴 실시간 전환 |

---

## 실행 요구 사항 (Windows)

- **Windows 10/11 (x64)** + **WSL2**
  - 기존 WSL2 배포판(예: Ubuntu 등)이 있으면 별도 배포판 등록 없이 바로 사용합니다.
  - 기존 WSL2 배포판이 없으면 내장 초경량 WSL2 배포판(`~338 KB`)이 자동으로 등록됩니다.
  - WSL2 자체가 설치되어 있지 않다면 PowerShell에서 `wsl --install --no-distribution` 실행 후 재부팅하세요.

---

## 빠른 시작

1. `desktop-workspace-mcp.exe`를 실행합니다.
2. **워크스페이스** 탭에서 **폴더 추가**로 공유할 로컬 프로젝트 폴더를 선택합니다(기본: 읽기·쓰기, 적용 권한 버튼 클릭으로 언제든 일시 비활성화/재활성화 가능, 변경 즉시 적용).
3. **로컬 MCP 클라이언트**: **MCP 연결 → 로컬 stdio**의 설정 JSON(`desktop-workspace-mcp`)을 복사해 등록합니다.
4. **원격 MCP 클라이언트 (Dot 등)**:
   - **MCP 연결 → Dot / 원격 MCP 연결 (Cloudflare Tunnel)**로 이동합니다.
   - **Quick Tunnel**(기본) 또는 **Named Tunnel**(Cloudflare 터널 토큰 입력)을 선택하고 **원격 터널 시작**을 누릅니다.
   - 샌드박스가 즉시 미리 시작되며, 발급된 HTTPS `/mcp` 주소와 `Authorization: Bearer` 토큰을 원클릭 복사해 등록합니다.
5. **활동 기록** 탭에서 **전체 / MCP 활동 / 관리 설정** 필터로 관리 작업과 원격 클라이언트 접속·파일 변경 내역을 구분해 확인할 수 있습니다.
6. 창 `X`를 닫아도 오른쪽 하단 트레이에서 백그라운드로 계속 동작합니다. 완전 종료는 트레이 아이콘 우클릭 → **접근 중지 후 종료**를 사용하세요.
   - 설정 파일은 현재 사용자 전용 NTFS 권한으로 `%LOCALAPPDATA%\desktop-workspace-mcp\`에 저장됩니다.

---

## MCP 도구

| 도구 | 인자 | 동작 |
|---|---|---|
| `workspace_catalog` | `{}` | 승인·활성화된 워크스페이스 ID, 별칭, RO/RW 권한 조회 |
| `workspace_list` | `workspace_id`, 선택적 `path` | 디렉터리 한 단계 목록 조회 (최대 256개) |
| `workspace_tree` | `workspace_id`, 선택적 `path`, `max_depth` | 프로젝트 전체 폴더·파일 트리와 크기 1회 조회 (대용량 빌드/캐시 폴더 생략) |
| `workspace_search` | `workspace_id`, `query`, 선택적 `path` | 프로젝트 전체 UTF-8 텍스트 파일 대소문자 무시 검색 (`경로:줄: 내용`) |
| `workspace_archive` | `workspace_id`, 선택적 `path`, `delivery` (`inline`/`url`) | `.tar.gz` 압축 반환(`inline`: base64 직접 전달, `url`: 원격 터널 최대 10분간 재사용 가능한 HTTPS 다운로드 URL) |
| `workspace_read` | `workspace_id`, `path` | 64 KiB 이하 UTF-8 일반 파일 읽기 |
| `workspace_write` | `workspace_id`, `path`, `content`, `mode` (`create`/`replace`) | RW 워크스페이스 전용 파일 생성·교체 |
| `workspace_move` | `workspace_id`, `from`, `to` | 같은 RW 워크스페이스 내 일반 파일 원자적 이동·이름 변경(기존 파일 덮어쓰기 차단) |
| `workspace_trash` | `workspace_id`, `path` | 영구 삭제 대신 `<workspace>/.mcp-trash/`로 안전하게 격리 이동 |

- 임의 셸 실행, 영구 파일 삭제(`unlink`), 샌드박스 내부 외부 네트워크 접근은 모두 차단됩니다.
- 프로젝트 외부를 가리키거나 깨진 심볼릭링크·정션은 차단하며, 프로젝트 내부를 가리키는 정션은 안전하게 허용합니다.

---

## 포터블 릴리즈 빌드

모든 빌드 도구와 산출물은 `.tools/` 내부에서만 관리됩니다.

```powershell
# 단위 테스트 실행 + .tools\target-msvc\release\desktop-workspace-mcp.exe 빌드
.\.tools\build-release.ps1

# 기존 내장 Linux 서버가 있으면 재사용합니다. 기본 빌드는 서버와 rootfs를 다시 패키징합니다.
.\.tools\build-release.ps1 -SkipServer
```
