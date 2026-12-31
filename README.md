# Desktop-Workspace-mcp

**English** | [한국어](readme/README.ko.md) | [日本語](readme/README.ja.md) | [中文](readme/README.zh.md) | [Español](readme/README.es.md)

**Desktop-Workspace-mcp** is a single-executable Windows desktop manager and sandboxed MCP (Model Context Protocol) server that lets local or remote AI clients (such as Dot) safely read and edit only explicitly approved project folders inside an isolated Linux WSL2 sandbox.

---

## Screenshots

| Workspaces & Permission Toggle | MCP Connection (Local & Cloudflare Tunnel) |
|---|---|
| ![Workspaces](readme/workspaces.png) | ![MCP Connection](readme/connections.png) |

| Activity Log (All / MCP Activity / Manager) |
|---|
| ![Activity Log](readme/activity.png) |

---

## Architecture

```mermaid
flowchart LR
    Remote["Remote AI Client (Dot / Cloud MCP)"] -->|"HTTPS + Bearer Token"| CF["Embedded Cloudflare Tunnel\n(Quick / Named)"]
    CF -->|"127.0.0.1 Streamable HTTP"| App["Desktop-Workspace-mcp\nSingle Executable (.exe)"]
    Local["Local MCP Client (stdio)"] -->|"--profile-id default"| App
    App -->|"WSL2 (Existing or Embedded Minimal Rootfs)"| Sandbox["Linux Kernel Sandbox\nunshare + pivot_root + uid 65532"]
    Sandbox -->|"Approved Active RO / RW Bind Mounts Only"| Folders["Selected Local Folders"]
```

---

## What Is Bundled Inside the Single Executable

`desktop-workspace-mcp.exe` is built as a standalone single `.exe` (~29 MB) with no external installer required:

| Bundled Component | Details |
|---|---|
| **Tauri 2 Desktop Manager & System Tray** | Native folder picker, immediate apply on add/edit/remove, clickable per-folder **Permission Toggle** (disable/re-enable anytime without removing), background tray mode on window close (`X`) with first-close notice. |
| **Embedded Cloudflare Tunnel (`cloudflared`)** | Official `cloudflared` (Apache-2.0) gzip-embedded and SHA-256 verified on extraction. Supports **Quick Tunnel** (default, auto-issued temporary HTTPS URL on every start) and **Named Tunnel** (fixed domain via memory-only `TUNNEL_TOKEN`). |
| **Local MCP Streamable HTTP Bridge** | `127.0.0.1` HTTP bridge with per-session 256-bit random `Authorization: Bearer` token verification, instant sandbox prewarming, and selective MCP activity logging. |
| **Embedded Linux MCP Server (`workspace-mcp-server`, ~336 KB)** | Static musl Linux binary performing kernel-level isolation directly via `unshare(CLONE_NEWNS \| CLONE_NEWNET)`, `tmpfs` root, RO/RW bind mounts, `pivot_root` + `umount2` (completely removing host `/mnt/c`, `/mnt/d`), and `setuid/setgid(65532)`. |
| **Embedded Minimal WSL2 Rootfs (`wsl-rootfs.tar.gz`, ~338 KB)** | Automatically used via `wsl --import desktop-workspace-mcp-sandbox` if no existing WSL2 distribution is installed on the host. |
| **Separated Activity Log** | Stores manager setting events and selective remote MCP activity (client connect, `write`/`move`/`trash`, errors/auth denials — excluding read-only noise and file contents) in separate ring buffers with **All / MCP Activity / Manager** filters. |
| **Global i18n (`desktop/ui/lang/`)** | 5 languages (**English, Korean, Japanese, Chinese, Spanish**) with automatic OS system language detection (`Auto`) and live switching across UI, native dialogs, errors, and system tray. |

---

## Requirements (Windows)

- **Windows 10/11 (x64)** with **WSL2** enabled.
  - If an existing WSL2 distribution (e.g., Ubuntu) is detected, it is used directly without importing a new distribution.
  - If no WSL2 distribution exists, the embedded minimal WSL2 rootfs (~338 KB) is imported automatically.
  - If WSL2 itself is not installed, run `wsl --install --no-distribution` in PowerShell and restart Windows.

---

## Quick Start

1. Run `desktop-workspace-mcp.exe`.
2. In **Workspaces**, click **Add Folder** to select one or more local project folders (default: Read/Write; switch to Read-only or toggle active/disabled anytime). Changes apply immediately.
3. **Local MCP Client**: Copy the JSON snippet (`desktop-workspace-mcp`) from **MCP Connection → Local stdio**.
4. **Remote MCP Client (Dot / Cloud)**:
   - Open **MCP Connection → Remote MCP (Cloudflare Tunnel)**.
   - Choose **Quick Tunnel** (default) or **Named Tunnel** (enter your Cloudflare Tunnel token).
   - Click **Start Remote Tunnel**. The sandbox prewarms immediately, and the HTTPS `/mcp` URL and `Authorization: Bearer` token appear for one-click copy.
5. Check **Activity Log** to review manager changes and remote MCP activity separately (**All / MCP Activity / Manager**).
6. Closing the window (`X`) keeps the manager running in the **system tray** (right-click tray icon → **Stop Access & Quit** to revoke access and terminate the sandbox).
   - Private settings are stored with a user-only NTFS ACL at `%LOCALAPPDATA%\desktop-workspace-mcp\`.

---

## MCP Tools

| Tool | Arguments | Behavior |
|---|---|---|
| `workspace_catalog` | `{}` | Lists approved active workspace IDs, aliases, and RO/RW modes |
| `workspace_list` | `workspace_id`, optional `path` | Lists one directory level (up to 256 entries) |
| `workspace_tree` | `workspace_id`, optional `path`, `max_depth` | Recursively lists the project tree with file sizes (skips heavy build/cache dirs) |
| `workspace_search` | `workspace_id`, `query`, optional `path` | Case-insensitive substring search across UTF-8 project files |
| `workspace_archive` | `workspace_id`, optional `path`, `delivery` (`inline`/`url`) | Exports `.tar.gz` as inline base64 or a reusable HTTPS `/download/<token>` URL (up to 10 minutes) over remote tunnel |
| `workspace_read` | `workspace_id`, `path` | Reads UTF-8 regular files up to 64 KiB |
| `workspace_write` | `workspace_id`, `path`, `content`, `mode` (`create`/`replace`) | Creates or atomically replaces files in RW workspaces only |
| `workspace_move` | `workspace_id`, `from`, `to` | Atomically moves/renames a regular file within the same RW workspace (never overwrites existing files) |
| `workspace_trash` | `workspace_id`, `path` | Soft-deletes a regular file by moving it into `<workspace>/.mcp-trash/` instead of permanently deleting it |

- No arbitrary shell execution, no permanent file deletion (`unlink`), and no network access inside the sandbox.
- External or broken symlinks/junctions are blocked; project-internal junctions are allowed without escaping the workspace root.

---

## Portable Release Build

All toolchains and build outputs stay strictly inside `.tools/`:

```powershell
# Run unit tests and build .tools\target-msvc\release\desktop-workspace-mcp.exe
.\.tools\build-release.ps1

# Reuse the existing embedded Linux server if available (the default build repackages it)
.\.tools\build-release.ps1 -SkipServer
```

---

## Project Structure

```text
src/
├── host/                       # Host-side security & OS-specific sandbox runners
│   ├── folder_guard.rs         # Path, NTFS, internal-junction, and overlap validation
│   ├── profile_store.rs        # Private user-only profile storage & protected Windows DACL
│   └── os/                     # OS-isolated runtime implementations (exposed as host::sandbox_runner)
│       ├── windows/wsl_runner.rs    # Windows: pure WSL2 launcher (existing distro or embedded rootfs)
│       ├── linux/native_runner.rs   # Linux: native kernel namespace runner slot
│       └── macos/sandbox_runner.rs  # macOS: Virtualization.framework / sandbox-exec runner slot
├── container/                  # Linux sandbox runtime
│   ├── sandbox.rs              # unshare + tmpfs + bind-mount + pivot_root + nobody drop
│   ├── file_access.rs          # Safe scoped file I/O (read, write, move, trash, WSL2 9p/drvfs)
│   ├── sandbox_check.rs        # Linux sandbox metadata checks
│   └── mcp_protocol.rs         # MCP JSON-RPC 2.0 server (`desktop-workspace-mcp`)
└── bin/
    ├── workspace-mcp.rs        # Host CLI entrypoint
    └── workspace-mcp-server.rs # Linux sandbox server entrypoint

desktop/
├── src/
│   ├── desktop_app.rs          # Tauri window, system tray, IPC command hub
│   ├── workspace_manager.rs    # Single owner for workspace profile & separated activity logs (SPM)
│   ├── remote_tunnel.rs        # Embedded cloudflared & local Streamable HTTP bridge (SPM)
│   └── language.rs             # Single owner for i18n & OS locale detection (SPM)
└── ui/
    ├── index.html, styles.css, app.js, language.js
    └── lang/                   # Unified translation dictionaries (ko, en, ja, zh, es)
```
