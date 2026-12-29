# Desktop-Workspace-mcp

[English](../README.md) | [한국어](README.ko.md) | [日本語](README.ja.md) | **中文** | [Español](README.es.md)

**Desktop-Workspace-mcp** 是一款**基于 WSL2 Linux 内核隔离**的单文件（`.exe`）桌面管理器与 MCP 服务器，让本地或云端 AI 客户端（如 Dot）仅能安全读写你明确授权的项目文件夹。

---

## 运行界面

| 工作区与文件夹权限开关 | MCP 连接（本地 stdio · Cloudflare Tunnel） |
|---|---|
| ![Workspaces](workspaces.png) | ![MCP Connection](connections.png) |

| 活动日志（全部 / MCP活动 / 管理设置） |
|---|
| ![Activity Log](activity.png) |

---

## 单一可执行文件（`.exe`）内置组件

`desktop-workspace-mcp.exe`（约 29 MB）内置全部运行组件，无需安装程序：

- **Tauri 2 桌面管理器与系统托盘**：原生文件夹选择器，增删改即时生效，支持点击权限徽章**随时启用/停用单个文件夹**，关闭窗口（`X`）自动最小化到系统托盘后台运行。
- **内置 Cloudflare Tunnel（`cloudflared`）**：内置官方 `cloudflared`（Apache-2.0）并在解压时校验 SHA-256。同时支持 **Quick Tunnel**（默认，每次启动自动分配临时 HTTPS 地址）与 **Named Tunnel**（固定域名，内存传递 `TUNNEL_TOKEN`）。
- **本地 MCP Streamable HTTP 桥接**：`127.0.0.1` HTTP 桥接，每次启动生成 256 位随机 `Authorization: Bearer` 令牌，开启隧道时立即预启动沙箱，并按需记录 MCP 关键活动。
- **内置 Linux MCP 服务器（`workspace-mcp-server`，约 336 KB）**：静态 musl 二进制文件，直接调用内核 `unshare(CLONE_NEWNS | CLONE_NEWNET)`、`tmpfs` 根目录、RO/RW 绑定挂载、`pivot_root` + `umount2`（彻底隔离宿主机 `/mnt/c`、`/mnt/d`）以及 `uid/gid 65532` 降权。
- **内置超轻量 WSL2 发行版（`wsl-rootfs.tar.gz`，约 338 KB）**：若电脑未安装任何现有 WSL2 发行版，将自动通过 `wsl --import desktop-workspace-mcp-sandbox` 导入并运行。
- **分类活动日志**：管理设置变更与远程 MCP 关键操作（客户端连接、`write`/`move`/`trash`、错误/认证拒绝）分开存储，可在界面按 **全部 / MCP活动 / 管理设置** 筛选查看。
- **全球化多语言（`desktop/ui/lang/`）**：支持**中文、英文、韩文、日文、西班牙文** 5 种语言，默认自动跟随操作系统语言，实时切换界面、错误提示、原生弹窗与系统托盘菜单。

---

## 运行要求（Windows）

- **Windows 10/11 (x64)** + **WSL2**
  - 若检测到现有 WSL2 发行版（如 Ubuntu）则直接使用。
  - 若无现有 WSL2 发行版，则自动导入内置的超轻量 WSL2 镜像（约 338 KB）。
  - 若尚未安装 WSL2，请在 PowerShell 中运行 `wsl --install --no-distribution` 并重启系统。

---

## MCP 工具

| 工具 | 说明 |
|---|---|
| `workspace_catalog` | 列出已授权且处于启用状态的工作区 ID、别名与读写模式 |
| `workspace_list` | 列出单层目录内容（最多 256 项） |
| `workspace_tree` | 一次性递归列出项目目录树与文件大小（默认跳过构建/缓存目录） |
| `workspace_search` | 在项目 UTF-8 文本文件中全局搜索关键字（`路径:行号: 内容`） |
| `workspace_archive` | 导出 `.tar.gz` 压缩包（`inline`：base64 直接返回 / `url`：远程隧道 60 秒一次性 HTTPS 下载链接） |
| `workspace_read` | 读取 64 KiB 以内的 UTF-8 普通文本文件 |
| `workspace_write` | 在读写工作区内新建或原子替换文件（`create`/`replace`） |
| `workspace_move` | 在同一读写工作区内移动/重命名普通文件（禁止覆盖已有文件） |
| `workspace_trash` | 将普通文件安全移入 `<workspace>/.mcp-trash/`，替代永久删除 |

---

## 快速开始与构建

1. 运行 `desktop-workspace-mcp.exe`（配置保存在受用户专属 ACL 保护的 `%LOCALAPPDATA%\desktop-workspace-mcp\`）。
2. 在 **工作区** 标签页点击 **添加文件夹** 选择本地项目目录（可随时点击权限按钮暂停或恢复单个目录共享）。
3. 本地客户端使用：复制 **MCP 连接 → 本地 stdio** 中的 JSON 配置（`desktop-workspace-mcp`）。
4. 云端客户端（如 Dot）使用：在 **MCP 连接 → 远程 MCP 连接 (Cloudflare Tunnel)** 中选择 **Quick** 或 **Named** 模式并点击 **启动远程隧道**。

```powershell
# 运行单元测试并构建发布版 .exe
.\.tools\build-release.ps1
# 同时重新编译并打包内置 Linux MCP 服务器与超轻量 WSL2 rootfs
.\.tools\build-release.ps1 -RebuildServer
```
