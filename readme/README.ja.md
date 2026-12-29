# Desktop-Workspace-mcp

[English](../README.md) | [한국어](README.ko.md) | **日本語** | [中文](README.zh.md) | [Español](README.es.md)

**Desktop-Workspace-mcp** は、**WSL2 Linux カーネル隔離**だけで、ローカルおよびリモート AI クライアント（Dot など）に承認済みプロジェクトフォルダのみを安全に公開する単一実行ファイル（`.exe`）のデスクトップマネージャー＋MCP サーバーです。

---

## スクリーンショット

| ワークスペース・権限トグル | MCP 接続（ローカル stdio・Cloudflare Tunnel） |
|---|---|
| ![Workspaces](workspaces.png) | ![MCP Connection](connections.png) |

| アクティビティログ（すべて / MCP操作 / 管理設定） |
|---|
| ![Activity Log](activity.png) |

---

## 単一実行ファイル（`.exe`）内蔵コンポーネント

`desktop-workspace-mcp.exe`（約 29 MB）1 つに以下がすべて内蔵されており、外部インストーラーは不要です。

- **Tauri 2 デスクトップマネージャー＆システムトレイ**: ネイティブフォルダ選択、追加・編集・削除の即時反映、フォルダごとの**権限オン/オフトグル**、`X` で閉じてもトレイでバックグラウンド動作。
- **内蔵 Cloudflare Tunnel（`cloudflared`）**: 公式 `cloudflared`（Apache-2.0）を圧縮内蔵し SHA-256 検証付きで展開。**Quick Tunnel**（既定・起動ごとに一時 HTTPS URL を自動発行）と **Named Tunnel**（固定ドメイン・メモリ専用 `TUNNEL_TOKEN`）の両対応。
- **ローカル MCP Streamable HTTP ブリッジ**: `127.0.0.1` HTTP ブリッジ、起動ごとに 256bit ランダム `Authorization: Bearer` トークン発行、サンドボックス即時プリウォーム、MCP アクティビティの選別記録。
- **内蔵 Linux MCP サーバー（`workspace-mcp-server`, 約 336 KB）**: 静的 musl バイナリ。`unshare(CLONE_NEWNS | CLONE_NEWNET)`、一時 `tmpfs` ルート、RO/RW バインドマウント、`pivot_root`＋`umount2`（ホスト `/mnt/c`, `/mnt/d` を完全切断）、`uid/gid 65532` 権限降下を直接実行。
- **内蔵超軽量 WSL2 ルートFS（`wsl-rootfs.tar.gz`, 約 338 KB）**: 既存の WSL2 ディストリビューションがない PC では `wsl --import desktop-workspace-mcp-sandbox` で自動登録して即起動。
- **分離アクティビティログ**: 管理設定の変更とリモート MCP の重要操作（接続・`write`/`move`/`trash`・エラー/認証拒否）を別バッファで保存し、**すべて / MCP操作 / 管理設定** でフィルタ表示可能。
- **グローバル多言語対応（`desktop/ui/lang/`）**: **英語・韓国語・日本語・中国語・スペイン語**の 5 言語対応。既定は OS 言語を自動追従し、UI・エラー・ダイアログ・トレイメニューを即時切替可能。

---

## 動作要件（Windows）

- **Windows 10/11 (x64)**＋**WSL2**
  - 既存の WSL2 ディストリビューションがあればそのまま利用します。
  - 既存ディストリビューションがなければ内蔵の超軽量 WSL2 ルートFS（約 338 KB）を自動登録します。
  - WSL2 自体が未導入の場合は PowerShell で `wsl --install --no-distribution` を実行し再起動してください。

---

## MCP ツール

| ツール | 動作 |
|---|---|
| `workspace_catalog` | 承認済み・有効なワークスペース ID・エイリアス・RO/RW 権限を一覧表示 |
| `workspace_list` | 1 階層分のディレクトリ一覧を取得（最大 256 件） |
| `workspace_tree` | プロジェクト全体のツリーとファイルサイズを一括取得（ビルド/キャッシュ除外） |
| `workspace_search` | UTF-8 テキストファイル全体からキーワード検索（`path:line: snippet`） |
| `workspace_archive` | `.tar.gz` 圧縮エクスポート（`inline`: base64 直接返却 / `url`: 60秒・1回限り HTTPS ダウンロード URL） |
| `workspace_read` | 64 KiB 以下の UTF-8 通常ファイルを読み込み |
| `workspace_write` | RW ワークスペースでファイルを作成または原子的に置換（`create`/`replace`） |
| `workspace_move` | 同一 RW ワークスペース内で通常ファイルを移動・リネーム（既存ファイルの上書き禁止） |
| `workspace_trash` | 完全削除の代わりに `<workspace>/.mcp-trash/` へ安全に移動 |

---

## クイックスタート＆ビルド

1. `desktop-workspace-mcp.exe` を起動します（設定は `%LOCALAPPDATA%\desktop-workspace-mcp\` にユーザー専用 ACL で保存）。
2. **ワークスペース** タブで **フォルダ追加** からローカルフォルダを選択します（権限バッジをクリックして一時無効化/再有効化も可能）。
3. ローカル利用時は **MCP接続 → ローカル stdio** の JSON（`desktop-workspace-mcp`）をコピーして登録します。
4. リモート（Dot 等）利用時は **MCP接続 → リモートMCP接続 (Cloudflare Tunnel)** で **Quick** または **Named** を選び **リモートトンネル開始** を押します。

```powershell
# 単体テスト + リリースビルド
.\.tools\build-release.ps1
# 内蔵 Linux MCP サーバー＋超軽量 WSL2 rootfs も再ビルド
.\.tools\build-release.ps1 -RebuildServer
```
