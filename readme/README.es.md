# Desktop-Workspace-mcp

[English](../README.md) | [한국어](README.ko.md) | [日本語](README.ja.md) | [中文](README.zh.md) | **Español**

**Desktop-Workspace-mcp** es un administrador de escritorio y servidor MCP en un **único ejecutable (`.exe`)** que aísla el acceso de clientes de IA locales o remotos (como Dot) únicamente a carpetas de proyecto aprobadas mediante **aislamiento de kernel Linux en WSL2**.

---

## Capturas de pantalla

| Espacios de trabajo y control de permisos | Conexión MCP (stdio local · Cloudflare Tunnel) |
|---|---|
| ![Workspaces](workspaces.png) | ![MCP Connection](connections.png) |

| Registro de actividad (Todo / Actividad MCP / Configuración) |
|---|
| ![Activity Log](activity.png) |

---

## Componentes integrados en el ejecutable único

`desktop-workspace-mcp.exe` (~29 MB) incluye todo lo necesario sin requerir instaladores externos:

- **Administrador de escritorio Tauri 2 y bandeja del sistema**: selector nativo de carpetas, aplicación inmediata al agregar/editar/quitar, botón para **activar/desactivar permisos por carpeta** en cualquier momento y ejecución en segundo plano al cerrar la ventana (`X`).
- **Cloudflare Tunnel integrado (`cloudflared`)**: binario oficial `cloudflared` (Apache-2.0) comprimido y verificado con SHA-256. Compatible con **Quick Tunnel** (predeterminado, genera una URL HTTPS temporal en cada inicio) y **Named Tunnel** (dominio fijo con `TUNNEL_TOKEN` solo en memoria).
- **Puente local MCP Streamable HTTP**: puente HTTP en `127.0.0.1` con token aleatorio `Authorization: Bearer` de 256 bits por sesión, precalentamiento inmediato del sandbox y registro selectivo de actividad MCP.
- **Servidor MCP Linux integrado (`workspace-mcp-server`, ~336 KB)**: binario estático musl que ejecuta directamente `unshare(CLONE_NEWNS | CLONE_NEWNET)`, raíz `tmpfs`, montajes bind RO/RW, `pivot_root` + `umount2` (eliminando `/mnt/c` y `/mnt/d`) y degradación a `uid/gid 65532`.
- **Rootfs mínimo de WSL2 integrado (`wsl-rootfs.tar.gz`, ~338 KB)**: si no hay ninguna distribución WSL2 instalada, se importa automáticamente con `wsl --import desktop-workspace-mcp-sandbox`.
- **Registro de actividad separado**: guarda por separado los cambios de configuración y la actividad remota MCP relevante (conexión, `write`/`move`/`trash`, errores/accesos denegados) con filtros **Todo / Actividad MCP / Configuración**.
- **Internacionalización (`desktop/ui/lang/`)**: 5 idiomas (**inglés, coreano, japonés, chino y español**) con detección automática del idioma del sistema operativo y cambio en vivo en toda la interfaz, errores, diálogos y bandeja del sistema.

---

## Requisitos (Windows)

- **Windows 10/11 (x64)** con **WSL2** habilitado.
  - Si existe una distribución WSL2 (p. ej., Ubuntu), se utiliza directamente.
  - Si no existe ninguna distribución WSL2, se importa automáticamente el rootfs mínimo integrado (~338 KB).
  - Si WSL2 no está instalado, ejecuta `wsl --install --no-distribution` en PowerShell y reinicia Windows.

---

## Herramientas MCP

| Herramienta | Comportamiento |
|---|---|
| `workspace_catalog` | Lista los ID, alias y modos RO/RW de los espacios de trabajo activos |
| `workspace_list` | Lista un nivel de directorio (hasta 256 entradas) |
| `workspace_tree` | Lista recursivamente el árbol del proyecto con tamaños (omite carpetas pesadas de compilación/caché) |
| `workspace_search` | Busca texto sin distinguir mayúsculas en los archivos UTF-8 del proyecto |
| `workspace_archive` | Exporta `.tar.gz` como base64 (`inline`) o URL HTTPS de descarga única por 60 s (`url`) en túnel remoto |
| `workspace_read` | Lee archivos de texto UTF-8 de hasta 64 KiB |
| `workspace_write` | Crea o reemplaza atómicamente archivos en espacios RW (`create`/`replace`) |
| `workspace_move` | Mueve o renombra archivos regulares dentro del mismo espacio RW sin sobrescribir existentes |
| `workspace_trash` | Mueve archivos a `<workspace>/.mcp-trash/` en lugar de eliminarlos permanentemente |

---

## Inicio rápido y compilación

1. Ejecuta `desktop-workspace-mcp.exe` (la configuración privada se guarda en `%LOCALAPPDATA%\desktop-workspace-mcp\`).
2. En **Espacios de trabajo**, haz clic en **Agregar carpeta** para elegir tus carpetas locales (puedes desactivar o reactivar cualquier carpeta con un clic).
3. **Cliente MCP local**: copia el JSON (`desktop-workspace-mcp`) de **Conexión MCP → stdio local**.
4. **Cliente remoto (Dot / nube)**: abre **Conexión MCP → MCP remoto (Cloudflare Tunnel)**, elige **Quick** o **Named** y pulsa **Iniciar túnel remoto**.

```powershell
# Pruebas unitarias y compilación portable del .exe
.\.tools\build-release.ps1
# Recompilar también el servidor Linux musl y el rootfs mínimo de WSL2
.\.tools\build-release.ps1 -RebuildServer
```
