<#
.SYNOPSIS
    Desktop-Workspace-mcp 단일 실행 파일(.exe) 포터블 릴리즈 빌드 스크립트입니다.

.DESCRIPTION
    호스트 Visual Studio/MSVC 없이 .tools/.build 내 포터블 Rust·xwin·LLVM 도구만으로
    내장 Linux musl MCP 서버 + WSL2 rootfs 패키징 + 단위 테스트 + desktop-workspace-mcp.exe 릴리즈 빌드를
    기본으로 한 번에 실행합니다.

.EXAMPLE
    .\.tools\build-release.ps1
    .\.tools\build-release.ps1 -SkipServer
    .\.tools\build-release.ps1 -SkipTests
#>
[CmdletBinding()]
param(
    [switch]$SkipServer,
    [switch]$SkipTests
)

# PowerShell 5.1에서 네이티브 명령(cargo/lld-link)의 stderr 경고로 중단되지 않도록 Continue를 유지하고
# 모든 외부 명령 직후 $LASTEXITCODE를 명시적으로 검사합니다.
$ErrorActionPreference = 'Continue'

# 프로젝트 루트 경로를 스크립트 위치(.tools) 기준으로 계산합니다.
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Set-Location $root

# 포터블 MSVC + LLVM 빌드 환경 변수를 설정합니다.
function Initialize-PortableMsvcEnv {
    param([string]$ProjectRoot)

    . (Join-Path $ProjectRoot '.tools\.build\activate.ps1')

    $mingw = Join-Path $ProjectRoot '.tools\.build\rust\mingw\bin'
    $xsdk  = Join-Path $ProjectRoot '.tools\.build\rust\xwin'
    $vcDir = Get-ChildItem (Join-Path $xsdk 'VC\Tools\MSVC') -Directory | Select-Object -First 1
    $sdkDir = Get-ChildItem (Join-Path $xsdk 'Windows Kits\10\Lib') -Directory | Select-Object -First 1
    if (-not $vcDir -or -not $sdkDir) {
        throw "포터블 MSVC SDK(.tools\.build\rust\xwin)를 찾을 수 없습니다."
    }

    $vcVer  = $vcDir.Name
    $sdkVer = $sdkDir.Name

    $env:Path = "$mingw;$env:Path"
    $env:LIB = (Join-Path $xsdk "VC\Tools\MSVC\$vcVer\lib\x64") + ';' +
               (Join-Path $xsdk "Windows Kits\10\Lib\$sdkVer\um\x64") + ';' +
               (Join-Path $xsdk "Windows Kits\10\Lib\$sdkVer\ucrt\x64")
    $env:INCLUDE = (Join-Path $xsdk "VC\Tools\MSVC\$vcVer\include") + ';' +
                   (Join-Path $xsdk "Windows Kits\10\Include\$sdkVer\ucrt") + ';' +
                   (Join-Path $xsdk "Windows Kits\10\Include\$sdkVer\um") + ';' +
                   (Join-Path $xsdk "Windows Kits\10\Include\$sdkVer\shared")
    $env:CC_PREFER_CLANG_CL_OVER_MSVC = '1'
    $env:CC = (Join-Path $mingw 'clang-cl.exe')
    $env:CXX = (Join-Path $mingw 'clang-cl.exe')
    $env:AR = (Join-Path $mingw 'llvm-lib.exe')
    $env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER = (Join-Path $mingw 'lld-link.exe')
}

# 내장 Linux musl MCP 서버 및 초경량 WSL2 rootfs 아카이브를 재빌드합니다.
function Invoke-LinuxServerBuild {
    param([string]$ProjectRoot)

    Write-Host '[1/3] Linux musl MCP 서버 크로스 컴파일 중...' -ForegroundColor Cyan
    $env:CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER = 'rust-lld'
    $env:CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS = '-C linker-flavor=ld.lld -C target-feature=+crt-static'
    $env:CARGO_TARGET_DIR = Join-Path $ProjectRoot '.tools\target-musl'

    cargo +stable-x86_64-pc-windows-msvc build --target x86_64-unknown-linux-musl --bin workspace-mcp-server --release --quiet
    if ($LASTEXITCODE -ne 0) {
        throw "Linux musl 서버 빌드 실패 (exit=$LASTEXITCODE)"
    }

    # Windows 경로를 WSL /mnt/<drive>/... 경로로 변환합니다.
    $drive = $ProjectRoot.Substring(0, 1).ToLowerInvariant()
    $rest  = ($ProjectRoot.Substring(2) -replace '\\', '/')
    $wslRoot = "/mnt/$drive$rest"

    $packScript = @"
set -eu
ROOT='$wslRoot'
BIN="`$ROOT/.tools/target-musl/x86_64-unknown-linux-musl/release/workspace-mcp-server"
OUT="`$ROOT/.tools/.build/wsl-sandbox"
TMP=`$(mktemp -d)
gzip -9 -c "`$BIN" > "`$OUT/workspace-mcp-server.gz"
sha256sum "`$BIN" | awk '{printf "%s", `$1}' > "`$OUT/workspace-mcp-server.sha256"
tar -xzf "`$OUT/wsl-rootfs.tar.gz" -C "`$TMP"
cp "`$BIN" "`$TMP/workspace-mcp-server"
chmod 0755 "`$TMP/workspace-mcp-server"
tar --numeric-owner --owner=0 --group=0 -czf "`$OUT/wsl-rootfs.tar.gz" -C "`$TMP" .
sha256sum "`$OUT/wsl-rootfs.tar.gz" | awk '{printf "%s", `$1}' > "`$OUT/wsl-rootfs.sha256"
rm -rf "`$TMP"
"@ -replace "`r`n", "`n"

    # docker-desktop 계열을 제외한 첫 번째 일반 WSL2 배포판을 선택합니다.
    $wslList = (wsl -l -q 2>$null) -replace "`0", '' | ForEach-Object { $_.Trim() } | Where-Object { $_ -and $_ -notlike 'docker-desktop*' }
    $distro = $wslList | Select-Object -First 1
    if ($distro) {
        $packScript | wsl -d $distro -- sh -eu
    } else {
        $packScript | wsl -- sh -eu
    }
    if ($LASTEXITCODE -ne 0) {
        throw "WSL2 샌드박스 아카이브 패키징 실패 (exit=$LASTEXITCODE)"
    }
    Write-Host '      Linux 서버 및 WSL2 rootfs 패키징 완료.' -ForegroundColor Green
}

Initialize-PortableMsvcEnv -ProjectRoot $root

$srvGz = Join-Path $root '.tools\.build\wsl-sandbox\workspace-mcp-server.gz'
if (-not $SkipServer -or -not (Test-Path $srvGz)) {
    Invoke-LinuxServerBuild -ProjectRoot $root
}

$env:CARGO_TARGET_DIR = Join-Path $root '.tools\target-msvc'

if (-not $SkipTests) {
    Write-Host '[2/3] 단위 테스트 실행 중...' -ForegroundColor Cyan
    cargo +stable-x86_64-pc-windows-msvc test --quiet
    if ($LASTEXITCODE -ne 0) { throw "코어 단위 테스트 실패 (exit=$LASTEXITCODE)" }
    cargo +stable-x86_64-pc-windows-msvc test --manifest-path desktop\Cargo.toml --lib --quiet
    if ($LASTEXITCODE -ne 0) { throw "데스크톱 단위 테스트 실패 (exit=$LASTEXITCODE)" }

    # Linux 컨테이너(container::*) 단위 테스트도 musl 크로스 빌드 후 WSL에서 실행합니다.
    $wslList = (wsl -l -q 2>$null) -replace "`0", '' | ForEach-Object { $_.Trim() } | Where-Object { $_ -and $_ -notlike 'docker-desktop*' }
    $distro = $wslList | Select-Object -First 1
    if ($distro) {
        $prevTarget = $env:CARGO_TARGET_DIR
        $env:CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER = 'rust-lld'
        $env:CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS = '-C linker-flavor=ld.lld -C target-feature=+crt-static'
        $env:CARGO_TARGET_DIR = Join-Path $root '.tools\target-musl'
        cargo +stable-x86_64-pc-windows-msvc test --lib --target x86_64-unknown-linux-musl --no-run --quiet
        $muslBuildExit = $LASTEXITCODE
        $env:CARGO_TARGET_DIR = $prevTarget
        if ($muslBuildExit -ne 0) { throw "Linux 컨테이너 테스트 빌드 실패 (exit=$muslBuildExit)" }
        $bin = (Get-ChildItem (Join-Path $root '.tools\target-musl\x86_64-unknown-linux-musl\debug') -Recurse -File -Filter 'workspace_mcp-*' | Where-Object { $_.Extension -eq '' } | Sort-Object LastWriteTime -Descending | Select-Object -First 1).FullName
        if (-not $bin) { throw "Linux 컨테이너 테스트 바이너리를 찾을 수 없습니다." }
        $wslBin = '/mnt/' + $bin.Substring(0, 1).ToLowerInvariant() + ($bin.Substring(2) -replace '\\', '/')
        wsl -d $distro -- $wslBin --quiet
        if ($LASTEXITCODE -ne 0) { throw "Linux 컨테이너 단위 테스트 실패 (exit=$LASTEXITCODE)" }
    }
}

Write-Host '[3/3] desktop-workspace-mcp.exe 릴리즈 빌드 중...' -ForegroundColor Cyan
cargo +stable-x86_64-pc-windows-msvc build --manifest-path desktop\Cargo.toml --release --quiet
if ($LASTEXITCODE -ne 0) {
    throw "릴리즈 빌드 실패 (exit=$LASTEXITCODE). 앱이 트레이에서 실행 중이면 종료 후 다시 시도하세요."
}

$exe = Join-Path $root '.tools\target-msvc\release\desktop-workspace-mcp.exe'
$item = Get-Item $exe
Write-Host ''
Write-Host '빌드 완료:' -ForegroundColor Green
Write-Host ("  경로: {0}" -f $item.FullName)
Write-Host ("  크기: {0:N2} MB ({1:N0} bytes)" -f ($item.Length / 1MB), $item.Length)
Write-Host ("  시각: {0}" -f $item.LastWriteTime)
