<#
.SYNOPSIS
    Desktop-Workspace-mcp 포터블 빌드 환경(.tools\.build + .tools\build-release.ps1) 원클릭 구축 스크립트입니다.

.DESCRIPTION
    호스트 PC에 Visual Studio, MSVC, 전역 Rust, Docker 등을 전혀 설치하지 않고
    프로젝트 내부 .tools 폴더 안에 포터블 빌드 도구와 릴리즈 빌드 스크립트 전체를 자동 구성합니다:
      1. 포터블 Rust (rustup + cargo, stable-x86_64-pc-windows-msvc + x86_64-unknown-linux-musl)
      2. 포터블 LLVM/MinGW (clang-cl.exe, lld-link.exe, llvm-lib.exe)
      3. 포터블 xwin Windows MSVC/UCRT SDK (VC + Windows Kits 헤더/라이브러리)
      4. 내장용 cloudflared-windows-amd64.exe.gz + cloudflared.sha256
      5. 초경량 WSL2 샌드박스 스캐폴드 (wsl-rootfs.tar.gz + wsl-rootfs.sha256)
      6. 환경 활성화 스크립트 (.tools\.build\activate.ps1)
      7. 포터블 릴리즈 빌드 스크립트 (.tools\build-release.ps1)

    프로젝트 루트 또는 .tools 폴더 어디에 두고 실행해도 동일하게 동작합니다.
    완료 후 '.\.tools\build-release.ps1' 한 줄로 단일 .exe를 빌드할 수 있습니다.

.EXAMPLE
    .\.tools\setup-build-portable.ps1
    .\.tools\setup-build-portable.ps1 -Force
    .\.tools\setup-build-portable.ps1 -SkipCloudflared
#>
[CmdletBinding()]
param(
    [switch]$Force,
    [switch]$SkipCloudflared,
    [switch]$SkipWslRootfs
)

$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

# 스크립트가 .tools 폴더 안에 있으면 상위 폴더를, 아니면 현재 폴더를 프로젝트 루트로 인식합니다.
if ((Split-Path -Leaf $PSScriptRoot) -eq '.tools') {
    $root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
} else {
    $root = $PSScriptRoot
}

$toolsDir = Join-Path $root '.tools'
$buildDir = Join-Path $toolsDir '.build'
$rustDir  = Join-Path $buildDir 'rust'
$rustup   = Join-Path $rustDir 'rustup'
$cargo    = Join-Path $rustDir 'cargo'
$mingwDir = Join-Path $rustDir 'mingw'
$xwinBin  = Join-Path $rustDir 'xwin-bin'
$xwinOut  = Join-Path $rustDir 'xwin'
$cfDir    = Join-Path $buildDir 'cloudflared'
$wslDir   = Join-Path $buildDir 'wsl-sandbox'
$tmpDir   = Join-Path $buildDir '_tmp'

New-Item -ItemType Directory -Force -Path $toolsDir, $buildDir, $rustDir, $cfDir, $wslDir, $tmpDir | Out-Null

# GitHub Releases API에서 패턴과 일치하는 최신 에셋 다운로드 URL을 조회합니다.
function Get-GitHubReleaseAssetUrl {
    param(
        [string]$Repo,
        [string]$Pattern
    )
    $headers = @{ 'User-Agent' = 'desktop-workspace-mcp-bootstrap' }
    $release = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers $headers
    $asset = $release.assets | Where-Object { $_.name -like $Pattern } | Select-Object -First 1
    if (-not $asset) {
        throw "GitHub 릴리즈 에셋을 찾지 못했습니다: $Repo ($Pattern)"
    }
    return [PSCustomObject]@{
        Name = $asset.name
        Url  = $asset.browser_download_url
        Tag  = $release.tag_name
    }
}

# 대용량 파일을 안정적으로 다운로드합니다(진행률 표시 비활성화로 PowerShell 5.1 속도 향상).
function Save-DownloadFile {
    param(
        [string]$Url,
        [string]$Dest
    )
    $prev = $ProgressPreference
    $ProgressPreference = 'SilentlyContinue'
    try {
        Invoke-WebRequest -Uri $Url -OutFile $Dest -UseBasicParsing
    } finally {
        $ProgressPreference = $prev
    }
}

# 1. 포터블 Rust (rustup + cargo + MSVC/musl 타깃) 설치
function Install-PortableRust {
    $cargoExe  = Join-Path $cargo 'bin\cargo.exe'
    $rustupExe = Join-Path $cargo 'bin\rustup.exe'
    if (-not $Force -and (Test-Path $cargoExe) -and (Test-Path $rustupExe)) {
        Write-Host '[1/7] 포터블 Rust 이미 준비됨 (건너뜀)' -ForegroundColor DarkGray
    } else {
        Write-Host '[1/7] 포터블 Rust(stable-x86_64-pc-windows-msvc) 다운로드 및 설치 중...' -ForegroundColor Cyan
        $initExe = Join-Path $tmpDir 'rustup-init.exe'
        Save-DownloadFile -Url 'https://win.rustup.rs/x86_64' -Dest $initExe
        $env:RUSTUP_HOME = $rustup
        $env:CARGO_HOME  = $cargo
        & $initExe -y --no-modify-path --default-toolchain stable-x86_64-pc-windows-msvc --profile minimal
        if ($LASTEXITCODE -ne 0) {
            throw "rustup-init 실패 (exit=$LASTEXITCODE)"
        }
    }

    $env:RUSTUP_HOME = $rustup
    $env:CARGO_HOME  = $cargo
    $env:Path = "$(Join-Path $cargo 'bin');$env:Path"

    Write-Host '      x86_64-unknown-linux-musl 크로스 컴파일 타깃 확인 중...' -ForegroundColor Cyan
    & $rustupExe target add x86_64-unknown-linux-musl --toolchain stable-x86_64-pc-windows-msvc
    if ($LASTEXITCODE -ne 0) {
        throw "musl 타깃 설치 실패 (exit=$LASTEXITCODE)"
    }
    Write-Host '      포터블 Rust 준비 완료.' -ForegroundColor Green
}

# 2. 포터블 LLVM/MinGW (clang-cl, lld-link, llvm-lib) 설치
function Install-PortableLlvmMingw {
    $lld     = Join-Path $mingwDir 'bin\lld-link.exe'
    $clangCl = Join-Path $mingwDir 'bin\clang-cl.exe'
    if (-not $Force -and (Test-Path $lld) -and (Test-Path $clangCl)) {
        Write-Host '[2/7] 포터블 LLVM/MinGW 이미 준비됨 (건너뜀)' -ForegroundColor DarkGray
        return
    }
    Write-Host '[2/7] 포터블 LLVM/MinGW(ucrt-x86_64) 최신 릴리즈 다운로드 중...' -ForegroundColor Cyan
    $asset   = Get-GitHubReleaseAssetUrl -Repo 'mstorsjo/llvm-mingw' -Pattern 'llvm-mingw-*-ucrt-x86_64.zip'
    $zipPath = Join-Path $tmpDir $asset.Name
    Save-DownloadFile -Url $asset.Url -Dest $zipPath

    $extractTmp = Join-Path $tmpDir 'llvm-extract'
    if (Test-Path $extractTmp) { Remove-Item -Recurse -Force $extractTmp }
    Expand-Archive -Path $zipPath -DestinationPath $extractTmp -Force
    $inner = Get-ChildItem $extractTmp -Directory | Select-Object -First 1
    if (-not $inner) {
        throw 'LLVM/MinGW 압축 해제 결과를 찾지 못했습니다.'
    }
    if (Test-Path $mingwDir) { Remove-Item -Recurse -Force $mingwDir }
    Move-Item -Path $inner.FullName -Destination $mingwDir
    Write-Host "      포터블 LLVM/MinGW ($($asset.Tag)) 준비 완료." -ForegroundColor Green
}

# 3. xwin 포터블 Windows MSVC/UCRT SDK 설치
function Install-PortableXwinSdk {
    $vcRoot = Join-Path $xwinOut 'VC\Tools\MSVC'
    $wkRoot = Join-Path $xwinOut 'Windows Kits\10\Lib'
    if (-not $Force -and (Test-Path $vcRoot) -and (Test-Path $wkRoot)) {
        Write-Host '[3/7] 포터블 xwin MSVC/Windows SDK 이미 준비됨 (건너뜀)' -ForegroundColor DarkGray
        return
    }
    Write-Host '[3/7] xwin 바이너리 다운로드 및 Windows MSVC SDK 추출 중...' -ForegroundColor Cyan
    $xwinExe = Join-Path $xwinBin 'xwin.exe'
    if ($Force -or -not (Test-Path $xwinExe)) {
        $asset   = Get-GitHubReleaseAssetUrl -Repo 'Jake-Shadle/xwin' -Pattern 'xwin-*-x86_64-pc-windows-msvc.zip'
        $zipPath = Join-Path $tmpDir $asset.Name
        Save-DownloadFile -Url $asset.Url -Dest $zipPath
        $ex = Join-Path $tmpDir 'xwin-extract'
        if (Test-Path $ex) { Remove-Item -Recurse -Force $ex }
        Expand-Archive -Path $zipPath -DestinationPath $ex -Force
        $found = Get-ChildItem $ex -Recurse -Filter 'xwin.exe' | Select-Object -First 1
        if (-not $found) { throw 'xwin.exe를 찾지 못했습니다.' }
        New-Item -ItemType Directory -Force -Path $xwinBin | Out-Null
        Copy-Item -Force $found.FullName $xwinExe
    }

    if (Test-Path $xwinOut) { Remove-Item -Recurse -Force $xwinOut }
    $cacheDir = Join-Path $tmpDir 'xwin-cache'
    & $xwinExe --accept-license --cache-dir $cacheDir splat --output $xwinOut --preserve-ms-arch-notation --include-debug-libs=false
    if ($LASTEXITCODE -ne 0) {
        throw "xwin splat 실패 (exit=$LASTEXITCODE)"
    }
    Write-Host '      포터블 MSVC/Windows SDK 준비 완료.' -ForegroundColor Green
}

# 4. 내장용 cloudflared-windows-amd64.exe.gz + SHA-256 생성
function Install-EmbeddedCloudflared {
    if ($SkipCloudflared) {
        Write-Host '[4/7] cloudflared 건너뜀 (-SkipCloudflared)' -ForegroundColor DarkGray
        return
    }
    $gzPath  = Join-Path $cfDir 'cloudflared-windows-amd64.exe.gz'
    $shaPath = Join-Path $cfDir 'cloudflared.sha256'
    if (-not $Force -and (Test-Path $gzPath) -and (Test-Path $shaPath)) {
        Write-Host '[4/7] 내장 cloudflared 아카이브 이미 준비됨 (건너뜀)' -ForegroundColor DarkGray
        return
    }
    Write-Host '[4/7] cloudflared 최신 Windows 바이너리 다운로드 및 gzip 압축 중...' -ForegroundColor Cyan
    $exePath = Join-Path $cfDir 'cloudflared-windows-amd64.exe'
    Save-DownloadFile -Url 'https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-windows-amd64.exe' -Dest $exePath

    # 원본 exe의 SHA-256을 저장하고 .gz로 압축합니다.
    $hash = (Get-FileHash -Path $exePath -Algorithm SHA256).Hash.ToLowerInvariant()
    [IO.File]::WriteAllText($shaPath, $hash, [Text.UTF8Encoding]::new($false))

    $inStream = [IO.File]::OpenRead($exePath)
    try {
        $outStream = [IO.File]::Create($gzPath)
        try {
            $gzStream = New-Object IO.Compression.GZipStream($outStream, [IO.Compression.CompressionLevel]::Optimal)
            try {
                $inStream.CopyTo($gzStream)
            } finally {
                $gzStream.Dispose()
            }
        } finally {
            $outStream.Dispose()
        }
    } finally {
        $inStream.Dispose()
    }
    Write-Host "      cloudflared 준비 완료 (sha256: $($hash.Substring(0,12))...)." -ForegroundColor Green
}

# 5. 초경량 WSL2 샌드박스 스캐폴드(wsl-rootfs.tar.gz) 생성
function Initialize-WslRootfsScaffold {
    if ($SkipWslRootfs) {
        Write-Host '[5/7] WSL2 rootfs 스캐폴드 건너뜀 (-SkipWslRootfs)' -ForegroundColor DarkGray
        return
    }
    $rootfsPath = Join-Path $wslDir 'wsl-rootfs.tar.gz'
    $shaPath    = Join-Path $wslDir 'wsl-rootfs.sha256'
    if (-not $Force -and (Test-Path $rootfsPath) -and (Test-Path $shaPath)) {
        Write-Host '[5/7] WSL2 rootfs 스캐폴드 이미 준비됨 (건너뜀)' -ForegroundColor DarkGray
        return
    }
    Write-Host '[5/7] 초경량 WSL2 rootfs 스캐폴드 생성 중...' -ForegroundColor Cyan
    $drive   = $root.Substring(0, 1).ToLowerInvariant()
    $rest    = ($root.Substring(2) -replace '\\', '/')
    $wslRoot = "/mnt/$drive$rest"

    $script = @"
set -eu
OUT="$wslRoot/.tools/.build/wsl-sandbox"
TMP=`$(mktemp -d)
mkdir -p "`$TMP/proc" "`$TMP/mnt" "`$TMP/tmp" "`$TMP/workspaces" "`$TMP/workspace" "`$TMP/etc"
chmod 1777 "`$TMP/tmp"
printf 'root:x:0:0:root:/:/sbin/nologin\nnonroot:x:65532:65532:nonroot:/:/sbin/nologin\n' > "`$TMP/etc/passwd"
printf 'root:x:0:\nnonroot:x:65532:\n' > "`$TMP/etc/group"
tar --numeric-owner --owner=0 --group=0 -czf "`$OUT/wsl-rootfs.tar.gz" -C "`$TMP" .
sha256sum "`$OUT/wsl-rootfs.tar.gz" | awk '{printf "%s", `$1}' > "`$OUT/wsl-rootfs.sha256"
rm -rf "`$TMP"
"@ -replace "`r`n", "`n"

    $wslList = (wsl -l -q 2>$null) -replace "`0", '' | ForEach-Object { $_.Trim() } | Where-Object { $_ -and $_ -notlike 'docker-desktop*' }
    $distro = $wslList | Select-Object -First 1
    if ($distro) {
        $script | wsl -d $distro -- sh -eu
    } else {
        $script | wsl -- sh -eu
    }
    if ($LASTEXITCODE -ne 0) {
        throw "WSL2 rootfs 스캐폴드 생성 실패 (WSL2 배포판이 설치되어 있는지 확인하세요; exit=$LASTEXITCODE)"
    }
    Write-Host '      초경량 WSL2 rootfs 스캐폴드 준비 완료.' -ForegroundColor Green
}

# 6. 환경 활성화 스크립트(.tools\.build\activate.ps1) 생성
function Write-ActivateScript {
    $activatePath = Join-Path $buildDir 'activate.ps1'
    if (-not $Force -and (Test-Path $activatePath)) {
        Write-Host '[6/7] activate.ps1 이미 존재함 (건너뜀)' -ForegroundColor DarkGray
        return
    }
    Write-Host '[6/7] .tools\.build\activate.ps1 생성 중...' -ForegroundColor Cyan
    $content = @'
# Load into the current PowerShell process with: . .\.tools\.build\activate.ps1
$localRoot = $PSScriptRoot
$values = @{
    GIT_CONFIG_COUNT   = '1'
    GIT_CONFIG_KEY_0   = 'safe.directory'
    GIT_CONFIG_VALUE_0 = '*'
    RUSTUP_HOME        = "$localRoot\rust\rustup"
    CARGO_HOME         = "$localRoot\rust\cargo"
}
foreach ($key in $values.Keys) {
    [Environment]::SetEnvironmentVariable($key, $values[$key], 'Process')
}
$cargoBin = Join-Path $localRoot 'rust\cargo\bin'
if (Test-Path $cargoBin) {
    $env:Path = "$cargoBin;$env:Path"
}
Remove-Variable localRoot, values, key, cargoBin -ErrorAction SilentlyContinue
'@ -replace "`r`n", "`n"
    [IO.File]::WriteAllText($activatePath, $content, [Text.UTF8Encoding]::new($false))
    Write-Host '      activate.ps1 생성 완료.' -ForegroundColor Green
}

# 7. 포터블 릴리즈 빌드 스크립트(.tools\build-release.ps1) 자동 생성
function Write-BuildReleaseScript {
    $buildScriptPath = Join-Path $toolsDir 'build-release.ps1'
    if (-not $Force -and (Test-Path $buildScriptPath)) {
        Write-Host '[7/7] .tools\build-release.ps1 이미 존재함 (건너뜀)' -ForegroundColor DarkGray
        return
    }
    Write-Host '[7/7] .tools\build-release.ps1 생성 중...' -ForegroundColor Cyan
    $content = @'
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

$ErrorActionPreference = 'Continue'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Set-Location $root

function Initialize-PortableMsvcEnv {
    param([string]$ProjectRoot)

    . (Join-Path $ProjectRoot '.tools\.build\activate.ps1')

    $mingw  = Join-Path $ProjectRoot '.tools\.build\rust\mingw\bin'
    $xsdk   = Join-Path $ProjectRoot '.tools\.build\rust\xwin'
    $vcDir  = Get-ChildItem (Join-Path $xsdk 'VC\Tools\MSVC') -Directory | Select-Object -First 1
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

    $drive   = $ProjectRoot.Substring(0, 1).ToLowerInvariant()
    $rest    = ($ProjectRoot.Substring(2) -replace '\\', '/')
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
}

Write-Host '[3/3] desktop-workspace-mcp.exe 릴리즈 빌드 중...' -ForegroundColor Cyan
cargo +stable-x86_64-pc-windows-msvc build --manifest-path desktop\Cargo.toml --release --quiet
if ($LASTEXITCODE -ne 0) {
    throw "릴리즈 빌드 실패 (exit=$LASTEXITCODE). 앱이 트레이에서 실행 중이면 종료 후 다시 시도하세요."
}

$exe  = Join-Path $root '.tools\target-msvc\release\desktop-workspace-mcp.exe'
$item = Get-Item $exe
Write-Host ''
Write-Host '빌드 완료:' -ForegroundColor Green
Write-Host ("  경로: {0}" -f $item.FullName)
Write-Host ("  크기: {0:N2} MB ({1:N0} bytes)" -f ($item.Length / 1MB), $item.Length)
Write-Host ("  시각: {0}" -f $item.LastWriteTime)
'@ -replace "`r`n", "`n"
    [IO.File]::WriteAllText($buildScriptPath, $content, [Text.UTF8Encoding]::new($false))
    Write-Host '      build-release.ps1 생성 완료.' -ForegroundColor Green
}

try {
    Install-PortableRust
    Install-PortableLlvmMingw
    Install-PortableXwinSdk
    Install-EmbeddedCloudflared
    Initialize-WslRootfsScaffold
    Write-ActivateScript
    Write-BuildReleaseScript

    Write-Host ''
    Write-Host '포터블 빌드 환경 구축이 완료되었습니다!' -ForegroundColor Green
    Write-Host '다음 명령으로 단일 .exe 릴리즈를 빌드할 수 있습니다:' -ForegroundColor White
    Write-Host '  .\.tools\build-release.ps1' -ForegroundColor Cyan
} finally {
    if (Test-Path $tmpDir) {
        Remove-Item -Recurse -Force $tmpDir -ErrorAction SilentlyContinue
    }
}
