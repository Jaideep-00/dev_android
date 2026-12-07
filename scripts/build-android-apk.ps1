param(
  [ValidateSet("debug", "release")]
  [string]$Profile = "debug",
  [string[]]$Abis = @("arm64-v8a"),
  [switch]$ForceOverlay,
  [switch]$SkipOverlay
)

$ErrorActionPreference = "Stop"

function Require-Command([string]$Name, [string]$Hint) {
  if (-not (Get-Command $Name -ErrorAction SilentlyContinue)) {
    throw "Missing required tool '$Name'. $Hint"
  }
}

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path

Require-Command "node" "Install Node.js 18+ and ensure it is on PATH."
Require-Command "npm" "Install Node.js / npm and ensure it is on PATH."
Require-Command "cargo" "Install Rust toolchain via rustup and ensure cargo is on PATH."
Require-Command "rustup" "Install rustup to manage Android compilation targets."
Require-Command "java" "Install JDK 17+ (or use Android Studio JBR) and ensure java is on PATH."

$androidSdk = if ($env:ANDROID_HOME) {
  $env:ANDROID_HOME
} elseif ($env:ANDROID_SDK_ROOT) {
  $env:ANDROID_SDK_ROOT
} else {
  Join-Path $env:LOCALAPPDATA "Android\Sdk"
}
if (-not (Test-Path -LiteralPath $androidSdk)) {
  throw "Android SDK not found at '$androidSdk'. Set ANDROID_HOME or install Android SDK."
}

$ndkDir = if ($env:NDK_HOME) {
  $env:NDK_HOME
} else {
  $ndkParent = Join-Path $androidSdk "ndk"
  if (-not (Test-Path -LiteralPath $ndkParent)) {
    throw "No Android NDK directory found under '$ndkParent'. Install NDK via Android Studio SDK Manager or set NDK_HOME."
  }
  $cand = Get-ChildItem $ndkParent -Directory | Sort-Object Name -Descending | Select-Object -First 1
  if (-not $cand) { throw "No Android NDK version installed under '$ndkParent'." }
  $cand.FullName
}
if (-not (Test-Path -LiteralPath $ndkDir)) {
  throw "Android NDK directory does not exist: '$ndkDir'."
}

$llvmPrebuilt = Join-Path $ndkDir "toolchains\llvm\prebuilt"
$hostToolchain = Get-ChildItem $llvmPrebuilt -Directory -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $hostToolchain) {
  throw "Android NDK LLVM prebuilt toolchain missing under '$llvmPrebuilt'."
}
$llvmBin = Join-Path $hostToolchain.FullName "bin"
$arExe = if (Test-Path (Join-Path $llvmBin "llvm-ar.exe")) {
  Join-Path $llvmBin "llvm-ar.exe"
} else {
  Join-Path $llvmBin "llvm-ar"
}

$abiTargets = @{
  "arm64-v8a"   = @{ rustTarget = "aarch64-linux-android";   clang = "aarch64-linux-android24-clang.cmd";     gradleArch = "Arm64" }
  "armeabi-v7a" = @{ rustTarget = "armv7-linux-androideabi"; clang = "armv7a-linux-androideabi24-clang.cmd";  gradleArch = "Arm" }
  "x86_64"      = @{ rustTarget = "x86_64-linux-android";    clang = "x86_64-linux-android24-clang.cmd";      gradleArch = "X86_64" }
}

$abiList = @($Abis | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
if ($abiList.Count -eq 0) {
  throw "At least one ABI must be specified (e.g. -Abis arm64-v8a)."
}

$installedRustTargets = @(& rustup target list --installed)
foreach ($abi in $abiList) {
  $spec = $abiTargets[$abi]
  if (-not $spec) { throw "Unsupported ABI '$abi'. Supported: arm64-v8a, armeabi-v7a, x86_64." }
  $rustTarget = $spec.rustTarget
  if (-not ($installedRustTargets -contains $rustTarget)) {
    throw "Missing Rust target '$rustTarget'. Run: rustup target add $rustTarget"
  }
  $clangPath = Join-Path $llvmBin $spec.clang
  if (-not (Test-Path -LiteralPath $clangPath)) {
    throw "Missing NDK clang compiler wrapper '$clangPath'."
  }
}

Push-Location $repoRoot
try {
  $androidDir = Join-Path $repoRoot "src-tauri\gen\android"
  $gradlew = Join-Path $androidDir "gradlew.bat"

  $env:ANDROID_HOME = $androidSdk
  $env:NDK_HOME = $ndkDir

  $freshlyInitialized = $false
  if (-not (Test-Path -LiteralPath $gradlew)) {
    Write-Host "[0/4] Initializing Tauri Android project (src-tauri/gen/android)..."
    if (-not (Test-Path -LiteralPath (Join-Path $repoRoot "node_modules"))) {
      throw "node_modules missing. Run 'npm ci' or 'npm install' before building Android APKs."
    }
    & npx --no-install tauri android init --ci
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $gradlew)) {
      throw "Failed to initialize Android project via 'npx tauri android init --ci'."
    }
    $freshlyInitialized = $true
  }

  $overlayDir = Join-Path $repoRoot "src-tauri\android-overlay"
  if (-not $SkipOverlay -and (Test-Path -LiteralPath $overlayDir)) {
    $copiedCount = 0
    $preservedCount = 0
    Get-ChildItem -LiteralPath $overlayDir -Recurse -File | ForEach-Object {
      $rel = $_.FullName.Substring($overlayDir.Length).TrimStart('\', '/')
      $dest = Join-Path $androidDir $rel
      $destParent = Split-Path $dest -Parent
      if (-not (Test-Path -LiteralPath $destParent)) {
        New-Item -ItemType Directory -Force -Path $destParent | Out-Null
      }
      $shouldCopy = $freshlyInitialized -or $ForceOverlay -or (-not (Test-Path -LiteralPath $dest))
      if (-not $shouldCopy) {
        $destItem = Get-Item -LiteralPath $dest
        if ($_.LastWriteTimeUtc -gt $destItem.LastWriteTimeUtc) {
          $shouldCopy = $true
        }
      }
      if ($shouldCopy) {
        Copy-Item -Force $_.FullName $dest
        $copiedCount++
      } else {
        $preservedCount++
      }
    }
    Write-Host "[0/4] Android overlay sync complete (applied: $copiedCount, preserved existing: $preservedCount)."
  }

  Write-Host "[1/4] Building React + TypeScript frontend (dist/)..."
  & npm run build
  if ($LASTEXITCODE -ne 0) { throw "npm run build failed" }

  $distIndex = Join-Path $repoRoot "dist\index.html"
  if (-not (Test-Path -LiteralPath $distIndex)) {
    throw "Frontend build output missing at '$distIndex'."
  }

  $cargoArgs = @("build", "--manifest-path", "src-tauri\Cargo.toml", "--features", "custom-protocol")
  if ($Profile -eq "release") { $cargoArgs += "--release" }

  foreach ($abi in $abiList) {
    $spec = $abiTargets[$abi]
    $target = $spec.rustTarget
    $envKey = $target.Replace("-", "_")
    $envLinkerKey = "CARGO_TARGET_" + $envKey.ToUpperInvariant() + "_LINKER"
    Set-Item -Path "Env:CC_$envKey" -Value (Join-Path $llvmBin $spec.clang)
    Set-Item -Path "Env:AR_$envKey" -Value $arExe
    Set-Item -Path "Env:$envLinkerKey" -Value (Join-Path $llvmBin $spec.clang)
    Set-Item -Path "Env:TAURI_ENV_TARGET_TRIPLE" -Value $target

    Write-Host "[2/4] Compiling Rust library for $target ($Profile, custom-protocol)..."
    & cargo @cargoArgs --target $target
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed for $target" }

    $profileDir = if ($Profile -eq "release") { "release" } else { "debug" }
    $soSrc = Join-Path $repoRoot "target\$target\$profileDir\libdevchat_desktop_lib.so"
    if (-not (Test-Path -LiteralPath $soSrc)) {
      throw "Expected compiled shared library not found at '$soSrc'."
    }
    $jniDestDir = Join-Path $androidDir "app\src\main\jniLibs\$abi"
    New-Item -ItemType Directory -Force -Path $jniDestDir | Out-Null
    Copy-Item -Force $soSrc (Join-Path $jniDestDir "libdevchat_desktop_lib.so")
  }

  Push-Location $androidDir
  try {
    Write-Host "[3/4] Assembling Android APK ($Profile)..."
    $gradleCap = if ($Profile -eq "release") { "Release" } else { "Debug" }
    if ($abiList.Count -eq 1) {
      $arch = $abiTargets[$abiList[0]].gradleArch
      & $gradlew "assemble$arch$gradleCap" "-x" "rustBuild$arch$gradleCap" "--console=plain"
    } else {
      & $gradlew "assembleUniversal$gradleCap" `
        "-x" "rustBuildUniversal$gradleCap" `
        "-x" "rustBuildArm64$gradleCap" `
        "-x" "rustBuildArm$gradleCap" `
        "-x" "rustBuildX86$gradleCap" `
        "-x" "rustBuildX86_64$gradleCap" `
        "--console=plain"
    }
    if ($LASTEXITCODE -ne 0) { throw "Gradle assemble failed" }
  } finally {
    Pop-Location
  }

  $apkOutRoot = Join-Path $androidDir "app\build\outputs\apk"
  Write-Host "[4/4] Done! Output APKs:"
  Get-ChildItem -Recurse -File $apkOutRoot -Filter "*.apk" |
    Select-Object FullName, @{Name = "SizeMB"; Expression = { [math]::Round($_.Length / 1MB, 2) } } |
    Format-Table -AutoSize
} finally {
  Pop-Location
}
