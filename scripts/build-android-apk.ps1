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

  if ($Profile -eq "release") {
    Write-Host "[0.5/4] Validating release signing configuration (secrets are never logged)..."
    $propFiles = @(
      (Join-Path $repoRoot "keystore.properties"),
      (Join-Path $repoRoot "signing.properties"),
      (Join-Path $androidDir "keystore.properties"),
      (Join-Path $androidDir "signing.properties")
    )
    $hasCompleteProps = $false
    foreach ($pf in $propFiles) {
      if (-not (Test-Path -LiteralPath $pf)) { continue }
      $props = @{}
      foreach ($line in Get-Content -LiteralPath $pf) {
        $t = $line.Trim()
        if (-not $t -or $t.StartsWith("#") -or $t.StartsWith("!")) { continue }
        $eq = $t.IndexOf("=")
        if ($eq -le 0) { continue }
        $k = $t.Substring(0, $eq).Trim()
        $v = $t.Substring($eq + 1).Trim()
        $props[$k] = $v
      }
      $sf = $props["storeFile"]
      $sp = $props["storePassword"]
      $ka = $props["keyAlias"]
      $kp = $props["keyPassword"]
      if ($sf -and $sp -and $ka -and $kp) {
        if ([System.IO.Path]::IsPathRooted($sf)) {
          $resolvedSf = $sf
        } else {
          $candAndroid = [System.IO.Path]::GetFullPath((Join-Path $androidDir $sf))
          $candPropDir = [System.IO.Path]::GetFullPath((Join-Path (Split-Path -Parent $pf) $sf))
          $resolvedSf = if (Test-Path -LiteralPath $candAndroid) { $candAndroid } else { $candPropDir }
        }
        if (-not (Test-Path -LiteralPath $resolvedSf)) {
          throw "Release signing storeFile referenced by '$(Split-Path -Leaf $pf)' does not exist on disk."
        }
        $hasCompleteProps = $true
        break
      }
    }

    $envStore = if ($env:DEVCHAT_ANDROID_KEYSTORE) { $env:DEVCHAT_ANDROID_KEYSTORE } else { $env:DEVCHAT_ANDROID_STORE_FILE }
    $hasCompleteEnv =
      ($envStore -and (Test-Path -LiteralPath $envStore)) -and
      $env:DEVCHAT_ANDROID_STORE_PASSWORD -and
      $env:DEVCHAT_ANDROID_KEY_ALIAS -and
      $env:DEVCHAT_ANDROID_KEY_PASSWORD

    if (-not $hasCompleteProps -and -not $hasCompleteEnv) {
      throw "Release builds require valid signing credentials via untracked keystore.properties/signing.properties or DEVCHAT_ANDROID_STORE_FILE / DEVCHAT_ANDROID_STORE_PASSWORD / DEVCHAT_ANDROID_KEY_ALIAS / DEVCHAT_ANDROID_KEY_PASSWORD."
    }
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
    Set-Item -Path "Env:TAURI_ANDROID_PROJECT_PATH" -Value $androidDir
    Set-Item -Path "Env:TAURI_ANDROID_PACKAGE_UNESCAPED" -Value "com.devchat.android"
    Set-Item -Path "Env:WRY_ANDROID_PACKAGE" -Value "com.devchat.android"
    Set-Item -Path "Env:WRY_ANDROID_LIBRARY" -Value "devchat_desktop_lib"
    $wryGeneratedDir = Join-Path $androidDir "app\src\main\java\com\devchat\android\generated"
    New-Item -ItemType Directory -Force -Path $wryGeneratedDir | Out-Null
    Set-Item -Path "Env:WRY_ANDROID_KOTLIN_FILES_OUT_DIR" -Value $wryGeneratedDir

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

  foreach ($reqGradle in @(
    (Join-Path $androidDir "settings.gradle"),
    (Join-Path $androidDir "tauri.settings.gradle"),
    (Join-Path $androidDir "app\tauri.build.gradle.kts")
  )) {
    if (-not (Test-Path -LiteralPath $reqGradle) -or ((Get-Item -LiteralPath $reqGradle).Length -eq 0)) {
      throw "Missing or empty required Tauri Android Gradle file '$reqGradle'. Ensure Tauri Android build generated it via TAURI_ANDROID_PROJECT_PATH."
    }
  }

  Push-Location $androidDir
  try {
    $gradleCap = if ($Profile -eq "release") { "Release" } else { "Debug" }
    Write-Host "[3/4] Assembling Android APK ($Profile)..."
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
  $targetFlavor = if ($abiList.Count -eq 1) {
    $abiTargets[$abiList[0]].gradleArch.ToLowerInvariant()
  } else {
    "universal"
  }
  $variantOutDir = Join-Path $apkOutRoot "$targetFlavor\$Profile"
  $builtApks = @(Get-ChildItem -File $variantOutDir -Filter "*.apk" -ErrorAction SilentlyContinue)

  if ($Profile -eq "release") {
    $apksigner = $null
    $buildToolsRoot = Join-Path $androidSdk "build-tools"
    if (Test-Path -LiteralPath $buildToolsRoot) {
      $btDirs = Get-ChildItem -Directory $buildToolsRoot | Sort-Object Name -Descending
      foreach ($dir in $btDirs) {
        $cand = Join-Path $dir.FullName "apksigner.bat"
        if (Test-Path -LiteralPath $cand) {
          $apksigner = $cand
          break
        }
      }
    }
    if (-not $apksigner) {
      $cmd = Get-Command apksigner -ErrorAction SilentlyContinue
      if ($cmd) { $apksigner = $cmd.Source }
    }
    if (-not $apksigner) {
      throw "apksigner not found under Android SDK build-tools or PATH; cannot verify release APK signatures."
    }
    if ($builtApks.Count -eq 0) {
      throw "No release APKs produced under '$apkOutRoot'."
    }
    $compromisedSha256 = "78a19ae96db774e0c24b3ddeb1ec471e7fea878f36699583555f1bbee9dc3d99"
    Write-Host "[3.5/4] Verifying release APK signatures via apksigner..."
    foreach ($apk in $builtApks) {
      $verifyOut = & $apksigner verify --verbose --print-certs $apk.FullName 2>&1
      if ($LASTEXITCODE -ne 0) {
        $verifyOut | ForEach-Object { Write-Host $_ }
        throw "apksigner verify failed for '$($apk.FullName)'."
      }
      $verifyLines = @($verifyOut | ForEach-Object { "$_" })
      $shaLine = $verifyLines | Where-Object { $_ -match 'certificate SHA-256 digest:' } | Select-Object -First 1
      $dnLine = $verifyLines | Where-Object { $_ -match 'certificate DN:' } | Select-Object -First 1
      Write-Host "  Verified: $($apk.Name)"
      if ($dnLine) { Write-Host "    $dnLine" }
      if ($shaLine) {
        Write-Host "    $shaLine"
        if ($shaLine.ToLowerInvariant().Contains($compromisedSha256)) {
          throw "Refusing APK '$($apk.Name)' signed with compromised legacy certificate."
        }
      } else {
        throw "Missing Signer #1 SHA-256 digest in apksigner output for '$($apk.Name)'."
      }
    }
  }

  Write-Host "[4/4] Done! Output APKs ($Profile):"
  $builtApks |
    Select-Object FullName, @{Name = "SizeMB"; Expression = { [math]::Round($_.Length / 1MB, 2) } } |
    Format-Table -AutoSize
} finally {
  Pop-Location
}
