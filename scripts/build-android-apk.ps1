param(
  [ValidateSet("debug", "release")]
  [string]$Profile = "debug",
  [string[]]$Abis = @("arm64-v8a")
)

$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$androidSdk = if ($env:ANDROID_HOME) { $env:ANDROID_HOME } else { Join-Path $env:LOCALAPPDATA "Android\Sdk" }
$ndkDir = if ($env:NDK_HOME) {
  $env:NDK_HOME
} else {
  $cand = Get-ChildItem (Join-Path $androidSdk "ndk") -Directory | Sort-Object Name -Descending | Select-Object -First 1
  if (-not $cand) { throw "No Android NDK found under $androidSdk\ndk" }
  $cand.FullName
}
$llvmBin = Join-Path $ndkDir "toolchains\llvm\prebuilt\windows-x86_64\bin"

Push-Location $repoRoot
try {
  Write-Host "[1/4] Building React + TypeScript frontend (dist/)..."
  npm run build
  if ($LASTEXITCODE -ne 0) { throw "npm run build failed" }

  $abiTargets = @{
    "arm64-v8a" = @{ rustTarget = "aarch64-linux-android"; clang = "aarch64-linux-android24-clang.cmd"; gradleArch = "Arm64" }
    "x86_64"    = @{ rustTarget = "x86_64-linux-android";  clang = "x86_64-linux-android24-clang.cmd";  gradleArch = "X86_64" }
  }

  $abiList = @($Abis | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })

  $cargoArgs = @("build", "--manifest-path", "src-tauri\Cargo.toml")
  if ($Profile -eq "release") { $cargoArgs += "--release" }

  foreach ($abi in $abiList) {
    $spec = $abiTargets[$abi]
    if (-not $spec) { throw "Unsupported ABI: $abi" }
    $target = $spec.rustTarget
    $envKey = $target.Replace("-", "_")
    $envLinkerKey = "CARGO_TARGET_" + $envKey.ToUpperInvariant() + "_LINKER"
    Set-Item -Path "Env:CC_$envKey" -Value (Join-Path $llvmBin $spec.clang)
    Set-Item -Path "Env:AR_$envKey" -Value (Join-Path $llvmBin "llvm-ar.exe")
    Set-Item -Path "Env:$envLinkerKey" -Value (Join-Path $llvmBin $spec.clang)

    Write-Host "[2/4] Compiling Rust library for $target ($Profile)..."
    & cargo @cargoArgs --target $target
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed for $target" }

    $profileDir = if ($Profile -eq "release") { "release" } else { "debug" }
    $soSrc = Join-Path $repoRoot "target\$target\$profileDir\libdevchat_desktop_lib.so"
    $jniDestDir = Join-Path $repoRoot "src-tauri\gen\android\app\src\main\jniLibs\$abi"
    New-Item -ItemType Directory -Force -Path $jniDestDir | Out-Null
    Copy-Item -Force $soSrc (Join-Path $jniDestDir "libdevchat_desktop_lib.so")
  }

  $env:ANDROID_HOME = $androidSdk
  $env:NDK_HOME = $ndkDir
  $androidDir = Join-Path $repoRoot "src-tauri\gen\android"
  Push-Location $androidDir
  try {
    Write-Host "[3/4] Assembling Android APK ($Profile)..."
    $gradleCap = if ($Profile -eq "release") { "Release" } else { "Debug" }
    if ($abiList.Count -eq 1 -and $abiList[0] -eq "arm64-v8a") {
      .\gradlew.bat "assembleArm64$gradleCap" "-x" "rustBuildArm64$gradleCap" "--console=plain"
    } elseif ($abiList.Count -eq 1 -and $abiList[0] -eq "x86_64") {
      .\gradlew.bat "assembleX86_64$gradleCap" "-x" "rustBuildX86_64$gradleCap" "--console=plain"
    } else {
      .\gradlew.bat "assembleUniversal$gradleCap" `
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

  Write-Host "[4/4] Done! Output APKs:"
  Get-ChildItem -Recurse (Join-Path $repoRoot "src-tauri\gen\android\app\build\outputs\apk") -Filter "*.apk" |
    Select-Object FullName, Length
} finally {
  Pop-Location
}
