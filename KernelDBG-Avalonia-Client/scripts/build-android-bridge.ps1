param()

$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
$source = Join-Path $projectRoot 'native\bridge\bridge_main.cpp'
$output = Join-Path $projectRoot 'resources\android\arm64-v8a\akdbg-bridge'

$sdkCandidates = @(
    $env:ANDROID_SDK_ROOT,
    $env:ANDROID_HOME,
    $(if ($env:LOCALAPPDATA) { Join-Path $env:LOCALAPPDATA 'Android\Sdk' }),
    'D:\data\android-sdk'
) | Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Container) }

$ndkRoot = $null
foreach ($sdk in $sdkCandidates) {
    $ndkDirectory = Join-Path $sdk 'ndk'
    if (-not (Test-Path -LiteralPath $ndkDirectory -PathType Container)) { continue }
    $ndk = Get-ChildItem -LiteralPath $ndkDirectory -Directory |
        Sort-Object { try { [version]$_.Name } catch { [version]'0.0' } } -Descending |
        Select-Object -First 1
    if ($ndk) { $ndkRoot = $ndk.FullName; break }
}

if (-not $ndkRoot) { throw 'Android NDK was not found. Install NDK 27+ or set ANDROID_SDK_ROOT.' }
$compiler = Join-Path $ndkRoot 'toolchains\llvm\prebuilt\windows-x86_64\bin\clang++.exe'
if (-not (Test-Path -LiteralPath $compiler -PathType Leaf)) { throw "NDK compiler was not found: $compiler" }

$outputDirectory = Split-Path -Parent $output
New-Item -ItemType Directory -Path $outputDirectory -Force | Out-Null
$arguments = @(
    '--target=aarch64-linux-android29', '-std=c++20', '-O2', '-g', '-fPIE', '-pie',
    '-ffunction-sections', '-fdata-sections', '-fstack-protector-strong', '-D_FORTIFY_SOURCE=2',
    '-static-libstdc++', '-pthread', '-Wall', '-Wextra', '-Werror', '-Wl,--gc-sections',
    '-Wl,--build-id=sha1', $source, '-o', $output
)

& $compiler @arguments
if ($LASTEXITCODE -ne 0) { throw "Android bridge compilation failed with exit code $LASTEXITCODE" }
Write-Host "Built Android bridge: $output"
