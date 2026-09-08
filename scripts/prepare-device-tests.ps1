$ErrorActionPreference = 'Stop'
if ($env:AKDBG_DEVICE_TESTS -ne '1') { throw 'Device tests require AKDBG_DEVICE_TESTS=1' }
$repositoryRoot = Split-Path -Parent $PSScriptRoot
$sdkCandidates = @($env:ANDROID_SDK_ROOT, $env:ANDROID_HOME, "$env:LOCALAPPDATA/Android/Sdk", 'D:/data/android-sdk') |
    Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Container) }
$ndk = $null
foreach ($sdk in $sdkCandidates) {
    $candidate = Get-ChildItem -LiteralPath (Join-Path $sdk 'ndk') -Directory -ErrorAction SilentlyContinue |
        Sort-Object { try { [version]$_.Name } catch { [version]'0.0' } } -Descending | Select-Object -First 1
    if ($candidate) { $ndk = $candidate.FullName; break }
}
if (!$ndk) { throw 'Android NDK is required for device test targets' }
$env:AKDBG_ADB_PATH = Join-Path $sdk 'platform-tools/adb.exe'
$compiler = Join-Path $ndk 'toolchains/llvm/prebuilt/windows-x86_64/bin/clang.exe'
$symbols = Join-Path $ndk 'toolchains/llvm/prebuilt/windows-x86_64/bin/llvm-nm.exe'
$output = Join-Path $repositoryRoot 'generated/device-tests'
New-Item -ItemType Directory -Force -Path $output | Out-Null
$target = Join-Path $output 'akdbg-trace-target'
& $compiler '--target=aarch64-linux-android29' '-O2' '-g' '-fPIE' '-pie' '-pthread' '-Wall' '-Wextra' '-Werror' `
    (Join-Path $repositoryRoot 'KernelDBG-Avalonia-Client/Tests/Native/trace_target.c') '-o' $target
if ($LASTEXITCODE -ne 0) { throw 'Trace target compilation failed' }
$symbol = & $symbols '--defined-only' $target | Select-String '\btrace_checkpoint$' | Select-Object -First 1
if (!$symbol) { throw 'Trace checkpoint symbol not found' }
$env:AKDBG_TRACE_TARGET_RVA = '0x' + ($symbol.Line.Trim() -split '\s+')[0]
$counterSymbol = & $symbols '--defined-only' $target | Select-String '\bshared_counter$' | Select-Object -First 1
if (!$counterSymbol) { throw 'Shared counter symbol not found' }
$env:AKDBG_TRACE_COUNTER_RVA = '0x' + ($counterSymbol.Line.Trim() -split '\s+')[0]
$env:AKDBG_TRACE_TARGET_LOCAL = $target
$env:AKDBG_TRACE_TARGET_REMOTE = '/data/local/tmp/akdbg-trace-target'
Write-Host "Prepared device target at $target, checkpoint RVA $env:AKDBG_TRACE_TARGET_RVA"
