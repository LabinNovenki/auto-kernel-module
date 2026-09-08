param()
$ErrorActionPreference = 'Stop'
$clientRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..\..'))
$repoRoot = Split-Path -Parent $clientRoot
$sdkCandidates = @($env:ANDROID_SDK_ROOT, $env:ANDROID_HOME, $(if ($env:LOCALAPPDATA) { Join-Path $env:LOCALAPPDATA 'Android\Sdk' }), 'D:\data\android-sdk') | Where-Object { $_ -and (Test-Path -LiteralPath $_) }
$ndk = $null
foreach ($sdk in $sdkCandidates) {
    $directory = Join-Path $sdk 'ndk'
    if (Test-Path -LiteralPath $directory) {
        $ndk = Get-ChildItem -LiteralPath $directory -Directory | Sort-Object { try { [version]$_.Name } catch { [version]'0.0' } } -Descending | Select-Object -First 1
        if ($ndk) { break }
    }
}
if (-not $ndk) { throw 'Android NDK is required for the native protocol test build.' }
$compiler = Join-Path $ndk.FullName 'toolchains\llvm\prebuilt\windows-x86_64\bin\clang++.exe'
$directory = Join-Path $repoRoot '.trace-test-bin\native'
New-Item -ItemType Directory -Path $directory -Force | Out-Null
$output = Join-Path $directory 'akdbg-bridge-tests'
$source = Join-Path $clientRoot 'native\bridge\bridge_main.cpp'
& $compiler '--target=aarch64-linux-android29' '-std=c++20' '-O2' '-fPIE' '-pie' '-static-libstdc++' '-pthread' '-Wall' '-Wextra' '-Werror' '-DAKDBG_BRIDGE_SELF_TEST' $source '-o' $output
if ($LASTEXITCODE -ne 0) { throw 'Native regression test compilation failed.' }
Write-Host "Native regression binary compiled: $output"
if ($env:AKDBG_DEVICE_TESTS -ne '1') {
    Write-Host 'Native runtime tests skipped: set AKDBG_DEVICE_TESTS=1 to execute the no-driver self-test on Android.'
    return
}
$adb = Join-Path $sdkCandidates[0] 'platform-tools\adb.exe'
$serialArgs = @()
if ($env:AKDBG_DEVICE_SERIAL) { $serialArgs = @('-s', $env:AKDBG_DEVICE_SERIAL) }
$remote = '/data/local/tmp/akdbg-bridge-regression-tests'
& $adb @serialArgs push $output $remote
if ($LASTEXITCODE -ne 0) { throw 'Native test upload failed.' }
try {
    & $adb @serialArgs shell chmod 700 $remote
    & $adb @serialArgs shell $remote
    if ($LASTEXITCODE -ne 0) { throw 'Native trace regression failed.' }
} finally {
    & $adb @serialArgs shell rm -f $remote
}
