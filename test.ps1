param(
    [ValidateSet('Debug', 'Release', 'Both')][string]$Configuration = 'Both',
    [switch]$SkipNative,
    [switch]$BuildKernel,
    [string]$KernelEnvironment = 'android16-6.12'
)

$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
$resultRoot = Join-Path $PSScriptRoot ('generated/test-results/' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
New-Item -ItemType Directory -Path $resultRoot -Force | Out-Null

function Invoke-Checked([string]$Executable, [string[]]$Arguments, [string]$LogName) {
    $commandPath = (Get-Command $Executable -ErrorAction Stop).Source
    $priorPreference = $ErrorActionPreference
    try {
        # Windows PowerShell turns native stderr (including adb progress) into
        # ErrorRecord objects. Only the native exit code decides success.
        $ErrorActionPreference = 'Continue'
        & $commandPath @Arguments 2>&1 | ForEach-Object { $_.ToString() } | Tee-Object -FilePath (Join-Path $resultRoot $LogName)
        $commandExitCode = $LASTEXITCODE
    } finally { $ErrorActionPreference = $priorPreference }
    if ($commandExitCode -ne 0) { throw "$Executable failed with exit code $commandExitCode ($LogName)" }
}

if (!$SkipNative) {
    Invoke-Checked 'powershell.exe' @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File',
        'KernelDBG-Avalonia-Client/scripts/build-android-bridge.ps1') 'build-bridge.log'
    $nativeTest = Join-Path $PSScriptRoot 'KernelDBG-Avalonia-Client/native/bridge/tests/run-tests.ps1'
    Invoke-Checked 'powershell.exe' @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $nativeTest) 'native-tests.log'
}

if ($BuildKernel) {
    Invoke-Checked 'python' @('compile_client.py', 'android-kernel-debugger', '--env', $KernelEnvironment,
        '--output', (Join-Path $resultRoot 'akdbg.ko')) 'build-kernel.log'
    Invoke-Checked 'python' @('scripts/check-kernel-codegen.py', (Join-Path $resultRoot 'akdbg.ko')) 'kernel-codegen.log'
}

if ($env:AKDBG_DEVICE_TESTS -eq '1') {
    $env:AKDBG_BRIDGE_PATH = Join-Path $PSScriptRoot 'KernelDBG-Avalonia-Client/resources/android/arm64-v8a/akdbg-bridge'
    $env:AKDBG_TEST_RESULTS = $resultRoot
    & (Join-Path $PSScriptRoot 'scripts/prepare-device-tests.ps1')
    if ($env:AKDBG_KERNEL_TESTS -eq '1') {
        Invoke-Checked 'python' @('scripts/run-kernel-tests.py') 'kernel-tests.log'
    }
}

$configurations = if ($Configuration -eq 'Both') { @('Debug', 'Release') } else { @($Configuration) }
foreach ($config in $configurations) {
    foreach ($project in @('Tests/KernelDBG.Avalonia.Client.Tests.csproj', 'Mcp.Tests/KernelDBG.Mcp.Server.Tests.csproj')) {
        $label = if ($project.StartsWith('Mcp')) { 'mcp' } else { 'client' }
        Invoke-Checked 'dotnet' @('test', "KernelDBG-Avalonia-Client/$project", '-c', $config,
            '-p:SkipAndroidBridgeBuild=true', '--logger', "trx;LogFileName=$label-$config.trx",
            '--results-directory', $resultRoot) "$label-$config.log"
    }
}
Write-Host "Test results: $resultRoot"
