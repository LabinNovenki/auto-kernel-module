param(
    [string]$OutputDirectory = 'generated/delivery-20260906',
    [string]$KernelModule = 'generated/kernel-tests/akdbg-abi10.ko',
    [switch]$SkipNative
)
$ErrorActionPreference = 'Stop'
$repositoryRoot = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $repositoryRoot
$deliveryDirectory = [IO.Path]::GetFullPath((Join-Path $repositoryRoot $OutputDirectory))
$modulePath = (Resolve-Path -LiteralPath $KernelModule).Path
New-Item -ItemType Directory -Force -Path $deliveryDirectory | Out-Null

function Invoke-Checked([string]$Executable, [string[]]$Arguments, [string]$LogName) {
    $commandPath = (Get-Command $Executable -ErrorAction Stop).Source
    $priorPreference = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        & $commandPath @Arguments 2>&1 | ForEach-Object { $_.ToString() } | Tee-Object -FilePath (Join-Path $deliveryDirectory $LogName)
        $commandExitCode = $LASTEXITCODE
    } finally { $ErrorActionPreference = $priorPreference }
    if ($commandExitCode -ne 0) { throw "$Executable failed with exit code $commandExitCode ($LogName)" }
}

if (!$SkipNative) {
    Invoke-Checked 'powershell.exe' @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File',
        'KernelDBG-Avalonia-Client/scripts/build-android-bridge.ps1') 'build-bridge.log'
}
Invoke-Checked 'python' @('scripts/check-kernel-codegen.py', $modulePath) 'kernel-codegen.log'
foreach ($application in @('client', 'mcp')) {
    $project = if ($application -eq 'client') { 'KernelDBG-Avalonia-Client/KernelDBG.Avalonia.Client.csproj' }
        else { 'KernelDBG-Avalonia-Client/Mcp/KernelDBG.Mcp.Server.csproj' }
    Invoke-Checked 'dotnet' @('publish', $project, '-c', 'Release', '-r', 'win-x64', '--self-contained', 'true',
        '-p:PublishSingleFile=false', '-p:SkipAndroidBridgeBuild=true', '-o', (Join-Path $deliveryDirectory $application)) "publish-$application.log"
}
Copy-Item -LiteralPath $modulePath -Destination 'android-kernel-debugger/akdbg.ko' -Force
Invoke-Checked 'app/KernelDBG/gradlew.bat' @('-p', 'app/KernelDBG', 'assembleDebug', 'testDebugUnitTest', '--console=plain') 'build-apk.log'
Copy-Item -LiteralPath $modulePath -Destination (Join-Path $deliveryDirectory 'akdbg-android16-6.12-abi10.ko') -Force
Copy-Item -LiteralPath 'KernelDBG-Avalonia-Client/resources/android/arm64-v8a/akdbg-bridge' -Destination (Join-Path $deliveryDirectory 'akdbg-bridge') -Force
Copy-Item -LiteralPath 'app/KernelDBG/app/build/outputs/apk/debug/app-debug.apk' -Destination (Join-Path $deliveryDirectory 'KernelDBG-1.1-debug.apk') -Force
Copy-Item -LiteralPath 'KernelDBG-Avalonia-Client/Mcp/README.md' -Destination (Join-Path $deliveryDirectory 'MCP-README.md') -Force
foreach ($directory in @('KernelDBG-Avalonia-Client/docs', 'KernelDBG-Avalonia-Client/Mcp/docs', 'KernelDBG-Avalonia-Client/Mcp/recipes')) {
    Copy-Item -LiteralPath $directory -Destination $deliveryDirectory -Recurse -Force
}
Write-Host "Delivery binaries: $deliveryDirectory"
Write-Host 'APK is development-signed; the .ko is built for the selected device kernel. Keep each Windows publish directory intact.'
