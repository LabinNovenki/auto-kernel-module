param([switch]$SkipKernelBuild)
$ErrorActionPreference = 'Stop'
$repositoryRoot = Split-Path -Parent $PSScriptRoot
$output = Join-Path $repositoryRoot 'generated/release'
New-Item -ItemType Directory -Force -Path $output | Out-Null

function Invoke-Checked([string]$Executable, [string[]]$Arguments, [string]$LogName) {
    $command = (Get-Command $Executable -ErrorAction Stop).Source
    $oldPreference = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        & $command @Arguments 2>&1 | ForEach-Object { $_.ToString() } | Tee-Object -FilePath (Join-Path $output $LogName)
        $exitCode = $LASTEXITCODE
    } finally { $ErrorActionPreference = $oldPreference }
    if ($exitCode -ne 0) { throw "$Executable exited $exitCode. See generated/release/$LogName and INSTALL_AGENT.md." }
}

Push-Location -LiteralPath $repositoryRoot
try {
    foreach ($name in @('python', 'dotnet', 'java', 'powershell.exe')) { Get-Command $name -ErrorAction Stop | Out-Null }
    if (!$env:ANDROID_SDK_ROOT -or !(Test-Path -LiteralPath $env:ANDROID_SDK_ROOT -PathType Container)) {
        throw 'Set ANDROID_SDK_ROOT to your Android SDK directory; see INSTALL_AGENT.md.'
    }
    if (!$SkipKernelBuild) {
        Invoke-Checked 'python' @('scripts/build-kernel-modules.py') 'build-kernels.log'
    }
    Invoke-Checked 'python' @('scripts/check-kernel-contracts.py', '--modules') 'kernel-contracts.log'
    $catalog = Get-Content -LiteralPath 'kernel-modules.json' -Raw -Encoding UTF8 | ConvertFrom-Json
    foreach ($module in $catalog.modules) {
        Invoke-Checked 'python' @('scripts/check-kernel-codegen.py', $module.module_file) "codegen-$($module.id).log"
    }
    Invoke-Checked 'powershell.exe' @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File',
        'KernelDBG-Avalonia-Client/scripts/build-android-bridge.ps1') 'build-bridge.log'
    # Run below global.json so SDK selection is identical on a clean clone.
    Push-Location -LiteralPath 'KernelDBG-Avalonia-Client'
    try {
        foreach ($app in @('client', 'mcp')) {
            $project = if ($app -eq 'client') { 'KernelDBG.Avalonia.Client.csproj' } else { 'Mcp/KernelDBG.Mcp.Server.csproj' }
            Invoke-Checked 'dotnet' @('publish', $project, '-c', 'Release', '-r', 'win-x64', '--self-contained', 'true',
                '-p:SkipAndroidBridgeBuild=true', '-o', (Join-Path $output $app)) "publish-$app.log"
        }
    } finally { Pop-Location }
    Invoke-Checked 'app/KernelDBG/gradlew.bat' @('-p', 'app/KernelDBG', 'assembleDebug', '--console=plain') 'build-app.log'
    foreach ($module in $catalog.modules) {
        $destination = Join-Path $output "kernels/$($module.id)"
        New-Item -ItemType Directory -Force -Path $destination | Out-Null
        Copy-Item -LiteralPath $module.module_file -Destination (Join-Path $destination 'akdbg.ko') -Force
    }
    Copy-Item -LiteralPath 'kernel-modules.json' -Destination $output -Force
    Copy-Item -LiteralPath 'app/KernelDBG/app/build/outputs/apk/debug/app-debug.apk' -Destination (Join-Path $output 'KernelDBG-1.3-debug.apk') -Force
    Write-Host "Build complete: $output. APK uses a local development signing key; device installation/verification remains required."
} finally { Pop-Location }
