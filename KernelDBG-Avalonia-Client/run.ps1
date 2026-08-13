param(
    [ValidateSet('Debug', 'Release')]
    [string]$Configuration = 'Debug'
)

$ErrorActionPreference = 'Stop'
$projectRoot = $PSScriptRoot
$systemDotnet = Get-Command dotnet.exe -ErrorAction SilentlyContinue
$localDotnet = Join-Path $env:USERPROFILE '.dotnet\dotnet.exe'
$dotnet = if ($systemDotnet) { $systemDotnet.Source } elseif (Test-Path -LiteralPath $localDotnet -PathType Leaf) { $localDotnet } else { 'dotnet.exe' }

Push-Location $projectRoot
try {
    & $dotnet run --project .\KernelDBG.Avalonia.Client.csproj --configuration $Configuration
    if ($LASTEXITCODE -ne 0) { throw "KernelDBG Avalonia client exited with code $LASTEXITCODE" }
}
finally {
    Pop-Location
}
