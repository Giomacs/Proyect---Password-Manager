# Run from any directory. Evidence is local, ignored by Git, and contains no vault reads.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $root
if (-not (Test-Path -LiteralPath 'SecurePasswordManager.sln')) { throw 'Solution not found.' }
if (-not (Get-Command dotnet -ErrorAction SilentlyContinue)) { throw '.NET SDK not found.' }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss-fff'
$out = Join-Path $root "TestResults/Checkpoint3-$stamp"
New-Item -ItemType Directory -Path $out -Force | Out-Null
$results = New-Object System.Collections.Generic.List[string]
function Invoke-Check([string]$name, [string[]]$arguments) {
    Write-Host "Running $name"
    $previous = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        & dotnet @arguments 2>&1 | Tee-Object -FilePath (Join-Path $out "$name.txt") | Out-Host
        $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = $previous }
    $results.Add("$name exit code: $code")
    return $code
}
$manifest = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'checkpoint3-source-manifest.json') | ConvertFrom-Json
$sha = [System.Security.Cryptography.SHA256]::Create()
$comparison = foreach ($property in $manifest.PSObject.Properties) {
    $path = Join-Path $root $property.Name
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { "MISSING $($property.Name)"; continue }
    $text = [IO.File]::ReadAllText($path).Replace("`r`n", "`n").Replace("`r", "`n")
    $hash = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($text))).Replace('-', '')
    if ($hash -eq $property.Value) { "MATCH $($property.Name)" } else { "DIFFERENT $($property.Name)" }
}
$sha.Dispose()
$comparison | Set-Content -LiteralPath (Join-Path $out 'source-comparison.txt') -Encoding UTF8
if (Get-Command git -ErrorAction SilentlyContinue) {
    & git rev-parse HEAD | Set-Content -LiteralPath (Join-Path $out 'git-commit.txt')
    & git status --short | Set-Content -LiteralPath (Join-Path $out 'git-status.txt')
}
try {
    [void](Invoke-Check '00-sdk' @('--version'))
    if ((Invoke-Check '01-restore' @('restore','SecurePasswordManager.sln')) -ne 0) { throw 'Restore failed.' }
    if ((Invoke-Check '02-build' @('build','SecurePasswordManager.sln','-c','Release','--no-incremental','--no-restore')) -ne 0) { throw 'Build failed.' }
    [void](Invoke-Check '03-tests' @('test','SecurePasswordManager.sln','-c','Release','--no-build','--no-restore','--logger','trx;LogFileName=checkpoint3.trx','--collect','XPlat Code Coverage','--results-directory',$out))
    [void](Invoke-Check '04-analyzers' @('format','analyzers','SecurePasswordManager.sln','--verify-no-changes','--severity','warn','--no-restore'))
    [void](Invoke-Check '05-dependencies' @('package','list','--project','SecurePasswordManager.sln','--vulnerable','--include-transitive'))
} finally {
    $results | Set-Content -LiteralPath (Join-Path $out 'command-status.txt') -Encoding UTF8
    Write-Host "Evidence: $out"
    Write-Host 'Inspect test counts, analyzer diagnostics and dependency advisories. Exit codes alone are not sufficient.'
}
