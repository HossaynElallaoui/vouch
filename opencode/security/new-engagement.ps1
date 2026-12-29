param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string]$Name,

    [ValidateSet("engagement", "site")]
    [string]$Scope = "engagement",

    [string]$Root = ""
)

$ErrorActionPreference = "Stop"

if (-not $Root) {
    if ($env:VOUCH_PROGRAMS_DIR) { $Root = $env:VOUCH_PROGRAMS_DIR }
    elseif ($env:SECURITY_ENGAGEMENTS_DIR) { $Root = $env:SECURITY_ENGAGEMENTS_DIR }
    else {
        $desktop = Join-Path $env:USERPROFILE "Desktop\bug bounty programes"
        if (Test-Path $desktop) { $Root = $desktop }
        else { $Root = Join-Path $env:USERPROFILE "security-engagements" }
    }
}

$root = [System.IO.Path]::GetFullPath($Root)
$template = Join-Path $root "_template"
if (-not (Test-Path $template)) {
    $legacyTemplate = Join-Path $env:USERPROFILE "security-engagements\_template"
    if (Test-Path $legacyTemplate) { $template = $legacyTemplate }
}
$dest = Join-Path $root $Name

if ($Name -match '[\\/:*?"<>|]') { throw "Program name contains invalid characters: $Name" }
if (-not (Test-Path $template)) { throw "Template not found: $template (also looked in $env:USERPROFILE\security-engagements\_template)" }
if (Test-Path $dest) { throw "Program already exists: $dest" }

New-Item -ItemType Directory -Force -Path $root | Out-Null
Copy-Item $template $dest -Recurse

$siteScope = Join-Path $dest "scope-site.md"
if ($Scope -eq "site") {
    Copy-Item $siteScope (Join-Path $dest "scope.md") -Force
}
Remove-Item $siteScope -Force

$date = Get-Date -Format "yyyy-MM-dd"
$utf8 = New-Object System.Text.UTF8Encoding($false)

Get-ChildItem $dest -Recurse -File | ForEach-Object {
    $text = [System.IO.File]::ReadAllText($_.FullName)
    $text = $text.Replace("{{NAME}}", $Name).Replace("{{DATE}}", $date)
    [System.IO.File]::WriteAllText($_.FullName, $text, $utf8)
}

$vouch = Get-Command vouch -ErrorAction SilentlyContinue
if ($vouch) {
    & vouch init --workspace $dest | Out-Null
    if ($LASTEXITCODE -ne 0) { Write-Host "Warning: vouch init failed for $dest" }
    else {
        Write-Host "Initialized vouch ledger: $dest\.vouch"
        & vouch pipeline init --workspace $dest --name $Name | Out-Null
        if ($LASTEXITCODE -ne 0) {
            Write-Host "Warning: pipeline init failed for $dest (fill scope.md, then run: vouch pipeline init --workspace `"$dest`")"
        } else {
            Write-Host "Initialized pipeline program: $dest\.vouch\pipeline"
        }
    }
} else {
    Write-Host "Note: vouch is not on PATH; run vouch init --workspace <program> before testing."
}

Write-Host "Created program: $dest (scope form: $Scope)"
Write-Host "Next: fill in scope.md and confirm authorization before testing."
