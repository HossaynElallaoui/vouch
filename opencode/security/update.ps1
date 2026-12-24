$ErrorActionPreference = "Stop"

$base = Join-Path $env:USERPROFILE ".config\opencode"
$repos = @(
    @{ Name = "rifteo-skills";   Url = "https://github.com/Rifteo/skills.git" },
    @{ Name = "rifteo-contexts"; Url = "https://github.com/Rifteo/contexts.git" }
)

foreach ($repo in $repos) {
    $dir = Join-Path $base ("external\" + $repo.Name)
    if (Test-Path (Join-Path $dir ".git")) {
        Write-Host "Updating $($repo.Name)..."
        git -C $dir pull --ff-only
    } else {
        Write-Host "Cloning $($repo.Name)..."
        New-Item -ItemType Directory -Force (Split-Path $dir) | Out-Null
        git clone --depth 1 $repo.Url $dir
    }
}

python (Join-Path $base "security\rebuild-index.py")
Write-Host "Done. Restart OpenCode if skill or agent files changed."
