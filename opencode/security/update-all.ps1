$ErrorActionPreference = "Continue"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path

& (Join-Path $here "update.ps1")

Write-Host "Updating Kali packages..."
wsl -d kali-linux -u root -e bash -lc "export DEBIAN_FRONTEND=noninteractive; apt-get update -y; apt-get install --only-upgrade -y seclists subfinder naabu dnsx katana httpx-toolkit nuclei trivy gitleaks"

Write-Host "Updating nuclei templates..."
wsl -d kali-linux -e bash -lc "if [ -d ~/.local/nuclei-templates/.git ]; then git -C ~/.local/nuclei-templates pull --ff-only; else nuclei -update-templates; fi"

Write-Host "Done."
