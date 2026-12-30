<#
.SYNOPSIS
    Install `ida-cli.exe`, its slim stdlib Python worker, and the unified Skill.

.DESCRIPTION
    Copies the compiled release binary (`rust\target\release\ida-cli.exe`) and
    `worker\` scripts into `$BinDir` (default: `$env:USERPROFILE\.local\bin`),
    and installs the unified `ida-assistant` Skill into `$env:USERPROFILE\.agents\skills\ida-assistant`
    (discovered automatically by agents supporting the `~/.agents/skills/` convention).
#>
param(
    [string]$BinDir = (Join-Path $env:USERPROFILE ".local\bin"),
    [string]$SkillsDir = (Join-Path $env:USERPROFILE ".agents\skills\ida-assistant"),
    [switch]$Build
)

$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$exeSrc = Join-Path $repoRoot "rust\target\release\ida-cli.exe"
$workerSrc = Join-Path $repoRoot "worker"
$skillSrc = Join-Path $repoRoot "skills\ida-assistant\SKILL.md"

if ($Build -or -not (Test-Path $exeSrc)) {
    Push-Location (Join-Path $repoRoot "rust")
    try {
        cargo build --release
        if ($LASTEXITCODE -ne 0) { throw "cargo build --release failed" }
    } finally {
        Pop-Location
    }
}

# Stop existing daemon cleanly before replacing the binary.
$exeDst = Join-Path $BinDir "ida-cli.exe"
if (Test-Path $exeDst) {
    $prevPref = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        & $exeDst daemon stop 2>&1 | Out-Null
    } finally {
        $ErrorActionPreference = $prevPref
    }
    Start-Sleep -Milliseconds 200
}

New-Item -ItemType Directory -Force -Path $BinDir | Out-Null
$sameExe = (Test-Path $exeDst) -and ((Get-FileHash -LiteralPath $exeSrc -Algorithm SHA256).Hash -eq (Get-FileHash -LiteralPath $exeDst -Algorithm SHA256).Hash)
if (-not $sameExe) {
    Copy-Item -LiteralPath $exeSrc -Destination $exeDst -Force
}

$workerDst = Join-Path $BinDir "ida-cli-worker"
New-Item -ItemType Directory -Force -Path $workerDst | Out-Null
foreach ($name in @("__init__.py", "idalib_worker.py", "ida_read_ops.py", "ida_edit_ops.py", "ida_batch_exit.py")) {
    Copy-Item -LiteralPath (Join-Path $workerSrc $name) -Destination (Join-Path $workerDst $name) -Force
}

New-Item -ItemType Directory -Force -Path $SkillsDir | Out-Null
Copy-Item -LiteralPath $skillSrc -Destination (Join-Path $SkillsDir "SKILL.md") -Force

Write-Host "Installed ida-cli:"
Write-Host "  binary : $exeDst ($([math]::Round((Get-Item $exeDst).Length / 1KB, 1)) KB)"
Write-Host "  worker : $workerDst"
Write-Host "  skill  : $SkillsDir\SKILL.md"
