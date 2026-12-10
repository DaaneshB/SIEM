<#
.SYNOPSIS
    Create and populate a virtual environment for each of the three projects.

.DESCRIPTION
    One venv per project, not one shared: these are three separate
    repositories with three separate dependency sets, and a shared
    environment would hide a missing dependency in whichever project did not
    declare it.

    Each venv is created at <project>\.venv, which is what VS Code and most
    tooling look for, and is already gitignored in all three repositories.

    Idempotent -- safe to re-run after changing a dependency list.

.PARAMETER Recreate
    Delete each .venv and rebuild it from scratch.

.PARAMETER Test
    Also run each project's test suite after installing.

.EXAMPLE
    .\scripts\setup-venvs.ps1
.EXAMPLE
    .\scripts\setup-venvs.ps1 -Recreate -Test

.NOTES
    This folder is inside OneDrive. A venv is thousands of files with
    absolute paths baked in, so if OneDrive ever starts fighting a pip
    install -- locked files, or Files On-Demand dehydrating python.exe --
    exclude the three .venv folders from sync, or re-run with -Recreate.
#>
[CmdletBinding()]
param(
    [switch]$Recreate,
    [switch]$Test
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot

# Prefer the launcher, which picks a real CPython rather than the Microsoft
# Store stub that ships on a fresh Windows and cannot create a usable venv.
$python = $null
$pythonArgs = @()
foreach ($candidate in @('py', 'python', 'python3')) {
    $found = Get-Command $candidate -ErrorAction SilentlyContinue
    if ($found) {
        $verArgs = if ($candidate -eq 'py') { @('-3', '--version') } else { @('--version') }
        try {
            & $found.Source @verArgs *> $null
            if ($LASTEXITCODE -eq 0) {
                $python = $found.Source
                $pythonArgs = if ($candidate -eq 'py') { @('-3') } else { @() }
                break
            }
        } catch { }
    }
}
if (-not $python) {
    Write-Error "No working Python found. Install Python 3.10+ and re-run."
    exit 1
}
Write-Host "Using interpreter: $python $($pythonArgs -join ' ')" -ForegroundColor DarkGray

$projects = @(
    @{ Name = 'siem';    Dir = '.';       Install = @('-e', '.[dev,detect,dashboard]'); Checks = @('soc_core','yaml','flask','pytest') }
    @{ Name = 'ips';     Dir = 'IPS';     Install = @('-e', '.[dev,dashboard]');        Checks = @('scapy','flask','pytest','ahocorasick') }
    @{ Name = 'cli_lab'; Dir = 'CLI_lab'; Install = @('-e', '.[dev,dashboard]');        Checks = @('labctl','yaml','flask','pytest') }
)

$summary = @()
$failed = 0

foreach ($p in $projects) {
    $dir = Join-Path $root $p.Dir
    $venv = Join-Path $dir '.venv'
    Write-Host ""
    Write-Host "=== $($p.Name) ($($p.Dir)) ===" -ForegroundColor Cyan

    if (-not (Test-Path $dir)) {
        Write-Host "  SKIP: $dir does not exist" -ForegroundColor Yellow
        $summary += [pscustomobject]@{ Project = $p.Name; Status = 'MISSING'; Python = '-' }
        continue
    }

    if ($Recreate -and (Test-Path $venv)) {
        Write-Host "  removing existing .venv"
        Remove-Item -Recurse -Force $venv
    }

    if (-not (Test-Path $venv)) {
        Write-Host "  creating .venv"
        & $python @pythonArgs -m venv $venv
        if ($LASTEXITCODE -ne 0) {
            Write-Host "  FAILED to create the virtual environment" -ForegroundColor Red
            $summary += [pscustomobject]@{ Project = $p.Name; Status = 'VENV FAILED'; Python = '-' }
            $failed = 1
            continue
        }
    } else {
        Write-Host "  .venv already present"
    }

    $vpy = Join-Path $venv 'Scripts\python.exe'
    if (-not (Test-Path $vpy)) { $vpy = Join-Path $venv 'bin/python' }

    Write-Host "  upgrading pip"
    & $vpy -m pip install --disable-pip-version-check --upgrade pip

    Write-Host "  installing: $($p.Install -join ' ')"
    $installCode = 1
    Push-Location $dir
    try {
        & $vpy -m pip install --disable-pip-version-check @($p.Install)
        $installCode = $LASTEXITCODE
    } finally {
        Pop-Location
    }
    if ($installCode -ne 0) {
        Write-Host "  FAILED to install dependencies" -ForegroundColor Red
        $summary += [pscustomobject]@{ Project = $p.Name; Status = 'INSTALL FAILED'; Python = '-' }
        $failed = 1
        continue
    }

    Write-Host "  verifying imports: " -NoNewline
    $missing = @()
    foreach ($module in $p.Checks) {
        & $vpy -c "import $module" 2>$null
        if ($LASTEXITCODE -ne 0) { $missing += $module }
    }
    if ($missing.Count -gt 0) {
        Write-Host "MISSING $($missing -join ', ')" -ForegroundColor Red
        $summary += [pscustomobject]@{ Project = $p.Name; Status = 'IMPORTS FAILED'; Python = '-' }
        $failed = 1
        continue
    }
    Write-Host "ok" -ForegroundColor Green

    # pyahocorasick is optional in the IPS -- the matcher falls back to a
    # naive scan without it -- so a miss is a warning, never a failure.
    if ($p.Name -eq 'ips') {
        & $vpy -c "import ahocorasick" 2>$null
        if ($LASTEXITCODE -ne 0) {
            Write-Host "  note: pyahocorasick absent; the matcher will fall back to naive scanning" -ForegroundColor Yellow
        }
        Write-Host "  note: live packet capture also needs Npcap (https://npcap.com). The test" -ForegroundColor DarkGray
        Write-Host "        suite and the dashboard do not -- they read logs and synthetic traffic." -ForegroundColor DarkGray
    }

    $version = (& $vpy -c "import sys; print('%d.%d.%d' % sys.version_info[:3])")
    $summary += [pscustomobject]@{ Project = $p.Name; Status = 'ready'; Python = $version }

    # Point VS Code at this project's own interpreter. Written only when
    # absent, so a setting you have changed is never overwritten, and left
    # untracked because .vscode is gitignored -- it is editor state, not
    # project configuration.
    $vscode = Join-Path $dir '.vscode'
    $settings = Join-Path $vscode 'settings.json'
    if (-not (Test-Path $settings)) {
        New-Item -ItemType Directory -Force -Path $vscode | Out-Null
        @{
            'python.defaultInterpreterPath' = '${workspaceFolder}\.venv\Scripts\python.exe'
            'python.testing.pytestEnabled'  = $true
            'python.testing.pytestArgs'     = @('tests')
        } | ConvertTo-Json | Set-Content -Path $settings -Encoding UTF8
        Write-Host "  wrote .vscode\settings.json"
    }

    if ($Test) {
        Write-Host "  running the test suite"
        Push-Location $dir
        try {
            $env:IPS_SIEM_EMIT = '0'
            & $vpy -m pytest -q
            if ($LASTEXITCODE -ne 0) { $failed = 1 }
        } finally {
            Remove-Item Env:\IPS_SIEM_EMIT -ErrorAction SilentlyContinue
            Pop-Location
        }
    }
}

Write-Host ""
$summary | Format-Table -AutoSize

Write-Host @'
Activate, then run:

  SIEM       .\.venv\Scripts\Activate.ps1
             python -m pytest -q
             python scripts\preflight.py
             python -m soc_core.dashboard
             python tools\bench_store.py

  IPS        cd IPS; .\.venv\Scripts\Activate.ps1
             python -m pytest -q

  CLI_lab    cd CLI_lab; .\.venv\Scripts\Activate.ps1
             python -m pytest -q
             labctl --help

If activation is blocked, allow local scripts for your user once:
  Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
'@

exit $failed
