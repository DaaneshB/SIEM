<#
.SYNOPSIS
    Start the whole SOC platform: collector, dashboard, and both sensors.

.DESCRIPTION
    Six processes, started in an order that matters:

      1. soc-ingest listen     the collector, TCP 5140, writes the event store
      2. soc-ingest backfill    the bundled sample logs, so the dashboard has
                                history under "All time" (they are from July)
      3. soc-dashboard          HTTP 5100, reads the store
      4. labctl watch           CLI_lab's live push -- follows the access log
                                and pushes each request to the collector
      5. soc-ingest tail        the IPS log -> the store
      6. traffic                ipsd playing a recorded capture, and labctl's
                                simulator writing an access log

    The collector goes first because the sensors push fire-and-forget: start a
    sensor before the collector is listening and those events are simply gone.

    Most attacks in the capture come from the three addresses that labctl's
    simulator also uses, so some appear on BOTH sensors -- which is what the
    correlation view exists to find.

.PARAMETER Duration
    Seconds to send traffic for. 0 means run until you stop the stack.

.PARAMETER Rate
    Packets (ipsd) and requests (labctl) per second. Default 8.

.PARAMETER NoTraffic
    Start the collector and dashboard only. Use this with real labctl targets.

.PARAMETER Fresh
    Delete the event store first, for a clean run.

.EXAMPLE
    .\scripts\run-stack.ps1
.EXAMPLE
    .\scripts\run-stack.ps1 -Fresh -Rate 20
.EXAMPLE
    .\scripts\run-stack.ps1 -NoTraffic        # then watch a real target: RUNBOOK.md, section 5

.NOTES
    Live packet capture is NOT part of this: ipsd finds real alerts in
    recorded packets, and blocks nothing. To watch a real lab target, use
    -NoTraffic and IPS\tools\watch_lab.py.
#>
[CmdletBinding()]
param(
    [double]$Duration = 0,
    [double]$Rate = 8,
    [switch]$NoTraffic,
    [switch]$Fresh
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot

# One environment variable needs care here, and getting it wrong is silent.
#
# SOC_IPS_LOG_TZ tells the IPS mapper how to read naive timestamps. The
# BUNDLED SAMPLE logs are written in UTC, so backfilling them needs
# SOC_IPS_LOG_TZ=UTC -- which is what the README shows. The LIVE log that
# ipsd writes uses naive local time, so it needs the default, 'local'.
#
# Setting UTC globally, as the first version of this script did, applies the
# sample-log rule to the live log: on a machine at UTC-8 every live event
# lands eight hours in the past, and `soc-ingest health` reports a sensor
# that is receiving traffic right now as "stale". Nothing errors. The
# dashboard just quietly shows the wrong times.
#
# So it is set per command, not for the whole script.
$env:SOC_INGEST_HOST  = '127.0.0.1'
$env:SOC_INGEST_PORT  = '5140'
$env:SOC_STORE_PATH   = Join-Path $root 'soc_events.db'
$env:LABCTL_ACCESS_LOG = Join-Path $root 'lab-access.log'
$ipsLog = Join-Path $root 'ips_events.log'

$siemPy = Join-Path $root '.venv\Scripts\python.exe'
$ipsd   = Join-Path $root 'IPS\ipsd\target\release\ipsd.exe'
$labPy  = Join-Path $root 'CLI_lab\.venv\Scripts\python.exe'

foreach ($pair in @(@{P=$siemPy;N='root'}, @{P=$labPy;N='CLI_lab'})) {
    if (-not (Test-Path $pair.P)) {
        Write-Error "No virtual environment for $($pair.N). Run .\scripts\setup-venvs.ps1 first."
        exit 1
    }
}
if (-not $NoTraffic) {
    # Every time, or an old ipsd would play on after a change to its source.
    # Without a change it takes a second.
    if (Get-Command cargo -ErrorAction SilentlyContinue) {
        Write-Host "building ipsd (a minute or two the first time)"
        Push-Location (Join-Path $root 'IPS\ipsd')
        try { cargo build --release --locked --quiet --target-dir target } finally { Pop-Location }
        if ($LASTEXITCODE -ne 0) { exit 1 }
    } elseif (-not (Test-Path $ipsd)) {
        Write-Error "ipsd is not built, and there is no cargo to build it. Install Rust from https://rustup.rs, or use -NoTraffic."
        exit 1
    }
}

if ($Fresh) {
    Write-Host "clearing the event store and sensor logs" -ForegroundColor DarkGray
    Remove-Item -Force -ErrorAction SilentlyContinue `
        $env:SOC_STORE_PATH, "$($env:SOC_STORE_PATH)-wal", "$($env:SOC_STORE_PATH)-shm", `
        $env:LABCTL_ACCESS_LOG, $ipsLog
}
foreach ($f in @($env:LABCTL_ACCESS_LOG, $ipsLog)) {
    if (-not (Test-Path $f)) { New-Item -ItemType File -Path $f -Force | Out-Null }
}

$procs = @()
function Start-Step($name, $exe, $arguments, $workdir) {
    Write-Host ("  {0,-22} " -f $name) -NoNewline
    # -NoNewWindow so every process writes into THIS console. The first
    # version used -WindowStyle Minimized, which meant a process that died
    # on startup took its error message with it: the dashboard would simply
    # never answer and there was nothing on screen explaining why.
    # Start-Process joins the arguments without quoting them.
    $quoted = $arguments | ForEach-Object { if ("$_" -match '\s') { "`"$_`"" } else { "$_" } }
    $p = Start-Process -FilePath $exe -ArgumentList $quoted -WorkingDirectory $workdir `
                       -PassThru -NoNewWindow
    Write-Host "pid $($p.Id)" -ForegroundColor Green
    return $p
}

try {
    Write-Host ""
    Write-Host "1. collector" -ForegroundColor Cyan
    # First, and nothing else until it is listening: the sensors push
    # fire-and-forget, so anything emitted before this binds is lost.
    $procs += Start-Step 'soc-ingest listen' $siemPy @('-m','soc_core.ingest','--db',$env:SOC_STORE_PATH,'listen') $root
    Start-Sleep -Seconds 2

    Write-Host ""
    Write-Host "2. sample history" -ForegroundColor Cyan
    # Idempotent: event ids are derived from content, so re-running this on
    # every start adds nothing the second time.
    $env:SOC_IPS_LOG_TZ = 'UTC'          # the bundled samples are UTC
    & $siemPy -m soc_core.ingest --db $env:SOC_STORE_PATH backfill --source ips --path (Join-Path $root 'samples\ips_events.log')
    & $siemPy -m soc_core.ingest --db $env:SOC_STORE_PATH backfill --source labctl --path (Join-Path $root 'samples\access.log') --target juice-shop
    Remove-Item Env:\SOC_IPS_LOG_TZ -ErrorAction SilentlyContinue   # live logs are local

    Write-Host ""
    Write-Host "3. dashboard + sensor feeds" -ForegroundColor Cyan
    $procs += Start-Step 'soc-dashboard' $siemPy @('-m','soc_core.dashboard') $root
    $procs += Start-Step 'labctl watch' $labPy @('-m','labctl.cli','watch','--target','juice-shop') (Join-Path $root 'CLI_lab')
    $procs += Start-Step 'soc-ingest tail (IPS)' $siemPy @('-m','soc_core.ingest','--db',$env:SOC_STORE_PATH,'tail','--source','ips','--path',$ipsLog) $root
    Start-Sleep -Seconds 2

    if (-not $NoTraffic) {
        Write-Host ""
        Write-Host "4. traffic" -ForegroundColor Cyan
        $simArgs = @('--rate', $Rate, '--duration', $Duration, '--seed', '11')
        $env:IPS_LOG_FILE = $ipsLog
        $demoArgs = @('demo', '--pcap', 'demo\traffic.pcap', '--rate', $Rate)
        if ($Duration -gt 0) { $demoArgs += @('--seconds', $Duration) }
        $procs += Start-Step 'ipsd demo' $ipsd $demoArgs (Join-Path $root 'IPS')
        # It would outlive this script, and the next ipsd or IPS test run from
        # this window would write into the log the SIEM reads.
        Remove-Item Env:\IPS_LOG_FILE
        $procs += Start-Step 'CLI_lab simulator' $labPy (@('tools\lab_traffic_simulator.py') + $simArgs + @('--log-file', $env:LABCTL_ACCESS_LOG)) (Join-Path $root 'CLI_lab')
    }

    # Don't print a URL that may not answer. Poll the port and say which it
    # is, because "the link won't open" is otherwise indistinguishable from
    # "the dashboard crashed on startup".
    Write-Host ""
    Write-Host "5. checking the dashboard is listening" -ForegroundColor Cyan
    $ready = $false
    foreach ($attempt in 1..20) {
        try {
            $probe = Invoke-WebRequest -Uri 'http://127.0.0.1:5100/api/stats' `
                        -UseBasicParsing -TimeoutSec 2
            if ($probe.StatusCode -eq 200) { $ready = $true; break }
        } catch { Start-Sleep -Milliseconds 500 }
    }
    if ($ready) {
        Write-Host "  /api/stats -> 200 OK" -ForegroundColor Green
    } else {
        Write-Host "  NOT LISTENING on 127.0.0.1:5100 after 10s." -ForegroundColor Red
        Write-Host "  The dashboard process failed to start. Its error is above." -ForegroundColor Red
        Write-Host "  To see it on its own:" -ForegroundColor Yellow
        Write-Host "    .\.venv\Scripts\python.exe -m soc_core.dashboard"
    }

    Write-Host ""
    Write-Host "  Dashboard:  http://127.0.0.1:5100" -ForegroundColor Yellow
    Write-Host "  Collector:  127.0.0.1:5140"
    Write-Host "  Store:      $($env:SOC_STORE_PATH)"
    Write-Host ""
    Write-Host "  Ctrl+C here stops everything."
    if ($NoTraffic) {
        Write-Host ""
        Write-Host "  No synthetic traffic. For real targets (needs Docker):"
        Write-Host "    cd CLI_lab; .\.venv\Scripts\labctl.exe up juice-shop; cd .."
        Write-Host "    .\.venv\Scripts\python.exe IPS\tools\watch_lab.py juice-shop"
        Write-Host "  and, in another window:"
        Write-Host "    cd CLI_lab; .\.venv\Scripts\labctl.exe attack juice-shop"
    }
    Write-Host ""

    while ($true) {
        Start-Sleep -Seconds 5
        $alive = @($procs | Where-Object { -not $_.HasExited })
        if ($alive.Count -eq 0) { Write-Host "all processes exited"; break }
    }
}
finally {
    Write-Host ""
    Write-Host "stopping" -ForegroundColor DarkGray
    foreach ($p in $procs) {
        if (-not $p.HasExited) {
            try { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } catch { }
        }
    }
    Write-Host "Event store kept at $($env:SOC_STORE_PATH) -- inspect it with:"
    Write-Host "  .\.venv\Scripts\python.exe -m soc_core.ingest stats"
    Write-Host "  .\.venv\Scripts\python.exe -m soc_core.ingest correlate"
}
