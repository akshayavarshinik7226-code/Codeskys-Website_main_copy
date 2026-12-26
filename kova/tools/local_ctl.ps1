# Local Codeskys server control for START-CODESKYS.bat / STOP-CODESKYS.bat.
#   status  exit 0 = Codeskys answers on the port, 1 = the port is free, 2 = another program holds the port
#   wait    wait up to 60 s for /api/health; exit 0 when it answers, 1 with diagnostics when it does not
#   stop    stop the Codeskys server (its window, launcher and interpreter) and the function runner, nothing else
#   runner  start the function runner (infra\functions\runner.py) on 127.0.0.1 if instance-local\functions.env exists;
#           exit 0 when it answers /health, 1 when it does not start
param([Parameter(Mandatory)][ValidateSet("status", "wait", "stop", "runner")][string]$Action, [int]$Port = 5000)
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$PidFile = Join-Path $Root "instance-local\codeskys.pid"
$Health = "http://127.0.0.1:$Port/api/health"

function Test-Health {
    try { $null = Invoke-WebRequest -UseBasicParsing -TimeoutSec 3 $Health; return $true } catch { return $false }
}
function Get-Listener {
    Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1
}
# Every process of the Codeskys server: the window's cmd, the venv launcher and the interpreter all carry
# tools\local_server.py in their command line.
function Get-ServerProcesses {
    @(Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like "*tools\local_server.py*" })
}

# The runner executes students' functions in locked-down containers (no network, read-only, user nobody).
# It is started with a cleared environment: only what Windows and the Docker CLI need plus its own token,
# so none of the website's secrets (SMTP, database admin URLs, encryption key) exist in its process.
$FnEnv = Join-Path $Root "instance-local\functions.env"
function Get-RunnerProcesses {
    @(Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like "*infra\functions\runner.py*" })
}
function Read-EnvFile($path) {
    $vals = @{}
    foreach ($line in Get-Content $path) {
        if ($line -match '^\s*([A-Z_][A-Z0-9_]*)=(.*)$') { $vals[$Matches[1]] = $Matches[2].Trim() }
    }
    $vals
}

switch ($Action) {
    "runner" {
        if (-not (Test-Path $FnEnv)) { Write-Host "Functions: instance-local\functions.env not found - functions are unavailable."; exit 1 }
        $cfg = Read-EnvFile $FnEnv
        $url = $cfg["KOVA_FUNCTIONS_RUNNER_URL"]
        try { $null = Invoke-WebRequest -UseBasicParsing -TimeoutSec 3 "$url/health"; Write-Host "Functions: runner already running at $url"; exit 0 } catch {}
        $fnPort = ([Uri]$url).Port
        $si = New-Object System.Diagnostics.ProcessStartInfo
        $si.FileName = Join-Path $env:SystemRoot "System32\cmd.exe"
        $log = Join-Path $Root "instance-local\functions-runner.log"
        $py = Join-Path $Root ".venv\Scripts\python.exe"
        $si.Arguments = "/c `"`"$py`" -I `"$Root\infra\functions\runner.py`" --bind 127.0.0.1 --port $fnPort > `"$log`" 2>&1`""
        $si.UseShellExecute = $false
        $si.CreateNoWindow = $true
        $keep = "PATH", "SystemRoot", "SystemDrive", "windir", "ComSpec", "PATHEXT", "TEMP", "TMP", "USERPROFILE", "HOMEDRIVE", "HOMEPATH",
                "LOCALAPPDATA", "APPDATA", "ProgramData", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE"
        $si.EnvironmentVariables.Clear()
        foreach ($k in $keep) { $v = [Environment]::GetEnvironmentVariable($k); if ($v) { $si.EnvironmentVariables[$k] = $v } }
        $si.EnvironmentVariables["CODESKYS_RUNNER_TOKEN"] = $cfg["KOVA_FUNCTIONS_RUNNER_TOKEN"]
        $null = [System.Diagnostics.Process]::Start($si)
        # The first start pulls the runtime images (python:3.12-alpine, node:20-alpine).
        for ($i = 0; $i -lt 300; $i++) {
            Start-Sleep -Seconds 1
            try { $null = Invoke-WebRequest -UseBasicParsing -TimeoutSec 3 "$url/health"; Write-Host "Functions: runner started at $url"; exit 0 } catch {}
            if ($i -gt 5 -and -not (Get-RunnerProcesses | Where-Object Name -eq "python.exe")) { break }
        }
        Write-Host "Functions: the runner did not start. See instance-local\functions-runner.log"
        exit 1
    }
    "status" {
        if (Test-Health) { exit 0 }
        $l = Get-Listener
        if ($l) {
            $p = Get-CimInstance Win32_Process -Filter "ProcessId=$($l.OwningProcess)"
            Write-Host "Port $Port is already used by another program: $($p.Name) (PID $($l.OwningProcess))."
            Write-Host "Close that program, or stop it with: taskkill /PID $($l.OwningProcess)"
            exit 2
        }
        exit 1
    }
    "wait" {
        for ($i = 0; $i -lt 60; $i++) {
            if (Test-Health) { exit 0 }
            if ($i -gt 5 -and -not (Get-ServerProcesses | Where-Object Name -eq "python.exe")) {
                Write-Host "The Codeskys server stopped during startup. Its error is shown in the 'Codeskys server' window."
                exit 1
            }
            Start-Sleep -Seconds 1
        }
        Write-Host "Codeskys did not answer on $Health within 60 seconds. See the 'Codeskys server' window."
        exit 1
    }
    "stop" {
        $fn = Get-RunnerProcesses
        $fnIds = $fn.ProcessId
        foreach ($p in $fn | Where-Object { $fnIds -notcontains $_.ParentProcessId }) {
            & taskkill.exe /PID $p.ProcessId /T /F | Out-Null
        }
        $procs = Get-ServerProcesses
        if (-not $procs) {
            Remove-Item $PidFile -ErrorAction SilentlyContinue
            Write-Host "Codeskys is not running."
            exit 0
        }
        # Stop each top-most server process with its children (taskkill /T), so no window or launcher is left behind.
        $ids = $procs.ProcessId
        foreach ($p in $procs | Where-Object { $ids -notcontains $_.ParentProcessId }) {
            & taskkill.exe /PID $p.ProcessId /T /F | Out-Null
        }
        Start-Sleep -Seconds 1
        Remove-Item $PidFile -ErrorAction SilentlyContinue
        if (Get-ServerProcesses) { Write-Host "Some Codeskys processes could not be stopped."; exit 1 }
        Write-Host "Codeskys stopped."
        exit 0
    }
}
