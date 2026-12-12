param(
    [Parameter(Mandatory=$true)][string]$ProjectRoot,
    [Parameter(Mandatory=$true)][string]$PidFile,
    [switch]$DiagnosticOnly
)

$serverPath = Join-Path $ProjectRoot "local_validation\server.py"
$pythonPath = Join-Path $ProjectRoot ".venv_c_validation\Scripts\python.exe"
$expectedPorts = 18080,18443,18081
$loopbackAddress = "127.0.0.1"

function Get-ExactServerProcesses {
    Get-CimInstance Win32_Process -Filter "Name='python.exe'" -ErrorAction SilentlyContinue |
        Where-Object {
            $command = [string]$_.CommandLine
            $command.Contains($serverPath)
        }
}

function Get-LeafExactServerProcesses {
    $processes = @(Get-ExactServerProcesses)
    $parentIds = @($processes | ForEach-Object { [int]$_.ParentProcessId })
    @($processes | Where-Object { [int]$_.ProcessId -notin $parentIds })
}

$pidText = ""
$pidExists = Test-Path -LiteralPath $PidFile
if ($pidExists) {
    $rawPid = (Get-Content -LiteralPath $PidFile -Raw)
    $pidText = if ($null -eq $rawPid) { "" } else { $rawPid.Trim() }
}
$validPid = $pidText -match '^\d+$'
$recordedPid = if ($validPid) { [int]$pidText } else { $null }
$exactProcesses = @(Get-ExactServerProcesses)
$listeners = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
    Where-Object { $_.LocalPort -in $expectedPorts })
$listenerOwnedExactPids = @(
    $listeners |
        Where-Object { $_.OwningProcess -in @($exactProcesses | ForEach-Object { [int]$_.ProcessId }) } |
        ForEach-Object { [int]$_.OwningProcess } |
        Sort-Object -Unique
)

if ($DiagnosticOnly) {
    [pscustomobject]@{
        pid_file_exists = $pidExists
        pid_file_valid = $validPid
        recorded_pid = $recordedPid
        exact_server_process_count = $exactProcesses.Count
        exact_server_pids = @($exactProcesses | ForEach-Object { [int]$_.ProcessId })
        listener_ports = @($listeners | ForEach-Object { [int]$_.LocalPort } | Sort-Object -Unique)
        listener_addresses = @($listeners | ForEach-Object { [string]$_.LocalAddress } | Sort-Object -Unique)
        listener_owner_pids = @($listeners | ForEach-Object { [int]$_.OwningProcess } | Sort-Object -Unique)
    } | ConvertTo-Json -Compress
    exit 0
}

if (-not (Test-Path -LiteralPath $pythonPath)) {
    Write-Host "ERROR: Validation interpreter not found: $pythonPath"
    exit 2
}

if (@(Get-LeafExactServerProcesses).Count -gt 1) {
    $duplicateProcesses = @(Get-LeafExactServerProcesses)
    $pids = ($duplicateProcesses | ForEach-Object { [int]$_.ProcessId }) -join ","
    Write-Host "ERROR: Duplicate exact local validation server processes detected: $pids"
    Write-Host "Refusing to declare readiness or terminate any process."
    exit 3
}

if ($listenerOwnedExactPids.Count -gt 1) {
    $pids = ($listenerOwnedExactPids) -join ","
    Write-Host "ERROR: Duplicate local validation server processes detected: $pids"
    Write-Host "Refusing to start or terminate any process. Stop the exact server instance using stop_local_validation.bat."
    exit 3
}

if ($listenerOwnedExactPids.Count -eq 1) {
    $exactPid = [int]$listenerOwnedExactPids[0]
    if (-not $validPid -or $recordedPid -ne $exactPid) {
        Write-Host "ERROR: Existing local validation server process ownership cannot be established."
        Write-Host "Exact server PID: $exactPid. PID file: $(if ($pidExists) { $pidText } else { 'missing' })."
        Write-Host "Refusing to start or terminate any process."
        exit 3
    }
} elseif ($pidExists -and $validPid) {
    $owner = Get-CimInstance Win32_Process -Filter "ProcessId=$recordedPid" -ErrorAction SilentlyContinue
    if (-not $owner) {
        Write-Host "INFO: Removing stale PID file for process $recordedPid because it no longer exists."
        Remove-Item -LiteralPath $PidFile -Force -ErrorAction SilentlyContinue
        $pidExists = $false
        $validPid = $false
        $recordedPid = $null
    } elseif (-not ([string]$owner.CommandLine).Contains($serverPath)) {
        Write-Host "WARNING: PID file references PID $recordedPid, but that process is not the local validation server."
        Write-Host "Removing only the stale PID file; no process will be terminated."
        Remove-Item -LiteralPath $PidFile -Force -ErrorAction SilentlyContinue
        $pidExists = $false
        $validPid = $false
        $recordedPid = $null
    }
} elseif ($pidExists) {
    Write-Host "WARNING: PID file is malformed; removing only that local PID file."
    Remove-Item -LiteralPath $PidFile -Force -ErrorAction SilentlyContinue
    $pidExists = $false
}

$unexpectedListeners = @($listeners | Where-Object {
    $_.LocalAddress -ne $loopbackAddress
})
if ($unexpectedListeners.Count -gt 0) {
    Write-Host "ERROR: Expected validation ports are listening outside 127.0.0.1."
    exit 6
}

if ($listeners.Count -gt 0 -and $exactProcesses.Count -eq 0) {
    $ports = ($listeners | ForEach-Object { $_.LocalPort }) -join ","
    $owners = ($listeners | ForEach-Object { $_.OwningProcess }) -join ","
    Write-Host "ERROR: Orphan validation listeners detected on ports $ports owned by PID(s) $owners."
    Write-Host "Ownership cannot be established for the exact server.py process; refusing to start or terminate."
    exit 7
}

if ($exactProcesses.Count -eq 1 -and $listenerOwnedExactPids.Count -eq 0 -and $listeners.Count -eq 0) {
    $exactPid = [int]$exactProcesses[0].ProcessId
    Write-Host "ERROR: An exact local validation server process exists without any expected listeners (PID $exactPid)."
    Write-Host "Refusing to start a duplicate or claim readiness; inspect and stop only the verified server process."
    exit 6
}

$ifExact = if ($listenerOwnedExactPids.Count -eq 1) {
    Get-CimInstance Win32_Process -Filter ("ProcessId=" + $listenerOwnedExactPids[0]) -ErrorAction SilentlyContinue
} else { $null }
if ($ifExact) {
    $exactPid = [int]$ifExact.ProcessId
    $ownedListeners = @($listeners | Where-Object {
        $_.LocalAddress -eq $loopbackAddress -and $_.OwningProcess -eq $exactPid
    })
    $ownedPorts = @($ownedListeners | ForEach-Object { [int]$_.LocalPort } | Sort-Object -Unique)
    $missing = @($expectedPorts | Where-Object { $_ -notin $ownedPorts })
    if ($missing.Count -eq 0) {
        try {
            $response = Invoke-WebRequest -UseBasicParsing -Uri "http://127.0.0.1:18080/ok" -TimeoutSec 2
            if ($response.StatusCode -eq 200) {
                Write-Host "Local validation server is already running with verified ownership."
                Write-Host "HTTP  http://127.0.0.1:18080"
                Write-Host "HTTPS https://127.0.0.1:18443"
                Write-Host "TCP   127.0.0.1:18081"
                exit 0
            }
        } catch {
            Write-Host "ERROR: All listeners exist but HTTP readiness failed for the exact server process."
            exit 5
        }
        Write-Host "ERROR: HTTP readiness did not return status 200."
        exit 5
    }
    Write-Host "ERROR: Existing server owns only some expected listeners. Missing ports: $($missing -join ',')."
    exit 6
}

Set-Content -LiteralPath $PidFile -Encoding ASCII -Value "STARTING"
Start-Process -FilePath $pythonPath -ArgumentList $serverPath -PassThru -WindowStyle Hidden `
    -RedirectStandardOutput (Join-Path $ProjectRoot "local_validation\startup.log") `
    -RedirectStandardError (Join-Path $ProjectRoot "local_validation\startup-error.log") |
    ForEach-Object {
        Set-Content -LiteralPath $PidFile -Encoding ASCII -Value ([string]$_.Id)
        $newPid = [int]$_.Id
        for ($i = 0; $i -lt 40; $i++) {
            Start-Sleep -Milliseconds 250
            $proc = Get-CimInstance Win32_Process -Filter "ProcessId=$newPid" -ErrorAction SilentlyContinue
            $liveProcesses = @(Get-ExactServerProcesses)
            $liveListenersAll = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
                Where-Object { $_.LocalPort -in $expectedPorts })
            $liveOwnerPids = @(
                $liveListenersAll |
                    Where-Object { $_.OwningProcess -in @($liveProcesses | ForEach-Object { [int]$_.ProcessId }) } |
                    ForEach-Object { [int]$_.OwningProcess } |
                    Sort-Object -Unique
            )
            $liveLeafProcesses = @(Get-LeafExactServerProcesses)
            if ($liveLeafProcesses.Count -gt 1) {
                $duplicatePids = ($liveLeafProcesses | ForEach-Object { [int]$_.ProcessId }) -join ","
                Write-Host "ERROR: Duplicate exact local validation server processes appeared during startup: $duplicatePids."
                exit 3
            }
            if ($liveOwnerPids.Count -eq 0) {
                continue
            }
            if ($liveOwnerPids.Count -gt 1) {
                Write-Host "ERROR: Duplicate local validation server processes appeared during startup."
                exit 3
            }
            $livePid = [int]$liveOwnerPids[0]
            $liveListeners = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
                Where-Object {
                    $_.LocalAddress -eq $loopbackAddress -and
                    $_.LocalPort -in $expectedPorts -and
                    $_.OwningProcess -eq $livePid
                })
            $livePorts = @($liveListeners | ForEach-Object { [int]$_.LocalPort } | Sort-Object -Unique)
            $missing = @($expectedPorts | Where-Object { $_ -notin $livePorts })
            if ($missing.Count -eq 0) {
                try {
                    $response = Invoke-WebRequest -UseBasicParsing -Uri "http://127.0.0.1:18080/ok" -TimeoutSec 2
                    if ($response.StatusCode -eq 200) {
                        Set-Content -LiteralPath $PidFile -Encoding ASCII -Value ([string]$livePid)
                        Write-Host "Local validation server started successfully."
                        Write-Host "HTTP  http://127.0.0.1:18080"
                        Write-Host "HTTPS https://127.0.0.1:18443"
                        Write-Host "TCP   127.0.0.1:18081"
                        Write-Host "Closed-port probe: 127.0.0.1:18082"
                        exit 0
                    }
                } catch {}
            }
        }
        Write-Host "ERROR: Server did not reach a verified loopback-only ready state."
        Write-Host "PID $newPid, expected listeners 18080/18443/18081, owned by that exact server PID."
        exit 5
    }
