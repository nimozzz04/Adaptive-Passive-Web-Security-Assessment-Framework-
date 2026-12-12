param(
    [Parameter(Mandatory=$true)][string]$ProjectRoot,
    [Parameter(Mandatory=$true)][string]$PidFile
)

if (-not (Test-Path -LiteralPath $PidFile)) {
    Write-Host "Local validation server is not running (no PID file)."
    exit 0
}

$pidText = (Get-Content -LiteralPath $PidFile -Raw).Trim()
if ($pidText -notmatch '^\d+$') {
    Write-Host "ERROR: PID file contains an invalid value."
    exit 2
}

$serverPid = [int]$pidText
$serverPath = Join-Path $ProjectRoot "local_validation\server.py"
$proc = Get-CimInstance Win32_Process -Filter "ProcessId=$serverPid" -ErrorAction SilentlyContinue
if ($proc) {
    $commandLine = [string]$proc.CommandLine
    if (-not $commandLine.Contains($serverPath)) {
        Write-Host "ERROR: Refusing to stop a process that is not the exact local validation server."
        exit 3
    }
    Stop-Process -Id $serverPid -Force
}

Start-Sleep -Milliseconds 500
Remove-Item -LiteralPath $PidFile -Force -ErrorAction SilentlyContinue

$ports = 18080,18443,18081
$listeners = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
    Where-Object { $_.LocalPort -in $ports }
if ($listeners) {
    Write-Host "ERROR: The validation listener is still active."
    exit 4
}

Write-Host "Local validation server stopped and PID file removed."
