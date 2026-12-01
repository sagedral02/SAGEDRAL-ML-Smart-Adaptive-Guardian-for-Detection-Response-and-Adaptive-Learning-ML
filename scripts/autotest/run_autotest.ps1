# Windows background runner for the SAGEDRAL-ML autotest.
#   powershell -ExecutionPolicy Bypass -File scripts\autotest\run_autotest.ps1 once
#   ... start | stop | status | install-task | remove-task
param([string]$Action = "once", [int]$Interval = 120)
$ErrorActionPreference = "Stop"
$Repo = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
Set-Location $Repo
$Py = Join-Path $Repo "venv\Scripts\python.exe"
if (-not (Test-Path $Py)) { $Py = (Get-Command python).Source }
$Script = Join-Path $Repo "scripts\autotest\autotest.py"
$Out = Join-Path $Repo "testing-reports"
New-Item -ItemType Directory -Force -Path $Out | Out-Null
$PidFile = Join-Path $Out ".autotest.pid"
$WatchArgs = @($Script, "--watch", "$Interval", "--auto-pull", "--push")

switch ($Action) {
  "once"   { & $Py $Script --push }
  "start"  {
    if ((Test-Path $PidFile) -and (Get-Process -Id (Get-Content $PidFile) -ErrorAction SilentlyContinue)) { "already running"; break }
    $p = Start-Process -FilePath $Py -ArgumentList $WatchArgs -WindowStyle Hidden -PassThru `
         -RedirectStandardOutput (Join-Path $Out "daemon.out") -RedirectStandardError (Join-Path $Out "daemon.err")
    $p.Id | Set-Content $PidFile; "started pid $($p.Id)"
  }
  "stop"   { if (Test-Path $PidFile) { Stop-Process -Id (Get-Content $PidFile) -Force -ErrorAction SilentlyContinue; Remove-Item $PidFile; "stopped" } else { "not running" } }
  "status" { if ((Test-Path $PidFile) -and (Get-Process -Id (Get-Content $PidFile) -ErrorAction SilentlyContinue)) { "running pid $(Get-Content $PidFile)" } else { "not running" }
             if (Test-Path "$Out\GAPS.log") { Get-Content "$Out\GAPS.log" -TotalCount 3 } }
  "install-task" {
    $a = New-ScheduledTaskAction -Execute $Py -Argument ($WatchArgs -join " ") -WorkingDirectory $Repo
    $t = New-ScheduledTaskTrigger -AtLogOn
    $s = New-ScheduledTaskSettingsSet -RestartCount 99 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero)
    Register-ScheduledTask -TaskName "SAGEDRAL-Autotest" -Action $a -Trigger $t -Settings $s -Force | Out-Null
    Start-ScheduledTask -TaskName "SAGEDRAL-Autotest"; "task installed + started"
  }
  "remove-task" { Unregister-ScheduledTask -TaskName "SAGEDRAL-Autotest" -Confirm:$false; "removed" }
  default  { "usage: once|start|stop|status|install-task|remove-task" }
}
