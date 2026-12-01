# Keep the WSL distro (and its systemd services sagedral-ml + sagedral-autotest)
# running in the background on Windows, also after a reboot.
#
# WSL stops an idle distro when no Windows-side process is attached to it
# (default ~15 s / 60 s). On Windows 11, %UserProfile%\.wslconfig
# `[general] instanceIdleTimeout=-1` is enough; on Windows 10 that setting may
# not be honoured, so this script keeps one hidden `sleep infinity` attached.
#
#   powershell -ExecutionPolicy Bypass -File scripts\autotest\wsl_keepalive.ps1 start         # now
#   powershell -ExecutionPolicy Bypass -File scripts\autotest\wsl_keepalive.ps1 install-task  # at every logon
#   ... status | stop | remove-task
param([string]$Action = "status", [string]$Distro = "Ubuntu")
$ErrorActionPreference = "Stop"
$TaskName = "SAGEDRAL-WSL-KeepAlive"
$Args = "-d $Distro --exec /bin/sleep infinity"

function Get-KeepAlive {
    Get-CimInstance Win32_Process -Filter "Name = 'wsl.exe'" |
        Where-Object { $_.CommandLine -like "*sleep infinity*" }
}

switch ($Action) {
    "start" {
        if (Get-KeepAlive) { "already running"; break }
        Start-Process -FilePath "wsl.exe" -ArgumentList $Args -WindowStyle Hidden
        Start-Sleep 3
        if (Get-KeepAlive) { "keep-alive started" } else { "failed to start keep-alive" }
    }
    "stop" {
        $p = Get-KeepAlive
        if ($p) { $p | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }; "stopped" } else { "not running" }
    }
    "status" {
        if (Get-KeepAlive) { "keep-alive: running" } else { "keep-alive: not running" }
        $t = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        if ($t) { "logon task: $($t.State)" } else { "logon task: not installed" }
    }
    "install-task" {
        $a = New-ScheduledTaskAction -Execute "wsl.exe" -Argument $Args
        $tr = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
        $s = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 99 -RestartInterval (New-TimeSpan -Minutes 1)
        $pr = New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType Interactive -RunLevel Limited
        Register-ScheduledTask -TaskName $TaskName -Action $a -Trigger $tr -Settings $s -Principal $pr -Force | Out-Null
        Start-ScheduledTask -TaskName $TaskName
        "logon task '$TaskName' installed and started"
    }
    "remove-task" {
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
        "removed"
    }
    default { "usage: start | stop | status | install-task | remove-task" }
}
