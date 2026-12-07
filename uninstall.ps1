<#
    uninstall.ps1 - remove the service, the agent task and (optionally) the registry
    changes and collected data.

    Needs an elevated prompt. By default it leaves ProgramData\CrashProtect alone,
    because the flight logs and incident reports are the point of having run it.
#>
[CmdletBinding()]
param(
    [switch]$Rollback,   # also undo the registry changes made by 'harden --apply'
    [switch]$PurgeData,  # also delete flight logs, reports and state
    [switch]$KeepFiles   # leave the installed folder on disk
)

$ErrorActionPreference = 'Stop'

<#
    Runs an external program without letting its stderr abort the script. Windows
    PowerShell 5.1 turns native stderr into a terminating error while
    ErrorActionPreference is Stop, and both schtasks and sc.exe report "not there"
    that way - which is the normal case when removing something twice.
#>
function Invoke-Native {
    param(
        [Parameter(Mandatory = $true)][string] $Exe,
        [string[]] $Arguments = @(),
        [switch]   $AllowFailure
    )
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = & $Exe @Arguments 2>&1
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prev
    }
    if ($code -ne 0 -and -not $AllowFailure) {
        $output | ForEach-Object { Write-Host ("    " + $_) -ForegroundColor Red }
        throw ("{0} {1} failed (exit {2})" -f $Exe, ($Arguments -join ' '), $code)
    }
    $script:LastNativeExit = $code
    return $output
}

$root = $PSScriptRoot

$serviceName = 'CrashProtect'
$taskName    = 'CrashProtect Agent'
$dataDir     = Join-Path $env:ProgramData 'CrashProtect'

<#
    Where the binaries actually are, asked of the SCM rather than assumed.

    This script runs from two places: the source tree, where the CLI sits in bin\,
    and the installed folder, where it sits beside this file. Guessing one of them
    means the registry rollback silently does nothing in the other - and rollback is
    the step that matters most, because it is what puts CrashDumpEnabled and the TDR
    timeouts back.
#>
$installDir = $null
$svcInfo = Get-CimInstance Win32_Service -Filter "Name='$serviceName'" -ErrorAction SilentlyContinue
if ($svcInfo -and $svcInfo.PathName) {
    $installDir = Split-Path ($svcInfo.PathName.Trim('"'))
}

$candidates = @()
if ($installDir) { $candidates += (Join-Path $installDir 'crashprotect.exe') }
$candidates += (Join-Path $root 'crashprotect.exe')
$candidates += (Join-Path $root 'bin\crashprotect.exe')

$cliExe = $null
foreach ($candidate in $candidates) {
    if (Test-Path $candidate) { $cliExe = $candidate; break }
}

$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "uninstall.ps1 needs an elevated prompt."
}

Write-Host ""
Write-Host "Crash_protect uninstall" -ForegroundColor Cyan
Write-Host ""

# --- registry first, while the CLI is still around to read rollback.json ----
if ($Rollback) {
    if ($cliExe) {
        Write-Host "  undoing registry changes using $cliExe" -ForegroundColor Gray
        Invoke-Native $cliExe @('harden', '--rollback') -AllowFailure | ForEach-Object { Write-Host $_ }
    } else {
        Write-Host "  cannot roll back: crashprotect.exe was not found" -ForegroundColor Yellow
        Write-Host "  tried: $($candidates -join ', ')" -ForegroundColor Yellow
    }
}

# --- agent ------------------------------------------------------------------
Get-Process -Name 'CrashProtectAgent' -ErrorAction SilentlyContinue | ForEach-Object {
    try { $_.Kill() } catch { }
}
Invoke-Native schtasks.exe @('/Delete', '/TN', $taskName, '/F') -AllowFailure | Out-Null
Write-Host "  agent stopped and its logon task removed" -ForegroundColor Green

# --- service ----------------------------------------------------------------
$svc = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
if ($svc) {
    if ($svc.Status -ne 'Stopped') {
        Stop-Service -Name $serviceName -Force -ErrorAction SilentlyContinue
        try { $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(20)) } catch { }
    }
    Invoke-Native sc.exe @('delete', $serviceName) -AllowFailure | Out-Null
    Write-Host "  service removed" -ForegroundColor Green
} else {
    Write-Host "  service was not installed" -ForegroundColor Gray
}

# --- event log source -------------------------------------------------------
try {
    if ([System.Diagnostics.EventLog]::SourceExists($serviceName)) {
        [System.Diagnostics.EventLog]::DeleteEventSource($serviceName)
        Write-Host "  event log source removed" -ForegroundColor Green
    }
} catch {
    Write-Host "  could not remove the event log source: $($_.Exception.Message)" -ForegroundColor Yellow
}

# --- installed folder -------------------------------------------------------
<#
    Removes the copy under Program Files, never a source tree.

    Two guards, because this is a recursive delete running as administrator:
    the folder has to be the one the SCM pointed at, and it must not contain a
    src\ or build.ps1 - which is what tells a packaged install apart from the
    checkout someone may have run Uninstall.cmd from by mistake.
#>
if ($KeepFiles) {
    Write-Host "  leaving the installed files alone (-KeepFiles)" -ForegroundColor Gray
} elseif (-not $installDir) {
    Write-Host "  no installed folder recorded by the service - nothing to remove" -ForegroundColor Gray
} elseif (-not (Test-Path $installDir)) {
    Write-Host "  $installDir is already gone" -ForegroundColor Gray
} elseif ((Test-Path (Join-Path $installDir 'src')) -or (Test-Path (Join-Path $installDir 'build.ps1'))) {
    Write-Host ""
    Write-Host "  Kept $installDir" -ForegroundColor Cyan
    Write-Host "  It looks like a source checkout, not an installed copy, so it was left in place."
} else {
    $self = [IO.Path]::GetFullPath($root).TrimEnd('\')
    $dir  = [IO.Path]::GetFullPath($installDir).TrimEnd('\')
    if ($self -eq $dir) {
        # Running from inside the folder being removed. Windows will not delete a
        # directory that a live process has as its working directory, and both this
        # PowerShell and the Uninstall.cmd waiting at its own pause are sitting in
        # it. So the job goes to a small script in TEMP, started detached, which
        # retries until the folder is gone and then removes itself.
        #
        # A real script rather than a cmd /c one-liner: command-line mode has no
        # labels, so a one-liner cannot loop properly, and the quoting of a nested
        # retry expression is the kind of thing that works until the path has a
        # space in it - which this path always does.
        $cleanup = Join-Path $env:TEMP 'crashprotect-cleanup.cmd'
        $script = @"
@echo off
rem  Written by Crash_protect's uninstaller. Removes the installed folder once
rem  the uninstaller's own window has closed, then deletes itself.
set TARGET=$installDir
set /a TRIES=0
:again
set /a TRIES+=1
ping -n 3 127.0.0.1 >nul
rmdir /s /q "%TARGET%" 2>nul
if not exist "%TARGET%" goto gone
if %TRIES% lss 30 goto again
exit /b 1
:gone
(goto) 2>nul & del "%~f0"
"@
        Set-Content -Path $cleanup -Value $script -Encoding ASCII
        Start-Process cmd.exe -ArgumentList '/c', $cleanup -WindowStyle Hidden | Out-Null
        Write-Host "  $installDir will be removed once this window is closed" -ForegroundColor Cyan
    } else {
        Remove-Item $installDir -Recurse -Force -ErrorAction SilentlyContinue
        if (Test-Path $installDir) {
            Write-Host "  could not fully delete $installDir - remove it by hand" -ForegroundColor Yellow
        } else {
            Write-Host "  $installDir deleted" -ForegroundColor Green
        }
    }
}

# --- data -------------------------------------------------------------------
if ($PurgeData) {
    if (Test-Path $dataDir) {
        Remove-Item $dataDir -Recurse -Force -ErrorAction SilentlyContinue
        Write-Host "  $dataDir deleted" -ForegroundColor Green
    }
} elseif (Test-Path $dataDir) {
    Write-Host ""
    Write-Host "  Kept $dataDir" -ForegroundColor Cyan
    Write-Host "  It holds the flight logs and incident reports. Delete it yourself, or"
    Write-Host "  re-run with -PurgeData."
}

Write-Host ""
if ($Rollback) {
    Write-Host "Done. Reboot once to return the registry settings to their previous behaviour." -ForegroundColor Green
} else {
    Write-Host "Done. Registry changes from 'harden --apply' are still in place;" -ForegroundColor Green
    Write-Host "re-run with -Rollback to undo them." -ForegroundColor Green
}
Write-Host ""
