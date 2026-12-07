<#
    Test-Privileged.ps1 - run the three code paths that need real privilege.

    Needs an elevated prompt. The agent-launch test additionally needs LocalSystem,
    because WTSQueryUserToken requires SeTcbPrivilege and an elevated administrator
    does not hold it. The only way to get that context without installing the service
    is a scheduled task registered to run as SYSTEM, which is what -AsSystem does: it
    creates one, runs it, reads the log it leaves behind, and deletes it again.

    Nothing runs unless you name it.

      -Agent              start the session agent as LocalSystem (harmless)
      -Shutdown           request a reboot 60s out, then cancel it (no restart)
      -Gpu <text>         disable and re-enable adapters matching <text>
      -AsSystem           run the chosen tests as LocalSystem instead of as you

    Examples
      .\tools\Test-Privileged.ps1 -Agent -AsSystem
      .\tools\Test-Privileged.ps1 -Shutdown -AsSystem
      .\tools\Test-Privileged.ps1 -Gpu NVIDIA
#>
[CmdletBinding()]
param(
    [switch]$Agent,
    [switch]$Shutdown,
    [string]$Gpu,
    [switch]$AsSystem
)

$ErrorActionPreference = 'Stop'

<#
    Runs an external program without letting its stderr abort the script.

    In Windows PowerShell 5.1 - which is what a right-click "Run as administrator"
    usually gives you - a native command that writes to stderr becomes a terminating
    error while ErrorActionPreference is Stop. schtasks reports ordinary conditions
    that way, such as deleting a task that was never there, so the plain call pattern
    silently killed this script before it had registered anything.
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

$root   = Split-Path $PSScriptRoot -Parent
$cli    = Join-Path $root 'bin\crashprotect.exe'
$taskName = 'CrashProtect PrivilegedTest'
$logPath  = Join-Path $env:ProgramData 'CrashProtect\privileged-test.log'

$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Test-Privileged.ps1 needs an elevated prompt. Right-click PowerShell and choose 'Run as administrator'."
}
if (-not (Test-Path $cli)) { throw "missing $cli - run .\build.ps1 first" }

# --- build the argument list ------------------------------------------------
$testArgs = @('selftest', '--privileged')
if ($Agent)    { $testArgs += '--agent' }
if ($Shutdown) { $testArgs += '--shutdown' }
if ($Gpu)      { $testArgs += @('--gpu', $Gpu) }

if ($testArgs.Count -eq 2) {
    Write-Host ""
    Write-Host "Nothing named, so nothing will run." -ForegroundColor Yellow
    & $cli @testArgs
    exit 0
}

$testArgs += @('--log', $logPath)

Write-Host ""
Write-Host "Crash_protect privileged test" -ForegroundColor Cyan
Write-Host ("  as            {0}" -f $(if ($AsSystem) { 'LocalSystem (via a temporary scheduled task)' } else { $id.Name }))
Write-Host ("  tests         {0}" -f (($testArgs | Where-Object { $_ -like '--*' -and $_ -ne '--privileged' -and $_ -ne '--log' }) -join ' '))
if ($Gpu)      { Write-Host "  NOTE: the screen may go black for a few seconds" -ForegroundColor Yellow }
if ($Shutdown) { Write-Host "  NOTE: a reboot is requested then cancelled. If the cancel ever fails," -ForegroundColor Yellow
                 Write-Host "        run  shutdown /a  to stop it." -ForegroundColor Yellow }
Write-Host ""

if (Test-Path $logPath) { Remove-Item -LiteralPath $logPath -Force }

# --- run --------------------------------------------------------------------
if (-not $AsSystem) {
    Invoke-Native $cli $testArgs -AllowFailure | ForEach-Object { Write-Host $_ }
    $code = $script:LastNativeExit
    Write-Host ""
    Write-Host ("exit {0}" -f $code) -ForegroundColor $(if ($code -eq 0) { 'Green' } else { 'Red' })
    exit $code
}

# SYSTEM context: a scheduled task is the only way there without installing a service.
#
# The command goes into a .cmd wrapper rather than straight into /TR. schtasks
# mangles nested double quotes in /TR, which silently produced a task that
# registered and ran but never started the executable.
$wrapper = Join-Path $env:TEMP 'crashprotect-privileged-test.cmd'
$quoted  = ($testArgs | ForEach-Object { if ($_ -match '[ "]') { '"' + $_ + '"' } else { $_ } }) -join ' '
@(
    '@echo off'
    'cd /d "' + $root + '"'
    '"' + $cli + '" ' + $quoted
    'exit /b %ERRORLEVEL%'
) | Set-Content -LiteralPath $wrapper -Encoding ASCII
Write-Host ("  wrapper       {0}" -f $wrapper) -ForegroundColor Gray

Invoke-Native schtasks.exe @('/Delete', '/TN', $taskName, '/F') -AllowFailure | Out-Null
Invoke-Native schtasks.exe @('/Create', '/TN', $taskName, '/TR', $wrapper,
                             '/SC', 'ONCE', '/ST', '23:59', '/RU', 'SYSTEM',
                             '/RL', 'HIGHEST', '/F') | Out-Null
Write-Host "  task registered to run as SYSTEM" -ForegroundColor Gray

Invoke-Native schtasks.exe @('/Run', '/TN', $taskName) | Out-Null
Write-Host "  running..." -ForegroundColor Gray

# The task is detached, so wait for the log rather than for a process.
$deadline = (Get-Date).AddSeconds(90)
while (-not (Test-Path $logPath) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 500 }
if (Test-Path $logPath) {
    # Give it a moment to finish writing.
    Start-Sleep -Seconds 1
    Write-Host ""
    Get-Content $logPath | ForEach-Object {
        $colour = 'Gray'
        if ($_ -match '^\s*ok ')     { $colour = 'Green' }
        if ($_ -match 'FAIL|\*\*\*') { $colour = 'Red' }
        if ($_ -match '^==|^RESULT') { $colour = 'Cyan' }
        Write-Host $_ -ForegroundColor $colour
    }
} else {
    Write-Host "  no log appeared within 90s - the task may have been blocked" -ForegroundColor Red
}

# Always report what the task itself thought, so a silent failure is visible.
Invoke-Native schtasks.exe @('/Query', '/TN', $taskName, '/V', '/FO', 'LIST') -AllowFailure |
    Select-String "Last Run Time|Last Result|Status|Run As User" |
    ForEach-Object { Write-Host ("  " + $_.ToString().Trim()) -ForegroundColor DarkGray }

Invoke-Native schtasks.exe @('/Delete', '/TN', $taskName, '/F') -AllowFailure | Out-Null
Remove-Item -LiteralPath $wrapper -Force -ErrorAction SilentlyContinue
Write-Host ""
Write-Host "  task removed" -ForegroundColor Gray
Write-Host ("  log kept at {0}" -f $logPath) -ForegroundColor Gray
Write-Host ""
