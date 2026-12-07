<#
    install.ps1 - copy Crash_protect into Program Files, then register the watchdog
    service and the session agent from there.

    Needs an elevated prompt. Installs in Observe mode: the watchdog detects and
    records but takes no action until config.json says Recover. That is deliberate -
    give it a day or two of real use first, confirm it never cries wolf, and only
    then hand it the authority to act.

    Why it copies rather than registering in place:

      * A service binPath is absolute and permanent. Pointed at a folder on the
        Desktop it breaks the moment that folder is renamed, moved or deleted, and
        it carries a username in the path, so the same install cannot be reproduced
        on another machine.
      * Anything a LocalSystem service loads must not be writable by ordinary
        users. A Desktop folder is writable by its owner, so replacing
        CrashProtectSvc.exe there is a local privilege escalation. Program Files is
        admin-only by default, and this script sets that explicitly anyway.

    Use -InPlace to keep the old behaviour while developing.
#>
[CmdletBinding()]
param(
    [switch]$Harden,          # also apply the registry escape hatches
    [switch]$Tdr,             # with -Harden: raise the GPU timeout too
    [switch]$NoFastStartup,   # with -Harden: disable Fast Startup
    [switch]$Recover,         # install straight into Recover mode (not recommended)

    # Where the binaries live once installed. Must not be writable by non-admins.
    [string]$InstallDir = (Join-Path $env:ProgramFiles 'Crash_protect'),

    # Register the service from this folder instead of copying anywhere. For
    # development only: see the note at the top of this file.
    [switch]$InPlace,

    # Replace the installed binaries with the ones built here and restart, without
    # touching the service registration, the logon task or config.json. This is
    # what Rebuild.cmd uses after a build.
    [switch]$Refresh
)

$ErrorActionPreference = 'Stop'

<#
    Runs an external program without letting its stderr abort the script.

    In Windows PowerShell 5.1 - which is what a right-click "Run as administrator"
    usually gives you - a native command that writes to stderr becomes a terminating
    error while ErrorActionPreference is Stop. Both schtasks and sc.exe report
    ordinary conditions that way: deleting a task or service that is not there. The
    plain call pattern therefore aborted a first-time install right after the service
    was created, leaving no failure actions, no logon task and nothing started.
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

$serviceName = 'CrashProtect'
$taskName    = 'CrashProtect Agent'
$dataDir     = Join-Path $env:ProgramData 'CrashProtect'

$source    = $PSScriptRoot
$sourceBin = Join-Path $source 'bin'

if ($InPlace) { $InstallDir = $source }
$targetBin  = if ($InPlace) { $sourceBin } else { $InstallDir }

$svcExe   = Join-Path $targetBin 'CrashProtectSvc.exe'
$agentExe = Join-Path $targetBin 'CrashProtectAgent.exe'
$cliExe   = Join-Path $targetBin 'crashprotect.exe'

function Step($text) { Write-Host "  $text" -ForegroundColor Gray }
function Ok($text)   { Write-Host "  $text" -ForegroundColor Green }
function Warn($text) { Write-Host "  $text" -ForegroundColor Yellow }

function Assert-Elevated {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole(
            [Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "install.ps1 needs an elevated prompt. Right-click PowerShell and choose 'Run as administrator'."
    }
}

<# Stops both processes so their files can be replaced. #>
function Stop-Everything {
    $svc = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
    if ($svc -and $svc.Status -ne 'Stopped') {
        Stop-Service -Name $serviceName -Force -ErrorAction SilentlyContinue
        try { $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(20)) } catch { }
    }
    Get-Process -Name 'CrashProtectAgent' -ErrorAction SilentlyContinue |
        ForEach-Object { try { $_.Kill() } catch { } }
    Start-Sleep -Milliseconds 700
}

<#
    Everything a target machine needs. Deliberately a list rather than a wildcard:
    an installed folder should contain what it needs to run, repair and remove
    itself, and nothing that happens to be sitting in the source tree.
#>
function Copy-Payload {
    if (Test-Path $InstallDir) {
        # A previous install can leave files that cannot be overwritten - a half
        # finished run, or an ACL that grants nobody anything. Taking ownership and
        # clearing explicit entries first means a repair install always gets to
        # proceed instead of failing on the first Copy-Item.
        Invoke-Native takeown.exe @('/F', $InstallDir, '/R', '/D', 'Y') -AllowFailure | Out-Null
        Invoke-Native icacls.exe @($InstallDir, '/reset', '/T', '/C') -AllowFailure | Out-Null
    }

    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

    $wanted = @('.exe', '.dll', '.pdb', '.json')
    $binFiles = Get-ChildItem $sourceBin -File |
                Where-Object { $wanted -contains $_.Extension.ToLowerInvariant() }
    foreach ($f in $binFiles) {
        Copy-Item $f.FullName (Join-Path $InstallDir $f.Name) -Force
    }

    # The uninstaller and a repair install have to work from the installed copy
    # alone, because the folder this was run from may well be gone by then.
    foreach ($name in @('install.ps1', 'uninstall.ps1', 'Install.cmd', 'Uninstall.cmd',
                        'Status.cmd', 'config.json', 'README.md')) {
        $src = Join-Path $source $name
        if (Test-Path $src) { Copy-Item $src (Join-Path $InstallDir $name) -Force }
    }

    Ok "copied $($binFiles.Count) binaries and the support scripts to $InstallDir"
}

<#
    Explicit, inheritance-free rights on the install folder.

    The service runs as LocalSystem and loads CrashProtect.Common.dll from here, so
    write access for ordinary users would be a local privilege escalation. Program
    Files already gets this right by inheritance; setting it outright means a custom
    -InstallDir on a user-writable path cannot quietly be weaker.
#>
function Protect-InstallDir {
    # Ownership first, and this is not a formality.
    #
    # An owner always holds WRITE_DAC implicitly, whatever the DACL says, so an
    # owner who is an ordinary user can simply grant themselves write access again.
    # The installer runs elevated but as a human account, so without this the owner
    # of everything here is that account.
    Invoke-Native icacls.exe @($InstallDir, '/setowner', '*S-1-5-32-544', '/T', '/C') -AllowFailure | Out-Null

    # Children next: drop any explicit entries of their own so they take whatever
    # the folder hands down.
    Invoke-Native icacls.exe @($InstallDir, '/reset', '/T', '/C') -AllowFailure | Out-Null

    # Then the folder's own ACL, marked inheritable - and deliberately WITHOUT /T.
    #
    # (OI) and (CI) are inheritance flags: they describe what children should get,
    # not what the thing itself grants. Applied to a file - which is what /T does -
    # icacls writes them as an inherit-only entry, and an inherit-only entry grants
    # nothing at all on the file that carries it. The first version of this function
    # had /T, and the result was an install folder whose own binaries could not be
    # read by anybody, including the installer two lines later.
    Invoke-Native icacls.exe @($InstallDir, '/inheritance:r',
        '/grant:r', '*S-1-5-32-544:(OI)(CI)(F)',    # BUILTIN\Administrators - full
        '/grant:r', '*S-1-5-18:(OI)(CI)(F)',        # NT AUTHORITY\SYSTEM - full
        '/grant:r', '*S-1-5-32-545:(OI)(CI)(RX)'    # BUILTIN\Users - read + execute
        ) -AllowFailure | Out-Null

    # Prove a file in there can actually be opened, rather than trusting that the
    # flags meant what they looked like. This is the check that would have caught
    # the bug above before it locked anyone out.
    try {
        [IO.File]::OpenRead($cliExe).Dispose()

        # Readable is only half of it. The point of this function is that nobody
        # outside Administrators and SYSTEM can WRITE here, so check that too -
        # the installer runs elevated and cannot try it as an ordinary user, but it
        # can read back who was granted what.
        $acl = Get-Acl $InstallDir
        # TrustedInstaller is Windows' own servicing identity and is already
        # SYSTEM-equivalent; flagging it would be noise, not a finding.
        $allowed = @('BUILTIN\Administrators', 'NT AUTHORITY\SYSTEM', 'NT SERVICE\TrustedInstaller')
        $writers = @($acl.Access | Where-Object {
            $_.AccessControlType -eq 'Allow' -and
            ($_.FileSystemRights -band [Security.AccessControl.FileSystemRights]::WriteData) -ne 0 -and
            ($allowed -notcontains $_.IdentityReference.Value)
        })

        if ($acl.Owner -ne 'BUILTIN\Administrators') {
            Warn "owner is $($acl.Owner), not BUILTIN\Administrators - an owner can always grant itself write access"
        }
        if ($writers.Count -gt 0) {
            Warn "these can still write to $InstallDir :"
            $writers | ForEach-Object { Warn "    $($_.IdentityReference.Value)" }
            Warn "a LocalSystem service loads its code from here, so that is a way to run code as SYSTEM"
        } else {
            Ok "permissions set and verified: only administrators and SYSTEM may write, users may only run"
        }
    } catch {
        Warn "the new permissions made $cliExe unreadable - restoring inherited ones"
        Invoke-Native icacls.exe @($InstallDir, '/reset', '/T', '/C') -AllowFailure | Out-Null
        Invoke-Native icacls.exe @($InstallDir, '/inheritance:e') -AllowFailure | Out-Null
        try {
            [IO.File]::OpenRead($cliExe).Dispose()
            Warn "recovered: the folder now uses the permissions it inherits from its parent"
        } catch {
            throw "cannot read $cliExe even after restoring inherited permissions: $($_.Exception.Message)"
        }
    }
}

<#
    Registers the service with a quoted image path.

    New-Service, not sc.exe: the install path contains a space, and getting a
    literal pair of quotes through PowerShell's native-argument handling into
    sc.exe is a well-known trap. New-Service hands the string to the Win32 call
    unchanged, so what is written is exactly what is passed. The quotes themselves
    matter - an unquoted ImagePath with a space in it lets Windows try
    "C:\Program.exe" first.
#>
function Register-Service {
    $existing = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
    if ($existing) {
        Step "removing the previous registration"
        Invoke-Native sc.exe @('delete', $serviceName) -AllowFailure | Out-Null
        Start-Sleep -Milliseconds 800
    }

    New-Service -Name $serviceName `
                -BinaryPathName ('"' + $svcExe + '"') `
                -DisplayName 'Crash_protect watchdog' `
                -Description 'Detects a frozen desktop, records a durable flight log, and recovers without cutting power.' `
                -StartupType Automatic | Out-Null

    # Restart the service if it ever dies: a watchdog that is not running protects
    # nothing, and nothing else is watching it.
    #
    # sc.exe wants each "key=" and its value as two separate arguments, exactly as
    # cmd splits them. Passing "reset= 86400" as one argument makes sc.exe read the
    # space-prefixed remainder as the value and reject it.
    Invoke-Native sc.exe @('failure', $serviceName,
                           'reset=', '86400',
                           'actions=', 'restart/5000/restart/15000/restart/60000') -AllowFailure | Out-Null

    # Read back what the SCM actually stored. A service registered with the wrong
    # path starts and fails later, somewhere no one is looking.
    #
    # Compared on the path itself, not on the quoting. Whether New-Service keeps the
    # quotes it was handed is its business, and the difference is a hardening nit
    # rather than a fault - while throwing here would abort an install that has
    # already created the service, which is a far worse place to leave someone.
    $stored = (Get-CimInstance Win32_Service -Filter "Name='$serviceName'").PathName
    if ($stored.Trim('"') -ne $svcExe) {
        throw "the SCM stored an unexpected image path:`n  stored: $stored`n  wanted: $svcExe"
    }
    Ok "service registered and its path verified: $stored"
    if ($svcExe -match '\s' -and -not $stored.StartsWith('"')) {
        Warn "the stored path contains a space but no quotes; fixing it"
        # Through cmd, because getting a literal pair of quotes into sc.exe from
        # PowerShell is the trap New-Service was used to avoid in the first place.
        Invoke-Native cmd.exe @('/c', ('sc config ' + $serviceName + ' binPath= "\"' + $svcExe + '\""')) -AllowFailure | Out-Null
        $stored = (Get-CimInstance Win32_Service -Filter "Name='$serviceName'").PathName
        if ($stored.StartsWith('"')) { Ok "quoted now: $stored" } else { Warn "still unquoted: $stored" }
    }
}

<#
    Registers the logon task.

    Register-ScheduledTask, not schtasks.exe: schtasks takes the whole command in
    one /TR string, which has to be quoted when the path contains a space, and the
    quoting is mangled differently depending on how the script was launched. The
    scheduler module takes the executable and its arguments as separate values, so
    there is nothing to quote.
#>
function Register-AgentTask {
    try {
        Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue

        $action    = New-ScheduledTaskAction -Execute $agentExe
        $trigger   = New-ScheduledTaskTrigger -AtLogOn
        $principal = New-ScheduledTaskPrincipal -GroupId 'BUILTIN\Users' -RunLevel Limited
        $settings  = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries `
                        -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) `
                        -MultipleInstances IgnoreNew

        Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger `
            -Principal $principal -Settings $settings -Force | Out-Null

        $got = (Get-ScheduledTask -TaskName $taskName).Actions[0].Execute
        if ($got -ne $agentExe) {
            throw "the task was created with the wrong executable: $got"
        }
        Ok "logon task '$taskName' registered and verified"
        return $true
    } catch {
        Warn "could not register the logon task: $($_.Exception.Message)"
        Warn "the service starts the agent itself when it finds none running, so this is not fatal"
        return $false
    }
}

# ---------------------------------------------------------------------------

Assert-Elevated

Write-Host ""
Write-Host "Crash_protect install" -ForegroundColor Cyan
Write-Host ""

foreach ($exe in @('CrashProtectSvc.exe', 'CrashProtectAgent.exe', 'crashprotect.exe')) {
    if (-not (Test-Path (Join-Path $sourceBin $exe))) {
        throw "missing bin\$exe - run .\build.ps1 first, or use the packaged folder made by .\Package.ps1"
    }
}
Ok "binaries present in $sourceBin"

# --- refresh only -----------------------------------------------------------
if ($Refresh) {
    $installed = Get-CimInstance Win32_Service -Filter "Name='$serviceName'" -ErrorAction SilentlyContinue
    if (-not $installed) { throw "nothing is installed yet - run a normal install first" }

    $InstallDir = Split-Path ($installed.PathName.Trim('"'))
    Step "refreshing the installed copy at $InstallDir"
    Stop-Everything
    Copy-Payload
    Start-Service -Name $serviceName
    Start-Sleep -Seconds 2
    try { Start-ScheduledTask -TaskName $taskName -ErrorAction Stop } catch {
        Invoke-Native schtasks.exe @('/Run', '/TN', $taskName) -AllowFailure | Out-Null
    }
    Start-Sleep -Seconds 3
    Write-Host ""
    Ok "refreshed. service status: $((Get-Service -Name $serviceName).Status)"
    Write-Host ""
    return
}

# --- stop whatever is running ------------------------------------------------
Stop-Everything

# --- payload ----------------------------------------------------------------
if ($InPlace) {
    Warn "installing in place from $source"
    Warn "this path must not be writable by non-administrators, and must never move"
} elseif ([IO.Path]::GetFullPath($source).TrimEnd('\') -eq [IO.Path]::GetFullPath($InstallDir).TrimEnd('\')) {
    # Running Install.cmd from inside the installed folder, which is what a repair
    # looks like. There is nothing to copy, and copying a file onto itself throws.
    Step "already running from $InstallDir - re-registering without copying"
} else {
    Copy-Payload

    # Always, including under Program Files.
    #
    # Inheriting from Program Files looks like it gives the right answer, and it
    # very nearly does - except for CREATOR OWNER:(OI)(CI)(IO)(F), which resolves
    # to whoever created the folder. The installer runs elevated but as a human
    # account, so that account ends up with Full control over the folder and every
    # file in it, and keeps it without elevation afterwards. Measured on a default
    # Windows 11 install: an unelevated process could create files in
    # C:\Program Files\Crash_protect straight after a first install.
    #
    # For a LocalSystem service that is the whole problem this move was meant to
    # solve, just relocated - replace CrashProtect.Common.dll, wait for the next
    # start, and the replacement runs as SYSTEM.
    Protect-InstallDir
}

# --- runtime directory ------------------------------------------------------
New-Item -ItemType Directory -Force -Path $dataDir, (Join-Path $dataDir 'flight'), (Join-Path $dataDir 'reports') | Out-Null

$managedConfig = Join-Path $dataDir 'config.json'
if (Test-Path $managedConfig) {
    Step "keeping the existing $managedConfig"
} else {
    Copy-Item (Join-Path $source 'config.json') $managedConfig
    Ok "config copied to $managedConfig"
}

if ($Recover) {
    (Get-Content $managedConfig -Raw) -replace '"mode"\s*:\s*"Observe"', '"mode": "Recover"' |
        Set-Content $managedConfig -NoNewline
    Warn "mode set to Recover - the ladder is armed, including the automatic reboot"
}

# Modify, not just read: an unelevated user has to be able to create the DISABLE
# kill switch, arm a rehearsal with 'test --simulate', and let 'analyze' write its
# report. This folder is created by the installer, so the user is not its owner and
# would otherwise get no write access at all - which would leave the emergency
# brake reachable only from an administrator prompt.
Invoke-Native icacls.exe @($dataDir, '/grant', '*S-1-5-32-545:(OI)(CI)(M)', '/T', '/C') -AllowFailure | Out-Null
Ok "runtime directory prepared"

# --- event log source -------------------------------------------------------
try {
    if (-not [System.Diagnostics.EventLog]::SourceExists($serviceName)) {
        [System.Diagnostics.EventLog]::CreateEventSource($serviceName, 'Application')
        Ok "event log source '$serviceName' created"
    } else {
        Step "event log source already present"
    }
} catch {
    Warn "could not create the event log source: $($_.Exception.Message)"
}

# --- service and task -------------------------------------------------------
Register-Service
$taskOk = Register-AgentTask

# --- optional hardening -----------------------------------------------------
if ($Harden) {
    Write-Host ""
    Write-Host "  applying Windows escape hatches" -ForegroundColor Cyan
    $hardenArgs = @('harden', '--apply')
    if ($Tdr) { $hardenArgs += '--tdr' }
    if ($NoFastStartup) { $hardenArgs += '--no-fast-startup' }
    Invoke-Native $cliExe $hardenArgs -AllowFailure | ForEach-Object { Write-Host $_ }
}

# --- start ------------------------------------------------------------------
Write-Host ""
Start-Service -Name $serviceName
Ok "service status: $((Get-Service -Name $serviceName).Status)"

# Start the agent in this session now rather than waiting for the next logon.
if ($taskOk) {
    try { Start-ScheduledTask -TaskName $taskName -ErrorAction Stop } catch { }
}

Start-Sleep -Seconds 3
$agent = Get-Process -Name 'CrashProtectAgent' -ErrorAction SilentlyContinue
if ($agent) { Ok "agent running (pid $($agent.Id))" } else { Warn "agent not up yet - the service starts it within a minute" }

Write-Host ""
Write-Host "Installed." -ForegroundColor Green
Write-Host ""
$modeText = 'Observe - detects and records, takes no action'
if ($Recover) { $modeText = 'Recover - the recovery ladder is armed' }
Write-Host "  installed to    $InstallDir"
Write-Host "  mode            $modeText"
Write-Host "  config          $managedConfig"
Write-Host "  service log     $(Join-Path $dataDir 'service.log')"
Write-Host "  flight log      $(Join-Path $dataDir 'flight')"
Write-Host "  reports         $(Join-Path $dataDir 'reports')"
Write-Host ""
Write-Host "  check it:       `"$cliExe`" status" -ForegroundColor Cyan
Write-Host "                  or double-click Status.cmd in the folder above" -ForegroundColor Cyan
Write-Host "  rehearse:       `"$cliExe`" test --simulate ui-stall" -ForegroundColor Cyan
Write-Host "  remove it:      double-click Uninstall.cmd in the folder above" -ForegroundColor Cyan
Write-Host ""
Write-Host "  Leave it in Observe for a day or two of normal use - games, Blender, sleep," -ForegroundColor Yellow
Write-Host "  resume, locking the screen. If no false alarm shows up in the reports," -ForegroundColor Yellow
Write-Host "  switch mode to Recover in config.json. No restart needed; it reloads." -ForegroundColor Yellow
Write-Host ""
