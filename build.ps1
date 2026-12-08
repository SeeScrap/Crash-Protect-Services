<#
    build.ps1 - compile Crash_protect with the C# compiler that ships inside Windows.

    No .NET SDK, MSBuild or Visual Studio required. The in-box compiler at
    %WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe only understands C# 5,
    so the sources avoid interpolated strings, tuples, pattern matching and ?..
#>
[CmdletBinding()]
param(
    [switch]$Clean,
    [switch]$DebugBuild,

    # Build without debug information at all: no .pdb, and no debug directory in
    # the output. Used by Release.ps1, because -debug:pdbonly writes the absolute
    # path of the .pdb into the assembly itself - which on a public repository
    # publishes the build machine's user account and the layout of the source tree,
    # whether or not the .pdb files are shipped alongside.
    [switch]$NoSymbols,

    # Where the compiled output goes. Default: bin\ beside this script. Release.ps1
    # points it somewhere else so a symbol-free build does not replace the one the
    # installed service is using.
    [string]$OutDir
)

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$src  = Join-Path $root 'src'
$bin  = if ($OutDir) { $OutDir } else { Join-Path $root 'bin' }

$csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path $csc)) {
    throw "C# compiler not found at $csc. A .NET Framework 4.x installation is required."
}

. (Join-Path $root 'tools\SafeRemove.ps1')
if ($Clean) {
    # Guarded: -Clean plus -OutDir pointed anywhere would otherwise recursively
    # delete that folder, with no check on what was in it.
    $bin = Assert-SafeOutputDir -Path $bin -ScriptRoot $root -Purpose 'build output'
    Reset-OutputDir -Path $bin
}
if (-not (Test-Path $bin)) {
    New-Item -ItemType Directory -Path $bin | Out-Null
}

$common = @('-debug:pdbonly', '-optimize+')
if ($DebugBuild) { $common = @('-debug+', '-define:DEBUG') }
if ($NoSymbols)  { $common = @('-debug-', '-optimize+') }

function Invoke-Csc {
    param(
        [string]   $Target,
        [string]   $Out,
        [string[]] $References,
        [string[]] $Sources,
        [string]   $Label
    )

    $outPath = Join-Path $bin $Out
    $args = @('-nologo', '-nowarn:1701,1702', '-warnaserror-', '-platform:x64',
              "-target:$Target", "-out:$outPath") + $common
    foreach ($r in $References) { $args += "-r:$r" }
    $args += $Sources

    Write-Host ("  {0,-26} -> {1}" -f $Label, $Out) -ForegroundColor DarkGray
    $output = & $csc @args 2>&1
    if ($LASTEXITCODE -ne 0) {
        $output | ForEach-Object { Write-Host $_ -ForegroundColor Red }
        if ($output -match 'CS0016' -and $output -match 'being used by another process') {
            Write-Host ""
            Write-Host "  The installed service is holding these files open." -ForegroundColor Yellow
            Write-Host "  Use Rebuild.cmd instead: it stops the watchdog, builds, and starts it again." -ForegroundColor Yellow
            Write-Host ""
        }
        throw "compile failed: $Label"
    }
    # Surface warnings but do not fail on them.
    $output | Where-Object { $_ -match 'warning' } | ForEach-Object {
        Write-Host ("    " + $_) -ForegroundColor Yellow
    }
    return $outPath
}

function Get-Sources {
    param([string]$Dir)
    $files = @(Get-ChildItem (Join-Path $src $Dir) -Filter *.cs -File | Sort-Object Name | ForEach-Object { $_.FullName })
    if ($files.Count -eq 0) { throw "no sources under src\$Dir" }
    return $files
}

Write-Host "Crash_protect build" -ForegroundColor Cyan
Write-Host ("  compiler                   {0}" -f (Get-Item $csc).VersionInfo.FileVersion) -ForegroundColor DarkGray

# 1. shared library -----------------------------------------------------------
$commonDll = Invoke-Csc -Target 'library' -Out 'CrashProtect.Common.dll' -Label 'src\Common' `
    -References @('System.dll', 'System.Core.dll', 'System.Management.dll', 'System.Web.Extensions.dll') `
    -Sources (Get-Sources 'Common')

# 2. the three executables ----------------------------------------------------
Invoke-Csc -Target 'exe' -Out 'CrashProtectSvc.exe' -Label 'src\Service' `
    -References @('System.dll', 'System.Core.dll', 'System.Management.dll',
                  'System.ServiceProcess.dll', 'System.Configuration.Install.dll',
                  'System.Web.Extensions.dll', $commonDll) `
    -Sources (Get-Sources 'Service') | Out-Null

Invoke-Csc -Target 'winexe' -Out 'CrashProtectAgent.exe' -Label 'src\Agent' `
    -References @('System.dll', 'System.Core.dll', 'System.Drawing.dll',
                  'System.Windows.Forms.dll', $commonDll) `
    -Sources (Get-Sources 'Agent') | Out-Null

Invoke-Csc -Target 'exe' -Out 'crashprotect.exe' -Label 'src\Cli' `
    -References @('System.dll', 'System.Core.dll', 'System.Management.dll',
                  'System.ServiceProcess.dll', 'System.Web.Extensions.dll', $commonDll) `
    -Sources (Get-Sources 'Cli') | Out-Null

# 3. ship the default config next to the binaries ----------------------------
Copy-Item (Join-Path $root 'config.json') (Join-Path $bin 'config.json') -Force

Write-Host ""
Write-Host "Build succeeded." -ForegroundColor Green
Get-ChildItem $bin -File | Sort-Object Name |
    Format-Table @{n='file';e={$_.Name}}, @{n='size';e={'{0,8:N0}' -f $_.Length}} -AutoSize |
    Out-String | Write-Host
Write-Host "Next:  .\bin\crashprotect.exe analyze --since 2026-11-01" -ForegroundColor Cyan
