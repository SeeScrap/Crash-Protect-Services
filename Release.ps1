<#
    Release.ps1 - build a folder that can be committed to a public repository
    without the source in it.

    Produces release\ containing the compiled binaries, the installer, the
    user-facing README and a manifest of SHA-256 hashes. No .cs, no .pdb, no
    build script, no tests.

    What this does and does not hide
    --------------------------------
    It keeps the .cs files out of the repository. It does not make the code
    secret: .NET assemblies carry full metadata - every class, method and field
    name is in the file - and a decompiler reconstructs readable C# from them in
    seconds. What is genuinely lost is the comments, which in this project are
    most of the explanation.

    The one real improvement is dropping the .pdb files. Those embed the absolute
    path of every source file that went into the build, which names the machine's
    user account and lays out the whole source tree, and they map IL back to line
    numbers so a decompiler can reproduce the original structure far more closely.
    Package.ps1 ships them on purpose, because a crash in a watchdog is worth
    being able to read. A public release should not.

    Needs no administrator rights.
#>
[CmdletBinding()]
param(
    # Skip the build and release whatever is already in bin\.
    [switch]$NoBuild,

    # Normally left out: the version is read back from the binary that was just
    # built, so the manifest cannot claim something the program does not say.
    # Pass it only to assert what you expect, and the release fails if they differ.
    [string]$Version,

    # Where to put it.
    [string]$OutDir = (Join-Path $PSScriptRoot 'release'),

    # Also write a .zip beside the folder.
    [switch]$Zip
)

$ErrorActionPreference = 'Stop'

$root = $PSScriptRoot

# Built fresh into its own folder, never reused from bin\.
#
# A release is compiled with -debug- so the assemblies carry no debug directory;
# bin\ is compiled with -debug:pdbonly because a watchdog that falls over is
# worth being able to read. Taking the release from bin\ would ship the wrong
# one, and building the release into bin\ would quietly take the symbols away
# from the copy the service runs.
$bin = Join-Path ([IO.Path]::GetTempPath()) ('crashprotect-release-' + [Guid]::NewGuid().ToString('N'))

function Ok($t)   { Write-Host "  $t" -ForegroundColor Green }
function Step($t) { Write-Host "  $t" -ForegroundColor Gray }
function Warn($t) { Write-Host "  $t" -ForegroundColor Yellow }

Write-Host ""
Write-Host "Crash_protect release" -ForegroundColor Cyan
Write-Host ""

# --- build ------------------------------------------------------------------
if ($NoBuild) {
    throw "-NoBuild cannot be used here: a release must be compiled without symbols, " +
          "and bin\ is built with them. Run it without -NoBuild."
}

Step "building without symbols"
& powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'build.ps1') `
    -NoSymbols -OutDir $bin | Out-Null
if ($LASTEXITCODE -ne 0) { throw "build failed - nothing was released" }

# --- the binaries, and only the binaries ------------------------------------
# Named one by one. A wildcard would pick up whatever else is in bin\ at the
# time, and in a folder whose whole purpose is "this is what goes public" that
# is the wrong default.
$binaries = @(
    'CrashProtect.Common.dll',
    'CrashProtectSvc.exe',
    'CrashProtectAgent.exe',
    'crashprotect.exe'
)
foreach ($b in $binaries) {
    if (-not (Test-Path (Join-Path $bin $b))) { throw "missing bin\$b - run .\build.ps1 first" }
}
Ok "$($binaries.Count) binaries present"

# Ask the program what version it is, rather than deciding for it. A manifest
# that says 1.1 next to a binary that prints 1.0 is worse than no manifest.
$reported = (& (Join-Path $bin 'crashprotect.exe') version 2>&1 | Select-Object -First 1)
if ($reported -match '([0-9]+(?:\.[0-9]+)+)') {
    $binVersion = $Matches[1]
} else {
    throw "could not read the version from the built crashprotect.exe (it said: $reported)"
}
if ($Version -and $Version -ne $binVersion) {
    throw "asked for version $Version but the binary reports $binVersion - " +
          "change the version in the source, not here"
}
$Version = $binVersion
Ok "version $Version, as reported by the binary itself"

# --- lay it out -------------------------------------------------------------
. (Join-Path $root 'tools\SafeRemove.ps1')
$OutDir = Assert-SafeOutputDir -Path $OutDir -ScriptRoot $root -Purpose 'release output'
Reset-OutputDir -Path $OutDir
New-Item -ItemType Directory -Force -Path (Join-Path $OutDir 'bin') | Out-Null

foreach ($b in $binaries) { Copy-Item (Join-Path $bin $b) (Join-Path $OutDir "bin\$b") -Force }
Copy-Item (Join-Path $root 'config.json') (Join-Path $OutDir 'bin\config.json') -Force

foreach ($f in @('Install.cmd', 'Uninstall.cmd', 'Status.cmd',
                 'install.ps1', 'uninstall.ps1', 'config.json')) {
    $src = Join-Path $root $f
    if (-not (Test-Path $src)) { throw "missing $f - the release could not install itself" }
    Copy-Item $src (Join-Path $OutDir $f) -Force
}

# The user-facing README, under its normal name. The development one documents
# the source layout and links to files that are not here.
$relReadme = Join-Path $root 'README.release.md'
if (-not (Test-Path $relReadme)) { throw "missing README.release.md" }
Copy-Item $relReadme (Join-Path $OutDir 'README.md') -Force
Ok "binaries, installer, config and README"

# --- .gitignore -------------------------------------------------------------
# Belt and braces: if anyone ever copies source into this folder by accident,
# git will not take it.
$gitignore = @'
# This repository holds built artifacts only. Source lives elsewhere.
.crashprotect-generated
*.cs
*.pdb
src/
tests/
build.ps1
Package.ps1
Release.ps1

# Runtime output, if anyone runs from here
dist/
flight/
reports/
*.jsonl
state.json
rollback.json
service.log
DISABLE
SIMULATE
'@
Set-Content -Path (Join-Path $OutDir '.gitignore') -Value $gitignore -Encoding ASCII

# Git stores these verbatim; marking them binary keeps diffs out of the log.
$gitattributes = @'
*.exe binary
*.dll binary
*.cmd text eol=crlf
*.ps1 text eol=crlf
'@
Set-Content -Path (Join-Path $OutDir '.gitattributes') -Value $gitattributes -Encoding ASCII
Ok ".gitignore and .gitattributes"

# --- manifest ---------------------------------------------------------------
# So someone can check that what they downloaded is what was built, and so the
# repository's history shows which release changed which binary.
$compiler = 'unknown'
try {
    $cscPath = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe'
    if (Test-Path $cscPath) { $compiler = (Get-Item $cscPath).VersionInfo.ProductVersion }
} catch { }

# Only the compiled files.
#
# Git rewrites line endings in text files - .gitattributes asks it to, so that
# .cmd and .ps1 arrive with the CRLF Windows wants - which means a text file
# checked out of the repository is not byte-identical to the one hashed here.
# Listing them anyway produced a manifest where nine of thirteen entries failed
# to verify on a fresh clone, which teaches a reader to ignore the manifest.
#
# The binaries are what matters and what git leaves alone: they are the files
# that run as LocalSystem.
$entries = @()
foreach ($f in (Get-ChildItem (Join-Path $OutDir 'bin') -File | Sort-Object Name)) {
    if ($f.Extension -notin @('.exe', '.dll')) { continue }
    $entries += [pscustomobject]@{
        path   = 'bin/' + $f.Name
        bytes  = $f.Length
        sha256 = (Get-FileHash $f.FullName -Algorithm SHA256).Hash
    }
}

# Built in the invariant calendar on purpose: this machine's locale is Thai, and
# Get-Date would otherwise stamp the manifest with a Buddhist-era year.
$utc = [DateTime]::UtcNow
$stamp = '{0:0000}-{1:00}-{2:00}T{3:00}:{4:00}:{5:00}Z' -f `
         $utc.Year, $utc.Month, $utc.Day, $utc.Hour, $utc.Minute, $utc.Second

$manifest = [pscustomobject]@{
    product     = 'Crash_protect'
    version     = $Version
    builtUtc    = $stamp
    framework   = '.NET Framework 4.8'
    compiler    = $compiler
    contains    = 'compiled binaries and installer only; no source'
    hashNote    = 'Binaries only. Git normalises line endings in text files, so a ' +
                  'checked-out .ps1, .cmd, .json or .md does not match the bytes that ' +
                  'were built; the .exe and .dll files come back untouched.'
    files       = $entries
}
$manifest | ConvertTo-Json -Depth 4 | Set-Content (Join-Path $OutDir 'manifest.json') -Encoding UTF8
Ok "manifest.json with SHA-256 of $($entries.Count) binaries"

# --- refuse to ship anything that leaks the source --------------------------
# The check, not the intention, is what keeps this true next time.
$leaks = Get-ChildItem $OutDir -Recurse -File |
         Where-Object { $_.Extension -in @('.cs', '.pdb') -or $_.Name -eq 'build.ps1' }
if ($leaks) {
    $names = ($leaks | ForEach-Object { $_.Name }) -join ', '
    Remove-Item -LiteralPath $OutDir -Recurse -Force
    throw "the release folder contained source or symbols ($names) - nothing was written"
}
Ok "verified: no .cs, no .pdb, no build script"

# And inside the binaries, which is where this went wrong the first time.
#
# Removing the .pdb files is not enough: -debug:pdbonly writes the .pdb's
# absolute path into a debug directory inside the assembly, so the dll still
# named C:\Users\<account>\Desktop\... long after the .pdb was left out of the
# folder. Only -debug- removes it, and only a check proves it stayed removed.
$pathLeaks = @()
foreach ($f in (Get-ChildItem (Join-Path $OutDir 'bin') -File)) {
    if ($f.Extension -notin @('.exe', '.dll')) { continue }
    $text = [Text.Encoding]::UTF8.GetString([IO.File]::ReadAllBytes($f.FullName))
    foreach ($m in [regex]::Matches($text, '[A-Za-z]:\\[^\x00-\x1f"<>|]{6,160}')) {
        $pathLeaks += ("{0}: {1}" -f $f.Name, $m.Value)
    }
}
if ($pathLeaks.Count -gt 0) {
    Remove-Item -LiteralPath $OutDir -Recurse -Force
    throw ("a binary still carries a build path, which would publish the build machine's " +
           "folder layout:`n  " + ($pathLeaks -join "`n  ") + "`nnothing was written")
}
Ok "verified: no build paths embedded in the binaries"

# --- zip --------------------------------------------------------------------
if ($Zip) {
    $zipPath = Join-Path (Split-Path $OutDir) ("Crash_protect-$Version.zip")
    if (Test-Path $zipPath) { Remove-Item $zipPath -Force }
    Compress-Archive -Path (Join-Path $OutDir '*') -DestinationPath $zipPath -CompressionLevel Optimal
    Ok "zipped to $zipPath"
}

# --- tidy up ----------------------------------------------------------------
try { if (Test-Path $bin) { Remove-Item -LiteralPath $bin -Recurse -Force } } catch { }

# --- report -----------------------------------------------------------------
$all   = @(Get-ChildItem $OutDir -Recurse -File -Force)
$total = ($all | Measure-Object -Property Length -Sum).Sum
Write-Host ""
Write-Host "Released." -ForegroundColor Green
Write-Host ""
Write-Host ("  folder    {0}" -f $OutDir)
Write-Host ("  contents  {0} files, {1:N0} KB ({2} hashed in the manifest)" -f `
            $all.Count, ($total / 1KB), $entries.Count)
Write-Host ""
Write-Host "  To publish it:" -ForegroundColor Cyan
Write-Host "    cd `"$OutDir`""
Write-Host "    git init -b main"
Write-Host "    git add -A"
Write-Host "    git commit -m `"Crash_protect $Version`""
Write-Host "    git remote add origin <your repository URL>"
Write-Host "    git push -u origin main"
Write-Host ""
Warn "A .NET assembly keeps every class and method name, and a decompiler turns"
Warn "it back into readable C#. This keeps the source out of the repository; it"
Warn "does not keep the logic secret."
Write-Host ""
