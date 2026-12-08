<#
    Package.ps1 - build a self-contained folder that installs on another machine.

    Produces dist\Crash_protect-Setup\ and a .zip of it. Copy either onto a USB
    stick or into a share, open it on the target machine and double-click
    Install.cmd.

    The package deliberately carries the compiled binaries rather than the source.
    Building needs nothing but what ships with Windows, so either would work, but a
    package that cannot fail to compile is one less thing to debug on someone
    else's machine - and the .NET Framework 4.8 these are built against is present
    on every supported Windows 10 and 11.

    Needs no administrator rights: it only reads and writes inside this folder.
#>
[CmdletBinding()]
param(
    # Skip the build and package whatever is already in bin\.
    [switch]$NoBuild,

    # Where to put the package. Default: dist\ beside this script.
    [string]$OutDir = (Join-Path $PSScriptRoot 'dist')
)

$ErrorActionPreference = 'Stop'

$root = $PSScriptRoot
$bin  = Join-Path $root 'bin'
$name = 'Crash_protect-Setup'
$dest = Join-Path $OutDir $name

function Ok($t)   { Write-Host "  $t" -ForegroundColor Green }
function Step($t) { Write-Host "  $t" -ForegroundColor Gray }

Write-Host ""
Write-Host "Crash_protect package" -ForegroundColor Cyan
Write-Host ""

# --- build ------------------------------------------------------------------
if (-not $NoBuild) {
    Step "building"
    & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'build.ps1') | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "build failed - nothing was packaged" }
}

foreach ($exe in @('CrashProtectSvc.exe', 'CrashProtectAgent.exe', 'crashprotect.exe',
                   'CrashProtect.Common.dll')) {
    if (-not (Test-Path (Join-Path $bin $exe))) { throw "missing bin\$exe" }
}
Ok "binaries present"

# --- lay out the package ----------------------------------------------------
. (Join-Path $root 'tools\SafeRemove.ps1')
$dest = Assert-SafeOutputDir -Path $dest -ScriptRoot $root -Purpose 'package output'
Reset-OutputDir -Path $dest
New-Item -ItemType Directory -Force -Path (Join-Path $dest 'bin') | Out-Null

$wanted = @('.exe', '.dll', '.pdb', '.json')
$copied = 0
Get-ChildItem $bin -File | Where-Object { $wanted -contains $_.Extension.ToLowerInvariant() } |
    ForEach-Object { Copy-Item $_.FullName (Join-Path $dest "bin\$($_.Name)") -Force; $copied++ }
Ok "$copied binaries"

# Install.cmd, install.ps1 and the uninstall pair are what the target machine
# runs. config.json is the template the installer seeds ProgramData with.
# README.md is the whole manual, and the one thing someone will want when it does
# something they did not expect.
foreach ($f in @('Install.cmd', 'Uninstall.cmd', 'Status.cmd',
                 'install.ps1', 'uninstall.ps1', 'config.json', 'README.md')) {
    $src = Join-Path $root $f
    if (-not (Test-Path $src)) { throw "missing $f - the package would not be able to install itself" }
    Copy-Item $src (Join-Path $dest $f) -Force
}
Ok "scripts, config template and README"

# --- a note for whoever opens the folder ------------------------------------
$readme = @"
Crash_protect - ติดตั้งบนเครื่องนี้
===================================

1. ดับเบิลคลิก  Install.cmd      แล้วกด Yes ตอน Windows ถาม (ต้องสิทธิ์ admin)
2. รีสตาร์ทเครื่อง 1 ครั้ง        เพื่อให้ค่า registry มีผล
3. ดับเบิลคลิก  Status.cmd       เพื่อดูว่าทำงานอยู่

ตัวติดตั้งจะ copy ไฟล์ไปที่
    C:\Program Files\Crash_protect
แล้วลงทะเบียน service จากที่นั่น **โฟลเดอร์นี้ลบได้ทันทีหลังติดตั้งเสร็จ**

ข้อมูลที่ระบบเก็บจะอยู่ที่
    C:\ProgramData\CrashProtect
      config.json   ตั้งค่า (แก้แล้วมีผลทันที ไม่ต้องรีสตาร์ท)
      flight\       log ละเอียดทุกวินาที เก็บ 14 วัน
      reports\      รายงานหลังเกิดเหตุ
      DISABLE       สร้างไฟล์นี้ = หยุดระบบทันที (เบรกฉุกเฉิน)

ติดตั้งครั้งแรกจะเป็นโหมด Observe: เฝ้าดูและบันทึก **แต่ไม่แตะเครื่องเลย**
ใช้งานปกติ 1-2 วัน ถ้าไม่มีการแจ้งเตือนผิดพลาด ค่อยเปลี่ยน "mode" ใน
config.json เป็น "Recover" เพื่อให้มันกู้เครื่องได้จริง

ถอนการติดตั้ง: ดับเบิลคลิก Uninstall.cmd ใน C:\Program Files\Crash_protect

อ่านรายละเอียดทั้งหมดใน README.md -- รวมถึงเบรกฉุกเฉินและข้อจำกัดที่ควรรู้
"@
# UTF-8 with a BOM, because Notepad still guesses the encoding of a file without
# one and would render the Thai above as mojibake.
[IO.File]::WriteAllText((Join-Path $dest 'อ่านก่อน-READ-ME-FIRST.txt'), $readme,
                        (New-Object Text.UTF8Encoding $true))
Ok "setup note"

# --- zip --------------------------------------------------------------------
$zip = Join-Path $OutDir ($name + '.zip')
if (Test-Path $zip) { Remove-Item $zip -Force }
Compress-Archive -Path $dest -DestinationPath $zip -CompressionLevel Optimal
Ok "zipped"

# --- report -----------------------------------------------------------------
$size = (Get-ChildItem $dest -Recurse -File | Measure-Object -Property Length -Sum).Sum
Write-Host ""
Write-Host "Packaged." -ForegroundColor Green
Write-Host ""
Write-Host ("  folder   {0}" -f $dest)
Write-Host ("  zip      {0}  ({1:N0} KB)" -f $zip, ((Get-Item $zip).Length / 1KB))
Write-Host ("  contents {0} files, {1:N0} KB uncompressed" -f `
            (Get-ChildItem $dest -Recurse -File).Count, ($size / 1KB))
Write-Host ""
Write-Host "  On the other machine: copy the folder or unzip it, then double-click Install.cmd." -ForegroundColor Cyan
Write-Host ""
