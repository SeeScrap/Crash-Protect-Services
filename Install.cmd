@echo off
rem  Install.cmd - double-clickable installer.
rem
rem  Double-clicking install.ps1 does not run it: Windows opens .ps1 files in an
rem  editor, and even "Run with PowerShell" from the context menu does not
rem  elevate, so the script would stop at its own administrator check. This
rem  wrapper asks for elevation itself and then runs the real installer.
rem
rem  Works from two kinds of folder:
rem    * a source checkout, which has build.ps1 and src\ - it builds if needed
rem    * a package made by Package.ps1, which has bin\ and no compiler step
rem
rem  Either way install.ps1 copies what it needs into
rem  "%ProgramFiles%\Crash_protect" and registers the service from there, so this
rem  folder can be deleted, moved or carried to another machine afterwards.

setlocal
cd /d "%~dp0"

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Crash_protect needs administrator rights to install a service.
    echo Approve the prompt that is about to appear.
    echo.
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b 0
)

rem  Three layouts reach this point: a checkout or package with bin\, the
rem  installed copy with the binaries beside this file, and a folder with
rem  neither. Only the last one is an error. Repairing an installation by
rem  running Install.cmd from C:\Program Files\Crash_protect used to fail here,
rem  which is the place it is most likely to be run from after trouble.
if not exist "bin\CrashProtectSvc.exe" if not exist "CrashProtectSvc.exe" (
    if not exist "build.ps1" (
        echo ===============================================
        echo  This folder has no CrashProtectSvc.exe, no
        echo  bin\CrashProtectSvc.exe and no build.ps1, so
        echo  there is nothing to install.
        echo.
        echo  Copy the whole packaged folder, not just this
        echo  one file.
        echo ===============================================
        echo.
        pause
        exit /b 1
    )
    echo Building first, because bin\ has no binaries yet...
    echo.
    powershell -NoProfile -ExecutionPolicy Bypass -File "build.ps1"
    if errorlevel 1 (
        echo.
        echo Build failed. Nothing was installed.
        echo.
        pause
        exit /b 1
    )
)

powershell -NoProfile -ExecutionPolicy Bypass -File "install.ps1" -Harden -Tdr
set RC=%errorlevel%

echo.
if %RC% neq 0 (
    echo ===============================================
    echo  INSTALL FAILED - exit code %RC%
    echo  Nothing is running. Read the messages above.
    echo ===============================================
) else (
    echo ===============================================
    echo  Installed to "%ProgramFiles%\Crash_protect"
    echo  in Observe mode - it watches and records but
    echo  changes nothing yet.
    echo.
    echo  Reboot once so the registry settings apply.
    echo.
    echo  This folder is no longer needed by the service.
    echo ===============================================
)
echo.
pause
exit /b %RC%
