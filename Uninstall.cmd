@echo off
rem  Uninstall.cmd - double-clickable uninstaller.
rem
rem  Removes the service and the agent task, and undoes every registry change
rem  that 'harden --apply' made, using the values recorded in rollback.json.
rem  Flight logs and incident reports are kept: they are the point of having
rem  run it. Delete C:\ProgramData\CrashProtect yourself if you want them gone.

setlocal
cd /d "%~dp0"

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Crash_protect needs administrator rights to remove its service.
    echo Approve the prompt that is about to appear.
    echo.
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b 0
)

powershell -NoProfile -ExecutionPolicy Bypass -File "uninstall.ps1" -Rollback
set RC=%errorlevel%

rem  Let go of this folder before the messages and the pause below.
rem
rem  When this file is the copy inside C:\Program Files\Crash_protect, the folder
rem  being deleted is also this process's working directory - and Windows will not
rem  remove a directory that a live process is sitting in. Waiting at the pause
rem  below with the cwd still set here is enough to make the cleanup fail silently.
cd /d "%SystemRoot%"

echo.
if %RC% neq 0 (
    echo  UNINSTALL REPORTED PROBLEMS - exit code %RC%
) else (
    echo ===============================================
    echo  Removed. Reboot once to return the registry
    echo  settings to their previous behaviour.
    echo.
    echo  Flight logs and reports were kept in
    echo  C:\ProgramData\CrashProtect
    echo ===============================================
)
echo.
pause
exit /b %RC%
