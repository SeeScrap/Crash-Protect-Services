@echo off
rem  Rebuild.cmd - rebuild and push the result into the installed copy.
rem
rem  Once install.ps1 has copied the binaries to "%ProgramFiles%\Crash_protect",
rem  the service no longer runs from this folder. Building here then leaves the
rem  running watchdog on the old binaries, silently - which is worse than a build
rem  error, because everything looks fine. So this builds and then refreshes the
rem  installed copy in one go.
rem
rem  It still stops the watchdog first: for an -InPlace install the service holds
rem  CrashProtect.Common.dll open and the build would fail with CS0016.

setlocal
cd /d "%~dp0"

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Stopping the service needs administrator rights.
    echo Approve the prompt that is about to appear.
    echo.
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b 0
)

echo Stopping the watchdog...
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "Stop-Service CrashProtect -Force -ErrorAction SilentlyContinue; Get-Process CrashProtectAgent -ErrorAction SilentlyContinue | Stop-Process -Force; Start-Sleep -Seconds 2"

echo.
powershell -NoProfile -ExecutionPolicy Bypass -File "build.ps1"
set RC=%errorlevel%

echo.
if %RC% neq 0 (
    echo Build failed. Starting the old build again so the machine is not left unwatched.
    powershell -NoProfile -ExecutionPolicy Bypass -Command ^
      "Start-Service CrashProtect -ErrorAction SilentlyContinue; Start-Sleep -Seconds 2; (Get-Service CrashProtect -ErrorAction SilentlyContinue).Status"
    echo.
    pause
    exit /b %RC%
)

echo Build succeeded. Refreshing the installed copy and starting it.
echo.
powershell -NoProfile -ExecutionPolicy Bypass -File "install.ps1" -Refresh
set RC=%errorlevel%

if %RC% neq 0 (
    echo.
    echo Refresh failed - the service may not be installed yet.
    echo The new binaries are in bin\ ; run Install.cmd to install them.
)

echo.
pause
exit /b %RC%
