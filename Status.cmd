@echo off
rem  Status.cmd - double-clickable status check.
rem
rem  Needs no administrator rights: everything it prints is readable by any user.
rem  Looks for the CLI beside itself first, which is where an installed copy has
rem  it, then in bin\, which is where a source checkout has it.

setlocal
cd /d "%~dp0"

set CLI=
if exist "crashprotect.exe"     set CLI=crashprotect.exe
if exist "bin\crashprotect.exe" set CLI=bin\crashprotect.exe

if "%CLI%"=="" (
    echo crashprotect.exe was not found next to this file or in bin\.
    echo.
    pause
    exit /b 1
)

"%CLI%" status
echo.
echo ---------------------------------------------------------------
echo  live view:   "%CLI%" status --watch
echo  the log:     "%CLI%" analyze
echo  emergency:   create the file
echo               "%ProgramData%\CrashProtect\DISABLE"
echo               to stop the watchdog acting, immediately
echo ---------------------------------------------------------------
echo.
pause
