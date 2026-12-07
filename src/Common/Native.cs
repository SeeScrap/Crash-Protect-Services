using System;
using System.Runtime.InteropServices;
using System.Text;

namespace CrashProtect
{
    /// <summary>
    /// P/Invoke surface. Grouped by DLL; every entry point here is used by at least
    /// one of the three executables.
    /// </summary>
    public static class Native
    {
        // ---- kernel32 ----------------------------------------------------------

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool Beep(uint dwFreq, uint dwDuration);

        [DllImport("kernel32.dll")]
        public static extern ulong GetTickCount64();

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool GlobalMemoryStatusEx(ref MEMORYSTATUSEX lpBuffer);

        [DllImport("kernel32.dll")]
        public static extern uint WTSGetActiveConsoleSessionId();

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool GetSystemTimes(out ulong idleTime, out ulong kernelTime, out ulong userTime);

        public const uint ATTACH_PARENT_PROCESS = 0xFFFFFFFF;

        /// <summary>Lets a winexe print to the console it was launched from.</summary>
        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool AttachConsole(uint processId);

        [StructLayout(LayoutKind.Sequential)]
        public struct MEMORYSTATUSEX
        {
            public uint dwLength;
            public uint dwMemoryLoad;
            public ulong ullTotalPhys;
            public ulong ullAvailPhys;
            public ulong ullTotalPageFile;
            public ulong ullAvailPageFile;
            public ulong ullTotalVirtual;
            public ulong ullAvailVirtual;
            public ulong ullAvailExtendedVirtual;

            public static MEMORYSTATUSEX Create()
            {
                var m = new MEMORYSTATUSEX();
                m.dwLength = (uint)Marshal.SizeOf(typeof(MEMORYSTATUSEX));
                return m;
            }
        }

        // ---- user32 ------------------------------------------------------------

        public const uint WM_NULL = 0x0000;
        public const uint SMTO_ABORTIFHUNG = 0x0002;
        public const uint SMTO_BLOCK = 0x0001;

        [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern IntPtr SendMessageTimeoutW(IntPtr hWnd, uint msg, IntPtr wParam,
            IntPtr lParam, uint flags, uint timeoutMs, out IntPtr result);

        [DllImport("user32.dll")]
        public static extern IntPtr GetDesktopWindow();

        [DllImport("user32.dll")]
        public static extern IntPtr GetDC(IntPtr hWnd);

        [DllImport("user32.dll")]
        public static extern int ReleaseDC(IntPtr hWnd, IntPtr hDC);

        [DllImport("user32.dll")]
        public static extern int GetSystemMetrics(int nIndex);

        private const uint DESKTOP_READOBJECTS = 0x0001;

        [DllImport("user32.dll", SetLastError = true)]
        private static extern IntPtr OpenInputDesktop(uint flags, bool inherit, uint desiredAccess);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool CloseDesktop(IntPtr desktop);

        /// <summary>
        /// Whether the desktop currently receiving input belongs to this session's
        /// normal desktop, rather than to Winlogon.
        ///
        /// Windows switches the input desktop to Winlogon for the lock screen and for
        /// every UAC prompt. While it is switched, a user process cannot read the
        /// screen, so the graphics probe fails for a reason that has nothing to do
        /// with the graphics stack being wedged. Opening the input desktop is the
        /// standard way to tell the two apart: it is denied while Winlogon owns it.
        /// </summary>
        public static bool InputDesktopReachable()
        {
            IntPtr d = OpenInputDesktop(0, false, DESKTOP_READOBJECTS);
            if (d == IntPtr.Zero) return false;
            CloseDesktop(d);
            return true;
        }

        // ---- gdi32 -------------------------------------------------------------
        // A 1x1 BitBlt out of the screen DC traverses the display driver, so it
        // blocks when the graphics stack is wedged. That is the point: it is the
        // cheapest probe that genuinely depends on the GPU being alive.

        public const uint SRCCOPY = 0x00CC0020;

        [DllImport("gdi32.dll")]
        public static extern IntPtr CreateCompatibleDC(IntPtr hdc);

        [DllImport("gdi32.dll")]
        public static extern IntPtr CreateCompatibleBitmap(IntPtr hdc, int w, int h);

        [DllImport("gdi32.dll")]
        public static extern IntPtr SelectObject(IntPtr hdc, IntPtr hObj);

        [DllImport("gdi32.dll")]
        public static extern bool BitBlt(IntPtr hdcDest, int x, int y, int w, int h,
            IntPtr hdcSrc, int x1, int y1, uint rop);

        [DllImport("gdi32.dll")]
        public static extern bool DeleteDC(IntPtr hdc);

        [DllImport("gdi32.dll")]
        public static extern bool DeleteObject(IntPtr hObj);

        // ---- dwmapi ------------------------------------------------------------

        /// <summary>Blocks until DWM has finished its next present. Hangs with the compositor.</summary>
        [DllImport("dwmapi.dll", PreserveSig = false)]
        public static extern void DwmFlush();

        [DllImport("dwmapi.dll")]
        public static extern int DwmIsCompositionEnabled(out bool enabled);

        // ---- advapi32 : privileges and shutdown --------------------------------

        public const uint TOKEN_ADJUST_PRIVILEGES = 0x0020;
        public const uint TOKEN_QUERY = 0x0008;
        public const uint SE_PRIVILEGE_ENABLED = 0x0002;

        public const string SE_SHUTDOWN_NAME = "SeShutdownPrivilege";

        private const uint SHTDN_REASON_MAJOR_OTHER = 0x00000000;
        private const uint SHTDN_REASON_MINOR_HUNG = 0x00000005;

        /// <summary>
        /// The reason Windows records in event 1074 for our reboot. Major 0, minor 5
        /// is "Other Failure: System Unresponsive", which is exactly what happened.
        ///
        /// Only pairs in the machine's own reason table get a readable title; anything
        /// else is logged as "No title for this reason could be found". The privileged
        /// self-test caught two earlier guesses doing precisely that - operating-system
        /// maintenance, then system/unstable - before `shutdown /?` was consulted for
        /// the actual list. That list marks this pair unexpected only, so the planned
        /// flag is deliberately absent: a freeze is not planned.
        /// </summary>
        public const uint SHUTDOWN_REASON = SHTDN_REASON_MAJOR_OTHER | SHTDN_REASON_MINOR_HUNG;

        [StructLayout(LayoutKind.Sequential)]
        public struct LUID { public uint LowPart; public int HighPart; }

        [StructLayout(LayoutKind.Sequential)]
        public struct LUID_AND_ATTRIBUTES { public LUID Luid; public uint Attributes; }

        [StructLayout(LayoutKind.Sequential)]
        public struct TOKEN_PRIVILEGES
        {
            public uint PrivilegeCount;
            public LUID_AND_ATTRIBUTES Privilege0;
        }

        [DllImport("advapi32.dll", SetLastError = true)]
        public static extern bool OpenProcessToken(IntPtr process, uint desiredAccess, out IntPtr token);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern bool LookupPrivilegeValueW(string system, string name, out LUID luid);

        [DllImport("advapi32.dll", SetLastError = true)]
        public static extern bool AdjustTokenPrivileges(IntPtr token, bool disableAll,
            ref TOKEN_PRIVILEGES newState, uint bufferLength, IntPtr previousState, IntPtr returnLength);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern bool InitiateSystemShutdownExW(string machineName, string message,
            uint gracePeriod, bool forceAppsClosed, bool rebootAfterShutdown, uint reason);

        /// <summary>
        /// Cancels a shutdown that is still inside its grace period.
        ///
        /// Only the privileged self-test uses this. It lets the reboot path be proven
        /// for real - privilege, marshalling, and the API accepting the request -
        /// by asking for a shutdown 60 seconds out and then calling this, instead of
        /// restarting the machine to find out whether step 5 works.
        /// </summary>
        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern bool AbortSystemShutdownW(string machineName);

        [DllImport("kernel32.dll")]
        public static extern IntPtr GetCurrentProcess();

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool CloseHandle(IntPtr h);

        // ---- ntdll : last-resort shutdown --------------------------------------

        public enum SHUTDOWN_ACTION { ShutdownNoReboot = 0, ShutdownReboot = 1, ShutdownPowerOff = 2 }

        [DllImport("ntdll.dll")]
        public static extern int NtShutdownSystem(SHUTDOWN_ACTION action);

        // ---- helpers -----------------------------------------------------------

        /// <summary>
        /// Enables a privilege on the current process token. LocalSystem holds
        /// SeShutdownPrivilege but it starts disabled, so this must run before any
        /// shutdown attempt.
        /// </summary>
        public static bool EnablePrivilege(string name)
        {
            IntPtr token = IntPtr.Zero;
            try
            {
                if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, out token))
                    return false;

                LUID luid;
                if (!LookupPrivilegeValueW(null, name, out luid)) return false;

                var tp = new TOKEN_PRIVILEGES();
                tp.PrivilegeCount = 1;
                tp.Privilege0.Luid = luid;
                tp.Privilege0.Attributes = SE_PRIVILEGE_ENABLED;

                if (!AdjustTokenPrivileges(token, false, ref tp,
                        (uint)Marshal.SizeOf(typeof(TOKEN_PRIVILEGES)), IntPtr.Zero, IntPtr.Zero))
                    return false;

                // AdjustTokenPrivileges reports success even when it granted nothing.
                return Marshal.GetLastWin32Error() == 0;
            }
            catch (Exception)
            {
                return false;
            }
            finally
            {
                if (token != IntPtr.Zero) CloseHandle(token);
            }
        }

        public static TimeSpan SystemUptime()
        {
            return TimeSpan.FromMilliseconds(GetTickCount64());
        }

        /// <summary>Free physical memory as a fraction of total, or -1 when unavailable.</summary>
        public static double FreeMemoryFraction(out long availMB, out long totalMB)
        {
            availMB = 0; totalMB = 0;
            var m = MEMORYSTATUSEX.Create();
            if (!GlobalMemoryStatusEx(ref m) || m.ullTotalPhys == 0) return -1;
            availMB = (long)(m.ullAvailPhys / (1024 * 1024));
            totalMB = (long)(m.ullTotalPhys / (1024 * 1024));
            return (double)m.ullAvailPhys / m.ullTotalPhys;
        }
    }
}
