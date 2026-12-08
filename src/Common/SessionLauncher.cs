using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;

namespace CrashProtect
{
    /// <summary>
    /// Starts the agent inside the interactive session.
    ///
    /// A logon scheduled task also starts it, and that is the simple path. This
    /// exists because of what the failure mode costs: if the agent is not running the
    /// watchdog has no graphics signal at all, and a watchdog that is silently blind
    /// is worse than one that is absent. So the service checks every minute and starts
    /// a replacement itself when none is there.
    /// </summary>
    public static class SessionLauncher
    {
        private const uint TOKEN_DUPLICATE = 0x0002;
        private const uint TOKEN_QUERY = 0x0008;
        private const uint TOKEN_ASSIGN_PRIMARY = 0x0001;
        private const uint TOKEN_ADJUST_DEFAULT = 0x0080;
        private const uint TOKEN_ADJUST_SESSIONID = 0x0100;
        private const uint MAXIMUM_ALLOWED = 0x02000000;

        private const int SecurityImpersonation = 2;
        private const int TokenPrimary = 1;

        private const uint CREATE_UNICODE_ENVIRONMENT = 0x00000400;
        private const uint CREATE_NO_WINDOW = 0x08000000;
        private const uint NORMAL_PRIORITY_CLASS = 0x00000020;

        /// <summary>
        /// CharSet.Unicode is load-bearing, not decoration.
        ///
        /// Without it the string fields marshal as ANSI, while CreateProcessAsUserW
        /// reads them as UTF-16. lpDesktop then arrives as garbage, the new process
        /// cannot attach to winsta0\default, user32 fails to initialise, and the agent
        /// dies with ERROR_DLL_INIT_FAILED (1114) before running a line of its own
        /// code - while CreateProcessAsUser still reports success.
        /// </summary>
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct STARTUPINFO
        {
            public int cb;
            public string lpReserved;
            public string lpDesktop;
            public string lpTitle;
            public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute;
            public int dwFlags;
            public short wShowWindow;
            public short cbReserved2;
            public IntPtr lpReserved2;
            public IntPtr hStdInput, hStdOutput, hStdError;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct PROCESS_INFORMATION
        {
            public IntPtr hProcess, hThread;
            public int dwProcessId, dwThreadId;
        }

        [DllImport("wtsapi32.dll", SetLastError = true)]
        private static extern bool WTSQueryUserToken(uint sessionId, out IntPtr token);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool DuplicateTokenEx(IntPtr existing, uint desiredAccess,
            IntPtr attrs, int impersonationLevel, int tokenType, out IntPtr newToken);

        [DllImport("userenv.dll", SetLastError = true)]
        private static extern bool CreateEnvironmentBlock(out IntPtr env, IntPtr token, bool inherit);

        [DllImport("userenv.dll", SetLastError = true)]
        private static extern bool DestroyEnvironmentBlock(IntPtr env);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool CreateProcessAsUserW(IntPtr token, string appName, string cmdLine,
            IntPtr procAttrs, IntPtr threadAttrs, bool inherit, uint flags, IntPtr env,
            string curDir, ref STARTUPINFO si, out PROCESS_INFORMATION pi);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetExitCodeProcess(IntPtr process, out uint exitCode);

        private const uint WAIT_OBJECT_0 = 0x00000000;
        private const uint WAIT_TIMEOUT = 0x00000102;
        private const int ERROR_NO_TOKEN = 1008;

        /// <summary>
        /// Returned when there is simply nobody signed in to start an agent for.
        /// Callers treat this as an ordinary state, not a failure.
        /// </summary>
        public const string NotSignedIn = "nobody is signed in yet";

        /// <summary>Full path to the agent, assumed to sit beside the service binary.</summary>
        public static string AgentPath()
        {
            return Path.Combine(Paths.BinDir, "CrashProtectAgent.exe");
        }

        public static bool AgentRunningInActiveSession()
        {
            uint active = Native.WTSGetActiveConsoleSessionId();
            try
            {
                foreach (Process p in Process.GetProcessesByName("CrashProtectAgent"))
                {
                    using (p)
                    {
                        try
                        {
                            // No active console session is not permission to count
                            // an agent in some other session as the one we need -
                            // the same mistake Step 2 made when it read 0xFFFFFFFF
                            // as "matches everything".
                            if (active != 0xFFFFFFFF && p.SessionId == (int)active) return true;
                        }
                        catch (Exception) { }
                    }
                }
            }
            catch (Exception) { }
            return false;
        }

        /// <summary>
        /// Launches the agent in the active console session. Returns null on success
        /// or a reason it could not.
        /// </summary>
        public static string Launch()
        {
            string exe = AgentPath();
            if (!File.Exists(exe)) return "agent binary not found at " + exe;

            uint session = Native.WTSGetActiveConsoleSessionId();
            if (session == 0xFFFFFFFF) return "no active console session";
            if (session == 0) return "session 0 is active: nobody is logged on interactively";

            IntPtr userToken = IntPtr.Zero, primary = IntPtr.Zero, env = IntPtr.Zero;
            try
            {
                if (!WTSQueryUserToken(session, out userToken))
                {
                    int err = Marshal.GetLastWin32Error();

                    // ERROR_NO_TOKEN: the session exists but nobody has signed in yet.
                    // That is the normal state while the logon screen is up, which is
                    // exactly when the service first starts after a boot. Saying it
                    // plainly keeps the log from carrying a warning every single boot
                    // for something that is not wrong.
                    if (err == ERROR_NO_TOKEN)
                        return NotSignedIn;

                    return "WTSQueryUserToken failed for session " + session + " (win32 " + err + ")";
                }

                if (!DuplicateTokenEx(userToken,
                        MAXIMUM_ALLOWED | TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY |
                        TOKEN_ADJUST_DEFAULT | TOKEN_ADJUST_SESSIONID,
                        IntPtr.Zero, SecurityImpersonation, TokenPrimary, out primary))
                    return "DuplicateTokenEx failed (win32 " + Marshal.GetLastWin32Error() + ")";

                if (!CreateEnvironmentBlock(out env, primary, false))
                    env = IntPtr.Zero;   // not fatal; the agent needs very little

                var si = new STARTUPINFO();
                si.cb = Marshal.SizeOf(typeof(STARTUPINFO));
                si.lpDesktop = @"winsta0\default";

                PROCESS_INFORMATION pi;
                bool ok = CreateProcessAsUserW(primary, exe, "\"" + exe + "\"",
                    IntPtr.Zero, IntPtr.Zero, false,
                    CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW | NORMAL_PRIORITY_CLASS,
                    env, Paths.BinDir, ref si, out pi);

                if (!ok)
                    return "CreateProcessAsUser failed (win32 " + Marshal.GetLastWin32Error() + ")";

                try
                {
                    // CreateProcessAsUser returning true only means a process was
                    // created. It says nothing about whether the agent is still there a
                    // moment later, and an agent that started and exited leaves the
                    // watchdog with no graphics signal while believing it has one -
                    // the worst failure this component can have. So wait briefly, and
                    // if it is already gone, report its exit code rather than success.
                    uint waited = WaitForSingleObject(pi.hProcess, 2000);
                    if (waited == WAIT_OBJECT_0)
                    {
                        uint exitCode;
                        if (!GetExitCodeProcess(pi.hProcess, out exitCode))
                            return "the agent exited immediately; its exit code could not be read";

                        // The agent exits 0 straight away for exactly one reason: its
                        // single-instance mutex was already held. That happens when the
                        // logon task got there first, and it means an agent IS running -
                        // so say that rather than reporting a failure.
                        if (exitCode == 0)
                            return "another agent already holds the single-instance lock";

                        return "the agent started and exited immediately with code " + exitCode +
                               " (pid was " + pi.dwProcessId + ")";
                    }
                    if (waited != WAIT_TIMEOUT)
                        return "WaitForSingleObject on the new agent failed (win32 " +
                               Marshal.GetLastWin32Error() + ")";

                    return null;   // still running after 2s
                }
                finally
                {
                    if (pi.hProcess != IntPtr.Zero) Native.CloseHandle(pi.hProcess);
                    if (pi.hThread != IntPtr.Zero) Native.CloseHandle(pi.hThread);
                }
            }
            catch (Exception ex)
            {
                return "launch threw " + Logx.Describe(ex);
            }
            finally
            {
                if (env != IntPtr.Zero) DestroyEnvironmentBlock(env);
                if (primary != IntPtr.Zero) Native.CloseHandle(primary);
                if (userToken != IntPtr.Zero) Native.CloseHandle(userToken);
            }
        }
    }
}
