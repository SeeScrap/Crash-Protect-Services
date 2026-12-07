using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Text;
using System.Threading;

namespace CrashProtect
{
    /// <summary>
    /// Exercises the three code paths that need real privilege, and that the ordinary
    /// self-test therefore cannot reach:
    ///
    ///   * SessionLauncher.Launch      needs SeTcbPrivilege, which only LocalSystem
    ///                                 holds - an elevated admin prompt is not enough
    ///   * InitiateSystemShutdownEx    needs SeShutdownPrivilege, and normally reboots
    ///   * CM_Disable/Enable_DevNode   needs admin, and takes a GPU down and back up
    ///
    /// Each one runs only when named on the command line. Nothing here fires by
    /// accident, and the shutdown test cancels itself rather than restarting the
    /// machine. Output goes to a file as well as the console, because the only way to
    /// get real LocalSystem context is a scheduled task, which has no console.
    /// </summary>
    public static class PrivilegedTest
    {
        private static StringBuilder _log;
        private static int _passed;
        private static readonly List<string> Failures = new List<string>();

        public static int Run(Args a)
        {
            _log = new StringBuilder();
            _passed = 0;
            Failures.Clear();

            bool agent = a.Has("agent");
            bool shutdown = a.Has("shutdown");
            string gpu = a.Str("gpu", null);
            bool anyNamed = agent || shutdown || !string.IsNullOrEmpty(gpu);

            Say("crashprotect privileged self-test");
            Say("  identity        " + WhoAmI());
            Say("  elevated        " + Elevation.IsElevated());
            Say("  session         " + Process.GetCurrentProcess().SessionId +
                "   active console session " + Native.WTSGetActiveConsoleSessionId());
            Say("");

            if (!anyNamed)
            {
                Say("Nothing named, so nothing was run. Each test is opt-in:");
                Say("");
                Say("  --agent            start the session agent through WTSQueryUserToken +");
                Say("                     CreateProcessAsUser. Needs LocalSystem. Harmless.");
                Say("  --shutdown         ask for a reboot 60s out, then cancel it. Proves the");
                Say("                     reboot path without restarting. Safe, and recoverable");
                Say("                     by hand with 'shutdown /a' if the cancel ever failed.");
                Say("  --gpu <text>       disable and re-enable every display adapter whose name");
                Say("                     contains <text>. The screen can go black for a few");
                Say("                     seconds. Name one adapter, never 'all'.");
                Say("");
                Flush(a);
                return 0;
            }

            if (agent) TestAgentLaunch();
            if (!string.IsNullOrEmpty(gpu)) TestGpuReset(gpu);
            if (shutdown) TestShutdownPath();

            Say("");
            if (Failures.Count == 0)
            {
                Say("RESULT  " + _passed + " checks passed");
            }
            else
            {
                Say("RESULT  " + _passed + " passed, " + Failures.Count + " FAILED");
                foreach (string f in Failures) Say("  FAIL  " + f);
            }

            Flush(a);
            return Failures.Count == 0 ? 0 : 1;
        }

        // ---- 1. starting the agent in the interactive session ------------------

        private static void TestAgentLaunch()
        {
            Say("== SessionLauncher.Launch ==");

            uint session = Native.WTSGetActiveConsoleSessionId();
            if (session == 0xFFFFFFFF || session == 0)
            {
                Say("  skipped: no interactive session is active");
                return;
            }

            // Clear the field first so what we observe is this launch, not a leftover.
            int before = 0;
            foreach (Process p in Process.GetProcessesByName("CrashProtectAgent"))
            {
                using (p) { before++; try { p.Kill(); } catch (Exception) { } }
            }
            if (before > 0) { Say("  stopped " + before + " agent(s) already running"); Thread.Sleep(1500); }

            Check("no agent running before the launch", !SessionLauncher.AgentRunningInActiveSession());

            string err = SessionLauncher.Launch();
            Check("Launch() reported success", err == null);
            if (err != null)
            {
                Say("  error: " + err);
                return;
            }

            // CreateProcessAsUser returns before the process has set itself up.
            bool appeared = false;
            for (int i = 0; i < 20 && !appeared; i++)
            {
                Thread.Sleep(250);
                appeared = SessionLauncher.AgentRunningInActiveSession();
            }
            Check("the agent appeared in session " + session, appeared);

            if (appeared)
            {
                foreach (Process p in Process.GetProcessesByName("CrashProtectAgent"))
                {
                    using (p)
                    {
                        int sid = -1;
                        try { sid = p.SessionId; } catch (Exception) { }
                        Say("  agent pid " + p.Id + " in session " + sid);
                    }
                }
                Check("the agent landed in the interactive session, not session 0",
                    AgentSessionIs((int)session));
            }
        }

        private static bool AgentSessionIs(int want)
        {
            foreach (Process p in Process.GetProcessesByName("CrashProtectAgent"))
            {
                using (p)
                {
                    try { if (p.SessionId == want) return true; }
                    catch (Exception) { }
                }
            }
            return false;
        }

        // ---- 2. resetting a display adapter -----------------------------------

        private static void TestGpuReset(string match)
        {
            Say("== DeviceApi.ResetAdapter ==");

            List<DisplayDevice> all = DeviceApi.ListDisplayAdapters();
            Check("display adapters enumerated", all.Count > 0);
            foreach (DisplayDevice d in all)
                Say("  found  " + d.Description + (d.Disabled ? "   [disabled]" : "") + "   " + d.InstanceId);

            var targets = new List<DisplayDevice>();
            foreach (DisplayDevice d in all)
            {
                if (d.Disabled) continue;
                if (d.Description.IndexOf(match, StringComparison.OrdinalIgnoreCase) >= 0) targets.Add(d);
            }

            Check("the filter '" + match + "' matched an enabled adapter", targets.Count > 0);
            if (targets.Count == 0) return;

            foreach (DisplayDevice d in targets)
            {
                Say("  resetting " + d.Description + " ...");
                var sw = Stopwatch.StartNew();
                string err = DeviceApi.ResetAdapter(d, 1500);
                sw.Stop();

                Check("reset of " + d.Description + " returned no error", err == null);
                if (err != null) Say("  error: " + err);
                Say("  took " + sw.ElapsedMilliseconds + " ms");

                // The adapter must be back, enabled, afterwards. A reset that leaves it
                // down is the one outcome that would hurt, so it is checked explicitly.
                Thread.Sleep(2000);
                bool backAndEnabled = false;
                foreach (DisplayDevice after in DeviceApi.ListDisplayAdapters())
                {
                    if (string.Equals(after.InstanceId, d.InstanceId, StringComparison.OrdinalIgnoreCase))
                        backAndEnabled = !after.Disabled;
                }
                Check(d.Description + " is present and enabled again", backAndEnabled);
            }
        }

        // ---- 3. the reboot path, without rebooting ----------------------------

        private static void TestShutdownPath()
        {
            Say("== InitiateSystemShutdownEx (requested, then cancelled) ==");

            Check("SeShutdownPrivilege enabled", Native.EnablePrivilege(Native.SE_SHUTDOWN_NAME));

            // 60 seconds of grace, and bForceAppsClosed false, so nothing is torn down
            // while the request is pending and there is time to cancel it.
            bool asked = Native.InitiateSystemShutdownExW(null,
                "Crash_protect self-test. This reboot is about to be cancelled automatically.",
                60, false, true, Native.SHUTDOWN_REASON);
            int askErr = asked ? 0 : System.Runtime.InteropServices.Marshal.GetLastWin32Error();

            Check("InitiateSystemShutdownEx accepted the request", asked);
            if (!asked) Say("  win32 error " + askErr);

            if (asked)
            {
                Say("  a reboot is pending; cancelling it now");
                bool cancelled = Native.AbortSystemShutdownW(null);
                int cancelErr = cancelled ? 0 : System.Runtime.InteropServices.Marshal.GetLastWin32Error();
                Check("AbortSystemShutdown cancelled it", cancelled);

                if (!cancelled)
                {
                    // Loud, because the machine really will restart in a minute.
                    Say("  *** THE CANCEL FAILED (win32 " + cancelErr + ") ***");
                    Say("  *** RUN  shutdown /a  RIGHT NOW TO STOP THE REBOOT ***");
                    Logx.Error("privileged self-test could not cancel its own test shutdown; run 'shutdown /a'");
                    // Keep trying; this matters more than finishing tidily.
                    for (int i = 0; i < 10 && !cancelled; i++)
                    {
                        Thread.Sleep(1000);
                        cancelled = Native.AbortSystemShutdownW(null);
                    }
                    Check("a retry cancelled it", cancelled);
                }
                else
                {
                    Say("  cancelled, the machine is not restarting");
                }
            }

            // The fallback path cannot be proven without actually going down:
            // NtShutdownSystem takes no grace period and cannot be aborted.
            Say("  note: the NtShutdownSystem fallback stays untested - it has no grace");
            Say("        period and no way to cancel, so exercising it means rebooting.");
        }

        // ---- plumbing ---------------------------------------------------------

        private static string WhoAmI()
        {
            try { return System.Security.Principal.WindowsIdentity.GetCurrent().Name; }
            catch (Exception) { return "?"; }
        }

        private static void Check(string what, bool ok)
        {
            if (ok) { _passed++; Say("  ok    " + what); }
            else { Failures.Add(what); Say("  FAIL  " + what); }
        }

        private static void Say(string line)
        {
            _log.AppendLine(line);
            try { Console.WriteLine(line); } catch (Exception) { }
        }

        private static void Flush(Args a)
        {
            string path = a.Str("log", null);
            if (string.IsNullOrEmpty(path)) return;
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(path));
                File.WriteAllText(path,
                    DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture) +
                    Environment.NewLine + _log.ToString());
            }
            catch (Exception ex)
            {
                try { Console.Error.WriteLine("could not write " + path + ": " + Logx.Describe(ex)); }
                catch (Exception) { }
            }
        }
    }
}
