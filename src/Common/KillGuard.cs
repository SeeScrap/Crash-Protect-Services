using System;
using System.Collections.Generic;
using System.Diagnostics;

namespace CrashProtect
{
    /// <summary>
    /// The last check before the ladder kills something.
    ///
    /// Step 4 picks its target from a GPU sample, and during a hang the ladder can
    /// reach that step many seconds after the sample was taken. A pid is only a
    /// number, and Windows hands numbers out again: by the time the kill happens it
    /// may belong to a different process entirely. Step 4 is also the one step that
    /// destroys work nobody has saved, so the name is confirmed against the live
    /// process immediately beforehand, and the never-kill list is applied to that
    /// name rather than to the one that was sampled.
    ///
    /// Lives in Common rather than beside the ladder so that the self test can
    /// exercise it. The dangerous paths are the ones that most need a test, and a
    /// test that cannot reach them is worth nothing.
    /// </summary>
    public static class KillGuard
    {
        /// <summary>
        /// Returns null when <paramref name="pid"/> may be killed, or a sentence
        /// saying why it must not be.
        /// </summary>
        public static string WhyNotKillable(int pid, string expectedName, ICollection<string> neverKill)
        {
            if (pid <= 4) return "pid " + pid + " is a system pid";
            if (pid == Process.GetCurrentProcess().Id) return "pid " + pid + " is this process";

            string liveName;
            try
            {
                using (Process p = Process.GetProcessById(pid))
                {
                    liveName = p.ProcessName;
                }
            }
            catch (ArgumentException)
            {
                // No process with that id: it has already gone, which is a reason not
                // to kill rather than a failure to report loudly.
                return "pid " + pid + " is no longer running";
            }
            catch (Exception ex)
            {
                return "could not read the name of pid " + pid + ": " + Logx.Describe(ex);
            }

            if (!string.Equals(liveName, expectedName, StringComparison.OrdinalIgnoreCase))
            {
                return "pid " + pid + " is now '" + liveName + "', not '" + expectedName +
                       "': the pid was reused";
            }

            if (neverKill != null && Contains(neverKill, liveName))
            {
                return "'" + liveName + "' is on the never-kill list";
            }

            return null;
        }

        private static bool Contains(ICollection<string> names, string name)
        {
            foreach (string n in names)
            {
                if (string.Equals(n, name, StringComparison.OrdinalIgnoreCase)) return true;
            }
            return false;
        }
    }
}
