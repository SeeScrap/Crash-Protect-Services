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
            Process held;
            string why = TryHold(pid, expectedName, neverKill, out held);
            if (held != null) held.Dispose();
            return why;
        }

        /// <summary>
        /// Verifies the process and, when it passes, hands back the open handle
        /// that was verified - still open.
        ///
        /// This is the part that matters. Checking a pid, closing it, and opening
        /// the same number again to kill it leaves a gap: the process can exit in
        /// between and Windows can hand that number to something else, which the
        /// name check cannot see if the replacement happens to be another copy of
        /// the same program. An open handle pins the pid - Windows will not reuse
        /// a number while a handle to it is held - so verifying and killing
        /// through one handle closes the gap instead of narrowing it.
        ///
        /// On success the caller owns <paramref name="process"/> and must dispose
        /// it. On refusal it is null.
        /// </summary>
        public static string TryHold(int pid, string expectedName, ICollection<string> neverKill,
                                     out Process process)
        {
            process = null;

            if (pid <= 4) return "pid " + pid + " is a system pid";
            if (pid == Process.GetCurrentProcess().Id) return "pid " + pid + " is this process";

            Process p;
            try
            {
                p = Process.GetProcessById(pid);
            }
            catch (ArgumentException)
            {
                // No process with that id: it has already gone, which is a reason not
                // to kill rather than a failure to report loudly.
                return "pid " + pid + " is no longer running";
            }
            catch (Exception ex)
            {
                return "could not open pid " + pid + ": " + Logx.Describe(ex);
            }

            try
            {
                string liveName;
                try { liveName = p.ProcessName; }
                catch (Exception ex)
                {
                    p.Dispose();
                    return "could not read the name of pid " + pid + ": " + Logx.Describe(ex);
                }

                if (!string.Equals(liveName, expectedName, StringComparison.OrdinalIgnoreCase))
                {
                    p.Dispose();
                    return "pid " + pid + " is now '" + liveName + "', not '" + expectedName +
                           "': the pid was reused";
                }

                if (neverKill != null && Contains(neverKill, liveName))
                {
                    p.Dispose();
                    return "'" + liveName + "' is on the never-kill list";
                }

                if (p.HasExited)
                {
                    p.Dispose();
                    return "pid " + pid + " exited while it was being checked";
                }

                process = p;
                return null;
            }
            catch (Exception ex)
            {
                try { p.Dispose(); } catch (Exception) { }
                return "could not verify pid " + pid + ": " + Logx.Describe(ex);
            }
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
