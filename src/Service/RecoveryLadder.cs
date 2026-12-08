using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.Threading;

namespace CrashProtect
{
    public sealed class StepOutcome
    {
        public int Step;
        public bool Attempted;
        public bool Succeeded;
        public string Detail = "";
        public bool Terminal;   // nothing follows this step (a reboot was issued)

        public override string ToString()
        {
            return "step " + Step + ": " + (Attempted ? (Succeeded ? "ok" : "failed") : "skipped") +
                   (string.IsNullOrEmpty(Detail) ? "" : " - " + Detail);
        }
    }

    /// <summary>
    /// The graduated response, from cheapest and most reversible to the one that
    /// restarts the machine.
    ///
    /// Each step is tried only after the previous one has been given its configured
    /// time to work, so an incident that a dwm restart would have fixed never reaches
    /// the GPU reset, and one the GPU reset fixes never reaches the reboot.
    /// </summary>
    public sealed class RecoveryLadder
    {
        private readonly Governor _gov;
        private bool _shutdownPrivilegeTried;
        private bool _shutdownPrivilegeHeld;

        public RecoveryLadder(Governor gov)
        {
            _gov = gov;
        }

        public StepOutcome Run(int step, Config cfg, HangVerdict verdict,
                               List<GpuProcessUsage> gpuHogs, bool dryRun)
        {
            var o = new StepOutcome();
            o.Step = step;

            try
            {
                switch (step)
                {
                    case 1: return Step1Alert(o, verdict, dryRun);
                    case 2: return Step2RestartDwm(o, dryRun);
                    case 3: return Step3ResetGpu(o, cfg, dryRun);
                    case 4: return Step4KillGpuHog(o, cfg, gpuHogs, dryRun);
                    case 5: return Step5Reboot(o, cfg, dryRun);
                    default:
                        o.Detail = "no such step";
                        return o;
                }
            }
            catch (Exception ex)
            {
                o.Attempted = true;
                o.Succeeded = false;
                o.Detail = "threw " + Logx.Describe(ex);
                return o;
            }
        }

        // ---- 1: tell someone --------------------------------------------------

        private StepOutcome Step1Alert(StepOutcome o, HangVerdict v, bool dryRun)
        {
            o.Attempted = true;
            string msg = "Desktop appears wedged (" + v.ReasonText() + ")";

            if (dryRun)
            {
                o.Succeeded = true;
                o.Detail = "would log and beep";
                Logx.Event(Sev.Warn, Ev.LadderStep1, "[observe] step 1: " + msg);
                return o;
            }

            Logx.Event(Sev.Warn, Ev.LadderStep1, "step 1: " + msg);

            // Beep goes through the system speaker path, not the audio stack or the
            // GUI, so it still arrives when the screen has stopped updating. That is
            // the point: it tells the person at the keyboard that something is
            // happening and that the machine has not simply died.
            try
            {
                Native.Beep(880, 200);
                Thread.Sleep(120);
                Native.Beep(660, 200);
                o.Succeeded = true;
                o.Detail = "logged, beeped";
            }
            catch (Exception ex)
            {
                o.Succeeded = true;   // logging is the part that matters
                o.Detail = "logged; beep failed (" + Logx.Describe(ex) + ")";
            }
            return o;
        }

        // ---- 2: restart the compositor ----------------------------------------

        private StepOutcome Step2RestartDwm(StepOutcome o, bool dryRun)
        {
            o.Attempted = true;
            uint activeSession = Native.WTSGetActiveConsoleSessionId();

            // No active console session means no answer, not permission to act on
            // every session.
            //
            // 0xFFFFFFFF comes back while the console session is detached - fast
            // user switching, or a machine reached only over RDP. Treating that as
            // "matches everything" used to kill dwm.exe in every session on the
            // box, so one user's wedged desktop would blank the screens of everyone
            // else signed in. The hang was observed in one session; only that
            // session's compositor is a legitimate target.
            if (activeSession == 0xFFFFFFFF)
            {
                o.Succeeded = false;
                o.Detail = "no active console session, so there is no dwm.exe this step may act on";
                Logx.Event(Sev.Warn, Ev.LadderStep2, "step 2: " + o.Detail);
                return o;
            }

            var targets = new List<Process>();
            try
            {
                foreach (Process p in Process.GetProcessesByName("dwm"))
                {
                    bool keep = false;
                    try { keep = p.SessionId == (int)activeSession; }
                    catch (Exception) { }
                    if (keep) targets.Add(p); else p.Dispose();
                }

                if (targets.Count == 0)
                {
                    o.Succeeded = false;
                    o.Detail = "no dwm.exe found in session " + activeSession;
                    return o;
                }

                if (dryRun)
                {
                    var names = new List<string>();
                    foreach (Process p in targets) names.Add("pid " + p.Id);
                    o.Succeeded = true;
                    o.Detail = "would kill " + string.Join(", ", names.ToArray()) + " (Windows restarts it)";
                    Logx.Event(Sev.Warn, Ev.LadderStep2, "[observe] step 2: " + o.Detail);
                    return o;
                }

                int killed = 0;
                foreach (Process p in targets)
                {
                    try { p.Kill(); killed++; }
                    catch (Exception ex) { Logx.Warn("could not kill dwm pid " + p.Id + ": " + Logx.Describe(ex)); }
                }

                o.Succeeded = killed > 0;
                o.Detail = "killed " + killed + " dwm process(es); Windows respawns them";
                Logx.Event(Sev.Warn, Ev.LadderStep2, "step 2: " + o.Detail);
                return o;
            }
            finally
            {
                foreach (Process p in targets) { try { p.Dispose(); } catch (Exception) { } }
            }
        }

        // ---- 3: reset the display adapter -------------------------------------

        private StepOutcome Step3ResetGpu(StepOutcome o, Config cfg, bool dryRun)
        {
            o.Attempted = true;

            List<DisplayDevice> all = DeviceApi.ListDisplayAdapters();
            if (all.Count == 0)
            {
                o.Succeeded = false;
                o.Detail = "no display adapters enumerated";
                return o;
            }

            List<DisplayDevice> chosen = Choose(all, cfg.Step3ResetGpu.Adapters);
            if (chosen.Count == 0)
            {
                o.Succeeded = false;
                o.Detail = "adapter filter '" + cfg.Step3ResetGpu.Adapters + "' matched no enabled adapter";
                return o;
            }

            if (dryRun)
            {
                var names = new List<string>();
                foreach (DisplayDevice d in chosen) names.Add(d.Description);
                o.Succeeded = true;
                o.Detail = "would disable and re-enable: " + string.Join(" | ", names.ToArray());
                Logx.Event(Sev.Warn, Ev.LadderStep3, "[observe] step 3: " + o.Detail);
                return o;
            }

            var results = new List<string>();
            bool anyOk = false;
            foreach (DisplayDevice d in chosen)
            {
                Logx.Event(Sev.Warn, Ev.LadderStep3, "step 3: resetting " + d.Description);
                string err = DeviceApi.ResetAdapter(d, 1500);
                if (err == null) { anyOk = true; results.Add(d.Description + ": ok"); }
                else
                {
                    results.Add(d.Description + ": " + err);
                    Logx.Error("step 3 failed on " + d.Description + " - " + err);
                }
            }

            o.Succeeded = anyOk;
            o.Detail = string.Join(" | ", results.ToArray());
            return o;
        }

        /// <summary>
        /// Picks which adapters to reset.
        ///
        /// "auto" resets all of them, discrete first. Going from the LUID in the perf
        /// counters to a device instance needs D3DKMT, which is not a supported API, so
        /// there is no honest way to single out the wedged adapter here - and on hybrid
        /// graphics the two are coupled closely enough that resetting both is usually
        /// what is wanted anyway. Name the adapter in config.json to be specific.
        /// </summary>
        private static List<DisplayDevice> Choose(List<DisplayDevice> all, string filter)
        {
            // Never touch an adapter that is already disabled. Resetting it means
            // disabling then enabling, so it would switch on a device somebody turned
            // off deliberately - and a disabled adapter cannot be what is wedged.
            var usable = new List<DisplayDevice>();
            foreach (DisplayDevice d in all)
            {
                if (d.Disabled)
                {
                    Logx.Info("step 3: skipping " + d.Description + " - it is already disabled");
                    continue;
                }
                usable.Add(d);
            }

            var chosen = new List<DisplayDevice>();

            if (string.IsNullOrEmpty(filter) ||
                string.Equals(filter, "auto", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(filter, "all", StringComparison.OrdinalIgnoreCase))
            {
                chosen.AddRange(usable);
                chosen.Sort(delegate(DisplayDevice a, DisplayDevice b)
                {
                    return Rank(a).CompareTo(Rank(b));
                });
                return chosen;
            }

            foreach (DisplayDevice d in usable)
            {
                if (d.Description.IndexOf(filter, StringComparison.OrdinalIgnoreCase) >= 0)
                    chosen.Add(d);
            }
            return chosen;
        }

        /// <summary>Discrete adapters first; the one driving the panel is reset last.</summary>
        private static int Rank(DisplayDevice d)
        {
            string s = d.Description ?? "";
            if (s.IndexOf("NVIDIA", StringComparison.OrdinalIgnoreCase) >= 0) return 0;
            if (s.IndexOf("Radeon RX", StringComparison.OrdinalIgnoreCase) >= 0) return 0;
            if (s.IndexOf("Arc", StringComparison.OrdinalIgnoreCase) >= 0) return 0;
            return 1;
        }

        // ---- 4: kill whatever is holding the GPU ------------------------------

        private StepOutcome Step4KillGpuHog(StepOutcome o, Config cfg,
                                            List<GpuProcessUsage> hogs, bool dryRun)
        {
            o.Attempted = true;

            if (hogs == null || hogs.Count == 0)
            {
                o.Succeeded = false;
                o.Detail = "no GPU consumer identified in the last sample";
                return o;
            }

            GpuProcessUsage target = null;
            foreach (GpuProcessUsage h in hogs)
            {
                if (cfg.NeverKill.Contains(h.Name)) continue;
                if (h.Pid <= 4) continue;
                if (h.Pid == Process.GetCurrentProcess().Id) continue;
                target = h;
                break;
            }

            if (target == null)
            {
                o.Succeeded = false;
                o.Detail = "every GPU consumer is on the never-kill list";
                return o;
            }

            string who = target.Name + " (pid " + target.Pid + ", " +
                         target.Total.ToString("F1", CultureInfo.InvariantCulture) + "% " + target.TopEngineType + ")";

            if (dryRun)
            {
                o.Succeeded = true;
                o.Detail = "would kill " + who;
                Logx.Event(Sev.Warn, Ev.LadderStep4, "[observe] step 4: " + o.Detail);
                return o;
            }

            try
            {
                if (!_gov.ArmedNow(cfg))
                {
                    o.Succeeded = false;
                    o.Detail = "nothing was killed: the kill switch appeared before the process was terminated";
                    Logx.Event(Sev.Warn, Ev.LadderStep4, "step 4: " + o.Detail);
                    return o;
                }

                // Confirm the pid still belongs to what was sampled, immediately
                // before killing it. See KillGuard for why a pid alone is not enough.
                Process victim;
                string refuse = KillGuard.TryHold(target.Pid, target.Name, cfg.NeverKill, out victim);
                if (refuse != null)
                {
                    o.Succeeded = false;
                    o.Detail = "nothing was killed: " + refuse;
                    Logx.Event(Sev.Warn, Ev.LadderStep4, "step 4: " + o.Detail);
                    return o;
                }

                // Killed through the handle that was verified, never by looking the
                // pid up again - see KillGuard.TryHold.
                using (victim)
                {
                    Logx.Event(Sev.Warn, Ev.LadderStep4, "step 4: killing " + who);
                    victim.Kill();
                    try { victim.WaitForExit(5000); } catch (Exception) { }

                    bool gone;
                    try { gone = victim.HasExited; } catch (Exception) { gone = false; }
                    if (!gone)
                    {
                        o.Succeeded = false;
                        o.Detail = "asked " + who + " to exit, but it is still running after 5s";
                        Logx.Event(Sev.Warn, Ev.LadderStep4, "step 4: " + o.Detail);
                        return o;
                    }
                }
                o.Succeeded = true;
                o.Detail = "killed " + who;
            }
            catch (Exception ex)
            {
                o.Succeeded = false;
                o.Detail = "could not kill " + who + ": " + Logx.Describe(ex);
            }
            return o;
        }

        // ---- 5: restart the machine, properly ---------------------------------

        private StepOutcome Step5Reboot(StepOutcome o, Config cfg, bool dryRun)
        {
            o.Attempted = true;

            // Terminal is set only where a reboot was actually accepted, never up
            // front. It makes the watchdog go quiet for ten minutes while it waits for
            // the machine to go down, and if both shutdown calls get refused the
            // machine is not going down - that is the moment the recurring "press
            // Right-Ctrl + Scroll Lock" reminder matters most.

            if (dryRun)
            {
                o.Succeeded = true;
                o.Terminal = true;
                o.Detail = "would reboot via InitiateSystemShutdownEx(force)";
                Logx.Event(Sev.Warn, Ev.LadderStep5, "[observe] step 5: " + o.Detail);
                return o;
            }

            EnsureShutdownPrivilege();
            if (!_shutdownPrivilegeHeld)
                Logx.Warn("step 5: SeShutdownPrivilege could not be enabled; trying anyway");

            Logx.Event(Sev.Error, Ev.LadderStep5,
                "step 5: rebooting. This flushes the filesystem first, unlike holding the power button.");

            // The reboot is recorded only once a call has accepted it, never before.
            // Recording up front meant a refused reboot still spent the hourly budget,
            // so the next freeze would be told "already rebooted once this hour" about
            // a reboot that never happened - and the recovery would be withheld.
            //
            // The cost of this order is a tiny window: if the machine goes down between
            // the call returning and this write landing, the reboot goes unrecorded and
            // the limit is one looser. Both calls return before Windows starts tearing
            // services down, and a loose limit is far less harmful than a false one.

            // Reserve the slot first, and refuse to reboot if the reservation
            // cannot be written down.
            //
            // The old order called the shutdown API and recorded afterwards, on
            // the reasoning that a refused call should not spend the allowance.
            // That is true, and it is handled below by giving the slot back. What
            // it missed is the other direction: if state.json cannot be written -
            // disk full, permissions, anything - the reboot still happened and
            // came back with an empty history, so the per-hour limit was gone
            // exactly when it mattered. An unrecorded reboot is the first step of
            // a loop, so the right answer is not to take it.
            DateTime stamp = DateTime.UtcNow;
            if (!_gov.NoteReboot(stamp))
            {
                o.Succeeded = false;
                o.Detail = "the reboot was NOT requested: its record could not be saved to " +
                           StateStore.CurrentPath + ", so the per-hour limit would not survive the restart";
                Logx.Error("step 5: " + o.Detail);
                return o;
            }

            // The brake, read again with nothing between this and the call.
            if (!_gov.ArmedNow(cfg))
            {
                _gov.UndoReboot(stamp);
                o.Succeeded = false;
                o.Detail = "the reboot was called off: the kill switch appeared before the request was made";
                Logx.Event(Sev.Warn, Ev.LadderStep5, "step 5: " + o.Detail);
                return o;
            }

            bool ok = Native.InitiateSystemShutdownExW(null,
                "Crash_protect: the desktop stopped responding and recovery did not succeed. Restarting cleanly.",
                0, true, true, Native.SHUTDOWN_REASON);

            if (ok)
            {
                o.Succeeded = true;
                o.Terminal = true;
                o.Detail = "InitiateSystemShutdownEx accepted the request";
                return o;
            }

            int err = System.Runtime.InteropServices.Marshal.GetLastWin32Error();
            Logx.Error("InitiateSystemShutdownEx failed, win32 " + err + "; falling back to NtShutdownSystem");

            // The documented path refused. Ask the brake once more before reaching
            // for the undocumented one - this is the last point at which stopping
            // is still possible.
            if (!_gov.ArmedNow(cfg))
            {
                _gov.UndoReboot(stamp);
                o.Succeeded = false;
                o.Detail = "the fallback reboot was called off: the kill switch appeared after the first request failed";
                Logx.Event(Sev.Warn, Ev.LadderStep5, "step 5: " + o.Detail);
                return o;
            }

            // Last resort. Still an orderly kernel shutdown - caches are flushed -
            // but it does not wait for services, so it is only reached when the
            // documented path has already refused.
            int nt = Native.NtShutdownSystem(Native.SHUTDOWN_ACTION.ShutdownReboot);
            if (nt == 0)
            {
                o.Succeeded = true;
                o.Terminal = true;
                o.Detail = "NtShutdownSystem accepted the request";
            }
            else
            {
                // Nothing is going to reboot, so give the reserved slot back
                // rather than spending the hourly allowance on a refusal.
                _gov.UndoReboot(stamp);
                o.Succeeded = false;
                o.Detail = "both shutdown paths refused (win32 " + err + ", nt 0x" + nt.ToString("x8") + "). " +
                           "The kernel is no longer scheduling our requests - use Right-Ctrl + Scroll Lock twice.";
                Logx.Error("step 5: " + o.Detail);
            }
            return o;
        }

        private void EnsureShutdownPrivilege()
        {
            if (_shutdownPrivilegeTried) return;
            _shutdownPrivilegeTried = true;
            _shutdownPrivilegeHeld = Native.EnablePrivilege(Native.SE_SHUTDOWN_NAME);
        }
    }
}
