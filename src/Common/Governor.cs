using System;
using System.Globalization;
using System.IO;
using Microsoft.Win32;

namespace CrashProtect
{
    public sealed class Decision
    {
        public bool Allowed;
        public string Reason = "";
        public int EventId;

        public static Decision Yes() { var d = new Decision(); d.Allowed = true; return d; }
        public static Decision No(string why, int eventId)
        {
            var d = new Decision();
            d.Allowed = false;
            d.Reason = why;
            d.EventId = eventId;
            return d;
        }
    }

    /// <summary>
    /// Everything that can stop the watchdog from acting.
    ///
    /// Written before the ladder it guards, deliberately: this component holds the
    /// authority to reboot a machine, and the failure that matters is not failing to
    /// recover once - it is a watchdog that rebooting makes things worse, over and
    /// over, with nobody able to get in front of it.
    ///
    /// The boot-loop breaker is the specific guard for that. The incident this tool
    /// was built for was three freezes within forty minutes, each a few minutes after
    /// boot; a watchdog with reboot authority and no breaker would have turned that
    /// into an endless cycle.
    /// </summary>
    public sealed class Governor
    {
        private const string PolicyKey = @"SOFTWARE\CrashProtect";

        private readonly WatchdogState _state;
        private int _dirtyShutdownsInWindow;
        private DateTime _lastDirtyCheckUtc = DateTime.MinValue;
        private DateTime _lastStepUtc = DateTime.MinValue;
        private int _lastStep;

        public Governor(WatchdogState state)
        {
            _state = state;
        }

        public int DirtyShutdownsInWindow { get { return _dirtyShutdownsInWindow; } }

        /// <summary>
        /// Blanket checks, evaluated every tick regardless of whether anything looks
        /// wrong, so the log shows the watchdog was disarmed before an incident rather
        /// than after it.
        /// </summary>
        public Decision CheckArmed(Config cfg, DateTime nowUtc)
        {
            if (File.Exists(Paths.DisableFile))
                return Decision.No("kill switch present: " + Paths.DisableFile, Ev.GovernorKillSwitch);

            if (RegistryDisabled())
                return Decision.No(@"HKLM\SOFTWARE\CrashProtect\Enabled is 0", Ev.GovernorKillSwitch);

            RefreshDirtyShutdowns(cfg, nowUtc);
            if (_dirtyShutdownsInWindow >= cfg.BootLoopDirtyShutdowns)
                return Decision.No(string.Format(CultureInfo.InvariantCulture,
                    "boot-loop breaker: {0} dirty shutdown(s) in the last {1} min, so recovery stays disarmed until the machine settles",
                    _dirtyShutdownsInWindow, cfg.BootLoopWindowMinutes), Ev.GovernorBootLoop);

            TimeSpan up = Native.SystemUptime();
            if (up.TotalSeconds < cfg.MinUptimeBeforeActionSeconds)
                return Decision.No(string.Format(CultureInfo.InvariantCulture,
                    "only {0:F0}s since boot, below the {1}s floor", up.TotalSeconds, cfg.MinUptimeBeforeActionSeconds),
                    Ev.GovernorBlocked);

            return Decision.Yes();
        }

        /// <summary>Per-step checks, applied once the detector has confirmed a hang.</summary>
        public Decision CheckStep(Config cfg, int step, DateTime nowUtc)
        {
            LadderStepConfig sc = cfg.StepByNumber(step);
            if (sc == null) return Decision.No("no such step", Ev.GovernorBlocked);
            if (!sc.Enabled) return Decision.No("step " + step + " is disabled in config.json", Ev.GovernorBlocked);

            if (step == 5)
            {
                int lastHour = _state.RebootsBetween(nowUtc.AddHours(-1), nowUtc);
                if (lastHour >= cfg.RebootsPerHour)
                    return Decision.No(string.Format(CultureInfo.InvariantCulture,
                        "already rebooted {0} time(s) in the last hour (limit {1})", lastHour, cfg.RebootsPerHour),
                        Ev.GovernorRateLimit);

                int lastDay = _state.RebootsBetween(nowUtc.AddDays(-1), nowUtc);
                if (lastDay >= cfg.RebootsPerDay)
                    return Decision.No(string.Format(CultureInfo.InvariantCulture,
                        "already rebooted {0} time(s) today (limit {1})", lastDay, cfg.RebootsPerDay),
                        Ev.GovernorRateLimit);
            }

            // Do not repeat the same step in a tight loop; give the previous attempt
            // time to have worked.
            //
            // Step 1 is exempt. The cooldown exists to stop the steps that change
            // something - killing dwm, resetting the adapter, killing a process -
            // from firing again before the last attempt could have taken effect.
            // Step 1 only writes a log line and beeps, and the beep is the one signal
            // a person in front of a frozen screen can actually perceive. Rate
            // limiting it meant a second freeze within 30 seconds happened in total
            // silence, which is the night of 4 November all over again.
            if (step > 1 && step == _lastStep && _lastStepUtc != DateTime.MinValue)
            {
                double since = (nowUtc - _lastStepUtc).TotalSeconds;
                double cooldown = Math.Max(30, sc.WaitSeconds * 3);
                if (since < cooldown)
                    return Decision.No(string.Format(CultureInfo.InvariantCulture,
                        "step {0} ran {1:F0}s ago, cooling down for {2:F0}s", step, since, cooldown),
                        Ev.GovernorBlocked);
            }

            return Decision.Yes();
        }

        public void NoteStepRan(int step, DateTime nowUtc, string outcome)
        {
            _lastStep = step;
            _lastStepUtc = nowUtc;
            _state.LastLadderStep = step;
            _state.LastLadderUtc = nowUtc;
            _state.LastLadderOutcome = outcome;
            StateStore.Save(_state);
        }

        /// <summary>
        /// Records a reboot and returns whether the record is durable.
        ///
        /// False means the in-memory count moved but the disk did not, so the
        /// limit will not survive the restart that is about to happen. The caller
        /// decides what to do about that; it must not be invisible.
        /// </summary>
        public bool NoteReboot(DateTime nowUtc)
        {
            _state.RecordReboot(nowUtc);
            return StateStore.Save(_state);
        }

        /// <summary>
        /// Gives back a reboot that was reserved but never happened, because
        /// Windows refused the request. Without this a refused shutdown would
        /// still spend the hourly allowance.
        /// </summary>
        public void UndoReboot(DateTime stampUtc)
        {
            _state.RebootsUtc.Remove(stampUtc);
            StateStore.Save(_state);
        }

        /// <summary>The kill switch and the boot-loop breaker, asked again, now.</summary>
        public bool ArmedNow(Config cfg)
        {
            return CheckArmed(cfg, DateTime.UtcNow).Allowed;
        }

        public void NoteHang(DateTime nowUtc)
        {
            _state.HangCount++;
            _state.LastHangUtc = nowUtc;
            StateStore.Save(_state);
        }

        private void RefreshDirtyShutdowns(Config cfg, DateTime nowUtc)
        {
            // Reading the event log is not free; the answer cannot change quickly.
            if (_lastDirtyCheckUtc != DateTime.MinValue &&
                (nowUtc - _lastDirtyCheckUtc).TotalMinutes < 2) return;

            _lastDirtyCheckUtc = nowUtc;
            try
            {
                _dirtyShutdownsInWindow = EventLogx.CountDirtyShutdownsSince(
                    nowUtc.AddMinutes(-cfg.BootLoopWindowMinutes));
            }
            catch (Exception ex)
            {
                Logx.Debug("dirty shutdown count failed: " + Logx.Describe(ex));
            }
        }

        private static bool RegistryDisabled()
        {
            try
            {
                using (RegistryKey k = Registry.LocalMachine.OpenSubKey(PolicyKey, false))
                {
                    if (k == null) return false;
                    object v = k.GetValue("Enabled");
                    if (v == null) return false;
                    return Convert.ToInt32(v, CultureInfo.InvariantCulture) == 0;
                }
            }
            catch (Exception)
            {
                return false;
            }
        }
    }
}
