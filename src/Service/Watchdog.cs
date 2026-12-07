using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.IO.MemoryMappedFiles;
using System.Threading;

namespace CrashProtect
{
    /// <summary>
    /// The watchdog loop: sample, judge, and if necessary climb the ladder.
    ///
    /// Recovery runs as a state machine inside the same one-second loop rather than as
    /// a blocking sequence, so the flight recorder keeps writing throughout an
    /// incident. The seconds either side of a recovery attempt are the most
    /// informative in the whole log, and a loop that blocked for the ladder's duration
    /// would lose exactly those.
    /// </summary>
    public sealed class Watchdog : IDisposable
    {
        private readonly ConfigWatcher _cfgWatcher;
        private readonly WatchdogState _state;
        private readonly Governor _governor;
        private readonly RecoveryLadder _ladder;
        private readonly HangDetector _detector;
        private readonly LiveKernelWatcher _lkr;
        private readonly GpuSampler _gpu;
        private readonly CpuMeter _cpu = new CpuMeter();
        private FlightWriter _flight;

        private MemoryMappedFile _hbMap;
        private MemoryMappedViewAccessor _hbView;

        private int _recoveryStep;                 // 0 when not recovering
        private DateTime _stepDeadlineUtc = DateTime.MinValue;
        private DateTime _recoveryStartedUtc = DateTime.MinValue;
        private string _lastBlockedReason = "";
        private DateTime _lastAgentCheckUtc = DateTime.MinValue;
        private List<GpuProcessUsage> _lastHogs = new List<GpuProcessUsage>();

        private volatile bool _stop;

        public Watchdog()
        {
            Paths.EnsureRuntimeDirs();
            _cfgWatcher = new ConfigWatcher(Paths.ConfigFile);
            _state = StateStore.Load();
            _governor = new Governor(_state);
            _ladder = new RecoveryLadder(_governor);
            _lkr = new LiveKernelWatcher();
            _detector = new HangDetector(_lkr);
            _gpu = new GpuSampler();
            _flight = new FlightWriter(_cfgWatcher.Current.FlightRetentionDays);

            PublishHeartbeatMap();
        }

        private void PublishHeartbeatMap()
        {
            try
            {
                _hbMap = Heartbeat.CreateForService();
                _hbView = _hbMap.CreateViewAccessor(0, Heartbeat.Capacity, MemoryMappedFileAccess.ReadWrite);
                Logx.Info("heartbeat mapping published at " + Paths.HeartbeatMapName);
            }
            catch (Exception ex)
            {
                Logx.Error("could not publish the heartbeat mapping - graphics detection will be blind", ex);
            }
        }

        public void Stop() { _stop = true; }

        public void Run()
        {
            Config cfg = _cfgWatcher.Current;

            Logx.Event(Sev.Info, Ev.ServiceStarted, string.Format(CultureInfo.InvariantCulture,
                "watchdog started: mode={0}, stall={1}s, confirm after {2} samples, uptime floor {3}s",
                cfg.Mode, cfg.UiStallSeconds, cfg.ConsecutiveStallSamples, cfg.MinUptimeBeforeActionSeconds));

            ReportPreviousBoot();

            if (!_gpu.Available)
                Logx.Warn("GPU counters unavailable (" + _gpu.LastError + "); GPU signals will be absent");

            while (!_stop)
            {
                DateTime tickStart = DateTime.UtcNow;
                try
                {
                    Tick();
                }
                catch (Exception ex)
                {
                    Logx.Error("watchdog tick failed", ex);
                }

                int interval = _cfgWatcher.Current.SampleIntervalMs;
                int elapsed = (int)(DateTime.UtcNow - tickStart).TotalMilliseconds;
                int sleep = interval - elapsed;
                if (sleep < 50) sleep = 50;

                for (int slept = 0; slept < sleep && !_stop; slept += 50) Thread.Sleep(50);
            }

            Logx.Event(Sev.Info, Ev.ServiceStopped, "watchdog stopped");
        }

        // ---- one sample --------------------------------------------------------

        private void Tick()
        {
            if (_cfgWatcher.Refresh())
                Logx.Event(Sev.Info, Ev.ConfigReloaded,
                    "config reloaded: mode=" + _cfgWatcher.Current.Mode);

            Config cfg = _cfgWatcher.Current;
            DateTime now = DateTime.UtcNow;

            HeartbeatSnapshot hb = ReadHeartbeat();
            FlightSample sample = BuildSample(cfg, hb, now);
            HangVerdict verdict = _detector.Evaluate(cfg, hb, now, sample);

            sample.StallStreak = verdict.Streak;
            EnsureAgent(hb, now);

            // Evaluated every tick, not only when something looks wrong, so the log
            // records that the watchdog was disarmed *before* an incident rather than
            // discovering it afterwards. Governor caches the expensive part.
            Decision armed = _governor.CheckArmed(cfg, now);
            if (!armed.Allowed) sample.Note = "disarmed: " + armed.Reason;

            if (_recoveryStep > 0)
            {
                sample.State = "recovering";
                sample.Note = "step " + _recoveryStep;
                AdvanceRecovery(cfg, verdict, now, sample);
            }
            else if (verdict.Confirmed)
            {
                sample.State = "confirmed";
                sample.Note = verdict.Blocker;
                BeginRecovery(cfg, verdict, now, sample, armed);
            }
            else if (verdict.Stalled)
            {
                sample.State = "suspect";
                sample.Note = verdict.Blocker;
            }

            _flight.Write(sample);
        }

        private HeartbeatSnapshot ReadHeartbeat()
        {
            if (_hbView == null) return new HeartbeatSnapshot();
            try { return HeartbeatSnapshot.Read(_hbView); }
            catch (Exception) { return new HeartbeatSnapshot(); }
        }

        private FlightSample BuildSample(Config cfg, HeartbeatSnapshot hb, DateTime now)
        {
            var s = new FlightSample();
            s.Utc = now;
            s.UptimeSeconds = (long)Native.SystemUptime().TotalSeconds;
            s.CpuPercent = _cpu.Sample();

            long avail, total;
            Native.FreeMemoryFraction(out avail, out total);
            s.MemAvailMB = avail;

            s.HeartbeatPresent = hb.Present;
            s.AgentPid = hb.AgentPid;
            s.AgentAlive = hb.Present && hb.AgentProcessAlive();
            if (hb.Present)
            {
                double age = hb.LastGoodAgeSeconds(now);
                s.HeartbeatAgeSec = age >= double.MaxValue / 2 ? -1 : age;
                double pAge = hb.ProbeEnterAgeSeconds(now);
                s.ProbeEnterAgeSec = pAge >= double.MaxValue / 2 ? -1 : pAge;
                s.ProbeSeq = hb.ProbeSeq;
                s.DwmFlushMs = hb.DwmFlushMs;
                s.BitBltMs = hb.BitBltMs;
                s.SendMsgMs = hb.SendMsgMs;
                s.ProbeFailures = hb.Failures;
                double pumpAge = hb.PumpAliveAgeSeconds(now);
                s.PumpAgeSec = pumpAge >= double.MaxValue / 2 ? -1 : pumpAge;
            }

            s.DwmResponding = HangDetector.DwmResponding();
            s.DesktopBlocked = hb.DesktopBlocked(now);
            s.LiveKernelDumpCount = _lkr.DumpCount;

            if (_gpu.Available)
            {
                List<GpuEngineSample> engines = _gpu.Sample();
                s.GpuAdaptersJson = GpuSampler.AdaptersToJson(GpuSampler.ByAdapter(engines));
                _lastHogs = GpuSampler.ByProcess(engines, 5);
                s.GpuProcessesJson = GpuSampler.ProcessesToJson(_lastHogs);
            }

            return s;
        }

        // ---- agent supervision -------------------------------------------------

        private void EnsureAgent(HeartbeatSnapshot hb, DateTime now)
        {
            if ((now - _lastAgentCheckUtc).TotalSeconds < 60) return;
            _lastAgentCheckUtc = now;

            if (SessionLauncher.AgentRunningInActiveSession()) return;

            uint session = Native.WTSGetActiveConsoleSessionId();
            if (session == 0xFFFFFFFF || session == 0) return;   // nobody logged on

            string err = SessionLauncher.Launch();
            if (err == null)
            {
                Logx.Info("started the agent in session " + session);
                return;
            }

            // Nobody signed in yet, which is the normal state while the logon screen is
            // up and therefore the normal state every time the service starts at boot.
            if (err == SessionLauncher.NotSignedIn)
            {
                Logx.Debug("no agent started: " + err);
                return;
            }

            // The launch can lose a race with the logon task, which starts an agent of
            // its own. Check again before calling it a failure: a warning that says the
            // agent could not start, while one is running, sends a future reader after
            // a problem that is not there.
            if (SessionLauncher.AgentRunningInActiveSession())
                Logx.Info("an agent was already starting in session " + session + " (" + err + ")");
            else
                Logx.Warn("could not start the agent in session " + session + ": " + err);
        }

        // ---- recovery ----------------------------------------------------------

        private void BeginRecovery(Config cfg, HangVerdict verdict, DateTime now, FlightSample sample, Decision armed)
        {
            if (!armed.Allowed)
            {
                if (armed.Reason != _lastBlockedReason)
                {
                    _lastBlockedReason = armed.Reason;
                    Logx.Event(Sev.Warn, armed.EventId,
                        "hang confirmed but the watchdog is holding back: " + armed.Reason +
                        " [" + verdict.ReasonText() + "]");
                }
                sample.State = "confirmed-blocked";
                sample.Note = armed.Reason;
                return;
            }
            _lastBlockedReason = "";

            _governor.NoteHang(now);
            Logx.Event(Sev.Error, Ev.HangConfirmed, string.Format(CultureInfo.InvariantCulture,
                "HANG CONFIRMED after {0} samples: {1}. mode={2}", verdict.Streak, verdict.ReasonText(), cfg.Mode));

            _recoveryStartedUtc = now;
            _recoveryStep = 0;
            _stepDeadlineUtc = DateTime.MinValue;
            AdvanceRecovery(cfg, verdict, now, sample);
        }

        /// <summary>
        /// Clears the whole recovery state, the step timer included.
        ///
        /// The timer has to be cleared here. The exhausted-ladder path parks it two
        /// minutes ahead to stop it logging every second, and leaving that behind made
        /// the next freeze inside those two minutes do nothing at all - not even the
        /// beep. With step 5 switched off, which is how the README suggests starting,
        /// every single incident ends on that path.
        /// </summary>
        private void EndRecovery()
        {
            _recoveryStep = 0;
            _stepDeadlineUtc = DateTime.MinValue;
            _detector.Reset();
        }

        private void AdvanceRecovery(Config cfg, HangVerdict verdict, DateTime now, FlightSample sample)
        {
            // Did it come back?
            if (!verdict.Stalled)
            {
                Logx.Event(Sev.Info, Ev.HangCleared, string.Format(CultureInfo.InvariantCulture,
                    "recovered after {0:F0}s; the last step tried was {1}",
                    (now - _recoveryStartedUtc).TotalSeconds, _recoveryStep));
                EndRecovery();
                sample.State = "idle";
                sample.Note = "recovered";
                return;
            }

            // The brakes are re-checked before every step, not only at the start of
            // recovery. Someone who hears the step-1 beep and reaches for the kill
            // switch is doing it while the ladder is already climbing - that is the
            // whole point of an emergency brake, and checking only once at the start
            // would have let the ladder carry on to the reboot regardless.
            Decision stillArmed = _governor.CheckArmed(cfg, now);
            if (!stillArmed.Allowed)
            {
                Logx.Event(Sev.Warn, stillArmed.EventId,
                    "recovery abandoned at step " + _recoveryStep + ": " + stillArmed.Reason);
                EndRecovery();
                sample.State = "aborted";
                sample.Note = stillArmed.Reason;
                return;
            }

            // Still wedged: wait out the current step's grace period.
            if (_stepDeadlineUtc != DateTime.MinValue && now < _stepDeadlineUtc) return;

            int next = NextEnabledStep(cfg, _recoveryStep);
            if (next == 0)
            {
                Logx.Event(Sev.Error, Ev.LadderStep5,
                    "the ladder is exhausted and the desktop is still wedged. " +
                    "Hold Right-Ctrl and press Scroll Lock twice to force a clean crash with a dump " +
                    "(needs 'crashprotect harden' to have been applied).");
                _stepDeadlineUtc = now.AddSeconds(120);   // stop shouting every second
                return;
            }

            Decision allowed = _governor.CheckStep(cfg, next, now);
            if (!allowed.Allowed)
            {
                Logx.Event(Sev.Warn, allowed.EventId, "skipping step " + next + ": " + allowed.Reason);
                _recoveryStep = next;
                _stepDeadlineUtc = now;   // try the following step on the next tick
                return;
            }

            bool dryRun = cfg.Mode == WatchdogMode.Observe;
            StepOutcome outcome = _ladder.Run(next, cfg, verdict, _lastHogs, dryRun);

            _recoveryStep = next;
            _stepDeadlineUtc = now.AddSeconds(Math.Max(1, cfg.StepByNumber(next).WaitSeconds));
            _governor.NoteStepRan(next, now, outcome.ToString());

            sample.Note = outcome.ToString();

            if (dryRun)
                Logx.Event(Sev.Warn, Ev.LadderObserveOnly, "[observe] " + outcome);
            else
                Logx.Info(outcome.ToString());

            if (outcome.Terminal && !dryRun)
            {
                // A reboot was issued; stop climbing and let the machine go down.
                _stepDeadlineUtc = now.AddSeconds(600);
            }
        }

        private static int NextEnabledStep(Config cfg, int current)
        {
            for (int s = current + 1; s <= 5; s++)
            {
                LadderStepConfig sc = cfg.StepByNumber(s);
                if (sc != null && sc.Enabled) return s;
            }
            return 0;
        }

        // ---- post-boot report --------------------------------------------------

        /// <summary>
        /// If the previous session ended badly, write the incident report now, while
        /// the evidence is fresh and before WER starts recycling it.
        /// </summary>
        private void ReportPreviousBoot()
        {
            try
            {
                int dirty = EventLogx.CountDirtyShutdownsSince(DateTime.UtcNow.AddHours(-2));
                if (dirty == 0) return;

                Logx.Event(Sev.Warn, Ev.DirtyShutdownSeen,
                    dirty + " unexpected shutdown(s) recorded in the last two hours; writing an incident report");

                AnalysisResult r = Analyzer.Run(DateTime.Now.AddDays(-7));
                string path = Path.Combine(Paths.ReportDir,
                    "incident-" + DateTime.Now.ToString("yyyyMMdd-HHmm", CultureInfo.InvariantCulture) + "-autoboot.md");
                File.WriteAllText(path, Report.ToMarkdown(r) + Report.FlightAppendix(r, 90));
                Logx.Info("incident report written to " + path);
            }
            catch (Exception ex)
            {
                Logx.Warn("post-boot report failed: " + Logx.Describe(ex));
            }
        }

        public void Dispose()
        {
            try { if (_flight != null) _flight.Dispose(); } catch (Exception) { }
            try { if (_gpu != null) _gpu.Dispose(); } catch (Exception) { }
            try { if (_lkr != null) _lkr.Dispose(); } catch (Exception) { }
            try { if (_hbView != null) _hbView.Dispose(); } catch (Exception) { }
            try { if (_hbMap != null) _hbMap.Dispose(); } catch (Exception) { }
        }
    }
}
