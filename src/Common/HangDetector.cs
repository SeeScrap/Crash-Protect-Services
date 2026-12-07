using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Text;

namespace CrashProtect
{
    public sealed class HangVerdict
    {
        public bool Stalled;              // this sample looks wrong
        public bool Confirmed;            // stalled for long enough to act on
        public int Streak;                // consecutive stalled samples
        public List<string> Reasons = new List<string>();
        public string Blocker;            // the strongest single reason, for logging
        public bool Simulated;

        public string ReasonText()
        {
            return Reasons.Count == 0 ? "none" : string.Join("; ", Reasons.ToArray());
        }
    }

    /// <summary>
    /// Decides whether the desktop is wedged.
    ///
    /// Each signal on its own has an innocent explanation - a locked screen, a
    /// session switch, an agent that has not started yet - so the detector requires
    /// a signal that specifically rules those out, and then requires it to persist.
    /// The decisive one is the agent being stuck *inside* a graphics call: a machine
    /// that is merely idle still completes the probe, every second, forever.
    /// </summary>
    public sealed class HangDetector
    {
        private readonly LiveKernelWatcher _lkr;
        private int _streak;
        private long _lastSeq = -1;
        private DateTime _lastSeqChangeUtc = DateTime.UtcNow;

        public HangDetector(LiveKernelWatcher lkr)
        {
            _lkr = lkr;
        }

        public HangVerdict Evaluate(Config cfg, HeartbeatSnapshot hb, DateTime nowUtc, FlightSample sample)
        {
            var v = new HangVerdict();

            // --- simulation ------------------------------------------------------
            string sim = ReadSimulation();
            if (sim != null)
            {
                v.Simulated = true;
                v.Stalled = true;
                v.Reasons.Add("simulated " + sim);
                v.Blocker = "simulation";
                if (string.Equals(sim, "gpu-watchdog", StringComparison.OrdinalIgnoreCase))
                {
                    // Stand in for the signal a real display-watchdog dump would give,
                    // so a rehearsal exercises the same path a GPU hang takes.
                    v.Reasons.Add("synthetic live kernel dump signal (rehearsal, no real dump was written)");
                    v.Blocker = "graphics watchdog dump";
                }
            }

            if (!v.Simulated)
            {
                bool agentAlive = hb.Present && hb.AgentProcessAlive();
                double age = hb.Present ? hb.LastGoodAgeSeconds(nowUtc) : double.MaxValue;

                // Track probe sequence movement: it is the cheapest proof of progress
                // and immune to clock adjustments, which do move the timestamps.
                if (hb.Present && hb.ProbeSeq != _lastSeq)
                {
                    _lastSeq = hb.ProbeSeq;
                    _lastSeqChangeUtc = nowUtc;
                }
                double seqStaleSec = (nowUtc - _lastSeqChangeUtc).TotalSeconds;

                // Set by every branch below that establishes an innocent explanation
                // for a stopped heartbeat. It exists because the corroborating
                // signals further down run outside this chain, and so used to reach
                // their own verdict after a guard had already explained the silence -
                // a locked screen plus an idle dwm was enough to send the ladder on
                // its way, which is the exact failure the guards are there to stop.
                bool explained = false;

                if (!hb.Present)
                {
                    // No mapping yet, or the agent has never written. Nothing can be
                    // concluded about the graphics stack, so claim nothing.
                    explained = true;
                    v.Reasons.Add("no heartbeat published");
                }
                else if (hb.DesktopBlocked(nowUtc))
                {
                    // Lock screen or a UAC prompt. The probe cannot run, so the
                    // heartbeat is allowed to stand still without that meaning
                    // anything. Treated as no signal, exactly like a missing agent -
                    // never as a hang, or locking the screen and walking away would
                    // end in an automatic reboot.
                    explained = true;
                    v.Reasons.Add("the input desktop is not reachable (lock screen or a UAC prompt)");
                }
                else if (!agentAlive)
                {
                    // The agent is gone. That is a problem to fix, not a hang to act
                    // on: killing dwm or resetting the GPU would not help.
                    explained = true;
                    v.Reasons.Add("agent process is not running");
                }
                else if (age > cfg.UiStallSeconds && !hb.PumpOutlivedHeartbeat(cfg.UiStallSeconds))
                {
                    // The heartbeat stopped and the agent's pump-watcher thread
                    // stopped in the same instant, so the whole process is not being
                    // scheduled: Modern Standby, a closed lid, power throttling.
                    // Nothing here says anything about the graphics stack.
                    //
                    // This has to be tested before StuckInsideProbe, not after. A
                    // process suspended in the window between stamping ProbeEnter and
                    // stamping LastGood freezes with ProbeEnter permanently newer than
                    // LastGood, which is the exact signature StuckInsideProbe looks
                    // for - so checked in the other order, a closed lid would read as
                    // a blocked graphics call for as long as it stayed closed.
                    //
                    // Gated on the heartbeat already being stale so that healthy
                    // samples, where the pump legitimately has no lead to show, fall
                    // through to the branches below and claim nothing.
                    explained = true;
                    v.Reasons.Add(string.Format(CultureInfo.InvariantCulture,
                        "the agent process is not being scheduled: its pump thread stopped with the probe " +
                        "({0:F1}s of lead, last run {1:F1}s ago), so the machine is in a low-power state, not wedged",
                        hb.PumpLeadSeconds, hb.PumpAliveAgeSeconds(nowUtc)));
                }
                else if (hb.StuckInsideProbe(nowUtc, cfg.UiStallSeconds))
                {
                    v.Stalled = true;
                    v.Blocker = "graphics call blocked";
                    v.Reasons.Add(string.Format(CultureInfo.InvariantCulture,
                        "agent entered a probe {0:F1}s ago and has not returned (last success {1:F1}s ago)",
                        hb.ProbeEnterAgeSeconds(nowUtc), age));
                }
                else if (age > cfg.UiStallSeconds && seqStaleSec > cfg.UiStallSeconds)
                {
                    // The heartbeat has stopped while the process is still being
                    // scheduled and is not sitting inside a probe. That is a thin
                    // story on its own - the timer could simply have been starved -
                    // so it needs one signal that does not come from the agent's
                    // message loop:
                    //
                    //   SendMsgMs < 0  the pump thread's send to the agent's own
                    //                  window timed out, so that message loop is not
                    //                  pumping. Measured from another thread of the
                    //                  same process, so it cannot be faked by it.
                    //   !DwmResponding dwm is not answering the service's own message,
                    //                  measured entirely in session 0.
                    //
                    // Requiring one of them is what keeps a merely stalled heartbeat
                    // from reaching the ladder. On 2026-11-17 neither was present -
                    // dwm answered for the full 245s - and the reboot went ahead
                    // anyway because nothing was asking.
                    bool pumpTimedOut = hb.SendMsgMs < 0;
                    bool dwmWedged = !sample.DwmResponding;

                    if (pumpTimedOut || dwmWedged)
                    {
                        v.Stalled = true;
                        v.Blocker = "heartbeat stale";
                        v.Reasons.Add(string.Format(CultureInfo.InvariantCulture,
                            "heartbeat {0:F1}s old and the probe counter has not moved for {1:F1}s", age, seqStaleSec));
                        v.Reasons.Add(pumpTimedOut
                            ? "the agent's own message loop did not answer a cross-thread send"
                            : "dwm.exe did not answer the service's message");
                    }
                    else
                    {
                        v.Reasons.Add(string.Format(CultureInfo.InvariantCulture,
                            "heartbeat {0:F1}s old, but the agent's message loop still answers and dwm.exe is " +
                            "responding, so the desktop is not wedged", age));
                    }
                }

                // --- corroborating signals ---------------------------------------
                if (_lkr != null && _lkr.RecentDump(120))
                {
                    v.Reasons.Add("a live kernel dump appeared recently (" + _lkr.LastFile + ")");
                    // On its own this is not a hang: most of them are survived. It
                    // raises confidence when the heartbeat has also stopped.
                    if (v.Stalled && string.IsNullOrEmpty(v.Blocker)) v.Blocker = "graphics watchdog dump";
                }

                if (!sample.DwmResponding)
                {
                    v.Reasons.Add("dwm.exe is not responding to messages");

                    // Only a verdict of its own when nothing above has already
                    // explained the silence. A powered-down display leaves dwm as
                    // idle as a wedged one looks, so on a closed lid or a locked
                    // screen this signal agrees with the hang reading for entirely
                    // innocent reasons - and it is measured in session 0, where
                    // there is no way to tell the difference.
                    if (!explained && !v.Stalled && age > cfg.UiStallSeconds)
                    {
                        v.Stalled = true;
                        v.Blocker = "dwm not responding";
                    }
                }
            }

            // --- persistence -----------------------------------------------------
            if (v.Stalled) _streak++; else _streak = 0;
            v.Streak = _streak;
            v.Confirmed = v.Stalled && _streak >= cfg.ConsecutiveStallSamples;

            return v;
        }

        public void Reset() { _streak = 0; }

        /// <summary>Returns the simulation kind, or null when none is armed.</summary>
        public static string ReadSimulation()
        {
            try
            {
                if (!File.Exists(Paths.SimulateFile)) return null;
                string[] lines = File.ReadAllLines(Paths.SimulateFile);
                return lines.Length > 0 && lines[0].Trim().Length > 0 ? lines[0].Trim() : "ui-stall";
            }
            catch (Exception)
            {
                return null;
            }
        }

        /// <summary>
        /// Whether dwm.exe answers a message. Measured with a short timeout: this runs
        /// on the watchdog's own thread, which must not be the next thing to block.
        /// </summary>
        public static bool DwmResponding()
        {
            try
            {
                Process[] all = Process.GetProcessesByName("dwm");
                if (all.Length == 0) return false;

                bool any = false;
                foreach (Process p in all)
                {
                    using (p)
                    {
                        try { if (p.Responding) any = true; }
                        catch (Exception) { any = true; }  // cannot tell: do not accuse
                    }
                }
                return any;
            }
            catch (Exception)
            {
                return true;
            }
        }
    }
}
