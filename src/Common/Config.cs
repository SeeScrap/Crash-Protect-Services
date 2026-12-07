using System;
using System.Collections.Generic;
using System.IO;

namespace CrashProtect
{
    public enum WatchdogMode
    {
        /// <summary>Detect and record, never act. The install default.</summary>
        Observe,
        /// <summary>Run the recovery ladder for real.</summary>
        Recover
    }

    public sealed class LadderStepConfig
    {
        public bool Enabled;
        public int WaitSeconds;
        /// <summary>step3 only: "auto", "all", or a substring matched against adapter names.</summary>
        public string Adapters = "auto";

        public static LadderStepConfig From(Dictionary<string, object> d, bool defEnabled, int defWait)
        {
            var c = new LadderStepConfig();
            c.Enabled = JsonReader.Bool(d, "enabled", defEnabled);
            c.WaitSeconds = JsonReader.Int(d, "waitSeconds", defWait);
            c.Adapters = JsonReader.Str(d, "adapters", "auto");
            return c;
        }
    }

    /// <summary>
    /// Immutable snapshot of config.json. <see cref="ConfigWatcher"/> swaps whole
    /// instances so a reload can never be observed half-applied.
    /// </summary>
    public sealed class Config
    {
        public WatchdogMode Mode = WatchdogMode.Observe;

        public int SampleIntervalMs = 1000;
        public int UiStallSeconds = 8;
        public int ConsecutiveStallSamples = 15;
        public int MinUptimeBeforeActionSeconds = 180;

        public LadderStepConfig Step1BeepAndLog = new LadderStepConfig();
        public LadderStepConfig Step2RestartDwm = new LadderStepConfig();
        public LadderStepConfig Step3ResetGpu = new LadderStepConfig();
        public LadderStepConfig Step4KillGpuHog = new LadderStepConfig();
        public LadderStepConfig Step5CleanReboot = new LadderStepConfig();

        public HashSet<string> NeverKill =
            new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        public int RebootsPerHour = 1;
        public int RebootsPerDay = 3;

        public int BootLoopDirtyShutdowns = 2;
        public int BootLoopWindowMinutes = 30;

        public int FlightRetentionDays = 14;

        /// <summary>
        /// Processes step 4 must never kill, whatever config.json says: the first group
        /// would take the whole session down with them, and the last two are this tool,
        /// which would leave the machine with no watchdog in the middle of an incident.
        /// Everything softer than this lives in config.json and can be removed there.
        /// </summary>
        public static readonly string[] KillFloor =
        {
            "csrss", "winlogon", "wininit", "smss", "services", "lsass",
            "system", "registry",
            "crashprotectsvc", "crashprotectagent"
        };

        public static Config Defaults()
        {
            var c = new Config();
            c.Step1BeepAndLog = new LadderStepConfig { Enabled = true, WaitSeconds = 5 };
            c.Step2RestartDwm = new LadderStepConfig { Enabled = true, WaitSeconds = 10 };
            c.Step3ResetGpu = new LadderStepConfig { Enabled = true, WaitSeconds = 15, Adapters = "auto" };
            c.Step4KillGpuHog = new LadderStepConfig { Enabled = true, WaitSeconds = 10 };
            c.Step5CleanReboot = new LadderStepConfig { Enabled = true, WaitSeconds = 60 };
            c.ApplyNeverKill(new string[] { "dwm", "explorer", "svchost", "fontdrvhost" });
            return c;
        }

        /// <summary>
        /// Replaces the soft part of the never-kill list, keeping <see cref="KillFloor"/>.
        /// Replacing rather than adding is what makes the setting real: before this, a
        /// name removed from config.json stayed in the list and the edit did nothing.
        ///
        /// Private on purpose. A Config instance is handed to the watchdog thread and
        /// read there while it runs; this method clears a collection, so exposing it
        /// would let a later caller break the whole-instance-swap guarantee the class
        /// doc promises. Only Defaults and Load call it, before anyone else sees the
        /// instance.
        /// </summary>
        private void ApplyNeverKill(IEnumerable<string> names)
        {
            NeverKill.Clear();
            foreach (string s in KillFloor) NeverKill.Add(s);
            if (names == null) return;
            foreach (string s in names)
            {
                if (!string.IsNullOrEmpty(s) && s.Trim().Length > 0) NeverKill.Add(s.Trim());
            }
        }

        public static Config Load(string path)
        {
            var c = Defaults();
            if (string.IsNullOrEmpty(path) || !File.Exists(path)) return c;

            Dictionary<string, object> d;
            try { d = JsonReader.ParseFile(path); }
            catch (Exception) { return c; }   // malformed edit must not disarm safety defaults

            string mode = JsonReader.Str(d, "mode", "Observe");
            c.Mode = string.Equals(mode, "Recover", StringComparison.OrdinalIgnoreCase)
                ? WatchdogMode.Recover : WatchdogMode.Observe;

            c.SampleIntervalMs = Clamp(JsonReader.Int(d, "sampleIntervalMs", 1000), 250, 10000);
            c.UiStallSeconds = Clamp(JsonReader.Int(d, "uiStallSeconds", 8), 3, 300);
            c.ConsecutiveStallSamples = Clamp(JsonReader.Int(d, "consecutiveStallSamples", 15), 1, 600);
            c.MinUptimeBeforeActionSeconds = Clamp(JsonReader.Int(d, "minUptimeBeforeActionSeconds", 180), 0, 86400);

            var ladder = JsonReader.Obj(d, "ladder");
            c.Step1BeepAndLog = LadderStepConfig.From(JsonReader.Obj(ladder, "step1_beepAndLog"), true, 5);
            c.Step2RestartDwm = LadderStepConfig.From(JsonReader.Obj(ladder, "step2_restartDwm"), true, 10);
            c.Step3ResetGpu = LadderStepConfig.From(JsonReader.Obj(ladder, "step3_resetGpu"), true, 15);
            c.Step4KillGpuHog = LadderStepConfig.From(JsonReader.Obj(ladder, "step4_killGpuHog"), true, 10);
            c.Step5CleanReboot = LadderStepConfig.From(JsonReader.Obj(ladder, "step5_cleanReboot"), true, 60);

            // A list in config.json replaces the soft defaults outright, so removing a
            // name there actually removes it. KillFloor survives regardless.
            //
            // Keyed on the field being present rather than on it having entries:
            // "neverKill": [] means "protect only the floor", which is a different
            // instruction from leaving the field out, and silently ignoring it would
            // be the same trap as the list not honouring removals at all.
            if (JsonReader.Has(d, "neverKill"))
                c.ApplyNeverKill(JsonReader.StrList(d, "neverKill"));

            var rl = JsonReader.Obj(d, "rebootLimits");
            c.RebootsPerHour = Clamp(JsonReader.Int(rl, "perHour", 1), 0, 10);
            c.RebootsPerDay = Clamp(JsonReader.Int(rl, "perDay", 3), 0, 50);

            var bl = JsonReader.Obj(d, "bootLoopBreaker");
            c.BootLoopDirtyShutdowns = Clamp(JsonReader.Int(bl, "dirtyShutdowns", 2), 1, 20);
            c.BootLoopWindowMinutes = Clamp(JsonReader.Int(bl, "windowMinutes", 30), 5, 1440);

            var fl = JsonReader.Obj(d, "flightLog");
            c.FlightRetentionDays = Clamp(JsonReader.Int(fl, "retentionDays", 14), 1, 365);

            return c;
        }

        private static int Clamp(int v, int lo, int hi)
        {
            if (v < lo) return lo;
            if (v > hi) return hi;
            return v;
        }

        public LadderStepConfig StepByNumber(int n)
        {
            switch (n)
            {
                case 1: return Step1BeepAndLog;
                case 2: return Step2RestartDwm;
                case 3: return Step3ResetGpu;
                case 4: return Step4KillGpuHog;
                case 5: return Step5CleanReboot;
                default: return null;
            }
        }
    }

    /// <summary>
    /// Re-reads config.json when its timestamp changes. Polled rather than
    /// FileSystemWatcher-driven: the watchdog loop already ticks every second and a
    /// missed notification must never leave a stale snapshot in place.
    /// </summary>
    public sealed class ConfigWatcher
    {
        private readonly string _path;
        private DateTime _stampUtc;
        private long _length = -1;
        private Config _current;

        public ConfigWatcher(string path)
        {
            _path = path;
            _current = Config.Load(_path);
            Remember();
        }

        public string Path { get { return _path; } }
        public Config Current { get { return _current; } }

        private void Remember()
        {
            try
            {
                var fi = new FileInfo(_path);
                if (fi.Exists) { _stampUtc = fi.LastWriteTimeUtc; _length = fi.Length; }
                else { _stampUtc = DateTime.MinValue; _length = -1; }
            }
            catch (Exception) { }
        }

        /// <summary>Returns true when a new snapshot was loaded.</summary>
        public bool Refresh()
        {
            try
            {
                var fi = new FileInfo(_path);
                DateTime stamp = fi.Exists ? fi.LastWriteTimeUtc : DateTime.MinValue;
                long len = fi.Exists ? fi.Length : -1;
                if (stamp == _stampUtc && len == _length) return false;

                _current = Config.Load(_path);
                _stampUtc = stamp;
                _length = len;
                return true;
            }
            catch (Exception)
            {
                return false;
            }
        }
    }
}
