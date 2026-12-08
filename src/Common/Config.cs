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

        /// <summary>
        /// How long a step may be given to work before the next one is tried.
        ///
        /// Bounded, unlike every other number in this file was. The deadline is
        /// computed as now.AddSeconds(WaitSeconds), so waitSeconds: 2147483647 -
        /// a value a JSON editor will happily produce - scheduled the next step
        /// roughly sixty-eight years out and left the ladder parked on whichever
        /// rung it had reached, for a machine that was still wedged. An hour is
        /// already far longer than any step here can usefully take.
        /// </summary>
        public const int MinWaitSeconds = 1;
        public const int MaxWaitSeconds = 3600;

        public static LadderStepConfig From(Dictionary<string, object> d, bool defEnabled, int defWait)
        {
            var c = new LadderStepConfig();
            c.Enabled = JsonReader.Bool(d, "enabled", defEnabled);
            c.WaitSeconds = Config.ClampPublic(JsonReader.Int(d, "waitSeconds", defWait),
                                               MinWaitSeconds, MaxWaitSeconds);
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
            // ...but only when it really is a list. JsonReader.StrList returns an
            // empty list for a string, a number, null or an object, and an empty
            // list here means "clear the soft protections". So
            //
            //     "neverKill": "dwm"
            //
            // - someone naming the one process they meant to protect - removed the
            // protection from dwm, explorer, svchost and the rest, and said
            // nothing. Wrong type is now refused and the defaults stand.
            if (JsonReader.Has(d, "neverKill"))
            {
                object raw;
                d.TryGetValue("neverKill", out raw);
                if (raw is object[])
                    c.ApplyNeverKill(JsonReader.StrList(d, "neverKill"));
                else
                    Logx.Warn("config.json: \"neverKill\" must be a list, e.g. [\"dwm\"]; " +
                              "the value given was ignored and the default protections kept");
            }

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

        /// <summary>Clamp, reachable from LadderStepConfig.From.</summary>
        internal static int ClampPublic(int v, int lo, int hi) { return Clamp(v, lo, hi); }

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
        /// <summary>
        /// Returned instead of a hash when the file cannot be read this tick.
        /// Cannot collide with a real hash, which is hex pairs separated by '-'.
        /// </summary>
        private const string Unreadable = "<unreadable>";

        private readonly string _path;
        private string _contentHash;
        private Config _current;

        public ConfigWatcher(string path)
        {
            _path = path;
            _current = Config.Load(_path);
            _contentHash = HashOf(_path);
        }

        public string Path { get { return _path; } }
        public Config Current { get { return _current; } }

        /// <summary>
        /// A hash of what the file actually says, or null when it is not there.
        ///
        /// The previous version compared last-write time and length, and missed
        /// the single change that matters most: "Observe" and "Recover" are both
        /// seven characters, so switching modes leaves the file exactly as long as
        /// it was. Any editor that preserves the timestamp, any write inside the
        /// same filesystem tick, any copy that restores metadata, and the watchdog
        /// kept running on the old setting while config.json plainly said
        /// otherwise. The file is a couple of kilobytes and this runs once a
        /// second; reading it is cheaper than being wrong about it.
        /// </summary>
        private static string HashOf(string path)
        {
            try
            {
                if (!File.Exists(path)) return null;
                using (var sha = System.Security.Cryptography.SHA256.Create())
                using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                {
                    return BitConverter.ToString(sha.ComputeHash(fs));
                }
            }
            catch (Exception)
            {
                // Unreadable right now - mid-write, locked. Returning the marker
                // keeps the current snapshot rather than reloading from a file
                // that cannot be read.
                return Unreadable;
            }
        }

        /// <summary>Returns true when a new snapshot was loaded.</summary>
        public bool Refresh()
        {
            try
            {
                string hash = HashOf(_path);
                if (hash == Unreadable) return false;
                if (string.Equals(hash, _contentHash, StringComparison.Ordinal)) return false;

                _current = Config.Load(_path);
                _contentHash = hash;
                return true;
            }
            catch (Exception)
            {
                return false;
            }
        }
    }
}
