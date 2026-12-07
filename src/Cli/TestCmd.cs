using System;
using System.Globalization;
using System.IO;

namespace CrashProtect
{
    /// <summary>
    /// Rehearses a hang so the ladder can be exercised deliberately rather than
    /// waited for.
    ///
    /// The simulation is a file the service polls, not an injected fault: nothing is
    /// actually wedged, so a rehearsal can be called off at any moment and the only
    /// difference from a real incident is that the machine still answers.
    /// </summary>
    public static class TestCmd
    {
        public const string SimUiStall = "ui-stall";
        public const string SimGpuWatchdog = "gpu-watchdog";

        public static int Run(Args a)
        {
            if (a.Has("clear"))
            {
                try
                {
                    if (File.Exists(Paths.SimulateFile)) File.Delete(Paths.SimulateFile);
                    Console.WriteLine("simulation cleared");
                }
                catch (Exception ex)
                {
                    Console.Error.WriteLine("could not clear it: " + Logx.Describe(ex));
                    return 1;
                }
                return 0;
            }

            string what = a.Str("simulate", null);
            if (string.IsNullOrEmpty(what))
            {
                Console.WriteLine();
                Console.WriteLine("  crashprotect test --simulate ui-stall");
                Console.WriteLine("      Make the service treat the desktop as frozen. It runs the whole");
                Console.WriteLine("      detection path, including the governor.");
                Console.WriteLine();
                Console.WriteLine("  crashprotect test --simulate gpu-watchdog");
                Console.WriteLine("      As above, plus a synthetic 'new live kernel dump' signal.");
                Console.WriteLine();
                Console.WriteLine("  crashprotect test --clear");
                Console.WriteLine("      Call it off.");
                Console.WriteLine();
                Console.WriteLine("  While mode is Observe the service only logs what it would have done.");
                Console.WriteLine("  Switch to Recover in config.json to see the ladder actually run, and");
                Console.WriteLine("  enable one step at a time the first few times.");
                Console.WriteLine();
                Console.WriteLine("  Watch it with:  crashprotect status --watch");
                Console.WriteLine("  Read it with:   " + Paths.ServiceLog);
                Console.WriteLine();
                return 0;
            }

            if (!string.Equals(what, SimUiStall, StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(what, SimGpuWatchdog, StringComparison.OrdinalIgnoreCase))
            {
                Console.Error.WriteLine("unknown simulation '" + what + "'; expected " +
                                        SimUiStall + " or " + SimGpuWatchdog);
                return 2;
            }

            Config cfg = Config.Load(Paths.ConfigFile);

            try
            {
                Paths.EnsureRuntimeDirs();
                File.WriteAllText(Paths.SimulateFile,
                    what.ToLowerInvariant() + Environment.NewLine +
                    "requested " + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture) + Environment.NewLine);
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("could not arm the simulation: " + Logx.Describe(ex));
                Console.Error.WriteLine("writing to " + Paths.Root + " may need an elevated prompt");
                return 1;
            }

            Console.WriteLine();
            Console.WriteLine("  simulation armed: " + what);
            Console.WriteLine("  marker           " + Paths.SimulateFile);
            Console.WriteLine("  mode             " + cfg.Mode);
            Console.WriteLine();
            Console.WriteLine("  The service needs " + cfg.ConsecutiveStallSamples + " consecutive stalled samples (~" +
                              (cfg.ConsecutiveStallSamples * cfg.SampleIntervalMs / 1000) + "s) before it escalates.");
            if (cfg.Mode == WatchdogMode.Observe)
            {
                Console.WriteLine("  Observe mode: it will log each ladder step it would have taken and stop there.");
            }
            else
            {
                Console.WriteLine("  Recover mode: THE LADDER WILL RUN FOR REAL.");
                if (cfg.Step5CleanReboot.Enabled)
                    Console.WriteLine("  Step 5 is enabled, so this can reboot the machine. Save your work now.");
            }
            Console.WriteLine();
            Console.WriteLine("  Call it off with: crashprotect test --clear");
            Console.WriteLine();
            return 0;
        }
    }
}
