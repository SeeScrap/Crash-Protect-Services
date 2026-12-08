using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.IO.MemoryMappedFiles;
using System.ServiceProcess;
using System.Threading;

namespace CrashProtect
{
    /// <summary>
    /// Shows what the watchdog currently sees. Useful on its own, and the fastest way
    /// to tell whether detection is healthy before switching mode to Recover.
    /// </summary>
    public static class StatusCmd
    {
        public static int Run(Args a)
        {
            bool watch = a.Has("watch");
            int interval = a.Int("interval", 1);

            using (var gpu = new GpuSampler())
            {
                if (!watch)
                {
                    // One sample is meaningless for a rate counter; take two.
                    gpu.Sample();
                    Thread.Sleep(1000);
                    Print(gpu, a);
                    return 0;
                }

                Console.WriteLine("watching; press Ctrl+C to stop");
                gpu.Sample();
                while (true)
                {
                    Thread.Sleep(Math.Max(1, interval) * 1000);
                    try { Console.Clear(); } catch (Exception) { }
                    Print(gpu, a);
                }
            }
        }

        private static void Print(GpuSampler gpu, Args a)
        {
            Config cfg = Config.Load(Paths.ConfigFile);
            DateTime now = DateTime.UtcNow;

            Console.WriteLine();
            Console.WriteLine("Crash_protect status   " + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"));
            Console.WriteLine();

            // --- service ---------------------------------------------------------
            string svc = ServiceStatus();
            Console.WriteLine("  service        " + svc);
            Console.WriteLine("  mode           " + cfg.Mode +
                (cfg.Mode == WatchdogMode.Observe ? "   (detects and records, takes no action)" : "   (recovery ladder armed)"));
            Console.WriteLine("  config         " + Paths.ConfigFile);

            bool disabled = File.Exists(Paths.DisableFile);
            Console.WriteLine("  kill switch    " + (disabled
                ? "ENGAGED - " + Paths.DisableFile + " exists, the watchdog will not act"
                : "clear"));
            if (File.Exists(Paths.SimulateFile))
                Console.WriteLine("  simulation     ACTIVE - " + Paths.SimulateFile + " exists");

            Console.WriteLine("  uptime         " + Fmt(Native.SystemUptime()));

            // --- heartbeat -------------------------------------------------------
            Console.WriteLine();
            Console.WriteLine("  GRAPHICS LIVENESS");
            MemoryMappedFile mmf = Heartbeat.TryOpen(MemoryMappedFileRights.Read);
            if (mmf == null)
            {
                Console.WriteLine("    heartbeat    not published (the service creates it; is it running?)");
            }
            else
            {
                using (mmf)
                using (MemoryMappedViewAccessor acc = mmf.CreateViewAccessor(0, Heartbeat.Capacity,
                           MemoryMappedFileAccess.Read))
                {
                    HeartbeatSnapshot hb = HeartbeatSnapshot.Read(acc);
                    if (!hb.Present)
                    {
                        Console.WriteLine("    heartbeat    mapping exists but carries no data yet");
                    }
                    else
                    {
                        double age = hb.LastGoodAgeSeconds(now);
                        bool alive = hb.AgentProcessAlive();
                        Console.WriteLine("    agent        pid " + hb.AgentPid + ", session " + hb.SessionId +
                                          ", process " + (alive ? "alive" : "GONE"));
                        Console.WriteLine("    last good    " + Age(age) +
                                          (age > cfg.UiStallSeconds ? "   <-- past the " + cfg.UiStallSeconds + "s stall threshold" : ""));
                        Console.WriteLine("    probe seq    " + hb.ProbeSeq + ", failures " + hb.Failures);
                        Console.WriteLine("    DwmFlush     " + Ms(hb.DwmFlushMs));
                        Console.WriteLine("    screen BitBlt " + Ms(hb.BitBltMs));
                        Console.WriteLine("    message loop " + Ms(hb.SendMsgMs));

                        if (hb.StuckInsideProbe(now, cfg.UiStallSeconds))
                            Console.WriteLine("    VERDICT      agent is blocked inside a graphics call - this is a wedge");
                        else if (!alive)
                            Console.WriteLine("    VERDICT      agent process is not running - no graphics signal available");
                        else if (age > cfg.UiStallSeconds)
                            Console.WriteLine("    VERDICT      heartbeat is stale");
                        else
                            Console.WriteLine("    VERDICT      graphics stack is responding");
                    }
                }
            }

            Console.WriteLine("    dwm.exe      " + DwmState());

            // --- gpu -------------------------------------------------------------
            Console.WriteLine();
            Console.WriteLine("  GPU");
            if (!gpu.Available)
            {
                Console.WriteLine("    counters unavailable: " + (gpu.LastError ?? "unknown"));
            }
            else
            {
                List<GpuEngineSample> samples = gpu.Sample();
                List<GpuAdapterUsage> adapters = GpuSampler.ByAdapter(samples);

                if (adapters.Count == 0)
                {
                    Console.WriteLine("    idle");
                }
                else
                {
                    // Adapters are shown by LUID. Turning a perf-counter LUID into a
                    // device name needs D3DKMT, which is not a supported API, so there
                    // is no honest label to print here.
                    foreach (GpuAdapterUsage ad in adapters)
                        Console.WriteLine(string.Format(CultureInfo.InvariantCulture,
                            "    luid {0,-37} total {1,6:F1}%   3D {2,5:F1}%", ad.Luid, ad.Total, ad.Max3D));
                }

                List<GpuProcessUsage> procs = GpuSampler.ByProcess(samples, 6);
                if (procs.Count > 0)
                {
                    Console.WriteLine();
                    foreach (GpuProcessUsage p in procs)
                        Console.WriteLine(string.Format(CultureInfo.InvariantCulture,
                            "      {0,6}  {1,-26} {2,6:F1}%  {3}", p.Pid, Clip(p.Name, 26), p.Total, p.TopEngineType));
                }
            }

            // --- governor --------------------------------------------------------
            WatchdogState st = StateStore.Load();
            Console.WriteLine();
            Console.WriteLine("  GOVERNOR");
            Console.WriteLine("    auto reboots   " + st.RebootsBetween(now.AddHours(-1), now) + " in the last hour (limit " + cfg.RebootsPerHour + ")"
                              + ", " + st.RebootsBetween(now.AddDays(-1), now) + " today (limit " + cfg.RebootsPerDay + ")");
            Console.WriteLine("    hangs seen     " + st.HangCount +
                (st.LastHangUtc == DateTime.MinValue ? "" : ", last " + st.LastHangUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm")));
            if (st.LastLadderUtc != DateTime.MinValue)
                Console.WriteLine("    last action    step " + st.LastLadderStep + " at " +
                    st.LastLadderUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss") + " - " + st.LastLadderOutcome);

            int dirty = EventLogx.CountDirtyShutdownsSince(now.AddMinutes(-cfg.BootLoopWindowMinutes));
            Console.WriteLine("    dirty shutdowns in the last " + cfg.BootLoopWindowMinutes + " min: " + dirty +
                (dirty >= cfg.BootLoopDirtyShutdowns ? "   <-- boot-loop breaker would hold the watchdog back" : ""));

            // --- flight ----------------------------------------------------------
            Console.WriteLine();
            List<string> tail = FlightReader.Tail(1);
            if (tail.Count == 0)
                Console.WriteLine("  flight recorder  no samples yet (" + Paths.FlightDir + ")");
            else
                Console.WriteLine("  flight recorder  newest sample " + Analyzer.Trunc(tail[0], 150));

            Console.WriteLine();
        }

        private static string ServiceStatus()
        {
            try
            {
                using (var sc = new ServiceController(Paths.ServiceName))
                {
                    return sc.Status.ToString();
                }
            }
            catch (Exception)
            {
                return "not installed  (run install.ps1 from an elevated prompt)";
            }
        }

        private static string DwmState()
        {
            try
            {
                System.Diagnostics.Process[] all = System.Diagnostics.Process.GetProcessesByName("dwm");
                if (all.Length == 0) return "not running";
                var parts = new List<string>();
                foreach (System.Diagnostics.Process p in all)
                {
                    using (p)
                    {
                        string resp;
                        try { resp = p.Responding ? "responding" : "NOT RESPONDING"; }
                        catch (Exception) { resp = "unknown"; }
                        parts.Add("pid " + p.Id + " " + resp);
                    }
                }
                return string.Join(", ", parts.ToArray());
            }
            catch (Exception ex)
            {
                return "unreadable (" + Logx.Describe(ex) + ")";
            }
        }

        private static string Fmt(TimeSpan t)
        {
            if (t.TotalDays >= 1) return string.Format(CultureInfo.InvariantCulture, "{0}d {1:00}h {2:00}m", (int)t.TotalDays, t.Hours, t.Minutes);
            return string.Format(CultureInfo.InvariantCulture, "{0:00}h {1:00}m {2:00}s", (int)t.TotalHours, t.Minutes, t.Seconds);
        }

        private static string Age(double seconds)
        {
            if (seconds >= double.MaxValue / 2) return "never";
            if (seconds < 60) return seconds.ToString("F1", CultureInfo.InvariantCulture) + "s ago";
            return ((int)(seconds / 60)).ToString(CultureInfo.InvariantCulture) + "m " +
                   ((int)(seconds % 60)).ToString(CultureInfo.InvariantCulture) + "s ago";
        }

        private static string Ms(long ms)
        {
            if (ms < 0) return "-";
            return ms.ToString(CultureInfo.InvariantCulture) + " ms";
        }

        private static string Clip(string s, int n)
        {
            if (string.IsNullOrEmpty(s)) return "";
            return s.Length <= n ? s : s.Substring(0, n - 1) + "…";
        }
    }
}
