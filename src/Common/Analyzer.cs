using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;

namespace CrashProtect
{
    public sealed class BootSession
    {
        public int Index;
        public DateTime StartLocal;
        public DateTime? EndLocal;            // start of the following session
        public DateTime? LastSignOfLifeLocal; // last non-boot-burst event we can attribute
        public string LastSignProvider = "";
        public int LastSignId;
        public string LastSignText = "";

        public bool EndedDirty;               // next session logged Kernel-Power 41
        public long BugcheckCode = -1;        // from the 41 payload; 0 means no bugcheck
        public string CleanShutdownBy = "";   // from event 1074, when there was one

        public bool IsCurrent { get { return !EndLocal.HasValue; } }

        public TimeSpan? SilenceBeforeEnd
        {
            get
            {
                if (!EndLocal.HasValue || !LastSignOfLifeLocal.HasValue) return null;
                TimeSpan t = EndLocal.Value - LastSignOfLifeLocal.Value;
                return t < TimeSpan.Zero ? TimeSpan.Zero : t;
            }
        }

        public TimeSpan? Duration
        {
            get
            {
                if (!EndLocal.HasValue) return DateTime.Now - StartLocal;
                return EndLocal.Value - StartLocal;
            }
        }

        public string Verdict()
        {
            if (IsCurrent) return "running";
            if (!EndedDirty)
            {
                return string.IsNullOrEmpty(CleanShutdownBy)
                    ? "clean shutdown" : "clean shutdown (" + CleanShutdownBy + ")";
            }
            if (BugcheckCode > 0)
                return "BUGCHECK 0x" + BugcheckCode.ToString("x") + " (blue screen, dump expected)";
            return "HARD HANG - no bugcheck, no dump, log stops mid-session";
        }
    }

    public sealed class DumpInfo
    {
        public string Path = "";
        public string Kind = "";   // live-kernel | minidump | full
        public DateTime WhenLocal;
        public long Bytes;
    }

    public sealed class AnalysisResult
    {
        public DateTime SinceLocal;
        public DateTime GeneratedLocal = DateTime.Now;

        public List<BootSession> Sessions = new List<BootSession>();
        /// <summary>Live kernel incidents dated inside the requested window.</summary>
        public List<LiveKernelIncident> LiveKernel = new List<LiveKernelIncident>();
        /// <summary>
        /// Incidents older than the window, still mentioned by the log because Windows
        /// Error Reporting keeps retrying them. Reported separately so they never
        /// inflate the window's counts.
        /// </summary>
        public List<LiveKernelIncident> OlderLiveKernel = new List<LiveKernelIncident>();
        public List<DumpInfo> Dumps = new List<DumpInfo>();

        public List<Ev2> WheaErrors = new List<Ev2>();
        public List<Ev2> DiskErrors = new List<Ev2>();
        public List<Ev2> NtfsErrors = new List<Ev2>();
        public List<Ev2> ShutdownDelays = new List<Ev2>();

        public bool DumpDirsReadable = true;
        public string CrashControlSummary = "";
        public List<string> Notes = new List<string>();

        public int DirtyCount
        {
            get
            {
                int n = 0;
                foreach (BootSession s in Sessions) if (s.EndedDirty) n++;
                return n;
            }
        }
    }

    public static class Analyzer
    {
        public static AnalysisResult Run(DateTime sinceLocal)
        {
            var r = new AnalysisResult();
            r.SinceLocal = sinceLocal;
            DateTime sinceUtc = sinceLocal.ToUniversalTime();

            BuildSessions(r, sinceUtc);
            CorrelateDirtyShutdowns(r, sinceUtc);
            FindLastSignsOfLife(r, sinceUtc);
            CollectLiveKernel(r, sinceUtc);
            CollectDumps(r);
            CollectHardware(r, sinceUtc);
            ReadCrashControl(r);

            return r;
        }

        // ---- boot sessions -----------------------------------------------------

        private static void BuildSessions(AnalysisResult r, DateTime sinceUtc)
        {
            List<Ev2> boots = EventLogx.BootMarkers(sinceUtc);
            for (int i = 0; i < boots.Count; i++)
            {
                var s = new BootSession();
                s.Index = i + 1;
                s.StartLocal = boots[i].TimeLocal;
                if (i + 1 < boots.Count) s.EndLocal = boots[i + 1].TimeLocal;
                r.Sessions.Add(s);
            }

            if (r.Sessions.Count == 0)
                r.Notes.Add("No event 6005 (event log service started) found in the window - widen --since.");
        }

        /// <summary>
        /// Event 41 and 6008 are written by the session that comes *after* the failure,
        /// so each one is evidence about the previous session. Attribute them backwards.
        /// </summary>
        private static void CorrelateDirtyShutdowns(AnalysisResult r, DateTime sinceUtc)
        {
            List<Ev2> fortyOnes = EventLogx.DirtyShutdowns(sinceUtc);
            List<Ev2> sixThousandEights = EventLogx.Query("System",
                EventLogx.BuildQuery(sinceUtc, null, new int[] { 6008 }), false, false, 500);
            List<Ev2> initiators = EventLogx.Query("System",
                EventLogx.BuildQuery(sinceUtc, null, new int[] { 1074 }), true, true, 500);

            foreach (Ev2 e in fortyOnes)
            {
                BootSession reporting = SessionContaining(r, e.TimeLocal);
                if (reporting == null) continue;
                BootSession victim = Previous(r, reporting);
                if (victim == null) continue;

                victim.EndedDirty = true;
                string bc = e.D("BugcheckCode");
                long parsed;
                if (!string.IsNullOrEmpty(bc) &&
                    long.TryParse(bc, NumberStyles.Integer, CultureInfo.InvariantCulture, out parsed))
                    victim.BugcheckCode = parsed;
            }

            foreach (Ev2 e in sixThousandEights)
            {
                BootSession reporting = SessionContaining(r, e.TimeLocal);
                if (reporting == null) continue;
                BootSession victim = Previous(r, reporting);
                if (victim == null) continue;
                // Only the fact matters. Event 6008 does print the last timestamp
                // Windows managed to record, but only inside its rendered message -
                // its EventData holds seven unnamed, empty items - and the gap analysis
                // already derives that moment from the log itself, more precisely.
                victim.EndedDirty = true;
            }

            foreach (Ev2 e in initiators)
            {
                BootSession s = SessionContaining(r, e.TimeLocal);
                if (s == null) continue;
                string proc = e.D("param1");
                string user = e.D("param7");
                string reason = e.D("param5");
                var sb = new StringBuilder();
                if (!string.IsNullOrEmpty(proc)) sb.Append(ShortName(proc));
                if (!string.IsNullOrEmpty(user)) sb.Append(" by ").Append(user);
                if (!string.IsNullOrEmpty(reason)) sb.Append(" - ").Append(reason);
                if (sb.Length > 0) s.CleanShutdownBy = sb.ToString();
            }
        }

        private static string ShortName(string path)
        {
            try { return Path.GetFileName(path.Trim()); } catch (Exception) { return path; }
        }

        /// <summary>Reachable from the self test; see SessionContaining.</summary>
        public static BootSession SessionContainingForTest(AnalysisResult r, DateTime when)
        {
            return SessionContaining(r, when);
        }

        private static BootSession SessionContaining(AnalysisResult r, DateTime when)
        {
            // Strict containment first.
            //
            // Scanning newest-first and allowing a 90-second lead in the same pass
            // meant the newer session always won the overlap: anything in the last
            // 90 seconds of a session fell inside the next session's lead and was
            // attributed to the boot that followed it. Event 1074 - the record of
            // who asked for the shutdown - therefore landed on the session that
            // started afterwards rather than the one being shut down.
            //
            // So: if an event happened inside a session, it belongs to that
            // session, and the lead is only consulted when it belongs to none.
            for (int i = r.Sessions.Count - 1; i >= 0; i--)
            {
                BootSession s = r.Sessions[i];
                if (when >= s.StartLocal && (!s.EndLocal.HasValue || when < s.EndLocal.Value))
                    return s;
            }

            // Nothing contains it. The boot burst can predate event 6005 by
            // seconds, so an event just before a session started belongs to it.
            for (int i = r.Sessions.Count - 1; i >= 0; i--)
            {
                BootSession s = r.Sessions[i];
                if (when >= s.StartLocal.AddSeconds(-90) && when < s.StartLocal)
                    return s;
            }
            return null;
        }

        private static BootSession Previous(AnalysisResult r, BootSession s)
        {
            int idx = r.Sessions.IndexOf(s);
            return idx > 0 ? r.Sessions[idx - 1] : null;
        }

        // ---- the silence before a hang ----------------------------------------

        /// <summary>
        /// A hard hang leaves no event of its own; what it leaves is a hole. For each
        /// session this finds the newest record that genuinely belongs to it, so the
        /// report can state when the machine was last demonstrably alive.
        ///
        /// Boot-burst providers are excluded because their records carry the *next*
        /// boot's timestamps yet can be written either side of that boot's event 6005,
        /// which would otherwise hide the hole entirely.
        /// </summary>
        private static void FindLastSignsOfLife(AnalysisResult r, DateTime sinceUtc)
        {
            foreach (BootSession s in r.Sessions)
            {
                DateTime windowStart = s.StartLocal.AddSeconds(45);
                DateTime windowEnd = s.EndLocal.HasValue
                    ? s.EndLocal.Value.AddSeconds(-45)
                    : DateTime.Now;

                if (windowEnd <= windowStart) continue;

                string xpath = EventLogx.BuildQuery(
                    windowStart.ToUniversalTime(), windowEnd.ToUniversalTime(), null);

                Ev2 e = EventLogx.NewestMatching("System", xpath, NotBootBurst, 20000);
                if (e != null)
                {
                    s.LastSignOfLifeLocal = e.TimeLocal;
                    s.LastSignProvider = e.Provider;
                    s.LastSignId = e.Id;
                    s.LastSignText = Trunc(e.FirstLine, 110);
                    continue;
                }

                // Nothing but boot noise: fall back to the newest record of any kind so
                // the report still reads sensibly rather than silently dropping the
                // session. This second pass reads exactly one event.
                e = EventLogx.NewestMatching("System", xpath, null, 1);
                if (e != null)
                {
                    s.LastSignOfLifeLocal = e.TimeLocal;
                    s.LastSignProvider = e.Provider + " (boot-burst only)";
                    s.LastSignId = e.Id;
                    s.LastSignText = Trunc(e.FirstLine, 110);
                }
            }
        }

        private static bool NotBootBurst(string provider)
        {
            return !EventLogx.BootBurstProviders.Contains(provider);
        }

        // ---- live kernel events ------------------------------------------------

        private static void CollectLiveKernel(AnalysisResult r, DateTime sinceUtc)
        {
            // WER retries old reports for months, so the Application log must be read
            // from the start of the window even when hunting a recent incident; the
            // dump filename is what dates each one.
            string xpath = "*[System[(EventID=1001) and TimeCreated[@SystemTime>='"
                + sinceUtc.ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture)
                + "']] and System[Provider[@Name='Windows Error Reporting']]]";

            List<Ev2> wer = EventLogx.Query("Application", xpath, true, false, 20000);
            List<LiveKernelIncident> all = LiveKernelCodes.FromWerEvents(wer);

            // Each incident is dated from its own dump filename, which is the only
            // honest date available. Those dates can fall long before the requested
            // window, because Windows Error Reporting keeps retrying reports for
            // months - so a four-day window was listing July dumps and counting them
            // in its summary. Keep them, but out of the window's totals.
            r.LiveKernel = new List<LiveKernelIncident>();
            foreach (LiveKernelIncident k in all)
            {
                if (k.WhenKnown && k.WhenLocal < r.SinceLocal) r.OlderLiveKernel.Add(k);
                else r.LiveKernel.Add(k);
            }
        }

        // ---- dumps on disk -----------------------------------------------------

        private static void CollectDumps(AnalysisResult r)
        {
            AddDumps(r, Paths.LiveKernelReports, "live-kernel", true);
            AddDumps(r, Paths.MinidumpDir, "minidump", false);

            try
            {
                var fi = new FileInfo(Paths.MemoryDump);
                if (fi.Exists)
                    r.Dumps.Add(new DumpInfo
                    {
                        Path = fi.FullName, Kind = "full",
                        WhenLocal = fi.LastWriteTime, Bytes = fi.Length
                    });
            }
            catch (UnauthorizedAccessException) { r.DumpDirsReadable = false; }
            catch (Exception) { }

            r.Dumps.Sort(delegate(DumpInfo a, DumpInfo b) { return a.WhenLocal.CompareTo(b.WhenLocal); });
        }

        private static void AddDumps(AnalysisResult r, string dir, string kind, bool recurse)
        {
            try
            {
                if (!Directory.Exists(dir)) return;
                string[] files = Directory.GetFiles(dir, "*.dmp",
                    recurse ? SearchOption.AllDirectories : SearchOption.TopDirectoryOnly);
                foreach (string f in files)
                {
                    try
                    {
                        var fi = new FileInfo(f);
                        var d = new DumpInfo();
                        d.Path = fi.FullName;
                        d.Kind = kind;
                        d.Bytes = fi.Length;

                        // Prefer the timestamp encoded in the filename; a file copy or a
                        // WER retry can move LastWriteTime long after the incident.
                        string bucket; DateTime when;
                        d.WhenLocal = LiveKernelCodes.TryParseDumpName(fi.Name, out bucket, out when)
                            ? when : fi.LastWriteTime;

                        r.Dumps.Add(d);
                    }
                    catch (Exception) { }
                }
            }
            catch (UnauthorizedAccessException)
            {
                r.DumpDirsReadable = false;
                r.Notes.Add("Could not list " + dir + " - run elevated to include it (its contents are still named by the WER records below).");
            }
            catch (Exception) { }
        }

        // ---- hardware and shutdown friction -----------------------------------

        private static void CollectHardware(AnalysisResult r, DateTime sinceUtc)
        {
            r.WheaErrors = EventLogx.Query("System",
                "*[System[TimeCreated[@SystemTime>='" + Iso(sinceUtc) + "']] and System[Provider[@Name='Microsoft-Windows-WHEA-Logger']]]",
                true, false, 200);

            r.DiskErrors = EventLogx.Query("System",
                "*[System[TimeCreated[@SystemTime>='" + Iso(sinceUtc) + "']] and System[Provider[@Name='disk']]]",
                true, false, 200);

            r.NtfsErrors = EventLogx.Query("System",
                "*[System[(Level=1 or Level=2) and TimeCreated[@SystemTime>='" + Iso(sinceUtc) + "']] and System[Provider[@Name='Microsoft-Windows-Ntfs']]]",
                true, false, 200);

            // winsrvext/100: a process that would not let go during shutdown. Useful
            // because a driver stack that stalls on the way down often stalls in use.
            r.ShutdownDelays = EventLogx.Query("System",
                EventLogx.BuildQuery(sinceUtc, null, new int[] { 100 }), true, false, 200);
            r.ShutdownDelays.RemoveAll(delegate(Ev2 e)
            {
                return e.Provider.IndexOf("winsrv", StringComparison.OrdinalIgnoreCase) < 0;
            });
        }

        private static string Iso(DateTime utc)
        {
            return utc.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture);
        }

        private static void ReadCrashControl(AnalysisResult r)
        {
            try
            {
                using (var k = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(
                    @"SYSTEM\CurrentControlSet\Control\CrashControl"))
                {
                    if (k == null) { r.CrashControlSummary = "(unreadable)"; return; }
                    object dumpEnabled = k.GetValue("CrashDumpEnabled");
                    object autoReboot = k.GetValue("AutoReboot");
                    object count = k.GetValue("MinidumpsCount");
                    r.CrashControlSummary = string.Concat(
                        "CrashDumpEnabled=", Describe(dumpEnabled),
                        ", AutoReboot=", autoReboot == null ? "unset" : autoReboot.ToString(),
                        ", MinidumpsCount=", count == null ? "unset" : count.ToString());
                }
            }
            catch (Exception ex)
            {
                r.CrashControlSummary = "(error: " + Logx.Describe(ex) + ")";
            }
        }

        private static string Describe(object dumpEnabled)
        {
            if (dumpEnabled == null) return "unset";
            string v = dumpEnabled.ToString();
            switch (v)
            {
                case "0": return "0 (none)";
                case "1": return "1 (complete)";
                case "2": return "2 (kernel)";
                case "3": return "3 (small/minidump only)";
                case "7": return "7 (automatic)";
                default: return v;
            }
        }

        public static string Trunc(string s, int n)
        {
            if (string.IsNullOrEmpty(s)) return "";
            s = s.Replace("\r", " ").Replace("\n", " ").Trim();
            return s.Length <= n ? s : s.Substring(0, n - 1) + "…";
        }
    }
}
