using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;

namespace CrashProtect
{
    /// <summary>Renders an <see cref="AnalysisResult"/> for a terminal and as Markdown.</summary>
    public static class Report
    {
        private const string Rule = "--------------------------------------------------------------------------";

        // ---- terminal ----------------------------------------------------------

        public static void ToConsole(AnalysisResult r, bool verbose)
        {
            var o = Console.Out;
            o.WriteLine();
            o.WriteLine("Crash_protect incident analysis");
            o.WriteLine("  window     " + r.SinceLocal.ToString("yyyy-MM-dd HH:mm") + "  ->  " +
                                           r.GeneratedLocal.ToString("yyyy-MM-dd HH:mm"));
            o.WriteLine("  sessions   " + r.Sessions.Count + " boot(s), " + r.DirtyCount + " ended badly");
            o.WriteLine("  dump cfg   " + r.CrashControlSummary);
            o.WriteLine(Rule);

            // boot sessions
            o.WriteLine("BOOT SESSIONS");
            foreach (BootSession s in r.Sessions)
            {
                string flag = s.EndedDirty ? "!!" : (s.IsCurrent ? ">>" : "  ");
                o.WriteLine(string.Format(CultureInfo.InvariantCulture,
                    "{0} #{1,-2} {2}  up {3,-9}  {4}",
                    flag, s.Index, s.StartLocal.ToString("MM-dd HH:mm:ss"),
                    Dur(s.Duration), s.Verdict()));

                if (s.EndedDirty)
                {
                    if (s.LastSignOfLifeLocal.HasValue)
                    {
                        o.WriteLine(string.Format(CultureInfo.InvariantCulture,
                            "       last alive {0}  then silence for {1}  (next boot {2})",
                            s.LastSignOfLifeLocal.Value.ToString("HH:mm:ss"),
                            Dur(s.SilenceBeforeEnd),
                            s.EndLocal.HasValue ? s.EndLocal.Value.ToString("HH:mm:ss") : "?"));
                        o.WriteLine("       last record " + s.LastSignProvider + "/" + s.LastSignId);
                        if (verbose && !string.IsNullOrEmpty(s.LastSignText))
                            o.WriteLine("         " + s.LastSignText);
                    }
                }
            }

            // live kernel incidents
            o.WriteLine(Rule);
            o.WriteLine("LIVE KERNEL EVENTS  (graphics and driver hangs that did not blue-screen)");
            if (r.LiveKernel.Count == 0)
            {
                o.WriteLine("  none");
            }
            else
            {
                foreach (LiveKernelIncident k in r.LiveKernel)
                {
                    o.WriteLine(string.Format(CultureInfo.InvariantCulture,
                        "  {0}  {1,-6} {2,-16} {3}",
                        k.WhenKnown ? k.WhenLocal.ToString("yyyy-MM-dd HH:mm") : "(date unknown)   ",
                        string.IsNullOrEmpty(k.CodeHex) ? "?" : k.CodeHex,
                        k.Bucket,
                        k.DumpFile));
                    o.WriteLine("        " + k.Describe() +
                                (k.CodeAmbiguous ? "  [code taken from a multi-dump report]" : ""));
                    if (verbose)
                        o.WriteLine("        re-reported by WER " + k.ReportCount +
                                    " time(s), first seen " + k.FirstSeenLocal.ToString("MM-dd HH:mm"));
                }
            }

            if (r.OlderLiveKernel.Count > 0)
            {
                o.WriteLine();
                o.WriteLine("  older than this window, still being re-reported by Windows Error Reporting:");
                foreach (LiveKernelIncident k in r.OlderLiveKernel)
                    o.WriteLine(string.Format(CultureInfo.InvariantCulture,
                        "    {0}  {1,-6} {2,-16} {3}",
                        k.WhenLocal.ToString("yyyy-MM-dd HH:mm"),
                        string.IsNullOrEmpty(k.CodeHex) ? "?" : k.CodeHex, k.Bucket, k.DumpFile));
            }

            // dumps
            o.WriteLine(Rule);
            o.WriteLine("DUMPS ON DISK");
            if (r.Dumps.Count == 0)
            {
                o.WriteLine("  none" + (r.DumpDirsReadable ? "" : "  (some directories need elevation to list)"));
            }
            else
            {
                foreach (DumpInfo d in r.Dumps)
                    o.WriteLine(string.Format(CultureInfo.InvariantCulture,
                        "  {0}  {1,-12} {2,9:N0} KB  {3}",
                        d.WhenLocal.ToString("yyyy-MM-dd HH:mm"), d.Kind, d.Bytes / 1024, d.Path));
            }

            // hardware
            o.WriteLine(Rule);
            o.WriteLine("HARDWARE CROSS-CHECK");
            o.WriteLine("  WHEA errors           " + Count(r.WheaErrors) +
                        (r.WheaErrors.Count == 0 ? "   (no machine-check or PCIe faults reported)" : ""));
            o.WriteLine("  disk controller       " + Count(r.DiskErrors));
            o.WriteLine("  NTFS errors           " + Count(r.NtfsErrors));
            o.WriteLine("  slow shutdown blocks  " + Count(r.ShutdownDelays));
            if (verbose)
            {
                Dump(o, "disk", r.DiskErrors);
                Dump(o, "ntfs", r.NtfsErrors);
                Dump(o, "shutdown", r.ShutdownDelays);
                Dump(o, "whea", r.WheaErrors);
            }

            // conclusion
            o.WriteLine(Rule);
            foreach (string line in Conclusions(r)) o.WriteLine(line);
            if (r.Notes.Count > 0)
            {
                o.WriteLine();
                foreach (string n in r.Notes) o.WriteLine("note: " + n);
            }
            o.WriteLine();
        }

        private static void Dump(TextWriter o, string label, List<Ev2> list)
        {
            foreach (Ev2 e in list)
                o.WriteLine("    [" + label + "] " + e.TimeLocal.ToString("MM-dd HH:mm:ss") + " " +
                            e.Provider + "/" + e.Id + " :: " + Analyzer.Trunc(e.FirstLine, 90));
        }

        private static string Count(List<Ev2> l) { return l.Count == 0 ? "0" : l.Count.ToString(CultureInfo.InvariantCulture); }

        private static string Dur(TimeSpan? t)
        {
            if (!t.HasValue) return "-";
            TimeSpan v = t.Value;
            if (v.TotalDays >= 1) return string.Format(CultureInfo.InvariantCulture, "{0}d{1:00}h", (int)v.TotalDays, v.Hours);
            if (v.TotalHours >= 1) return string.Format(CultureInfo.InvariantCulture, "{0}h{1:00}m", (int)v.TotalHours, v.Minutes);
            if (v.TotalMinutes >= 1) return string.Format(CultureInfo.InvariantCulture, "{0}m{1:00}s", (int)v.TotalMinutes, v.Seconds);
            return string.Format(CultureInfo.InvariantCulture, "{0}s", (int)v.TotalSeconds);
        }

        /// <summary>
        /// The part a person actually reads. States only what the collected evidence
        /// supports, and says plainly when something is absent rather than implying a
        /// cause.
        /// </summary>
        public static List<string> Conclusions(AnalysisResult r)
        {
            var lines = new List<string>();
            lines.Add("WHAT THE EVIDENCE SAYS");

            int hardHangs = 0, bugchecks = 0;
            foreach (BootSession s in r.Sessions)
            {
                if (!s.EndedDirty) continue;
                if (s.BugcheckCode > 0) bugchecks++; else hardHangs++;
            }

            if (hardHangs == 0 && bugchecks == 0)
            {
                lines.Add("  * No unexpected shutdowns in this window.");
            }
            else
            {
                if (hardHangs > 0)
                {
                    lines.Add("  * " + hardHangs + " hard hang(s): Kernel-Power 41 with BugcheckCode 0 and no dump.");
                    lines.Add("    The kernel never got far enough to bugcheck, so Windows wrote nothing.");
                    lines.Add("    That is the signature of a freeze ended by holding the power button.");
                }
                if (bugchecks > 0)
                    lines.Add("  * " + bugchecks + " blue screen(s) with a bugcheck code - look for the matching dump above.");
            }

            int graphics = 0;
            DateTime newestGraphics = DateTime.MinValue;
            foreach (LiveKernelIncident k in r.LiveKernel)
            {
                if (!LiveKernelCodes.IsGraphicsBucket(k.Bucket) && k.Code != 0x141 && k.Code != 0x117 && k.Code != 0x119)
                    continue;
                graphics++;
                if (k.WhenKnown && k.WhenLocal > newestGraphics) newestGraphics = k.WhenLocal;
            }
            if (graphics > 0)
            {
                lines.Add("  * " + graphics + " graphics watchdog incident(s) recorded as live kernel dumps" +
                          (newestGraphics > DateTime.MinValue ? ", newest " + newestGraphics.ToString("yyyy-MM-dd HH:mm") : "") + ".");
                lines.Add("    These are GPU engine or scheduler timeouts. They are logged while the");
                lines.Add("    machine is still running, which means the kernel survived - so a watchdog");
                lines.Add("    in user mode can still act when one of them wedges the desktop.");
                if (r.OlderLiveKernel.Count > 0)
                    lines.Add("    (" + r.OlderLiveKernel.Count + " more predate this window; listed separately, not counted here.)");
            }

            if (r.WheaErrors.Count == 0)
                lines.Add("  * No WHEA entries: no CPU machine-check, memory or PCIe fault was reported.");
            else
                lines.Add("  * " + r.WheaErrors.Count + (r.WheaErrors.Count == 1 ? " WHEA entry" : " WHEA entries") +
                          " - hardware faults were reported, investigate those first.");

            if (r.CrashControlSummary.IndexOf("CrashDumpEnabled=3", StringComparison.Ordinal) >= 0)
            {
                lines.Add("  * Dump configuration is 'small memory dump' only. Run");
                lines.Add("    'crashprotect harden' for automatic dumps plus the Ctrl+ScrollLock escape key.");
            }

            return lines;
        }

        // ---- markdown ----------------------------------------------------------

        public static string ToMarkdown(AnalysisResult r)
        {
            var sb = new StringBuilder();
            sb.AppendLine("# Crash_protect incident report");
            sb.AppendLine();
            sb.AppendLine("| | |");
            sb.AppendLine("|---|---|");
            sb.AppendLine("| generated | " + r.GeneratedLocal.ToString("yyyy-MM-dd HH:mm:ss") + " |");
            sb.AppendLine("| window from | " + r.SinceLocal.ToString("yyyy-MM-dd HH:mm:ss") + " |");
            sb.AppendLine("| boot sessions | " + r.Sessions.Count + " |");
            sb.AppendLine("| ended badly | " + r.DirtyCount + " |");
            sb.AppendLine("| dump config | `" + r.CrashControlSummary + "` |");
            sb.AppendLine();

            sb.AppendLine("## Boot sessions");
            sb.AppendLine();
            sb.AppendLine("| # | booted | uptime | last alive | silence | verdict |");
            sb.AppendLine("|---|---|---|---|---|---|");
            foreach (BootSession s in r.Sessions)
            {
                sb.AppendLine("| " + s.Index +
                    " | " + s.StartLocal.ToString("MM-dd HH:mm:ss") +
                    " | " + Dur(s.Duration) +
                    " | " + (s.LastSignOfLifeLocal.HasValue ? s.LastSignOfLifeLocal.Value.ToString("HH:mm:ss") : "-") +
                    " | " + (s.EndedDirty ? Dur(s.SilenceBeforeEnd) : "-") +
                    " | " + (s.EndedDirty ? "**" + s.Verdict() + "**" : s.Verdict()) + " |");
            }
            sb.AppendLine();
            sb.AppendLine("*\"silence\" is the gap between the last event this session managed to write and the");
            sb.AppendLine("next boot. Boot-burst providers are excluded from \"last alive\", and the event log");
            sb.AppendLine("flushes in batches, so treat the gap as accurate to a few tens of seconds.*");
            sb.AppendLine();

            foreach (BootSession s in r.Sessions)
            {
                if (!s.EndedDirty || !s.LastSignOfLifeLocal.HasValue) continue;
                sb.AppendLine("- session " + s.Index + " last record: `" + s.LastSignProvider + "/" + s.LastSignId +
                              "` at " + s.LastSignOfLifeLocal.Value.ToString("HH:mm:ss") + " - " + s.LastSignText);
            }
            sb.AppendLine();

            sb.AppendLine("## Live kernel events");
            sb.AppendLine();
            if (r.LiveKernel.Count == 0)
            {
                sb.AppendLine("None in this window.");
            }
            else
            {
                sb.AppendLine("| when | code | bucket | dump | meaning |");
                sb.AppendLine("|---|---|---|---|---|");
                foreach (LiveKernelIncident k in r.LiveKernel)
                {
                    sb.AppendLine("| " + (k.WhenKnown ? k.WhenLocal.ToString("yyyy-MM-dd HH:mm") : "unknown") +
                        " | `" + (string.IsNullOrEmpty(k.CodeHex) ? "?" : k.CodeHex) + "`" + (k.CodeAmbiguous ? " (?)" : "") +
                        " | " + k.Bucket +
                        " | `" + k.DumpFile + "`" +
                        " | " + k.Describe() + " |");
                }
                sb.AppendLine();
                sb.AppendLine("*Dated by the timestamp inside each dump filename, not by the Windows Error");
                sb.AppendLine("Reporting event that mentions it - WER retries old reports for months, so the");
                sb.AppendLine("event times would otherwise make old incidents look like today's.*");
            }
            sb.AppendLine();

            if (r.OlderLiveKernel.Count > 0)
            {
                sb.AppendLine("### Older than this window");
                sb.AppendLine();
                sb.AppendLine("Still mentioned in the log because Windows Error Reporting keeps retrying them.");
                sb.AppendLine("Not counted above.");
                sb.AppendLine();
                sb.AppendLine("| when | code | bucket | dump |");
                sb.AppendLine("|---|---|---|---|");
                foreach (LiveKernelIncident k in r.OlderLiveKernel)
                    sb.AppendLine("| " + k.WhenLocal.ToString("yyyy-MM-dd HH:mm") +
                        " | `" + (string.IsNullOrEmpty(k.CodeHex) ? "?" : k.CodeHex) + "`" +
                        " | " + k.Bucket + " | `" + k.DumpFile + "` |");
                sb.AppendLine();
            }

            sb.AppendLine("## Dumps on disk");
            sb.AppendLine();
            if (r.Dumps.Count == 0)
            {
                sb.AppendLine("None found" + (r.DumpDirsReadable ? "." : " (some directories need elevation to list)."));
            }
            else
            {
                sb.AppendLine("| when | kind | size | path |");
                sb.AppendLine("|---|---|---|---|");
                foreach (DumpInfo d in r.Dumps)
                    sb.AppendLine("| " + d.WhenLocal.ToString("yyyy-MM-dd HH:mm") + " | " + d.Kind +
                                  " | " + (d.Bytes / 1024).ToString("N0", CultureInfo.InvariantCulture) + " KB | `" + d.Path + "` |");
            }
            sb.AppendLine();

            sb.AppendLine("## Hardware cross-check");
            sb.AppendLine();
            sb.AppendLine("| check | count |");
            sb.AppendLine("|---|---|");
            sb.AppendLine("| WHEA (machine check / PCIe / memory) | " + r.WheaErrors.Count + " |");
            sb.AppendLine("| disk controller errors | " + r.DiskErrors.Count + " |");
            sb.AppendLine("| NTFS errors | " + r.NtfsErrors.Count + " |");
            sb.AppendLine("| processes blocking shutdown | " + r.ShutdownDelays.Count + " |");
            sb.AppendLine();
            AppendEvents(sb, "Disk controller", r.DiskErrors);
            AppendEvents(sb, "NTFS", r.NtfsErrors);
            AppendEvents(sb, "Shutdown blocked by", r.ShutdownDelays);
            AppendEvents(sb, "WHEA", r.WheaErrors);

            sb.AppendLine("## What the evidence says");
            sb.AppendLine();
            foreach (string line in Conclusions(r))
            {
                if (line.StartsWith("WHAT THE", StringComparison.Ordinal)) continue;
                sb.AppendLine(line.TrimStart());
            }
            sb.AppendLine();

            if (r.Notes.Count > 0)
            {
                sb.AppendLine("## Notes");
                sb.AppendLine();
                foreach (string n in r.Notes) sb.AppendLine("- " + n);
                sb.AppendLine();
            }

            return sb.ToString();
        }

        private static void AppendEvents(StringBuilder sb, string title, List<Ev2> list)
        {
            if (list.Count == 0) return;
            sb.AppendLine("**" + title + "**");
            sb.AppendLine();
            foreach (Ev2 e in list)
                sb.AppendLine("- " + e.TimeLocal.ToString("yyyy-MM-dd HH:mm:ss") + " `" + e.Provider + "/" + e.Id +
                              "` " + Analyzer.Trunc(e.FirstLine, 140));
            sb.AppendLine();
        }

        /// <summary>
        /// Appends the flight-recorder window around each dirty shutdown, which is the
        /// only record of what the machine was doing in the seconds before it froze.
        /// </summary>
        public static string FlightAppendix(AnalysisResult r, int secondsBefore)
        {
            var sb = new StringBuilder();
            bool any = false;

            foreach (BootSession s in r.Sessions)
            {
                if (!s.EndedDirty || !s.LastSignOfLifeLocal.HasValue) continue;

                DateTime to = s.EndLocal.HasValue ? s.EndLocal.Value : DateTime.Now;
                DateTime from = to.AddSeconds(-secondsBefore);
                List<string> lines = FlightReader.Range(from, to, 2000);
                if (lines.Count == 0) continue;

                if (!any)
                {
                    sb.AppendLine("## Flight recorder");
                    sb.AppendLine();
                    any = true;
                }
                sb.AppendLine("### Session " + s.Index + ", last " + secondsBefore + "s before the hang");
                sb.AppendLine();
                sb.AppendLine("```json");
                foreach (string l in lines) sb.AppendLine(l);
                sb.AppendLine("```");
                sb.AppendLine();
            }

            if (!any)
            {
                sb.AppendLine("## Flight recorder");
                sb.AppendLine();
                sb.AppendLine("No samples cover these incidents - the recorder was not running yet.");
                sb.AppendLine("From now on it keeps a durable one-second trace, so the next hang will have one.");
                sb.AppendLine();
            }
            return sb.ToString();
        }
    }
}
