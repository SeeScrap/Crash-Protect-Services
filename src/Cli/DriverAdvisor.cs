using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Management;

namespace CrashProtect
{
    public sealed class DriverRow
    {
        public string Name = "";
        public string DisplayName = "";
        public string Path = "";
        public string Version = "";
        public string Company = "";
        public DateTime FileDate;
        public string Risk;      // null when nothing is known against it
        public string Advice;
    }

    /// <summary>
    /// Reports third-party kernel drivers that are plausible contributors to a hang,
    /// and says why. It changes nothing: which of these the machine actually needs is
    /// a judgement only the person using it can make.
    /// </summary>
    public static class DriverAdvisor
    {
        private sealed class Rule
        {
            public string Match;      // matched against the service name, case-insensitive
            public string Risk;
            public string Advice;
            public Rule(string m, string r, string a) { Match = m; Risk = r; Advice = a; }
        }

        private static readonly Rule[] Rules =
        {
            new Rule("aksdf",
                "SafeNet Sentinel filesystem filter. Builds this old predate BypassIO, and Windows logs FilterManager event 11 for it on every boot because it blocks that path for all I/O.",
                "Only needed for software licensed with a Sentinel/HASP hardware dongle. If no dongle is used, uninstall Sentinel LDK/HASP from Apps & features."),
            new Rule("hardlock",
                "SafeNet Sentinel dongle driver, same vintage as aksdf.",
                "Uninstall with the Sentinel runtime if no dongle is used."),
            new Rule("aksfridge",
                "SafeNet Sentinel virtual device, same vintage.",
                "Uninstall with the Sentinel runtime if no dongle is used."),
            new Rule("winring0",
                "Direct MSR and I/O-port access driver used by hardware monitors and fan utilities. Polling it can stall the whole system, and it carries a known privilege-escalation flaw (CVE-2020-14979).",
                "Find the app that loads it - HWiNFO, FanControl, MSI Afterburner, LibreHardwareMonitor, some RGB tools - and close it while testing. Remove the app if the hangs stop."),
            new Rule("ryzenmaster",
                "AMD Ryzen Master low-level tuning driver. It reads and writes CPU power registers directly.",
                "Uninstall Ryzen Master unless actively overclocking; it is not needed for normal operation."),
            new Rule("nahimic",
                "Nahimic audio effects, which injects into other processes and hooks the audio and display paths.",
                "Uninstall 'Nahimic' and 'A-Volute' packages; the Realtek driver keeps working without them."),
            new Rule("npcap",
                "Packet capture driver (Npcap/Wireshark).",
                "Harmless when idle. Only suspect it if the hangs correlate with capturing."),
            new Rule("rvnetmp",
                "Radmin virtual network filter.",
                "Remove Radmin if it is not in use."),
        };

        public static int Run(Args a)
        {
            List<DriverRow> rows = Collect();
            bool all = a.Has("all");

            Console.WriteLine();
            Console.WriteLine("Third-party kernel drivers currently running");
            Console.WriteLine();

            var flagged = new List<DriverRow>();
            var others = new List<DriverRow>();
            foreach (DriverRow r in rows)
            {
                if (r.Risk != null) flagged.Add(r); else others.Add(r);
            }

            if (flagged.Count == 0)
            {
                Console.WriteLine("  Nothing on the watch list is loaded.");
            }
            else
            {
                Console.WriteLine("  WORTH A LOOK");
                Console.WriteLine();
                foreach (DriverRow r in flagged)
                {
                    Console.WriteLine("  " + r.Name + "   " + r.Version + "   " +
                        (r.FileDate == DateTime.MinValue ? "" : r.FileDate.ToString("yyyy-MM-dd")) +
                        (string.IsNullOrEmpty(r.Company) ? "" : "   " + r.Company));
                    Wrap("      why:    ", r.Risk);
                    Wrap("      what:   ", r.Advice);
                    Console.WriteLine("      file:   " + r.Path);
                    Console.WriteLine();
                }
            }

            Console.WriteLine("  " + others.Count + " other non-Microsoft drivers are loaded" +
                              (all ? ":" : " (use --all to list them)."));
            if (all)
            {
                Console.WriteLine();
                others.Sort(delegate(DriverRow x, DriverRow y) { return x.FileDate.CompareTo(y.FileDate); });
                foreach (DriverRow r in others)
                    Console.WriteLine(string.Format(CultureInfo.InvariantCulture,
                        "    {0,-28} {1,-20} {2,-10} {3}",
                        Clip(r.Name, 27), Clip(r.Version, 19),
                        r.FileDate == DateTime.MinValue ? "" : r.FileDate.ToString("yyyy-MM-dd"),
                        Clip(r.Company, 40)));
            }

            Console.WriteLine();
            Console.WriteLine("  This command changes nothing. Remove one driver at a time and give the");
            Console.WriteLine("  machine a few days between changes, or you will not know which one mattered.");
            Console.WriteLine();
            return 0;
        }

        public static List<DriverRow> Collect()
        {
            var rows = new List<DriverRow>();
            try
            {
                using (var searcher = new ManagementObjectSearcher(
                    "SELECT Name, DisplayName, PathName, State FROM Win32_SystemDriver WHERE State = 'Running'"))
                {
                    foreach (ManagementObject mo in searcher.Get())
                    {
                        using (mo)
                        {
                            var r = new DriverRow();
                            r.Name = Convert.ToString(mo["Name"], CultureInfo.InvariantCulture) ?? "";
                            r.DisplayName = Convert.ToString(mo["DisplayName"], CultureInfo.InvariantCulture) ?? "";
                            r.Path = Normalise(Convert.ToString(mo["PathName"], CultureInfo.InvariantCulture));
                            Describe(r);
                            if (IsMicrosoft(r)) continue;
                            Classify(r);
                            rows.Add(r);
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("could not enumerate drivers: " + Logx.Describe(ex));
            }
            return rows;
        }

        private static string Normalise(string pathName)
        {
            if (string.IsNullOrEmpty(pathName)) return "";
            string p = pathName.Replace(@"\??\", "");
            if (p.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase))
                p = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), p.Substring(12));
            else if (p.StartsWith(@"system32\", StringComparison.OrdinalIgnoreCase) ||
                     p.StartsWith(@"System32\", StringComparison.OrdinalIgnoreCase))
                p = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), p);
            return p;
        }

        private static void Describe(DriverRow r)
        {
            try
            {
                if (string.IsNullOrEmpty(r.Path) || !File.Exists(r.Path)) return;
                FileVersionInfo fv = FileVersionInfo.GetVersionInfo(r.Path);
                r.Version = fv.FileVersion ?? "";
                r.Company = fv.CompanyName ?? "";
                r.FileDate = new FileInfo(r.Path).LastWriteTime;
            }
            catch (Exception) { }
        }

        private static bool IsMicrosoft(DriverRow r)
        {
            if (r.Company.IndexOf("Microsoft", StringComparison.OrdinalIgnoreCase) >= 0) return true;
            // Unsigned-looking entries with no company at all stay in: an unidentifiable
            // kernel driver is exactly the kind of thing worth noticing.
            return false;
        }

        private static void Classify(DriverRow r)
        {
            foreach (Rule rule in Rules)
            {
                if (r.Name.IndexOf(rule.Match, StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    r.Risk = rule.Risk;
                    r.Advice = rule.Advice;
                    return;
                }
            }

            // Anything whose binary predates Windows 11 by years is worth a mention even
            // without a specific rule: old filter drivers are a recurring hang source.
            if (r.FileDate != DateTime.MinValue && r.FileDate.Year <= 2019)
            {
                r.Risk = "Driver binary dates from " + r.FileDate.ToString("yyyy-MM-dd") +
                         ", years before this Windows build. Old kernel drivers are a recurring source of hangs on current releases.";
                r.Advice = "Check whether the owning software still needs it, or whether a newer version exists.";
            }
        }

        private static void Wrap(string prefix, string text)
        {
            if (string.IsNullOrEmpty(text)) return;
            const int width = 86;
            string indent = new string(' ', prefix.Length);
            string[] words = text.Split(' ');
            var line = new System.Text.StringBuilder(prefix);
            int col = prefix.Length;
            bool first = true;

            foreach (string w in words)
            {
                if (!first && col + w.Length + 1 > width)
                {
                    Console.WriteLine(line.ToString());
                    line = new System.Text.StringBuilder(indent);
                    col = indent.Length;
                    first = true;
                }
                if (!first) { line.Append(' '); col++; }
                line.Append(w);
                col += w.Length;
                first = false;
            }
            if (line.Length > indent.Length) Console.WriteLine(line.ToString());
        }

        private static string Clip(string s, int n)
        {
            if (string.IsNullOrEmpty(s)) return "";
            s = s.Trim();
            return s.Length <= n ? s : s.Substring(0, n - 1) + "…";
        }
    }
}
