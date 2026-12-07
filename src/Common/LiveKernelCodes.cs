using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text.RegularExpressions;

namespace CrashProtect
{
    /// <summary>
    /// One live kernel incident, keyed by its dump file rather than by the Windows
    /// Error Reporting event that mentions it.
    ///
    /// This distinction matters: WER retries uploads, so a single dump from July can
    /// reappear in the Application log dozens of times over following months. Keying
    /// on the dump - and taking the incident time from the dump's own filename, which
    /// encodes it as NAME-yyyyMMdd-HHmm.dmp - is what keeps the report honest.
    /// </summary>
    public sealed class LiveKernelIncident
    {
        public string DumpFile = "";      // bare filename
        public string Bucket = "";        // WATCHDOG, WATCHDOG4400, ...
        public DateTime WhenLocal;        // parsed from the filename
        public bool WhenKnown;
        public int Code;                  // P1, the live kernel event code
        public string CodeHex = "";
        public DateTime FirstSeenLocal;   // earliest WER event referencing it
        public int ReportCount;           // how many times WER re-reported it
        /// <summary>
        /// True when the code could only be taken from a report that listed several
        /// dumps, so it may belong to one of the others.
        /// </summary>
        public bool CodeAmbiguous;

        public string Describe()
        {
            return LiveKernelCodes.Describe(Code, Bucket);
        }
    }

    public static class LiveKernelCodes
    {
        /// <summary>
        /// Codes seen in the P1 field of a LiveKernelEvent report. Only entries that
        /// can be stated with confidence carry a name; the rest are reported as
        /// unmapped rather than guessed, with the WER bucket giving the context.
        /// </summary>
        private static readonly Dictionary<int, string> Known = new Dictionary<int, string>
        {
            { 0x117, "VIDEO_TDR_TIMEOUT_DETECTED - the display driver stopped responding and was reset" },
            { 0x119, "VIDEO_SCHEDULER_INTERNAL_ERROR - the GPU scheduler hit an unrecoverable state" },
            { 0x141, "VIDEO_ENGINE_TIMEOUT_DETECTED - a GPU engine stopped making progress and did not recover in time" },
            { 0x133, "DPC_WATCHDOG_VIOLATION - a kernel DPC ran too long" },
            { 0x144, "USB host controller live dump" },
            { 0x1CC, "Display/graphics live dump raised by the kernel watchdog" },
        };

        /// <summary>
        /// Buckets whose name alone identifies the subsystem. DXGK registers watchdog
        /// buckets numbered 4400+ for its own timeout paths.
        /// </summary>
        public static bool IsGraphicsBucket(string bucket)
        {
            if (string.IsNullOrEmpty(bucket)) return false;
            return bucket.StartsWith("WATCHDOG", StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>
        /// Describes an incident. Codes with a documented meaning get it; the rest are
        /// described from the WER bucket, which names the subsystem that raised the
        /// dump, rather than being given a meaning they may not have.
        /// </summary>
        public static string Describe(int code, string bucket)
        {
            string s;
            if (Known.TryGetValue(code, out s)) return s;

            if (IsGraphicsBucket(bucket))
            {
                string suffix = bucket.Length > "WATCHDOG".Length
                    ? " (DXGK watchdog " + bucket.Substring("WATCHDOG".Length) + ")"
                    : "";
                return "graphics watchdog live dump" + suffix +
                       " - the kernel's display watchdog captured the GPU stack while it was not responding";
            }
            return "live kernel dump from bucket '" + (string.IsNullOrEmpty(bucket) ? "unknown" : bucket) +
                   "'; the code itself is not documented here";
        }


        private static readonly Regex DumpNameRx = new Regex(
            @"^(?<bucket>[A-Za-z0-9]+)-(?<d>\d{8})-(?<t>\d{4})\.dmp$",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        /// <summary>Pulls bucket and timestamp out of e.g. WATCHDOG-20261104-2203.dmp.</summary>
        public static bool TryParseDumpName(string fileName, out string bucket, out DateTime whenLocal)
        {
            bucket = ""; whenLocal = DateTime.MinValue;
            if (string.IsNullOrEmpty(fileName)) return false;

            Match m = DumpNameRx.Match(Path.GetFileName(fileName));
            if (!m.Success) return false;

            bucket = m.Groups["bucket"].Value.ToUpperInvariant();
            string stamp = m.Groups["d"].Value + m.Groups["t"].Value;
            DateTime parsed;
            if (DateTime.TryParseExact(stamp, "yyyyMMddHHmm", CultureInfo.InvariantCulture,
                    DateTimeStyles.None, out parsed))
            {
                whenLocal = parsed;
                return true;
            }
            return false;
        }

        private static readonly Regex P1Rx = new Regex(@"^\s*P1:\s*(?<v>[0-9a-fA-F]+)\s*$",
            RegexOptions.Multiline | RegexOptions.CultureInvariant);
        private static readonly Regex DumpRefRx = new Regex(@"([A-Za-z0-9]+-\d{8}-\d{4}\.dmp)",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        /// <summary>
        /// Collapses Application-log "Windows Error Reporting" records into one entry
        /// per dump file.
        /// </summary>
        public static List<LiveKernelIncident> FromWerEvents(List<Ev2> werEvents)
        {
            var byDump = new Dictionary<string, LiveKernelIncident>(StringComparer.OrdinalIgnoreCase);

            foreach (Ev2 e in werEvents)
            {
                if (e.Message.IndexOf("LiveKernelEvent", StringComparison.OrdinalIgnoreCase) < 0) continue;

                int code = 0;
                Match pm = P1Rx.Match(e.Message);
                if (pm.Success)
                    int.TryParse(pm.Groups["v"].Value, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out code);

                MatchCollection dumps = DumpRefRx.Matches(e.Message);
                var distinct = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (Match dm0 in dumps) distinct.Add(dm0.Groups[1].Value);
                bool singleDump = distinct.Count == 1;

                // Over the distinct names, not over the matches.
                //
                // One WER message mentions the same dump more than once - the bucket
                // line and the list of files it uploaded - so counting matches counts
                // a single report twice. ReportCount is what the report turns into
                // "re-reported by WER N time(s)", and that number is the whole reason
                // old dumps can be told apart from a fault happening now.
                foreach (string dump in distinct)
                {
                    LiveKernelIncident inc;
                    if (!byDump.TryGetValue(dump, out inc))
                    {
                        inc = new LiveKernelIncident();
                        inc.DumpFile = dump;
                        inc.FirstSeenLocal = e.TimeLocal;

                        string bucket; DateTime when;
                        if (TryParseDumpName(dump, out bucket, out when))
                        {
                            inc.Bucket = bucket;
                            inc.WhenLocal = when;
                            inc.WhenKnown = true;
                        }
                        byDump[dump] = inc;
                    }

                    inc.ReportCount++;
                    if (e.TimeLocal < inc.FirstSeenLocal) inc.FirstSeenLocal = e.TimeLocal;

                    // A retry report can list several dumps under one P1. Prefer a code
                    // from a report that named this dump alone, and fall back to a
                    // multi-dump report only while nothing better has been seen.
                    if (code != 0 && (inc.Code == 0 || (inc.CodeAmbiguous && singleDump)))
                    {
                        inc.Code = code;
                        inc.CodeHex = "0x" + code.ToString("x");
                        inc.CodeAmbiguous = !singleDump;
                    }
                }
            }

            var list = new List<LiveKernelIncident>(byDump.Values);
            list.Sort(delegate(LiveKernelIncident a, LiveKernelIncident b)
            {
                DateTime ka = a.WhenKnown ? a.WhenLocal : a.FirstSeenLocal;
                DateTime kb = b.WhenKnown ? b.WhenLocal : b.FirstSeenLocal;
                return ka.CompareTo(kb);
            });
            return list;
        }
    }
}
