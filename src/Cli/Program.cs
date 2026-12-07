using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;

namespace CrashProtect
{
    public static class Cli
    {
        public static int Main(string[] rawArgs)
        {
            Culture.UseInvariant();
            Logx.Init(null, true);
            var a = new Args(rawArgs);
            if (a.Has("local")) Paths.UseLocalNamespace();

            try
            {
                switch (a.Verb)
                {
                    case "analyze": return Analyze(a);
                    case "status": return StatusCmd.Run(a);
                    case "harden": return Hardening.Run(a);
                    case "advise": return DriverAdvisor.Run(a);
                    case "test": return TestCmd.Run(a);
                    case "selftest":
                        return a.Has("privileged") ? PrivilegedTest.Run(a) : SelfTest.Run(a);
                    case "flight": return Flight(a);
                    case "version": Console.WriteLine("Crash_protect 1.0"); return 0;
                    case "":
                    case "help":
                    case "-h":
                    case "--help": Usage(); return 0;
                    default:
                        Console.Error.WriteLine("unknown verb: " + a.Verb);
                        Usage();
                        return 2;
                }
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("error: " + Logx.Describe(ex));
                if (a.Has("debug")) Console.Error.WriteLine(ex.StackTrace);
                return 1;
            }
        }

        // ---- analyze -----------------------------------------------------------

        private static int Analyze(Args a)
        {
            DateTime since = a.Date("since", DateTime.Now.Date.AddDays(-7));
            bool verbose = a.Has("verbose") || a.Has("v");

            Console.Error.WriteLine("reading event logs since " + since.ToString("yyyy-MM-dd") + " ...");
            AnalysisResult r = Analyzer.Run(since);

            Report.ToConsole(r, verbose);

            if (!a.Has("no-report"))
            {
                try
                {
                    Paths.EnsureRuntimeDirs();
                    string outPath = a.Str("out", null);
                    if (string.IsNullOrEmpty(outPath))
                        outPath = Path.Combine(Paths.ReportDir,
                            "incident-" + DateTime.Now.ToString("yyyyMMdd-HHmm") + ".md");

                    string md = Report.ToMarkdown(r) + Report.FlightAppendix(r, 60);
                    File.WriteAllText(outPath, md);
                    Console.WriteLine("report written to " + outPath);
                }
                catch (Exception ex)
                {
                    Console.Error.WriteLine("could not write the report file: " + Logx.Describe(ex));
                }
            }

            return r.DirtyCount > 0 ? 0 : 0;   // reporting tool: findings are not failures
        }

        // ---- flight ------------------------------------------------------------

        private static int Flight(Args a)
        {
            int n = a.Int("tail", 30);
            List<string> lines = FlightReader.Tail(n);
            if (lines.Count == 0)
            {
                Console.WriteLine("no flight recorder samples yet (is the service running?)");
                Console.WriteLine("looked in " + Paths.FlightDir);
                return 0;
            }
            foreach (string l in lines) Console.WriteLine(l);
            return 0;
        }

        // ---- usage -------------------------------------------------------------

        private static void Usage()
        {
            Console.WriteLine(@"
crashprotect - diagnose and survive Windows freezes

  analyze [--since yyyy-MM-dd] [--out FILE] [--verbose] [--no-report]
      Correlate unexpected shutdowns, the silence that precedes a hang, live
      kernel (graphics watchdog) events, dumps on disk and hardware errors.
      Writes a Markdown report under ProgramData\CrashProtect\reports.

  status [--watch]
      Live view of what the watchdog sees: heartbeat age, graphics probe
      timings, GPU load per adapter and process, governor state.

  harden [--apply] [--rollback] [--tdr] [--no-fast-startup]
      Turn on the escape hatches Windows ships with but leaves off:
      Ctrl+ScrollLock forced crash, usable dump settings. Records previous
      values so every change can be undone.

  advise
      Report third-party kernel drivers with a history of causing hangs.
      Changes nothing.

  test --simulate ui-stall|gpu-watchdog [--clear]
      Make the watchdog believe the desktop is wedged, to rehearse the
      recovery ladder. Safe while mode is Observe.

  flight [--tail N]
      Print the last N flight recorder samples.

  selftest
      Check the logic that cannot be exercised by hand: the reboot rate limits,
      the log parsers, the never-kill list. Changes nothing.

Run 'crashprotect analyze' first; it needs no elevation and changes nothing.
");
        }
    }

    /// <summary>
    /// Minimal argument parser: first bare token is the verb, --name takes the next
    /// token unless that token is itself a flag, in which case --name is a boolean.
    /// </summary>
    public sealed class Args
    {
        private readonly Dictionary<string, string> _opts =
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        public string Verb { get; private set; }

        public Args(string[] argv)
        {
            Verb = "";
            for (int i = 0; i < argv.Length; i++)
            {
                string t = argv[i];
                if (t.StartsWith("--", StringComparison.Ordinal) || t.StartsWith("-", StringComparison.Ordinal))
                {
                    string name = t.TrimStart('-');
                    string value = "true";
                    if (i + 1 < argv.Length && !argv[i + 1].StartsWith("-", StringComparison.Ordinal))
                    {
                        value = argv[i + 1];
                        i++;
                    }
                    _opts[name] = value;
                }
                else if (Verb.Length == 0) Verb = t.ToLowerInvariant();
            }
        }

        public bool Has(string name)
        {
            string v;
            return _opts.TryGetValue(name, out v) &&
                   !string.Equals(v, "false", StringComparison.OrdinalIgnoreCase);
        }

        public string Str(string name, string fallback)
        {
            string v;
            if (_opts.TryGetValue(name, out v) && !string.Equals(v, "true", StringComparison.Ordinal)) return v;
            return fallback;
        }

        public int Int(string name, int fallback)
        {
            int v;
            string s = Str(name, null);
            if (!string.IsNullOrEmpty(s) && int.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out v))
                return v;
            return fallback;
        }

        /// <summary>
        /// Parses a date with the invariant calendar. The machine may be set to a
        /// non-Gregorian locale - this one runs a Buddhist-era calendar - where
        /// "2026-11-01" would otherwise be read as a Buddhist-era year.
        /// </summary>
        public DateTime Date(string name, DateTime fallback)
        {
            string s = Str(name, null);
            if (string.IsNullOrEmpty(s)) return fallback;

            string[] formats = { "yyyy-MM-dd", "yyyy-MM-ddTHH:mm", "yyyy-MM-dd HH:mm",
                                 "yyyy-MM-dd HH:mm:ss", "yyyy/MM/dd" };
            DateTime parsed;
            if (DateTime.TryParseExact(s, formats, CultureInfo.InvariantCulture,
                    DateTimeStyles.None, out parsed))
                return parsed;

            if (DateTime.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.None, out parsed))
                return parsed;

            Console.Error.WriteLine("could not read --" + name + " '" + s + "'; expected yyyy-MM-dd");
            return fallback;
        }
    }
}
