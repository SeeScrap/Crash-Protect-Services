using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;

namespace CrashProtect
{
    /// <summary>Whole-system CPU busy fraction, from GetSystemTimes deltas.</summary>
    public sealed class CpuMeter
    {
        private ulong _idle, _kernel, _user;
        private bool _primed;

        public double Sample()
        {
            ulong idle, kernel, user;
            if (!Native.GetSystemTimes(out idle, out kernel, out user)) return -1;

            if (!_primed)
            {
                _idle = idle; _kernel = kernel; _user = user;
                _primed = true;
                return -1;
            }

            // kernelTime already includes idleTime, so total is kernel + user.
            ulong dIdle = idle - _idle;
            ulong dTotal = (kernel - _kernel) + (user - _user);
            _idle = idle; _kernel = kernel; _user = user;

            if (dTotal == 0) return -1;
            double busy = 1.0 - ((double)dIdle / dTotal);
            if (busy < 0) busy = 0;
            if (busy > 1) busy = 1;
            return busy * 100.0;
        }
    }

    /// <summary>One line of the flight recorder.</summary>
    public sealed class FlightSample
    {
        public DateTime Utc;
        public long UptimeSeconds;
        public double CpuPercent = -1;
        public long MemAvailMB;

        public bool HeartbeatPresent;
        public double HeartbeatAgeSec = -1;
        public double ProbeEnterAgeSec = -1;
        public long ProbeSeq;
        public long DwmFlushMs = -1;
        public long BitBltMs = -1;
        public long SendMsgMs = -1;
        public long ProbeFailures;
        public int AgentPid;
        public bool AgentAlive;

        public bool DwmResponding = true;
        public int LiveKernelDumpCount;

        /// <summary>
        /// The agent could not reach the input desktop - lock screen, or a UAC prompt.
        /// It skips the probe entirely then, so the heartbeat stands still for a reason
        /// that is not a hang.
        ///
        /// Recorded because this file exists to explain gaps, and because the gap does
        /// not look the way you would guess. Observed on 2026-11-06 at 00:34 local:
        /// one probe was entered and failed on the way into the blocked state, so
        /// hbFail moved 1 -> 2 and ProbeEnter got a fresh stamp that LastGood never
        /// got. For the next 33 seconds both ages grew together with probeAge a fixed
        /// 2.17s behind hbAge - which is the exact signature of a wedge mid-probe.
        /// The only field that told the two apart was this one.
        /// </summary>
        public bool DesktopBlocked;

        /// <summary>
        /// How long ago the agent's pump-watcher thread last ran, or -1 when it has
        /// never been seen.
        ///
        /// Recorded because this is now the field that decides whether a stopped
        /// heartbeat counts. When it tracks hbAge upward the process is suspended;
        /// when it stays near zero while hbAge climbs, the message loop is wedged and
        /// the process is not. Reading 11-17 back without it took an hour of
        /// correlating against Kernel-Power events to establish something this
        /// number states outright.
        /// </summary>
        public double PumpAgeSec = -1;

        public string GpuAdaptersJson = "[]";
        public string GpuProcessesJson = "[]";

        public int StallStreak;
        public string State = "idle";     // idle | suspect | confirmed | confirmed-blocked | recovering | aborted
        public string Note;

        public string ToJsonLine()
        {
            var w = new JsonWriter();
            w.Add("ts", JsonWriter.Stamp(Utc));
            w.Add("up", UptimeSeconds);
            w.Add("cpu", CpuPercent, 1);
            w.Add("memAvailMB", MemAvailMB);
            w.Add("hb", HeartbeatPresent);
            w.Add("hbAge", HeartbeatAgeSec, 2);
            w.Add("probeAge", ProbeEnterAgeSec, 2);
            w.Add("seq", ProbeSeq);
            w.Add("dwmMs", DwmFlushMs);
            w.Add("bltMs", BitBltMs);
            w.Add("smMs", SendMsgMs);
            w.Add("hbFail", ProbeFailures);
            w.Add("agentPid", AgentPid);
            w.Add("agentAlive", AgentAlive);
            w.Add("dwmOk", DwmResponding);
            w.Add("deskBlocked", DesktopBlocked);
            w.Add("pumpAge", PumpAgeSec, 2);
            w.Add("lkr", LiveKernelDumpCount);
            w.AddRaw("gpu", GpuAdaptersJson);
            w.AddRaw("gproc", GpuProcessesJson);
            w.Add("streak", StallStreak);
            w.Add("state", State);
            if (!string.IsNullOrEmpty(Note)) w.Add("note", Note);
            return w.ToString();
        }
    }

    /// <summary>
    /// Append-only, one JSON object per line, flushed through to the device after
    /// every write.
    ///
    /// Durability is the whole point of this file: the incidents it exists to explain
    /// end with the power being cut, and yesterday's three hangs left no trace in the
    /// Windows event log at all because the buffered records never reached the disk.
    /// FileOptions.WriteThrough plus Flush(true) costs one small synchronous write a
    /// second, which an NVMe SSD does not notice.
    /// </summary>
    public sealed class FlightWriter : IDisposable
    {
        private readonly int _retentionDays;
        private FileStream _stream;
        private DateTime _day;
        private readonly byte[] _newline = Encoding.UTF8.GetBytes(Environment.NewLine);

        public FlightWriter(int retentionDays)
        {
            _retentionDays = retentionDays;
            Paths.EnsureRuntimeDirs();
            Open(DateTime.Now.Date);
            Purge();
        }

        public string CurrentFile { get; private set; }

        private void Open(DateTime day)
        {
            Close();
            _day = day;

            string primary = Paths.FlightFileFor(day);
            // Another writer may still hold today's file - a console instance being
            // tested alongside the service, or a predecessor that has not finished
            // exiting. Losing the recorder over that would be the wrong trade, so
            // take a numbered sibling instead and keep recording.
            for (int suffix = 0; suffix < 10; suffix++)
            {
                string path = suffix == 0
                    ? primary
                    : Path.Combine(Path.GetDirectoryName(primary),
                        Path.GetFileNameWithoutExtension(primary) + "-" + suffix + ".jsonl");
                try
                {
                    _stream = new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.Read,
                                             4096, FileOptions.WriteThrough);
                    CurrentFile = path;
                    if (suffix > 0) Logx.Warn("today's flight file was locked; recording to " + path);
                    return;
                }
                catch (IOException)
                {
                    if (suffix == 9) throw;
                }
            }
        }

        public void Write(FlightSample s)
        {
            try
            {
                if (DateTime.Now.Date != _day) { Open(DateTime.Now.Date); Purge(); }

                byte[] bytes = Encoding.UTF8.GetBytes(s.ToJsonLine());
                _stream.Write(bytes, 0, bytes.Length);
                _stream.Write(_newline, 0, _newline.Length);
                _stream.Flush(true);
            }
            catch (Exception ex)
            {
                // Never let the recorder take the watchdog down with it.
                Logx.Debug("flight write failed: " + Logx.Describe(ex));
                try { Close(); Open(DateTime.Now.Date); } catch (Exception) { }
            }
        }

        private void Purge()
        {
            try
            {
                DateTime cutoff = DateTime.Now.Date.AddDays(-_retentionDays);
                foreach (string f in Directory.GetFiles(Paths.FlightDir, "*.jsonl"))
                {
                    string name = Path.GetFileNameWithoutExtension(f);
                    // Names are yyyyMMdd, optionally with a "-N" fallback suffix.
                    if (name.Length < 8) continue;
                    DateTime d;
                    if (DateTime.TryParseExact(name.Substring(0, 8), "yyyyMMdd", CultureInfo.InvariantCulture,
                            DateTimeStyles.None, out d) && d < cutoff)
                        File.Delete(f);
                }
            }
            catch (Exception) { }
        }

        private void Close()
        {
            if (_stream == null) return;
            try { _stream.Flush(true); _stream.Dispose(); } catch (Exception) { }
            _stream = null;
        }

        public void Dispose() { Close(); }
    }

    /// <summary>Reads flight recorder lines back, tolerating a truncated final line.</summary>
    public static class FlightReader
    {
        /// <summary>
        /// Returns the raw JSON lines whose timestamp falls in [fromUtc, toUtc],
        /// scanning only the day files that can contain them.
        /// </summary>
        public static List<string> Range(DateTime fromLocal, DateTime toLocal, int max)
        {
            var result = new List<string>();
            if (toLocal < fromLocal) return result;

            // 'full' rather than returning on the spot: a day can be spread over a
            // primary file and a numbered sibling, so the lines are only in order
            // after the sort below. Returning early from inside the loop skipped it,
            // and handed back a jumbled window for exactly the long ones - the ones
            // worth looking at.
            bool full = false;
            for (DateTime day = fromLocal.Date; day <= toLocal.Date && !full; day = day.AddDays(1))
            {
                foreach (string path in FilesForDay(day))
                {
                    foreach (string line in ReadLines(path))
                    {
                        DateTime ts;
                        if (!TryStamp(line, out ts)) continue;
                        DateTime local = ts.ToLocalTime();
                        if (local < fromLocal || local > toLocal) continue;
                        result.Add(line);
                        if (result.Count >= max) { full = true; break; }
                    }
                    if (full) break;
                }
            }
            result.Sort(delegate(string a, string b)
            {
                DateTime ta, tb;
                TryStamp(a, out ta); TryStamp(b, out tb);
                return ta.CompareTo(tb);
            });
            return result;
        }

        /// <summary>
        /// A day can have more than one file when a second writer had to fall back to
        /// a numbered sibling, so both are read and the lines merged by timestamp.
        /// </summary>
        private static IEnumerable<string> FilesForDay(DateTime day)
        {
            string primary = Paths.FlightFileFor(day);
            string dir = Path.GetDirectoryName(primary);
            string stem = Path.GetFileNameWithoutExtension(primary);
            string[] found;
            try { found = Directory.GetFiles(dir, stem + "*.jsonl"); }
            catch (Exception) { return new string[0]; }
            Array.Sort(found, StringComparer.OrdinalIgnoreCase);
            return found;
        }

        /// <summary>The last <paramref name="count"/> lines across the newest files.</summary>
        public static List<string> Tail(int count)
        {
            // Nothing sensible to return, and the arithmetic below assumed it
            // could not happen: all.RemoveRange(0, all.Count - count) with a
            // negative count asks to remove more items than exist and throws.
            if (count <= 0) return new List<string>();

            var all = new List<string>();
            for (DateTime day = DateTime.Now.Date; day >= DateTime.Now.Date.AddDays(-3); day = day.AddDays(-1))
            {
                var ofDay = new List<string>();
                foreach (string path in FilesForDay(day)) ofDay.AddRange(ReadLines(path));
                ofDay.Sort(delegate(string a, string b)
                {
                    DateTime ta, tb;
                    TryStamp(a, out ta); TryStamp(b, out tb);
                    return ta.CompareTo(tb);
                });
                all.InsertRange(0, ofDay);
                if (all.Count >= count) break;
            }
            if (all.Count > count) all.RemoveRange(0, all.Count - count);
            return all;
        }

        private static IEnumerable<string> ReadLines(string path)
        {
            // FileShare.ReadWrite: the service holds the file open for append.
            using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
            using (var sr = new StreamReader(fs, Encoding.UTF8))
            {
                string line;
                while ((line = sr.ReadLine()) != null)
                {
                    if (line.Length == 0) continue;
                    // A power cut can leave a half-written final line.
                    if (line[0] != '{' || line[line.Length - 1] != '}') continue;
                    yield return line;
                }
            }
        }

        public static bool TryStamp(string jsonLine, out DateTime utc)
        {
            utc = DateTime.MinValue;
            const string key = "\"ts\":\"";
            int i = jsonLine.IndexOf(key, StringComparison.Ordinal);
            if (i < 0) return false;
            int start = i + key.Length;
            int end = jsonLine.IndexOf('"', start);
            if (end < 0) return false;
            return DateTime.TryParse(jsonLine.Substring(start, end - start),
                CultureInfo.InvariantCulture,
                DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out utc);
        }
    }
}
