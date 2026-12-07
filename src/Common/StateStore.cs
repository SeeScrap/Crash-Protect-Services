using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;

namespace CrashProtect
{
    /// <summary>
    /// Persisted watchdog state. It has to survive the reboots the watchdog itself
    /// triggers, otherwise the rate limit resets every time it fires and "at most one
    /// reboot an hour" would mean nothing.
    /// </summary>
    public sealed class WatchdogState
    {
        public List<DateTime> RebootsUtc = new List<DateTime>();
        public DateTime LastLadderUtc = DateTime.MinValue;
        public int LastLadderStep;
        public string LastLadderOutcome = "";
        public DateTime LastHangUtc = DateTime.MinValue;
        public int HangCount;

        public int RebootsSince(DateTime sinceUtc)
        {
            int n = 0;
            foreach (DateTime d in RebootsUtc) if (d >= sinceUtc) n++;
            return n;
        }

        public void RecordReboot(DateTime utc)
        {
            RebootsUtc.Add(utc);
            // Keep a week; older entries can never affect an hourly or daily limit.
            DateTime cutoff = utc.AddDays(-7);
            RebootsUtc.RemoveAll(delegate(DateTime d) { return d < cutoff; });
        }
    }

    public static class StateStore
    {
        private static readonly object Gate = new object();
        private static string _pathOverride;

        /// <summary>
        /// Redirects reads and writes to another file. Only the self-test uses this.
        ///
        /// Governor.NoteStepRan and NoteReboot persist as a side effect, so exercising
        /// them wrote straight into the running watchdog's state.json - which showed up
        /// in 'status' as a ladder step that never happened. Harmless there, but the
        /// same path carries the reboot rate limit, and a test must never be able to
        /// touch the counter that decides whether the machine may restart itself.
        /// </summary>
        public static void RedirectTo(string path) { _pathOverride = path; }

        public static string CurrentPath
        {
            get { return string.IsNullOrEmpty(_pathOverride) ? Paths.StateFile : _pathOverride; }
        }

        public static WatchdogState Load()
        {
            var s = new WatchdogState();
            lock (Gate)
            {
                try
                {
                    Dictionary<string, object> d = JsonReader.ParseFile(CurrentPath);
                    if (d.Count == 0) return s;

                    object arr;
                    if (d.TryGetValue("rebootsUtc", out arr))
                    {
                        var items = arr as object[];
                        if (items != null)
                        {
                            foreach (object o in items)
                            {
                                DateTime parsed;
                                if (DateTime.TryParse(Convert.ToString(o, CultureInfo.InvariantCulture),
                                        CultureInfo.InvariantCulture,
                                        DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal,
                                        out parsed))
                                    s.RebootsUtc.Add(parsed);
                            }
                        }
                    }

                    DateTime? last = JsonReader.Utc(d, "lastLadderUtc");
                    if (last.HasValue) s.LastLadderUtc = last.Value;
                    s.LastLadderStep = JsonReader.Int(d, "lastLadderStep", 0);
                    s.LastLadderOutcome = JsonReader.Str(d, "lastLadderOutcome", "");
                    DateTime? hang = JsonReader.Utc(d, "lastHangUtc");
                    if (hang.HasValue) s.LastHangUtc = hang.Value;
                    s.HangCount = JsonReader.Int(d, "hangCount", 0);
                }
                catch (Exception) { }
            }
            return s;
        }

        public static void Save(WatchdogState s)
        {
            lock (Gate)
            {
                try
                {
                    Paths.EnsureRuntimeDirs();

                    var sb = new StringBuilder("{");
                    sb.Append("\"rebootsUtc\":[");
                    for (int i = 0; i < s.RebootsUtc.Count; i++)
                    {
                        if (i > 0) sb.Append(',');
                        sb.Append(JsonWriter.Quote(JsonWriter.Stamp(s.RebootsUtc[i])));
                    }
                    sb.Append(']');
                    sb.Append(",\"lastLadderUtc\":").Append(JsonWriter.Quote(
                        s.LastLadderUtc == DateTime.MinValue ? null : JsonWriter.Stamp(s.LastLadderUtc)));
                    sb.Append(",\"lastLadderStep\":").Append(s.LastLadderStep.ToString(CultureInfo.InvariantCulture));
                    sb.Append(",\"lastLadderOutcome\":").Append(JsonWriter.Quote(s.LastLadderOutcome));
                    sb.Append(",\"lastHangUtc\":").Append(JsonWriter.Quote(
                        s.LastHangUtc == DateTime.MinValue ? null : JsonWriter.Stamp(s.LastHangUtc)));
                    sb.Append(",\"hangCount\":").Append(s.HangCount.ToString(CultureInfo.InvariantCulture));
                    sb.Append('}');

                    // Write to a sibling, then swap it in. File.Replace does the swap
                    // without ever leaving the destination absent; delete-then-move
                    // opens a window with no state.json at all, and this is saved
                    // immediately before the machine is told to reboot, so a freeze or
                    // power cut inside that window would lose the reboot history and
                    // reset the very rate limit it exists to enforce.
                    string tmp = CurrentPath + ".tmp";
                    File.WriteAllText(tmp, sb.ToString());
                    if (File.Exists(CurrentPath)) File.Replace(tmp, CurrentPath, null);
                    else File.Move(tmp, CurrentPath);
                }
                catch (Exception ex)
                {
                    Logx.Debug("state save failed: " + Logx.Describe(ex));
                }
            }
        }
    }
}
