using System;
using System.Collections.Generic;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;

namespace CrashProtect
{
    /// <summary>One GPU engine instance from the "GPU Engine" counter set.</summary>
    public struct GpuEngineSample
    {
        public int Pid;
        public string Luid;        // e.g. "0x00000000_0x000125F1"
        public int Engine;
        public string EngineType;  // 3D, Copy, VideoDecode, Compute, ...
        public double Utilization; // percent
    }

    /// <summary>Totals for one process across every engine it touched.</summary>
    public sealed class GpuProcessUsage
    {
        public int Pid;
        public string Name = "?";
        public double Total;
        public string TopEngineType = "?";
        public string Luid = "?";
        /// <summary>Utilization of the single busiest engine, which names TopEngineType.</summary>
        public double MaxEngine;
    }

    /// <summary>Totals for one adapter.</summary>
    public sealed class GpuAdapterUsage
    {
        public string Luid = "?";
        public double Total;
        public double Max3D;
    }

    /// <summary>
    /// Reads the "GPU Engine" counter set through PDH.
    ///
    /// System.Diagnostics.PerformanceCounter cannot see this category - it is a V2
    /// provider counter set and PerformanceCounterCategory.GetInstanceNames() comes
    /// back empty - so the raw PDH API is used instead. The query is kept open for
    /// the life of the process: PDH needs two collections to produce a rate, and
    /// reopening per sample would make every reading the first one.
    /// </summary>
    public sealed class GpuSampler : IDisposable
    {
        private const uint PDH_FMT_DOUBLE = 0x00000200;
        private const uint PDH_FMT_NOCAP100 = 0x00008000;
        private const uint PDH_MORE_DATA = 0x800007D2;
        private const uint PDH_INVALID_DATA = 0xC0000BC6;
        private const uint PDH_NO_DATA = 0x800007D5;

        private const string CounterPath = @"\GPU Engine(*)\Utilization Percentage";

        [DllImport("pdh.dll", CharSet = CharSet.Unicode)]
        private static extern uint PdhOpenQueryW(string src, IntPtr userData, out IntPtr query);
        [DllImport("pdh.dll", CharSet = CharSet.Unicode)]
        private static extern uint PdhAddEnglishCounterW(IntPtr query, string path, IntPtr userData, out IntPtr counter);
        [DllImport("pdh.dll")]
        private static extern uint PdhCollectQueryData(IntPtr query);
        [DllImport("pdh.dll")]
        private static extern uint PdhGetFormattedCounterArrayW(IntPtr counter, uint fmt,
            ref uint bufSize, out uint itemCount, IntPtr buf);
        [DllImport("pdh.dll")]
        private static extern uint PdhCloseQuery(IntPtr query);

        [StructLayout(LayoutKind.Sequential)]
        private struct PDH_FMT_COUNTERVALUE_ITEM_DOUBLE
        {
            public IntPtr szName;
            public uint CStatus;
            public uint _padding;    // x64 aligns the double to 8 bytes
            public double doubleValue;
        }

        private IntPtr _query = IntPtr.Zero;
        private IntPtr _counter = IntPtr.Zero;
        private IntPtr _buffer = IntPtr.Zero;
        private int _bufferSize;
        private bool _primed;

        public bool Available { get { return _query != IntPtr.Zero && _counter != IntPtr.Zero; } }
        public string LastError { get; private set; }

        public GpuSampler()
        {
            IntPtr query;
            uint rc = PdhOpenQueryW(null, IntPtr.Zero, out query);
            if (rc != 0) { LastError = "PdhOpenQuery 0x" + rc.ToString("X8"); return; }
            _query = query;

            IntPtr counter;
            rc = PdhAddEnglishCounterW(_query, CounterPath, IntPtr.Zero, out counter);
            if (rc != 0)
            {
                LastError = "PdhAddEnglishCounter 0x" + rc.ToString("X8");
                PdhCloseQuery(_query);
                _query = IntPtr.Zero;
                return;
            }
            _counter = counter;

            // First collection establishes the baseline; its values are meaningless.
            PdhCollectQueryData(_query);
            _primed = false;
        }

        /// <summary>
        /// Collects one sample. Returns an empty list on the very first call (no
        /// baseline yet) and whenever the counter set reports no data.
        /// </summary>
        public List<GpuEngineSample> Sample()
        {
            var result = new List<GpuEngineSample>();
            if (!Available) return result;

            uint rc = PdhCollectQueryData(_query);
            if (rc != 0) { LastError = "collect 0x" + rc.ToString("X8"); return result; }
            if (!_primed) { _primed = true; return result; }

            uint size = 0, count = 0;
            rc = PdhGetFormattedCounterArrayW(_counter, PDH_FMT_DOUBLE | PDH_FMT_NOCAP100,
                     ref size, out count, IntPtr.Zero);
            if (rc == PDH_NO_DATA || rc == PDH_INVALID_DATA) return result;
            if (rc != PDH_MORE_DATA) { LastError = "sizeprobe 0x" + rc.ToString("X8"); return result; }

            EnsureBuffer((int)size);
            uint bufSize = (uint)_bufferSize;
            rc = PdhGetFormattedCounterArrayW(_counter, PDH_FMT_DOUBLE | PDH_FMT_NOCAP100,
                     ref bufSize, out count, _buffer);
            if (rc != 0) { LastError = "fetch 0x" + rc.ToString("X8"); return result; }

            int stride = Marshal.SizeOf(typeof(PDH_FMT_COUNTERVALUE_ITEM_DOUBLE));
            long baseAddr = _buffer.ToInt64();
            for (int i = 0; i < count; i++)
            {
                var item = (PDH_FMT_COUNTERVALUE_ITEM_DOUBLE)Marshal.PtrToStructure(
                    new IntPtr(baseAddr + (long)i * stride),
                    typeof(PDH_FMT_COUNTERVALUE_ITEM_DOUBLE));

                if (item.CStatus != 0) continue;
                if (item.doubleValue <= 0.01) continue;   // the overwhelming majority are idle

                string name = Marshal.PtrToStringUni(item.szName);
                if (string.IsNullOrEmpty(name)) continue;

                GpuEngineSample s;
                if (TryParseInstance(name, out s))
                {
                    s.Utilization = item.doubleValue;
                    result.Add(s);
                }
            }
            return result;
        }

        private void EnsureBuffer(int size)
        {
            if (_buffer != IntPtr.Zero && _bufferSize >= size) return;
            if (_buffer != IntPtr.Zero) Marshal.FreeHGlobal(_buffer);
            // Round up so a slowly growing instance list does not realloc every tick.
            _bufferSize = Math.Max(size, (int)(size * 1.25) + 4096);
            _buffer = Marshal.AllocHGlobal(_bufferSize);
        }

        /// <summary>
        /// Parses "pid_2388_luid_0x00000000_0x000125F1_phys_0_eng_0_engtype_3D".
        /// Unknown shapes are skipped rather than guessed at.
        /// </summary>
        public static bool TryParseInstance(string name, out GpuEngineSample s)
        {
            s = new GpuEngineSample();
            s.Luid = "?"; s.EngineType = "?";

            string[] p = name.Split('_');
            // pid P luid H L phys N eng N engtype T  -> 11 parts for the usual shape
            if (p.Length < 11) return false;
            if (p[0] != "pid" || p[2] != "luid") return false;

            int pid;
            if (!int.TryParse(p[1], NumberStyles.Integer, CultureInfo.InvariantCulture, out pid)) return false;
            s.Pid = pid;
            s.Luid = p[3] + "_" + p[4];

            for (int i = 5; i < p.Length - 1; i++)
            {
                if (p[i] == "eng")
                {
                    int v; int.TryParse(p[i + 1], out v); s.Engine = v;
                }
                else if (p[i] == "engtype")
                {
                    s.EngineType = string.Join("_", p, i + 1, p.Length - i - 1);
                    break;
                }
            }
            return true;
        }

        // ---- aggregation -------------------------------------------------------

        public static List<GpuProcessUsage> ByProcess(List<GpuEngineSample> samples, int top)
        {
            var map = new Dictionary<int, GpuProcessUsage>();
            foreach (GpuEngineSample s in samples)
            {
                GpuProcessUsage u;
                if (!map.TryGetValue(s.Pid, out u))
                {
                    u = new GpuProcessUsage();
                    u.Pid = s.Pid;
                    u.Luid = s.Luid;
                    map[s.Pid] = u;
                }
                u.Total += s.Utilization;
                if (s.Utilization > u.MaxEngine)
                {
                    u.MaxEngine = s.Utilization;
                    u.TopEngineType = s.EngineType;
                }
            }

            var list = new List<GpuProcessUsage>(map.Values);
            list.Sort(delegate(GpuProcessUsage a, GpuProcessUsage b) { return b.Total.CompareTo(a.Total); });
            if (top > 0 && list.Count > top) list.RemoveRange(top, list.Count - top);

            foreach (GpuProcessUsage u in list) u.Name = ProcessNames.Lookup(u.Pid);
            return list;
        }

        public static List<GpuAdapterUsage> ByAdapter(List<GpuEngineSample> samples)
        {
            var map = new Dictionary<string, GpuAdapterUsage>(StringComparer.OrdinalIgnoreCase);
            foreach (GpuEngineSample s in samples)
            {
                GpuAdapterUsage a;
                if (!map.TryGetValue(s.Luid, out a))
                {
                    a = new GpuAdapterUsage();
                    a.Luid = s.Luid;
                    map[s.Luid] = a;
                }
                a.Total += s.Utilization;
                if (string.Equals(s.EngineType, "3D", StringComparison.OrdinalIgnoreCase) && s.Utilization > a.Max3D)
                    a.Max3D = s.Utilization;
            }
            var list = new List<GpuAdapterUsage>(map.Values);
            list.Sort(delegate(GpuAdapterUsage a, GpuAdapterUsage b) { return b.Total.CompareTo(a.Total); });
            return list;
        }

        /// <summary>Serialises the top processes as a JSON array for the flight log.</summary>
        public static string ProcessesToJson(List<GpuProcessUsage> list)
        {
            var sb = new StringBuilder("[");
            for (int i = 0; i < list.Count; i++)
            {
                if (i > 0) sb.Append(',');
                sb.Append("{\"pid\":").Append(list[i].Pid)
                  .Append(",\"name\":").Append(JsonWriter.Quote(list[i].Name))
                  .Append(",\"pct\":").Append(Math.Round(list[i].Total, 1).ToString("0.#", CultureInfo.InvariantCulture))
                  .Append(",\"eng\":").Append(JsonWriter.Quote(list[i].TopEngineType))
                  .Append(",\"luid\":").Append(JsonWriter.Quote(list[i].Luid))
                  .Append('}');
            }
            return sb.Append(']').ToString();
        }

        public static string AdaptersToJson(List<GpuAdapterUsage> list)
        {
            var sb = new StringBuilder("[");
            for (int i = 0; i < list.Count; i++)
            {
                if (i > 0) sb.Append(',');
                sb.Append("{\"luid\":").Append(JsonWriter.Quote(list[i].Luid))
                  .Append(",\"pct\":").Append(Math.Round(list[i].Total, 1).ToString("0.#", CultureInfo.InvariantCulture))
                  .Append(",\"max3d\":").Append(Math.Round(list[i].Max3D, 1).ToString("0.#", CultureInfo.InvariantCulture))
                  .Append('}');
            }
            return sb.Append(']').ToString();
        }

        public void Dispose()
        {
            if (_buffer != IntPtr.Zero) { Marshal.FreeHGlobal(_buffer); _buffer = IntPtr.Zero; }
            if (_query != IntPtr.Zero) { PdhCloseQuery(_query); _query = IntPtr.Zero; }
            _counter = IntPtr.Zero;
        }
    }

    /// <summary>
    /// pid -> image name, cached. Resolving a pid costs an OpenProcess, and the
    /// flight recorder asks for the same handful of pids every second.
    /// </summary>
    public static class ProcessNames
    {
        private static readonly Dictionary<int, string> Cache = new Dictionary<int, string>();
        private static DateTime _lastPurge = DateTime.UtcNow;

        public static string Lookup(int pid)
        {
            if (pid == 0) return "Idle";
            if (pid == 4) return "System";

            // Processes exit; without a periodic purge the cache would answer for
            // a pid that has since been recycled onto a different image.
            if ((DateTime.UtcNow - _lastPurge).TotalMinutes > 5)
            {
                Cache.Clear();
                _lastPurge = DateTime.UtcNow;
            }

            string name;
            if (Cache.TryGetValue(pid, out name)) return name;

            try
            {
                using (var p = System.Diagnostics.Process.GetProcessById(pid))
                {
                    name = p.ProcessName;
                }
            }
            catch (Exception)
            {
                name = "pid:" + pid;
            }
            Cache[pid] = name;
            return name;
        }
    }
}
