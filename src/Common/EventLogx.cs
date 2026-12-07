using System;
using System.Collections.Generic;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.Xml;

namespace CrashProtect
{
    /// <summary>A flattened event record; decoupled from EventRecord so it survives disposal.</summary>
    public sealed class Ev2
    {
        public int Id;
        public string Provider = "";
        public DateTime TimeLocal;
        public string FirstLine = "";
        public string Message = "";
        public Dictionary<string, string> Data = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        public string D(string key)
        {
            string v;
            return Data.TryGetValue(key, out v) ? v : null;
        }
    }

    /// <summary>
    /// Reads the Windows event logs. Everything funnels through XPath queries because
    /// a date-bounded server-side filter is the difference between a report that takes
    /// a second and one that walks a quarter of a million records.
    /// </summary>
    public static class EventLogx
    {
        /// <summary>
        /// Providers that effectively only speak while the machine is coming up.
        ///
        /// The time window already excludes the boot burst, so this is a second line
        /// of defence for records that land either side of event 6005. It is kept
        /// deliberately narrow: anything that also fires during normal use - DCOM,
        /// Windows Update, Group Policy, the firewall, the service manager - is real
        /// evidence that the session was still alive, and excluding it would hide the
        /// very gap this analysis exists to find.
        /// </summary>
        public static readonly HashSet<string> BootBurstProviders =
            new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            {
                "Microsoft-Windows-Kernel-Boot",
                "Microsoft-Windows-Kernel-General",
                "Microsoft-Windows-Kernel-Processor-Power",
                "Microsoft-Windows-Kernel-PnP",
                "Microsoft-Windows-FilterManager",
                "Microsoft-Windows-HAL",
                "Microsoft-Windows-DriverFrameworks-UserMode",
                "Microsoft-Windows-DeviceSetupManager",
                "EventLog",
                "volmgr",
                "Microsoft-Windows-Volume",
            };

        /// <summary>Builds an XPath predicate restricting to a time window and event ids.</summary>
        public static string BuildQuery(DateTime? sinceUtc, DateTime? untilUtc, int[] ids)
        {
            var parts = new List<string>();

            if (ids != null && ids.Length > 0)
            {
                var or = new List<string>();
                foreach (int id in ids) or.Add("EventID=" + id.ToString(CultureInfo.InvariantCulture));
                parts.Add("(" + string.Join(" or ", or.ToArray()) + ")");
            }
            if (sinceUtc.HasValue)
                parts.Add("TimeCreated[@SystemTime>='" + Iso(sinceUtc.Value) + "']");
            if (untilUtc.HasValue)
                parts.Add("TimeCreated[@SystemTime<='" + Iso(untilUtc.Value) + "']");

            if (parts.Count == 0) return "*";
            return "*[System[" + string.Join(" and ", parts.ToArray()) + "]]";
        }

        private static string Iso(DateTime utc)
        {
            return utc.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture);
        }

        /// <summary>
        /// Runs a query and returns flattened records, oldest first.
        /// <paramref name="withMessage"/> is expensive (it formats from the provider's
        /// resource DLL), so callers that only need ids and times leave it off.
        /// </summary>
        public static List<Ev2> Query(string logName, string xpath, bool withMessage,
                                      bool withData, int max)
        {
            var list = new List<Ev2>();
            EventLogQuery q;
            try
            {
                q = new EventLogQuery(logName, PathType.LogName, xpath);
                q.TolerateQueryErrors = true;
            }
            catch (Exception) { return list; }

            EventLogReader reader = null;
            try
            {
                reader = new EventLogReader(q);
            }
            catch (Exception ex)
            {
                Logx.Debug("event query failed for " + logName + ": " + Logx.Describe(ex));
                return list;
            }

            try
            {
                EventRecord rec;
                while (list.Count < max && (rec = reader.ReadEvent()) != null)
                {
                    using (rec)
                    {
                        try { list.Add(Flatten(rec, withMessage, withData)); }
                        catch (Exception) { }
                    }
                }
            }
            catch (Exception) { }
            finally { reader.Dispose(); }

            list.Sort(delegate(Ev2 a, Ev2 b) { return a.TimeLocal.CompareTo(b.TimeLocal); });
            return list;
        }

        /// <summary>
        /// Returns the newest record matching <paramref name="providerAcceptable"/>,
        /// or null. Pass null to accept the newest record of any kind.
        ///
        /// Reads newest-first and stops at the first hit, then formats only that one.
        /// Formatting a record loads text out of the provider's resource DLL, and the
        /// callers here want a single event out of a window that can hold tens of
        /// thousands - scanning forwards and formatting everything on the way made
        /// 'analyze' take 5s over a month of logs instead of well under one.
        /// </summary>
        public static Ev2 NewestMatching(string logName, string xpath,
                                         Predicate<string> providerAcceptable, int scanLimit)
        {
            EventLogReader reader;
            try
            {
                var q = new EventLogQuery(logName, PathType.LogName, xpath);
                q.TolerateQueryErrors = true;
                q.ReverseDirection = true;
                reader = new EventLogReader(q);
            }
            catch (Exception ex)
            {
                Logx.Debug("reverse event query failed for " + logName + ": " + Logx.Describe(ex));
                return null;
            }

            try
            {
                EventRecord rec;
                int scanned = 0;
                while (scanned < scanLimit && (rec = reader.ReadEvent()) != null)
                {
                    using (rec)
                    {
                        scanned++;
                        try
                        {
                            if (providerAcceptable != null && !providerAcceptable(rec.ProviderName ?? ""))
                                continue;
                            return Flatten(rec, true, false);
                        }
                        catch (Exception) { }
                    }
                }
            }
            catch (Exception) { }
            finally { reader.Dispose(); }

            return null;
        }

        private static Ev2 Flatten(EventRecord rec, bool withMessage, bool withData)
        {
            var e = new Ev2();
            e.Id = rec.Id;
            e.Provider = rec.ProviderName ?? "";
            e.TimeLocal = rec.TimeCreated.HasValue ? rec.TimeCreated.Value : DateTime.MinValue;

            if (withMessage)
            {
                string msg = null;
                try { msg = rec.FormatDescription(); } catch (Exception) { }
                e.Message = msg ?? "";
                e.FirstLine = FirstLine(e.Message);
            }

            if (withData)
            {
                try
                {
                    var doc = new XmlDocument();
                    doc.LoadXml(rec.ToXml());
                    XmlNodeList nodes = doc.GetElementsByTagName("Data");
                    int anon = 0;
                    foreach (XmlNode n in nodes)
                    {
                        XmlAttribute nameAttr = n.Attributes == null ? null : n.Attributes["Name"];
                        string key = nameAttr != null ? nameAttr.Value : ("Data" + anon++);
                        e.Data[key] = n.InnerText;
                    }
                }
                catch (Exception) { }
            }
            return e;
        }

        public static string FirstLine(string s)
        {
            if (string.IsNullOrEmpty(s)) return "";
            int i = s.IndexOfAny(new char[] { '\r', '\n' });
            string line = i < 0 ? s : s.Substring(0, i);
            return line.Trim();
        }

        // ---- specific questions the rest of the code asks ----------------------

        /// <summary>
        /// Kernel-Power 41 records with their decoded payload. BugcheckCode 0 means
        /// the machine went down without a bugcheck, i.e. a hard hang or power loss
        /// rather than a blue screen.
        /// </summary>
        public static List<Ev2> DirtyShutdowns(DateTime sinceUtc)
        {
            return Query("System", BuildQuery(sinceUtc, null, new int[] { 41 }), false, true, 500);
        }

        /// <summary>Event 6005: the event log service started, one per boot.</summary>
        public static List<Ev2> BootMarkers(DateTime sinceUtc)
        {
            return Query("System", BuildQuery(sinceUtc, null, new int[] { 6005 }), false, false, 2000);
        }

        /// <summary>
        /// How many unexpected shutdowns happened inside the given window. Used by the
        /// boot-loop breaker, which must disarm the watchdog rather than keep rebooting
        /// a machine that is already cycling.
        ///
        /// Counts Kernel-Power 41 only. Windows logs both 41 and EventLog 6008 for a
        /// single dirty shutdown, so counting both would double every incident and a
        /// threshold of two would disarm the watchdog after one freeze - exactly when
        /// the next one is most likely.
        /// </summary>
        public static int CountDirtyShutdownsSince(DateTime sinceUtc)
        {
            try
            {
                return Query("System", BuildQuery(sinceUtc, null, new int[] { 41 }), false, false, 100).Count;
            }
            catch (Exception)
            {
                return 0;
            }
        }
    }
}
