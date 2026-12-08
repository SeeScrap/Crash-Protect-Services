using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32;

namespace CrashProtect
{
    /// <summary>One registry value this tool is willing to change.</summary>
    public sealed class HardenItem
    {
        public string SubKey;       // under HKEY_LOCAL_MACHINE
        public string Name;
        public int Value;
        public string Why;
        public string Group;        // core | tdr | fast-startup

        public HardenItem(string group, string subKey, string name, int value, string why)
        {
            Group = group; SubKey = subKey; Name = name; Value = value; Why = why;
        }

        /// <summary>
        /// "kbdhid\CrashOnCtrlScroll" rather than just the value name, so the two
        /// keyboard-driver entries are told apart in the listing.
        /// </summary>
        public string Label
        {
            get
            {
                string[] parts = SubKey.Split('\\');
                // A driver's settings live in ...\Services\<driver>\Parameters, where
                // the driver name is the part worth showing, not "Parameters".
                int i = parts.Length - 1;
                if (i > 0 && string.Equals(parts[i], "Parameters", StringComparison.OrdinalIgnoreCase)) i--;
                return parts[i] + @"\" + Name;
            }
        }
    }

    /// <summary>
    /// Turns on the recovery mechanisms Windows already has but ships disabled.
    ///
    /// The important one is CrashOnCtrlScroll. With it set, Right-Ctrl held while
    /// Scroll Lock is pressed twice makes the keyboard driver raise bugcheck 0xE2 on
    /// purpose: Windows flushes what it can, writes a dump and reboots. That turns
    /// "hold the power button and hope" into an orderly crash with evidence, which is
    /// the only user-reachable escape once the kernel itself stops scheduling.
    ///
    /// Every write records the previous value so 'harden --rollback' can put the
    /// machine back exactly as it was.
    /// </summary>
    public static class Hardening
    {
        private const string CrashControl = @"SYSTEM\CurrentControlSet\Control\CrashControl";
        private const string GraphicsDrivers = @"SYSTEM\CurrentControlSet\Control\GraphicsDrivers";
        private const string PowerKey = @"SYSTEM\CurrentControlSet\Control\Session Manager\Power";

        /// <summary>
        /// Every (subkey, name) this program is ever allowed to write or delete.
        ///
        /// rollback.json lives in ProgramData, which ordinary users can write so
        /// that the DISABLE kill switch stays reachable without elevation. Rollback
        /// then reads that file and acted on whatever key and value name it found,
        /// with administrator rights, because uninstalling runs elevated. Anything
        /// able to write one file as the logged-on user could therefore wait for a
        /// routine uninstall and have its own HKLM value written for it.
        ///
        /// The fix is not a permission: it is refusing to touch anything this
        /// program did not put there. Built from Items() with every optional group
        /// included, so a rollback still works whether or not -Tdr or
        /// -NoFastStartup were used when hardening was applied.
        /// </summary>
        public static bool IsManaged(string subKey, string name)
        {
            if (string.IsNullOrEmpty(subKey) || string.IsNullOrEmpty(name)) return false;
            foreach (HardenItem it in Items(true, true))
            {
                if (string.Equals(it.SubKey, subKey, StringComparison.OrdinalIgnoreCase) &&
                    string.Equals(it.Name, name, StringComparison.OrdinalIgnoreCase))
                    return true;
            }
            return false;
        }

        /// <summary>
        /// Whether one rollback entry may be acted on, or the reason it may not.
        ///
        /// Separated from Rollback so the refusal can be tested. It was not, and
        /// a mutation that deleted the check from the caller passed the whole
        /// suite: the tests proved the allowlist could answer correctly, not that
        /// anything asked it.
        /// </summary>

        public static string WhyNotRollbackable(Dictionary<string, object> entry)
        {
            if (entry == null) return "the entry is not an object";

            string sub = JsonReader.Str(entry, "key", null);
            string name = JsonReader.Str(entry, "name", null);
            if (string.IsNullOrEmpty(sub) || string.IsNullOrEmpty(name))
                return "the entry has no key or no value name";

            if (!IsManaged(sub, name))
                return "the rollback record names " + sub + " -> " + name + ", which Crash_protect does not manage";

            return null;
        }

        /// <summary>
        /// Walks the rollback entries and applies the ones that are allowed,
        /// through the writer and remover it is given.
        ///
        /// Taking those as arguments is what makes the refusal testable. With the
        /// registry calls hard-wired, the only thing a test could reach was the
        /// decision function - so deleting the call to it from this loop broke
        /// nothing that was being checked, which is precisely the mistake worth
        /// catching here. Returns { restored, removed, failed }.
        /// </summary>
        public static int[] ApplyRollbackEntries(object[] entries,
                                                 Action<string, string, int> write,
                                                 Action<string, string> delete)
        {
            int restored = 0, removed = 0, failed = 0;
            if (entries == null) return new int[] { 0, 0, 0 };

            foreach (object o in entries)
            {
                var e = o as Dictionary<string, object>;
                if (e == null) continue;

                // Refuse anything this program never managed. Loudly: a rollback
                // file carrying an entry for some other registry value did not get
                // there by accident, and the person running an elevated uninstall
                // is the one who needs to know.
                string refusal = WhyNotRollbackable(e);
                if (refusal != null)
                {
                    Console.Error.WriteLine("  REFUSED   " + refusal);
                    failed++;
                    continue;
                }

                string sub = JsonReader.Str(e, "key", null);
                string name = JsonReader.Str(e, "name", null);
                bool had = JsonReader.Bool(e, "had", false);

                try
                {
                    if (had)
                    {
                        write(sub, name, JsonReader.Int(e, "value", 0));
                        Console.WriteLine("  restored  " + name + " = " + JsonReader.Int(e, "value", 0));
                        restored++;
                    }
                    else
                    {
                        delete(sub, name);
                        Console.WriteLine("  removed   " + name + "   (it did not exist before)");
                        removed++;
                    }
                }
                catch (Exception ex)
                {
                    Console.Error.WriteLine("  FAILED    " + sub + " -> " + name + " : " + Logx.Describe(ex));
                    failed++;
                }
            }
            return new int[] { restored, removed, failed };
        }

        public static List<HardenItem> Items(bool includeTdr, bool includeFastStartup)
        {
            var list = new List<HardenItem>();

            list.Add(new HardenItem("core", @"SYSTEM\CurrentControlSet\Services\kbdhid\Parameters",
                "CrashOnCtrlScroll", 1,
                "Right-Ctrl + Scroll Lock twice forces a clean bugcheck instead of cutting power (USB/internal keyboards)"));

            list.Add(new HardenItem("core", @"SYSTEM\CurrentControlSet\Services\i8042prt\Parameters",
                "CrashOnCtrlScroll", 1,
                "same escape key for PS/2-attached keyboards"));

            list.Add(new HardenItem("core", CrashControl, "CrashDumpEnabled", 7,
                "automatic memory dump instead of a 256 KB minidump, so a crash can actually be analysed"));

            list.Add(new HardenItem("core", CrashControl, "MinidumpsCount", 20,
                "keep 20 minidumps rather than 5, so a burst of crashes does not overwrite its own evidence"));

            list.Add(new HardenItem("core", CrashControl, "AlwaysKeepMemoryDump", 1,
                "stop Windows deleting MEMORY.DMP when disk space gets low"));

            if (includeFastStartup)
                list.Add(new HardenItem("fast-startup", PowerKey, "HiberbootEnabled", 0,
                    "disable Fast Startup: a full boot cannot inherit a stale hibernation image"));

            if (includeTdr)
            {
                list.Add(new HardenItem("tdr", GraphicsDrivers, "TdrDelay", 10,
                    "give the GPU 10s instead of 2s to answer before Windows declares a timeout"));
                list.Add(new HardenItem("tdr", GraphicsDrivers, "TdrDdiDelay", 20,
                    "give driver calls 20s instead of 5s to return"));
            }

            return list;
        }

        public static int Run(Args a)
        {
            bool apply = a.Has("apply");
            bool rollback = a.Has("rollback");

            if (apply && rollback)
            {
                Console.Error.WriteLine("--apply and --rollback are mutually exclusive");
                return 2;
            }

            if (rollback) return Rollback();
            if (apply) return Apply(a.Has("tdr"), a.Has("no-fast-startup"));

            Show(a);
            return 0;
        }

        // ---- show --------------------------------------------------------------

        private static void Show(Args a)
        {
            List<HardenItem> items = Items(true, true);

            Console.WriteLine();
            Console.WriteLine("Windows escape hatches and dump settings");
            Console.WriteLine();
            Console.WriteLine("     group         key \\ value                        now     -> proposed");
            Console.WriteLine("     ------------- ---------------------------------- ----------------------");
            foreach (HardenItem it in items)
            {
                object cur = Read(it.SubKey, it.Name);
                string curText = cur == null ? "unset" : cur.ToString();
                string mark = (cur != null && Convert.ToInt32(cur, CultureInfo.InvariantCulture) == it.Value) ? "ok " : "   ";
                Console.WriteLine(string.Format(CultureInfo.InvariantCulture,
                    "  {0} {1,-13} {2,-34} {3,7} -> {4,-8}",
                    mark, it.Group, it.Label, curText, it.Value));
                Console.WriteLine("                   " + it.Why);
            }

            Console.WriteLine();
            if (File.Exists(Paths.RollbackFile))
                Console.WriteLine("  a rollback record exists: " + Paths.RollbackFile);

            Console.WriteLine();
            Console.WriteLine("  apply the core set:         crashprotect harden --apply");
            Console.WriteLine("  core + longer GPU timeout:  crashprotect harden --apply --tdr");
            Console.WriteLine("  also disable Fast Startup:  crashprotect harden --apply --tdr --no-fast-startup");
            Console.WriteLine("  undo everything:            crashprotect harden --rollback");
            Console.WriteLine();
            Console.WriteLine("  All of these need an elevated prompt and take effect after a reboot.");
            Console.WriteLine();
        }

        // ---- apply -------------------------------------------------------------

        private static int Apply(bool tdr, bool noFastStartup)
        {
            if (!Elevation.IsElevated())
            {
                Console.Error.WriteLine("harden --apply needs an elevated prompt (Run as administrator).");
                return 3;
            }

            List<HardenItem> items = Items(tdr, noFastStartup);
            var record = new List<string>();
            int changed = 0, already = 0, failed = 0;

            // The whole loop is wrapped so that SaveRollback runs in the finally.
            // Whatever stops this half way through, the undo list for the keys
            // already written has to reach the disk - that list is the only way
            // back, and dropping it is worse than not having started.
            try
            {
                foreach (HardenItem it in items)
                {
                    object before = Read(it.SubKey, it.Name);

                    // Everything about this item runs inside its own try. One
                    // pre-existing value of an unexpected type used to abort the
                    // entire apply, from outside any catch, after earlier keys had
                    // been changed.
                    try
                    {
                        if (before != null &&
                            Convert.ToInt32(before, CultureInfo.InvariantCulture) == it.Value)
                        {
                            Console.WriteLine("  already set   " + it.Name + " = " + it.Value);
                            already++;
                            continue;
                        }
                    }
                    catch (Exception)
                    {
                        // Not comparable to an int, so it is not already set. Fall
                        // through and let the undo-record step decide.
                    }

                    // No undo record, no change. A value whose current contents
                    // cannot be written back is one this program must leave alone,
                    // because applying it would be a one-way door.
                    string undo = RollbackEntry(it.SubKey, it.Name, before);
                    if (undo == null)
                    {
                        Console.Error.WriteLine("  SKIPPED       " + it.SubKey + " \\ " + it.Name +
                                                " : its current value (" + Describe(before) +
                                                ") cannot be recorded for rollback, so it was not changed");
                        failed++;
                        continue;
                    }
                    record.Add(undo);

                    try
                    {
                        Write(it.SubKey, it.Name, it.Value);
                        Console.WriteLine("  set           " + it.Name + " = " + it.Value +
                                          "   (was " + (before == null ? "unset" : before.ToString()) + ")");
                        changed++;
                    }
                    catch (Exception ex)
                    {
                        Console.Error.WriteLine("  FAILED        " + it.SubKey + " \\ " + it.Name + " : " + Logx.Describe(ex));
                        failed++;
                        // The undo entry stays in the record: it describes a value
                        // this run intended to change, and a later rollback putting
                        // it back to what it already is costs nothing.
                    }
                }
            }
            finally
            {
                if (record.Count > 0) SaveRollback(record);
            }

            Console.WriteLine();
            Console.WriteLine("  " + changed + " changed, " + already + " already correct, " + failed + " failed");
            if (changed > 0)
            {
                Console.WriteLine();
                Console.WriteLine("  Reboot once for these to take effect.");
                Console.WriteLine();
                Console.WriteLine("  After the reboot, the escape key is:");
                Console.WriteLine("      hold RIGHT Ctrl, then press Scroll Lock twice");
                Console.WriteLine();
                Console.WriteLine("  CHECK THIS FIRST: the keyboard has to be able to send Scroll Lock at all.");
                Console.WriteLine("  Many laptop keyboards have no Scroll Lock key, on any Fn layer, and a");
                Console.WriteLine("  Scancode Map remap does not help - the driver that watches for the key");
                Console.WriteLine("  sits below the layer that applies remaps. Verify while the machine is");
                Console.WriteLine("  healthy, not while it is frozen. Any USB keyboard with a real ScrLk key");
                Console.WriteLine("  works, because this is enabled for USB keyboards too.");
                Console.WriteLine("  Windows will bugcheck 0xE2 MANUALLY_INITIATED_CRASH on purpose, write a");
                Console.WriteLine("  dump and restart. Use it instead of the power button when the desktop");
                Console.WriteLine("  freezes - it flushes the filesystem and leaves evidence behind.");
                Console.WriteLine();
                Console.WriteLine("  Undo with: crashprotect harden --rollback");
            }
            return failed > 0 ? 1 : 0;
        }

        // ---- rollback ----------------------------------------------------------

        private static int Rollback()
        {
            if (!Elevation.IsElevated())
            {
                Console.Error.WriteLine("harden --rollback needs an elevated prompt.");
                return 3;
            }
            if (!File.Exists(Paths.RollbackFile))
            {
                Console.Error.WriteLine("nothing to roll back: " + Paths.RollbackFile + " does not exist");
                return 1;
            }

            Dictionary<string, object> root = JsonReader.ParseFile(Paths.RollbackFile);
            object entriesObj;
            if (!root.TryGetValue("entries", out entriesObj))
            {
                Console.Error.WriteLine("rollback file has no entries");
                return 1;
            }

            var arr = entriesObj as object[];
            if (arr == null)
            {
                Console.Error.WriteLine("rollback file is malformed");
                return 1;
            }

            var counts = ApplyRollbackEntries(arr, Write, Delete);
            int restored = counts[0], removed = counts[1], failed = counts[2];

            if (failed == 0)
            {
                try
                {
                    File.Move(Paths.RollbackFile, Paths.RollbackFile + ".done-" +
                        DateTime.Now.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture));
                }
                catch (Exception) { }
            }

            Console.WriteLine();
            Console.WriteLine("  " + restored + " restored, " + removed + " removed, " + failed + " failed");
            Console.WriteLine("  Reboot once to return to the previous behaviour.");
            return failed > 0 ? 1 : 0;
        }

        // ---- registry plumbing -------------------------------------------------

        private static object Read(string subKey, string name)
        {
            try
            {
                using (RegistryKey root = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Default))
                using (RegistryKey k = root.OpenSubKey(subKey, false))
                {
                    return k == null ? null : k.GetValue(name);
                }
            }
            catch (Exception) { return null; }
        }

        private static void Write(string subKey, string name, int value)
        {
            using (RegistryKey root = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Default))
            using (RegistryKey k = root.CreateSubKey(subKey))
            {
                if (k == null) throw new IOException("cannot open or create " + subKey);
                k.SetValue(name, value, RegistryValueKind.DWord);
            }
        }

        private static void Delete(string subKey, string name)
        {
            using (RegistryKey root = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Default))
            using (RegistryKey k = root.OpenSubKey(subKey, true))
            {
                if (k == null) return;
                if (k.GetValue(name) != null) k.DeleteValue(name, false);
            }
        }

        /// <summary>
        /// The undo record for one value, or null when the value that is there now
        /// cannot be expressed as one.
        ///
        /// Returning null rather than throwing is the point. Convert.ToInt32 on a
        /// REG_SZ that is not a number, a REG_BINARY, or a number outside Int32
        /// throws, and this used to be called outside the per-item try - so one
        /// odd pre-existing value aborted the whole apply after earlier keys had
        /// already been written, and SaveRollback was never reached. The undo list
        /// for the changes already made was built and then dropped on the floor.
        /// </summary>
        private static string RollbackEntry(string subKey, string name, object before)
        {
            if (before == null) return RollbackEntryAbsent(subKey, name);
            try
            {
                return RollbackEntryRaw(subKey, name,
                    Convert.ToInt32(before, CultureInfo.InvariantCulture));
            }
            catch (Exception)
            {
                return null;
            }
        }

        private static string RollbackEntryRaw(string subKey, string name, int value)
        {
            var sb = new StringBuilder("{");
            sb.Append("\"key\":").Append(JsonWriter.Quote(subKey));
            sb.Append(",\"name\":").Append(JsonWriter.Quote(name));
            sb.Append(",\"had\":true,\"value\":")
              .Append(value.ToString(CultureInfo.InvariantCulture));
            return sb.Append('}').ToString();
        }

        /// <summary>A registry value's type and content, for a message to a human.</summary>
        private static string Describe(object v)
        {
            if (v == null) return "unset";
            string text;
            try
            {
                var bytes = v as byte[];
                text = bytes != null ? bytes.Length + " bytes" : Convert.ToString(v, CultureInfo.InvariantCulture);
            }
            catch (Exception) { text = "?"; }
            if (text != null && text.Length > 40) text = text.Substring(0, 40) + "...";
            return v.GetType().Name + " " + text;
        }

        private static string RollbackEntryAbsent(string subKey, string name)
        {
            var sb = new StringBuilder("{");
            sb.Append("\"key\":").Append(JsonWriter.Quote(subKey));
            sb.Append(",\"name\":").Append(JsonWriter.Quote(name));
            sb.Append(",\"had\":false");
            return sb.Append('}').ToString();
        }

        /// <summary>
        /// The entries already on disk, re-emitted from parsed values and filtered
        /// to the ones this program manages. Anything else is dropped here rather
        /// than carried forward, so a tampered file cannot survive an apply and be
        /// waiting for the next rollback.
        /// </summary>
        private static List<string> ReadExistingRollback()
        {
            var result = new List<string>();
            try
            {
                if (!File.Exists(Paths.RollbackFile)) return result;

                Dictionary<string, object> root = JsonReader.ParseFile(Paths.RollbackFile);
                object entriesObj;
                if (!root.TryGetValue("entries", out entriesObj)) return result;
                var arr = entriesObj as object[];
                if (arr == null) return result;

                foreach (object o in arr)
                {
                    var e = o as Dictionary<string, object>;
                    if (e == null) continue;

                    string sub = JsonReader.Str(e, "key", null);
                    string name = JsonReader.Str(e, "name", null);
                    if (!IsManaged(sub, name)) continue;

                    if (JsonReader.Bool(e, "had", false))
                        result.Add(RollbackEntryRaw(sub, name, JsonReader.Int(e, "value", 0)));
                    else
                        result.Add(RollbackEntryAbsent(sub, name));
                }
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("  WARNING: the existing rollback record could not be read and was not " +
                                        "carried forward: " + Logx.Describe(ex));
            }
            return result;
        }

        /// <summary>The (key, name) an entry refers to, or null if it has neither.</summary>
        private static string RollbackKeyOf(string entryJson)
        {
            try
            {
                Dictionary<string, object> d = JsonReader.Parse(entryJson);
                string sub = JsonReader.Str(d, "key", null);
                string name = JsonReader.Str(d, "name", null);
                if (string.IsNullOrEmpty(sub) || string.IsNullOrEmpty(name)) return null;
                return sub.ToUpperInvariant() + "\u0000" + name.ToUpperInvariant();
            }
            catch (Exception) { return null; }
        }

        private static void SaveRollback(List<string> entries)
        {
            try
            {
                Paths.EnsureRuntimeDirs();

                // Merge with any earlier record so two partial applies can both be
                // undone - by parsing it, not by scraping the text between the
                // first '[' and the last ']'. The old version copied that span
                // through verbatim, so whatever a writer had put in the file came
                // back out of it, and a malformed span corrupted the whole record.
                //
                // Earlier entries win. The first time a value is touched is the
                // only time its true original is visible; a second apply would see
                // the value this program already wrote, and keeping that would roll
                // back to the hardened setting instead of the user's.
                var seen = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                var merged = new List<string>();

                foreach (string raw in ReadExistingRollback())
                {
                    string key = RollbackKeyOf(raw);
                    if (key == null || seen.ContainsKey(key)) continue;
                    seen[key] = raw;
                    merged.Add(raw);
                }
                foreach (string raw in entries)
                {
                    string key = RollbackKeyOf(raw);
                    if (key == null || seen.ContainsKey(key)) continue;
                    seen[key] = raw;
                    merged.Add(raw);
                }

                var sb = new StringBuilder();
                sb.Append("{\"appliedUtc\":").Append(JsonWriter.Quote(JsonWriter.Stamp(DateTime.UtcNow)));
                sb.Append(",\"entries\":[").Append(string.Join(",", merged.ToArray())).Append("]}");
                File.WriteAllText(Paths.RollbackFile, sb.ToString());

                Console.WriteLine();
                Console.WriteLine("  previous values recorded in " + Paths.RollbackFile);
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("  WARNING: could not save the rollback record: " + Logx.Describe(ex));
                Console.Error.WriteLine("  Note the 'was' values printed above before rebooting.");
            }
        }
    }
}
