using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;
using System.Web.Script.Serialization;

namespace CrashProtect
{
    /// <summary>
    /// Writes compact JSON objects. Hand-rolled rather than reflected so flight-recorder
    /// lines stay allocation-light and the field order is stable across versions, which
    /// matters when the file is read back with plain text tools after a hard power cut.
    /// </summary>
    public sealed class JsonWriter
    {
        private readonly StringBuilder _sb = new StringBuilder(512);
        private bool _needComma;

        public JsonWriter() { _sb.Append('{'); }

        private void Sep(string name)
        {
            if (_needComma) _sb.Append(',');
            _needComma = true;
            _sb.Append('"').Append(name).Append("\":");
        }

        public JsonWriter Add(string name, string value)
        {
            Sep(name);
            if (value == null) _sb.Append("null"); else Escape(_sb, value);
            return this;
        }

        public JsonWriter Add(string name, bool value)
        {
            Sep(name); _sb.Append(value ? "true" : "false"); return this;
        }

        public JsonWriter Add(string name, long value)
        {
            Sep(name); _sb.Append(value.ToString(CultureInfo.InvariantCulture)); return this;
        }

        public JsonWriter Add(string name, double value, int decimals)
        {
            Sep(name);
            if (double.IsNaN(value) || double.IsInfinity(value)) _sb.Append("null");
            else _sb.Append(Math.Round(value, decimals).ToString("0.###", CultureInfo.InvariantCulture));
            return this;
        }

        /// <summary>Embeds an already-serialised fragment (array or object).</summary>
        public JsonWriter AddRaw(string name, string json)
        {
            Sep(name); _sb.Append(string.IsNullOrEmpty(json) ? "null" : json); return this;
        }

        public override string ToString()
        {
            return _sb.ToString() + "}";
        }

        public static void Escape(StringBuilder sb, string s)
        {
            sb.Append('"');
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                switch (c)
                {
                    case '"':  sb.Append("\\\""); break;
                    case '\\': sb.Append("\\\\"); break;
                    case '\n': sb.Append("\\n"); break;
                    case '\r': sb.Append("\\r"); break;
                    case '\t': sb.Append("\\t"); break;
                    default:
                        if (c < ' ') sb.Append("\\u").Append(((int)c).ToString("x4"));
                        else sb.Append(c);
                        break;
                }
            }
            sb.Append('"');
        }

        public static string Quote(string s)
        {
            if (s == null) return "null";
            var sb = new StringBuilder(s.Length + 2);
            Escape(sb, s);
            return sb.ToString();
        }

        /// <summary>UTC timestamp format used everywhere, sortable and unambiguous.</summary>
        public static string Stamp(DateTime utc)
        {
            return utc.ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture);
        }
    }

    /// <summary>Thin typed accessors over JavaScriptSerializer's dictionary output.</summary>
    public static class JsonReader
    {
        public static Dictionary<string, object> ParseFile(string path)
        {
            if (!File.Exists(path)) return new Dictionary<string, object>();
            return Parse(File.ReadAllText(path));
        }

        public static Dictionary<string, object> Parse(string text)
        {
            if (string.IsNullOrEmpty(text)) return new Dictionary<string, object>();
            var ser = new JavaScriptSerializer();
            ser.MaxJsonLength = int.MaxValue;
            var obj = ser.DeserializeObject(text) as Dictionary<string, object>;
            return obj ?? new Dictionary<string, object>();
        }

        /// <summary>
        /// Whether the key is present at all, however empty its value.
        /// An absent list and an empty one mean different things: "leave the defaults"
        /// versus "I want nothing in this list".
        /// </summary>
        public static bool Has(Dictionary<string, object> d, string key)
        {
            return d != null && d.ContainsKey(key);
        }

        public static Dictionary<string, object> Obj(Dictionary<string, object> d, string key)
        {
            object v;
            if (d != null && d.TryGetValue(key, out v))
            {
                var sub = v as Dictionary<string, object>;
                if (sub != null) return sub;
            }
            return new Dictionary<string, object>();
        }

        public static string Str(Dictionary<string, object> d, string key, string fallback)
        {
            object v;
            if (d != null && d.TryGetValue(key, out v) && v != null) return Convert.ToString(v, CultureInfo.InvariantCulture);
            return fallback;
        }

        public static int Int(Dictionary<string, object> d, string key, int fallback)
        {
            object v;
            if (d != null && d.TryGetValue(key, out v) && v != null)
            {
                try { return Convert.ToInt32(v, CultureInfo.InvariantCulture); }
                catch (Exception) { return fallback; }
            }
            return fallback;
        }

        public static long Long(Dictionary<string, object> d, string key, long fallback)
        {
            object v;
            if (d != null && d.TryGetValue(key, out v) && v != null)
            {
                try { return Convert.ToInt64(v, CultureInfo.InvariantCulture); }
                catch (Exception) { return fallback; }
            }
            return fallback;
        }

        public static bool Bool(Dictionary<string, object> d, string key, bool fallback)
        {
            object v;
            if (d != null && d.TryGetValue(key, out v) && v != null)
            {
                if (v is bool) return (bool)v;
                bool parsed;
                if (bool.TryParse(Convert.ToString(v, CultureInfo.InvariantCulture), out parsed)) return parsed;
            }
            return fallback;
        }

        public static List<string> StrList(Dictionary<string, object> d, string key)
        {
            var result = new List<string>();
            object v;
            if (d != null && d.TryGetValue(key, out v))
            {
                var arr = v as IEnumerable;
                if (arr != null && !(v is string))
                {
                    foreach (object item in arr)
                    {
                        if (item != null) result.Add(Convert.ToString(item, CultureInfo.InvariantCulture));
                    }
                }
            }
            return result;
        }

        public static DateTime? Utc(Dictionary<string, object> d, string key)
        {
            string s = Str(d, key, null);
            if (string.IsNullOrEmpty(s)) return null;
            DateTime parsed;
            if (DateTime.TryParse(s, CultureInfo.InvariantCulture,
                    DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out parsed))
                return parsed;
            return null;
        }
    }
}
