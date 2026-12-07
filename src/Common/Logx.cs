using System;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Text;

namespace CrashProtect
{
    public enum Sev { Debug, Info, Warn, Error }

    /// <summary>
    /// Logging that must not fail. Every path swallows its own exceptions: a
    /// watchdog that dies because it could not write a log line is worse than one
    /// that loses a line, and during a graphics hang the disk is often the only
    /// subsystem still answering.
    /// </summary>
    public static class Logx
    {
        private static readonly object Gate = new object();
        private static string _file;
        private static bool _toConsole;
        private static bool _eventLogReady;
        private static long _maxBytes = 4L * 1024 * 1024;

        public static void Init(string file, bool alsoConsole)
        {
            _file = file;
            _toConsole = alsoConsole;
            try
            {
                if (!string.IsNullOrEmpty(_file))
                    Directory.CreateDirectory(Path.GetDirectoryName(_file));
            }
            catch (Exception) { }
        }

        /// <summary>
        /// Registers the Windows event log source. Needs admin the first time, so
        /// failure is normal and non-fatal when run as a plain user.
        /// </summary>
        public static void TryInitEventLog()
        {
            try
            {
                if (!EventLog.SourceExists(Paths.EventLogSource))
                    EventLog.CreateEventSource(Paths.EventLogSource, "Application");
                _eventLogReady = true;
            }
            catch (Exception)
            {
                _eventLogReady = false;
            }
        }

        public static void Debug(string msg) { Write(Sev.Debug, msg, 0); }
        public static void Info(string msg) { Write(Sev.Info, msg, 0); }
        public static void Warn(string msg) { Write(Sev.Warn, msg, 0); }
        public static void Error(string msg) { Write(Sev.Error, msg, 0); }

        public static void Error(string msg, Exception ex)
        {
            Write(Sev.Error, msg + " :: " + Describe(ex), 0);
        }

        /// <summary>
        /// Logs and also raises a Windows event, so watchdog actions show up in Event
        /// Viewer next to the Kernel-Power entries they respond to.
        /// </summary>
        public static void Event(Sev sev, int eventId, string msg)
        {
            Write(sev, msg, eventId);
        }

        private static void Write(Sev sev, string msg, int eventId)
        {
            string line = string.Concat(
                DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss.fff", CultureInfo.InvariantCulture),
                " [", sev.ToString().ToUpperInvariant().PadRight(5), "] ", msg);

            lock (Gate)
            {
                if (_toConsole)
                {
                    try { Console.WriteLine(line); } catch (Exception) { }
                }

                if (!string.IsNullOrEmpty(_file))
                {
                    try
                    {
                        RollIfNeeded();
                        File.AppendAllText(_file, line + Environment.NewLine, Encoding.UTF8);
                    }
                    catch (Exception) { }
                }
            }

            if (eventId != 0 && _eventLogReady)
            {
                try
                {
                    EventLogEntryType type =
                        sev == Sev.Error ? EventLogEntryType.Error :
                        sev == Sev.Warn ? EventLogEntryType.Warning : EventLogEntryType.Information;
                    EventLog.WriteEntry(Paths.EventLogSource, msg, type, eventId);
                }
                catch (Exception) { }
            }
        }

        private static void RollIfNeeded()
        {
            try
            {
                var fi = new FileInfo(_file);
                if (!fi.Exists || fi.Length < _maxBytes) return;
                string old = _file + ".1";
                if (File.Exists(old)) File.Delete(old);
                File.Move(_file, old);
            }
            catch (Exception) { }
        }

        public static string Describe(Exception ex)
        {
            if (ex == null) return "(null)";
            var sb = new StringBuilder();
            Exception e = ex;
            int depth = 0;
            while (e != null && depth < 4)
            {
                if (depth > 0) sb.Append(" <- ");
                sb.Append(e.GetType().Name).Append(": ").Append(e.Message);
                e = e.InnerException;
                depth++;
            }
            return sb.ToString();
        }
    }

    /// <summary>
    /// Event ids used with the Windows event log. Stable numbers so they can be
    /// filtered on, and documented in the README.
    /// </summary>
    public static class Ev
    {
        public const int ServiceStarted = 1000;
        public const int ServiceStopped = 1001;
        public const int ConfigReloaded = 1002;

        public const int HangConfirmed = 2001;
        public const int HangCleared = 2002;

        public const int LadderStep1 = 3001;
        public const int LadderStep2 = 3002;
        public const int LadderStep3 = 3003;
        public const int LadderStep4 = 3004;
        public const int LadderStep5 = 3005;
        public const int LadderObserveOnly = 3000;

        public const int GovernorBlocked = 4000;
        public const int GovernorKillSwitch = 4001;
        public const int GovernorBootLoop = 4002;
        public const int GovernorRateLimit = 4003;

        public const int DirtyShutdownSeen = 5000;
    }
}
