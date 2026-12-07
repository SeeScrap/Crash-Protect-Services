using System;
using System.IO;
using System.Threading;

namespace CrashProtect
{
    /// <summary>
    /// Notices when the kernel writes a new live dump under
    /// C:\Windows\LiveKernelReports.
    ///
    /// This is the one signal that names the subsystem at fault rather than inferring
    /// it: when the display watchdog captures a wedged GPU it drops a WATCHDOG dump
    /// there, usually seconds before the desktop stops answering. A FileSystemWatcher
    /// catches it promptly, and a slower poll runs alongside because notifications can
    /// be dropped under load - which is exactly the condition this code cares about.
    /// </summary>
    public sealed class LiveKernelWatcher : IDisposable
    {
        private FileSystemWatcher _fsw;
        private long _signalled;
        private string _lastFile = "";
        private DateTime _lastSignalUtc = DateTime.MinValue;

        private int _knownCount = -1;
        private DateTime _lastPollUtc = DateTime.MinValue;

        public LiveKernelWatcher()
        {
            try
            {
                if (!Directory.Exists(Paths.LiveKernelReports)) return;

                _fsw = new FileSystemWatcher(Paths.LiveKernelReports, "*.dmp");
                _fsw.IncludeSubdirectories = true;
                _fsw.NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size;
                _fsw.Created += OnChanged;
                _fsw.Changed += OnChanged;
                _fsw.InternalBufferSize = 16 * 1024;
                _fsw.EnableRaisingEvents = true;

                _knownCount = CountDumps();
            }
            catch (Exception ex)
            {
                Logx.Warn("live kernel watcher could not start: " + Logx.Describe(ex));
            }
        }

        private void OnChanged(object sender, FileSystemEventArgs e)
        {
            Interlocked.Increment(ref _signalled);
            _lastFile = e.Name;
            _lastSignalUtc = DateTime.UtcNow;
        }

        public int DumpCount { get { return _knownCount < 0 ? 0 : _knownCount; } }
        public string LastFile { get { return _lastFile; } }

        /// <summary>
        /// True when a dump appeared in the last <paramref name="withinSeconds"/>.
        /// Call once per watchdog tick.
        /// </summary>
        public bool RecentDump(int withinSeconds)
        {
            PollOccasionally();

            if (_lastSignalUtc == DateTime.MinValue) return false;
            return (DateTime.UtcNow - _lastSignalUtc).TotalSeconds <= withinSeconds;
        }

        private void PollOccasionally()
        {
            if ((DateTime.UtcNow - _lastPollUtc).TotalSeconds < 15) return;
            _lastPollUtc = DateTime.UtcNow;

            int now = CountDumps();
            if (now < 0) return;

            if (_knownCount >= 0 && now > _knownCount)
            {
                _lastSignalUtc = DateTime.UtcNow;
                if (string.IsNullOrEmpty(_lastFile)) _lastFile = "(detected by poll)";
                Interlocked.Increment(ref _signalled);
            }
            _knownCount = now;
        }

        private static int CountDumps()
        {
            try
            {
                if (!Directory.Exists(Paths.LiveKernelReports)) return -1;
                return Directory.GetFiles(Paths.LiveKernelReports, "*.dmp", SearchOption.AllDirectories).Length;
            }
            catch (Exception)
            {
                return -1;
            }
        }

        public void Dispose()
        {
            try
            {
                if (_fsw != null)
                {
                    _fsw.EnableRaisingEvents = false;
                    _fsw.Dispose();
                    _fsw = null;
                }
            }
            catch (Exception) { }
        }
    }
}
