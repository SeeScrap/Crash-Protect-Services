using System;
using System.IO;
using System.Reflection;

namespace CrashProtect
{
    /// <summary>
    /// Every filesystem location the three executables agree on.
    /// Runtime state lives under ProgramData so the service (LocalSystem) and the
    /// agent (interactive user) can both reach it regardless of where the build sits.
    /// </summary>
    public static class Paths
    {
        public const string ServiceName = "CrashProtect";
        public const string EventLogSource = "CrashProtect";

        private const string HeartbeatGlobal = @"Global\CrashProtect.Heartbeat";
        private const string HeartbeatLocal = @"Local\CrashProtect.Heartbeat";
        private static bool _localNamespace;

        /// <summary>
        /// Name of the shared section the service publishes and the agent writes.
        ///
        /// Normally in the Global namespace, which is the only way a session-0
        /// service and a session-1 agent can see the same object - and which is why
        /// the service has to create it, since creating a Global name needs
        /// SeCreateGlobalPrivilege that an ordinary account does not hold.
        /// </summary>
        public static string HeartbeatMapName
        {
            get { return _localNamespace ? HeartbeatLocal : HeartbeatGlobal; }
        }

        /// <summary>
        /// Switches to a session-local name so the service and agent can be run
        /// together from one unelevated console to check the handshake. Both sides
        /// must be started with --local, and it is a development aid only: a real
        /// service in session 0 cannot reach a session-local name.
        /// </summary>
        public static void UseLocalNamespace() { _localNamespace = true; }

        public static bool IsLocalNamespace { get { return _localNamespace; } }

        private static string _rootOverride;

        /// <summary>
        /// Redirects every runtime path into a temporary folder, for the self
        /// test only. Without it, testing the DISABLE kill switch would mean
        /// creating and deleting the real one on a machine the watchdog is
        /// guarding - which is exactly the file nobody should be guessing about.
        /// Null restores the real location.
        /// </summary>
        public static string RootOverride
        {
            get { return _rootOverride; }
            set { _rootOverride = value; }
        }

        public static string Root
        {
            get
            {
                if (!string.IsNullOrEmpty(_rootOverride)) return _rootOverride;
                return Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                    "CrashProtect");
            }
        }

        public static string FlightDir { get { return Path.Combine(Root, "flight"); } }
        public static string ReportDir { get { return Path.Combine(Root, "reports"); } }
        public static string StateFile { get { return Path.Combine(Root, "state.json"); } }
        public static string RollbackFile { get { return Path.Combine(Root, "rollback.json"); } }
        public static string ServiceLog { get { return Path.Combine(Root, "service.log"); } }

        /// <summary>Presence of this file stops the watchdog dead. Checked every loop.</summary>
        public static string DisableFile { get { return Path.Combine(Root, "DISABLE"); } }

        /// <summary>Marker the test verb drops to force a simulated stall.</summary>
        public static string SimulateFile { get { return Path.Combine(Root, "SIMULATE"); } }

        public static string LiveKernelReports
        {
            get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "LiveKernelReports"); }
        }

        public static string MinidumpDir
        {
            get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Minidump"); }
        }

        public static string MemoryDump
        {
            get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "MEMORY.DMP"); }
        }

        /// <summary>Directory holding the running executable.</summary>
        public static string BinDir
        {
            get { return Path.GetDirectoryName(Assembly.GetEntryAssembly().Location); }
        }

        /// <summary>
        /// config.json, preferring a copy in ProgramData (so it can be edited without
        /// touching the build output) and falling back to the one beside the binaries.
        /// </summary>
        public static string ConfigFile
        {
            get
            {
                string managed = Path.Combine(Root, "config.json");
                if (File.Exists(managed)) return managed;
                return Path.Combine(BinDir, "config.json");
            }
        }

        public static string FlightFileFor(DateTime localDay)
        {
            return Path.Combine(FlightDir, localDay.ToString("yyyyMMdd") + ".jsonl");
        }

        /// <summary>Creates the runtime tree. Safe to call repeatedly and from any account.</summary>
        public static void EnsureRuntimeDirs()
        {
            Directory.CreateDirectory(Root);
            Directory.CreateDirectory(FlightDir);
            Directory.CreateDirectory(ReportDir);
        }
    }
}
