using System;
using System.IO;
using System.ServiceProcess;
using System.Threading;

namespace CrashProtect
{
    public sealed class WatchdogService : ServiceBase
    {
        private Watchdog _watchdog;
        private Thread _thread;

        public WatchdogService()
        {
            ServiceName = Paths.ServiceName;
            CanStop = true;
            CanShutdown = true;
            CanPauseAndContinue = false;
            AutoLog = false;   // we write our own event log entries with stable ids
        }

        protected override void OnStart(string[] args)
        {
            // Service start must return promptly, so the loop runs on its own thread.
            _watchdog = new Watchdog();
            _thread = new Thread(ThreadBody);
            _thread.IsBackground = false;
            _thread.Name = "cp-watchdog";
            _thread.Start();
        }

        private void ThreadBody()
        {
            try
            {
                _watchdog.Run();
            }
            catch (Exception ex)
            {
                Logx.Error("watchdog thread died", ex);
            }
        }

        protected override void OnStop()
        {
            StopWatchdog();
        }

        protected override void OnShutdown()
        {
            // A clean shutdown is recorded so the next boot's report can tell an
            // orderly restart from the kind this tool exists to catch.
            Logx.Info("system shutdown: the watchdog is standing down cleanly");
            StopWatchdog();
        }

        private void StopWatchdog()
        {
            try
            {
                if (_watchdog != null) _watchdog.Stop();
                if (_thread != null && !_thread.Join(TimeSpan.FromSeconds(10)))
                    Logx.Warn("watchdog thread did not stop within 10s");
                if (_watchdog != null) _watchdog.Dispose();
            }
            catch (Exception ex)
            {
                Logx.Error("stop failed", ex);
            }
        }
    }

    public static class ServiceProgram
    {
        public static int Main(string[] args)
        {
            Culture.UseInvariant();
            if (HasFlag(args, "--local")) Paths.UseLocalNamespace();
            Paths.EnsureRuntimeDirs();
            Logx.Init(Paths.ServiceLog, IsConsoleMode(args));
            Logx.TryInitEventLog();

            if (IsConsoleMode(args)) return RunInteractive();

            try
            {
                ServiceBase.Run(new WatchdogService());
                return 0;
            }
            catch (Exception ex)
            {
                Logx.Error("service host failed", ex);
                return 1;
            }
        }

        private static bool IsConsoleMode(string[] args)
        {
            return HasFlag(args, "--console") || HasFlag(args, "-c");
        }

        private static bool HasFlag(string[] args, string flag)
        {
            foreach (string a in args)
            {
                if (string.Equals(a, flag, StringComparison.OrdinalIgnoreCase)) return true;
            }
            return false;
        }

        /// <summary>
        /// Runs the same loop in the foreground. This is how the watchdog should be
        /// exercised the first few times: the log goes to the console, Ctrl+C stops
        /// it, and nothing has to be installed to find out whether detection behaves.
        /// </summary>
        private static int RunInteractive()
        {
            // Two watchdogs would fight over the flight file and double every action.
            bool sole;
            using (var only = new Mutex(true, @"Local\CrashProtect.Watchdog", out sole))
            {
                if (!sole)
                {
                    Console.Error.WriteLine("another Crash_protect watchdog is already running in this session.");
                    Console.Error.WriteLine("stop the service, or that console instance, before starting a second one.");
                    return 4;
                }
                return RunInteractiveCore();
            }
        }

        private static int RunInteractiveCore()
        {
            Console.WriteLine("Crash_protect watchdog, console mode. Ctrl+C to stop.");
            Console.WriteLine("  config " + Paths.ConfigFile);
            Console.WriteLine("  flight " + Paths.FlightDir);
            Console.WriteLine("  map    " + Paths.HeartbeatMapName);
            Console.WriteLine();
            if (Paths.IsLocalNamespace)
            {
                Console.WriteLine("--local: using a session-local heartbeat name so this can run unelevated.");
                Console.WriteLine("         Start the agent the same way: CrashProtectAgent.exe --local");
                Console.WriteLine();
            }

            if (!Elevation.IsElevated())
            {
                Console.WriteLine("NOTE: not elevated. Without elevation the watchdog cannot publish the");
                Console.WriteLine("      global heartbeat mapping, reset a GPU, or reboot. Detection of");
                Console.WriteLine("      everything else still works, which is enough to watch it think.");
                Console.WriteLine();
            }

            Watchdog w = null;
            try
            {
                w = new Watchdog();
                Watchdog captured = w;

                Console.CancelKeyPress += delegate(object s, ConsoleCancelEventArgs e)
                {
                    e.Cancel = true;
                    Console.WriteLine();
                    Console.WriteLine("stopping...");
                    captured.Stop();
                };

                w.Run();
                return 0;
            }
            catch (Exception ex)
            {
                Logx.Error("console run failed", ex);
                return 1;
            }
            finally
            {
                if (w != null) w.Dispose();
            }
        }
    }
}
