using System;
using System.Diagnostics;
using System.IO.MemoryMappedFiles;
using System.Threading;
using System.Windows.Forms;

namespace CrashProtect
{
    /// <summary>
    /// Runs in the interactive session and reports whether the graphics stack is
    /// still answering. It has no window of its own that the person ever sees; the
    /// hidden form exists only to own a real message loop, which is what a wedge
    /// traps and therefore what the probe needs in order to notice one.
    /// </summary>
    public sealed class AgentForm : Form
    {
        private readonly GraphicsLiveness _probe = new GraphicsLiveness();
        private readonly System.Windows.Forms.Timer _timer = new System.Windows.Forms.Timer();
        private MemoryMappedFile _mmf;
        private MemoryMappedViewAccessor _acc;
        private DateTime _lastOpenAttempt = DateTime.MinValue;
        private long _failures;
        private long _seq;
        private Thread _pumpWatcher;
        private volatile bool _stopping;

        public AgentForm()
        {
            // Never visible, never in the taskbar, never stealing focus.
            ShowInTaskbar = false;
            FormBorderStyle = FormBorderStyle.None;
            StartPosition = FormStartPosition.Manual;
            Location = new System.Drawing.Point(-32000, -32000);
            Size = new System.Drawing.Size(1, 1);
            Text = "CrashProtect agent";

            _timer.Interval = 1000;
            _timer.Tick += OnTick;
        }

        protected override void SetVisibleCore(bool value)
        {
            // Application.Run wants to show the form. Create the handle so the message
            // loop and the timer come alive, then refuse the show: the window must
            // exist to be pumped, but must never appear on screen.
            if (!IsHandleCreated) CreateHandle();
            base.SetVisibleCore(false);
        }

        protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            TryOpenMap();
            WriteIdentity();
            _timer.Start();

            _pumpWatcher = new Thread(PumpWatcherLoop);
            _pumpWatcher.IsBackground = true;
            _pumpWatcher.Name = "cp-pump-watcher";
            _pumpWatcher.Start();
        }

        // ---- shared memory -----------------------------------------------------

        private void TryOpenMap()
        {
            if (_acc != null) return;
            if ((DateTime.UtcNow - _lastOpenAttempt).TotalSeconds < 5) return;
            _lastOpenAttempt = DateTime.UtcNow;

            try
            {
                // The service owns the Global name; a normal user account cannot
                // create one, so the agent waits for it rather than failing.
                _mmf = Heartbeat.TryOpen(MemoryMappedFileRights.ReadWrite);
                if (_mmf == null) return;
                _acc = _mmf.CreateViewAccessor(0, Heartbeat.Capacity, MemoryMappedFileAccess.ReadWrite);
                WriteIdentity();
            }
            catch (Exception)
            {
                CloseMap();
            }
        }

        private void CloseMap()
        {
            try { if (_acc != null) _acc.Dispose(); } catch (Exception) { }
            try { if (_mmf != null) _mmf.Dispose(); } catch (Exception) { }
            _acc = null;
            _mmf = null;
        }

        private void WriteIdentity()
        {
            if (_acc == null) return;
            try
            {
                _acc.Write(Heartbeat.OffAgentPid, (long)Process.GetCurrentProcess().Id);
                _acc.Write(Heartbeat.OffSessionId, (long)Process.GetCurrentProcess().SessionId);
            }
            catch (Exception) { CloseMap(); }
        }

        // ---- the probe ---------------------------------------------------------

        private void OnTick(object sender, EventArgs e)
        {
            TryOpenMap();
            if (_acc == null) return;

            // The lock screen and every UAC prompt hand the input desktop to Winlogon.
            // A user process cannot read the screen then, so the probe would fail for a
            // reason that has nothing to do with the graphics stack. Running it anyway
            // would freeze the heartbeat for as long as the screen stays locked, and
            // the service would read that as a wedged desktop and start recovering -
            // on a machine whose owner simply walked away.
            if (!Native.InputDesktopReachable())
            {
                try { _acc.Write(Heartbeat.OffDesktopBlocked, DateTime.UtcNow.Ticks); }
                catch (Exception) { CloseMap(); }
                return;
            }

            try
            {
                // Mark entry first. If the probe below never returns, the service sees
                // a fresh entry stamp beside a stale success stamp, which is precisely
                // the fingerprint of a blocked graphics call.
                _acc.Write(Heartbeat.OffProbeEnter, DateTime.UtcNow.Ticks);
            }
            catch (Exception) { CloseMap(); return; }

            ProbeResult p = _probe.Run();

            try
            {
                _acc.Write(Heartbeat.OffDwmFlushMs, p.DwmFlushMs);
                _acc.Write(Heartbeat.OffBitBltMs, p.BitBltMs);

                if (p.Ok)
                {
                    _seq++;
                    _acc.Write(Heartbeat.OffProbeSeq, _seq);
                    _acc.Write(Heartbeat.OffLastGood, DateTime.UtcNow.Ticks);
                }
                else
                {
                    _failures++;
                    _acc.Write(Heartbeat.OffFailures, _failures);
                }
            }
            catch (Exception) { CloseMap(); }
        }

        /// <summary>
        /// Proves the message loop is still pumping, from outside it.
        ///
        /// SendMessageTimeout only has timeout semantics across threads - sent to our
        /// own window from the UI thread it would just be a direct call - so this has
        /// to live on a thread of its own. When the UI thread is stuck inside
        /// DwmFlush, this send is what measures how long it has been stuck.
        /// </summary>
        private void PumpWatcherLoop()
        {
            IntPtr hwnd = Handle;
            while (!_stopping)
            {
                try
                {
                    // Stamp first, before the send. The stamp has to prove that this
                    // thread ran, not that the send came back: when the UI thread is
                    // wedged the send blocks for the full timeout, and that is
                    // exactly the case where the service most needs to know this
                    // thread is still being scheduled.
                    if (_acc != null) _acc.Write(Heartbeat.OffPumpAlive, DateTime.UtcNow.Ticks);

                    var sw = Stopwatch.StartNew();
                    IntPtr result;
                    IntPtr ok = Native.SendMessageTimeoutW(hwnd, Native.WM_NULL, IntPtr.Zero, IntPtr.Zero,
                        Native.SMTO_ABORTIFHUNG | Native.SMTO_BLOCK, 4000, out result);
                    sw.Stop();

                    if (_acc != null)
                    {
                        // ok == 0 means the window did not answer within the timeout.
                        _acc.Write(Heartbeat.OffSendMsgMs, ok == IntPtr.Zero ? -1L : sw.ElapsedMilliseconds);
                    }
                }
                catch (Exception) { }

                for (int i = 0; i < 10 && !_stopping; i++) Thread.Sleep(100);
            }
        }

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            _stopping = true;
            _timer.Stop();
            base.OnFormClosing(e);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _stopping = true;
                try { _timer.Dispose(); } catch (Exception) { }
                try { _probe.Dispose(); } catch (Exception) { }
                CloseMap();
            }
            base.Dispose(disposing);
        }
    }

    public static class AgentProgram
    {
        [STAThread]
        public static int Main(string[] args)
        {
            Culture.UseInvariant();

            foreach (string a in args)
            {
                if (string.Equals(a, "--local", StringComparison.OrdinalIgnoreCase))
                    Paths.UseLocalNamespace();
            }

            // One agent per session; a second one would fight over the same offsets.
            bool created;
            using (var mutex = new Mutex(true, @"Local\CrashProtect.Agent", out created))
            {
                if (!created) return 0;

                foreach (string a in args)
                {
                    if (a == "--once")
                    {
                        RunOnce();
                        return 0;
                    }
                }

                Application.EnableVisualStyles();
                try
                {
                    Application.Run(new AgentForm());
                }
                catch (Exception ex)
                {
                    Logx.Init(System.IO.Path.Combine(Paths.Root, "agent.log"), false);
                    Logx.Error("agent terminated", ex);
                    return 1;
                }
                return 0;
            }
        }

        /// <summary>Single probe to stdout, for checking the agent works at all.</summary>
        private static void RunOnce()
        {
            // Built as a winexe, so there is no console unless we borrow the caller's.
            Native.AttachConsole(Native.ATTACH_PARENT_PROCESS);

            using (var probe = new GraphicsLiveness())
            {
                ProbeResult p = probe.Run();
                Console.WriteLine("ok        " + p.Ok);
                Console.WriteLine("DwmFlush  " + p.DwmFlushMs + " ms");
                Console.WriteLine("BitBlt    " + p.BitBltMs + " ms");
                if (!string.IsNullOrEmpty(p.Failure)) Console.WriteLine("failure   " + p.Failure);
            }
        }
    }
}
