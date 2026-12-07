using System;
using System.Diagnostics;

namespace CrashProtect
{
    public struct ProbeResult
    {
        public long DwmFlushMs;
        public long BitBltMs;
        public bool Ok;
        public string Failure;
    }

    /// <summary>
    /// The probe that makes the heartbeat mean something.
    ///
    /// A timestamp written from an ordinary thread proves only that the CPU is
    /// scheduling, which stays true throughout exactly the failure this tool exists
    /// for: the desktop frozen while the kernel runs on. So the heartbeat is gated on
    /// two calls that cannot complete unless the graphics stack is alive:
    ///
    ///   DwmFlush  - blocks until the compositor finishes its next present, so it
    ///               blocks for as long as DWM is wedged.
    ///   BitBlt    - a 1x1 copy out of the screen DC, which goes through the display
    ///               driver, so it blocks when the GPU stops retiring work.
    ///
    /// Both must be called from the UI thread of a real message loop, because that is
    /// the thread a wedge actually traps.
    /// </summary>
    public sealed class GraphicsLiveness : IDisposable
    {
        private IntPtr _memDc = IntPtr.Zero;
        private IntPtr _bitmap = IntPtr.Zero;
        private IntPtr _oldBitmap = IntPtr.Zero;
        private readonly Stopwatch _sw = new Stopwatch();

        public ProbeResult Run()
        {
            var r = new ProbeResult();
            r.DwmFlushMs = -1;
            r.BitBltMs = -1;

            // 1. compositor
            try
            {
                _sw.Restart();
                Native.DwmFlush();
                _sw.Stop();
                r.DwmFlushMs = _sw.ElapsedMilliseconds;
            }
            catch (Exception ex)
            {
                _sw.Stop();
                r.DwmFlushMs = _sw.ElapsedMilliseconds;
                // Composition can legitimately be off (a remote session, a driver
                // reload in progress). That is not proof of a hang, so the probe
                // continues to the display-driver test and only records the reason.
                r.Failure = "DwmFlush: " + ex.GetType().Name;
            }

            // 2. display driver
            IntPtr screen = IntPtr.Zero;
            try
            {
                screen = Native.GetDC(IntPtr.Zero);
                if (screen == IntPtr.Zero)
                {
                    r.Failure = Join(r.Failure, "GetDC returned null");
                    return r;
                }

                if (!EnsureSurface(screen))
                {
                    r.Failure = Join(r.Failure, "could not create the 1x1 probe surface");
                    return r;
                }

                _sw.Restart();
                bool ok = Native.BitBlt(_memDc, 0, 0, 1, 1, screen, 0, 0, Native.SRCCOPY);
                _sw.Stop();
                r.BitBltMs = _sw.ElapsedMilliseconds;

                if (!ok)
                {
                    r.Failure = Join(r.Failure, "BitBlt failed");
                    return r;
                }
            }
            catch (Exception ex)
            {
                r.Failure = Join(r.Failure, "BitBlt: " + ex.GetType().Name);
                return r;
            }
            finally
            {
                if (screen != IntPtr.Zero) Native.ReleaseDC(IntPtr.Zero, screen);
            }

            // A failed DwmFlush with a working BitBlt still counts as alive: the
            // display driver answered, which is the stronger of the two signals.
            r.Ok = true;
            return r;
        }

        private bool EnsureSurface(IntPtr screenDc)
        {
            if (_memDc != IntPtr.Zero && _bitmap != IntPtr.Zero) return true;
            Release();

            _memDc = Native.CreateCompatibleDC(screenDc);
            if (_memDc == IntPtr.Zero) return false;

            _bitmap = Native.CreateCompatibleBitmap(screenDc, 1, 1);
            if (_bitmap == IntPtr.Zero) { Release(); return false; }

            _oldBitmap = Native.SelectObject(_memDc, _bitmap);
            return true;
        }

        private static string Join(string a, string b)
        {
            if (string.IsNullOrEmpty(a)) return b;
            return a + "; " + b;
        }

        private void Release()
        {
            try
            {
                if (_memDc != IntPtr.Zero && _oldBitmap != IntPtr.Zero)
                    Native.SelectObject(_memDc, _oldBitmap);
                if (_bitmap != IntPtr.Zero) Native.DeleteObject(_bitmap);
                if (_memDc != IntPtr.Zero) Native.DeleteDC(_memDc);
            }
            catch (Exception) { }
            _bitmap = IntPtr.Zero;
            _memDc = IntPtr.Zero;
            _oldBitmap = IntPtr.Zero;
        }

        public void Dispose() { Release(); }
    }
}
