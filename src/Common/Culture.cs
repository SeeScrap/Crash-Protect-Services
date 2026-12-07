using System;
using System.Globalization;
using System.Threading;

namespace CrashProtect
{
    public static class Culture
    {
        /// <summary>
        /// Forces the invariant culture for all formatting.
        ///
        /// This machine runs a Thai locale whose default calendar is the Buddhist era,
        /// so an unqualified DateTime.ToString("yyyy") prints 2569 for 2026. Timestamps
        /// in a crash report get compared against Event Viewer, dump filenames and the
        /// flight recorder, so they have to be in one unambiguous calendar - and the
        /// dump filenames Windows itself writes are Gregorian.
        /// </summary>
        public static void UseInvariant()
        {
            var ci = (CultureInfo)CultureInfo.InvariantCulture.Clone();
            ci.DateTimeFormat.Calendar = new GregorianCalendar();
            Thread.CurrentThread.CurrentCulture = ci;
            CultureInfo.DefaultThreadCurrentCulture = ci;
        }
    }
}
