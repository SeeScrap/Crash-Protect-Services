using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;

namespace CrashProtect
{
    /// <summary>
    /// Assertions over the pure logic, run with `crashprotect selftest`.
    ///
    /// No test framework: this project is built by the C# compiler that ships inside
    /// Windows, with no package manager, and pulling in a runner would be a bigger
    /// dependency than the tests are worth.
    ///
    /// What is covered is what cannot be checked by hand. The reboot limits guard the
    /// one action that restarts the machine, and reaching them for real means letting
    /// it reboot three times; the parsers turn text from Windows into the facts every
    /// report is built on, and they fail silently when they are wrong.
    /// </summary>
    public static class SelfTest
    {
        private static int _passed;
        private static readonly List<string> Failures = new List<string>();

        public static int Run(Args a)
        {
            _passed = 0;
            Failures.Clear();

            // Governor persists as a side effect of NoteStepRan and NoteReboot, so the
            // tests below would otherwise write into the running watchdog's state -
            // including the counter that limits automatic reboots.
            string stateSandbox = System.IO.Path.Combine(System.IO.Path.GetTempPath(),
                "crashprotect-selftest-state.json");
            StateStore.RedirectTo(stateSandbox);

            GovernorRebootLimits();
            GovernorStepGates();
            DumpNameParsing();
            WerDeduplication();
            GpuInstanceParsing();
            NeverKillList();
            LockedScreenIsNotAHang();
            SuspendedProcessIsNotAHang();
            KillGuardRefusals();
            KillSwitchIsChecked();
            RebootWindowBounds();
            ConfigValidation();
            RollbackAllowlist();
            SessionBoundaries();
            FlightTailBounds();
            Privileges();
            SessionVerdicts();
            FlightRoundTrip();

            Check("the live watchdog state was not touched",
                !string.Equals(StateStore.CurrentPath, Paths.StateFile, StringComparison.OrdinalIgnoreCase));

            StateStore.RedirectTo(null);
            try { System.IO.File.Delete(stateSandbox); } catch (Exception) { }

            Console.WriteLine();
            if (Failures.Count == 0)
            {
                Console.WriteLine("selftest: " + _passed + " checks passed");
                Console.WriteLine();
                return 0;
            }

            Console.WriteLine("selftest: " + _passed + " passed, " + Failures.Count + " FAILED");
            Console.WriteLine();
            foreach (string f in Failures) Console.WriteLine("  FAIL  " + f);
            Console.WriteLine();
            return 1;
        }

        // ---- the reboot limits -------------------------------------------------

        private static void GovernorRebootLimits()
        {
            DateTime now = DateTime.UtcNow;
            Config cfg = Config.Defaults();          // perHour 1, perDay 3

            // Nothing yet: a reboot is allowed.
            var fresh = new WatchdogState();
            Check("step 5 allowed with no history",
                new Governor(fresh).CheckStep(cfg, 5, now).Allowed);

            // One reboot 10 minutes ago: at the hourly limit, so refused.
            var oneRecent = new WatchdogState();
            oneRecent.RebootsUtc.Add(now.AddMinutes(-10));
            Decision d = new Governor(oneRecent).CheckStep(cfg, 5, now);
            Check("step 5 refused at the hourly limit", !d.Allowed);
            Check("hourly refusal says why", d.Reason.IndexOf("hour", StringComparison.OrdinalIgnoreCase) >= 0);

            // The same reboot 61 minutes ago has left the window.
            var oneOld = new WatchdogState();
            oneOld.RebootsUtc.Add(now.AddMinutes(-61));
            Check("step 5 allowed once the hour has passed",
                new Governor(oneOld).CheckStep(cfg, 5, now).Allowed);

            // The boundary itself, from both sides. A reboot exactly one hour old is
            // still inside the window; one second older is not.
            var justInside = new WatchdogState();
            justInside.RebootsUtc.Add(now.AddHours(-1));
            Check("a reboot exactly one hour old still counts",
                !new Governor(justInside).CheckStep(cfg, 5, now).Allowed);

            var justOutside = new WatchdogState();
            justOutside.RebootsUtc.Add(now.AddHours(-1).AddSeconds(-1));
            Check("a reboot one hour and a second old no longer counts",
                new Governor(justOutside).CheckStep(cfg, 5, now).Allowed);

            // Three in the day, all older than an hour: daily limit refuses.
            var threeToday = new WatchdogState();
            threeToday.RebootsUtc.Add(now.AddHours(-2));
            threeToday.RebootsUtc.Add(now.AddHours(-5));
            threeToday.RebootsUtc.Add(now.AddHours(-9));
            d = new Governor(threeToday).CheckStep(cfg, 5, now);
            Check("step 5 refused at the daily limit", !d.Allowed);
            Check("daily refusal says why", d.Reason.IndexOf("today", StringComparison.OrdinalIgnoreCase) >= 0);

            // Two in the day is still under it.
            var twoToday = new WatchdogState();
            twoToday.RebootsUtc.Add(now.AddHours(-2));
            twoToday.RebootsUtc.Add(now.AddHours(-5));
            Check("step 5 allowed with two reboots today",
                new Governor(twoToday).CheckStep(cfg, 5, now).Allowed);

            // The limits only gate step 5; the cheap steps stay available.
            Check("step 2 allowed even at the reboot limit",
                new Governor(threeToday).CheckStep(cfg, 2, now).Allowed);

            // RecordReboot keeps a week and drops older entries.
            var pruned = new WatchdogState();
            pruned.RebootsUtc.Add(now.AddDays(-30));
            pruned.RecordReboot(now);
            Check("RecordReboot prunes entries older than a week", pruned.RebootsUtc.Count == 1);

            // RebootsSince must not count the future or miscount the boundary.
            Check("RebootsSince counts only inside the window",
                threeToday.RebootsSince(now.AddHours(-6)) == 2);
        }

        private static void GovernorStepGates()
        {
            DateTime now = DateTime.UtcNow;
            Config cfg = Config.Defaults();
            var state = new WatchdogState();

            Check("a disabled step is refused", !StepWithDisabled(state, now).Allowed);

            var gov = new Governor(state);
            Check("step 3 allowed first time", gov.CheckStep(cfg, 3, now).Allowed);
            gov.NoteStepRan(3, now, "test");
            Check("the same step is refused during its cooldown",
                !gov.CheckStep(cfg, 3, now.AddSeconds(5)).Allowed);
            Check("a different step is not blocked by that cooldown",
                gov.CheckStep(cfg, 4, now.AddSeconds(5)).Allowed);
            Check("the same step is allowed again after the cooldown",
                gov.CheckStep(cfg, 3, now.AddSeconds(120)).Allowed);

            Check("an unknown step number is refused",
                !gov.CheckStep(cfg, 9, now).Allowed);

            // Step 1 must never be rate limited. It only logs and beeps, and the beep
            // is all a person at a frozen screen gets. A second freeze moments after
            // the first used to pass in silence because the cooldown swallowed it.
            var beeper = new Governor(new WatchdogState());
            Check("step 1 allowed first time", beeper.CheckStep(cfg, 1, now).Allowed);
            beeper.NoteStepRan(1, now, "test");
            Check("step 1 is allowed again one second later",
                beeper.CheckStep(cfg, 1, now.AddSeconds(1)).Allowed);
            Check("step 1 is allowed again twelve seconds later",
                beeper.CheckStep(cfg, 1, now.AddSeconds(12)).Allowed);
        }

        private static Decision StepWithDisabled(WatchdogState state, DateTime now)
        {
            Config off = Config.Defaults();
            off.Step2RestartDwm.Enabled = false;
            return new Governor(state).CheckStep(off, 2, now);
        }

        // ---- parsers -----------------------------------------------------------

        private static void DumpNameParsing()
        {
            string bucket; DateTime when;

            Check("a WATCHDOG dump name parses",
                LiveKernelCodes.TryParseDumpName("WATCHDOG-20261104-2203.dmp", out bucket, out when));
            Check("its bucket is read", bucket == "WATCHDOG");
            Check("its timestamp is read",
                when == new DateTime(2026, 11, 4, 22, 3, 0));

            Check("a numbered bucket parses",
                LiveKernelCodes.TryParseDumpName("WATCHDOG4400-20261105-0937.dmp", out bucket, out when));
            Check("the numbered bucket is read", bucket == "WATCHDOG4400");

            Check("a full path parses as well as a bare name",
                LiveKernelCodes.TryParseDumpName(
                    @"C:\WINDOWS\LiveKernelReports\WATCHDOG\WATCHDOG-20260706-2231.dmp",
                    out bucket, out when));
            Check("the path's timestamp is read", when == new DateTime(2026, 7, 6, 22, 31, 0));

            Check("an unrelated name is rejected",
                !LiveKernelCodes.TryParseDumpName("MEMORY.DMP", out bucket, out when));
            Check("a bad date is rejected",
                !LiveKernelCodes.TryParseDumpName("WATCHDOG-20261399-2203.dmp", out bucket, out when));
            Check("a null name is rejected",
                !LiveKernelCodes.TryParseDumpName(null, out bucket, out when));

            // The dump filename is Gregorian even when Windows is set to another
            // calendar, which is why Culture.UseInvariant exists.
            Check("the year is read as Gregorian, not Buddhist era", when.Year != 2569);

            Check("a known code is described",
                LiveKernelCodes.Describe(0x141, "WATCHDOG").IndexOf("VIDEO_ENGINE_TIMEOUT",
                    StringComparison.Ordinal) >= 0);
            Check("an unknown code falls back to its bucket",
                LiveKernelCodes.Describe(0x1a8, "WATCHDOG").IndexOf("graphics watchdog",
                    StringComparison.OrdinalIgnoreCase) >= 0);
            Check("an unknown code with no bucket claims nothing",
                LiveKernelCodes.Describe(0x999, "").IndexOf("not documented",
                    StringComparison.OrdinalIgnoreCase) >= 0);
        }

        private static void WerDeduplication()
        {
            // Windows Error Reporting retries the same dump for months. Three reports
            // of one dump must collapse to one incident, dated from the filename
            // rather than from any of the report times.
            var events = new List<Ev2>();
            events.Add(Wer(new DateTime(2026, 11, 4, 22, 3, 39), 0x141, "WATCHDOG-20261104-2203.dmp"));
            events.Add(Wer(new DateTime(2026, 11, 5, 9, 37, 1), 0x141, "WATCHDOG-20261104-2203.dmp"));
            events.Add(Wer(new DateTime(2026, 11, 5, 11, 42, 13), 0x141, "WATCHDOG-20261104-2203.dmp"));

            List<LiveKernelIncident> one = LiveKernelCodes.FromWerEvents(events);
            Check("three retries of one dump collapse to one incident", one.Count == 1);
            if (one.Count == 1)
            {
                Check("the retry count is kept", one[0].ReportCount == 3);
                Check("the incident is dated from the dump, not the report",
                    one[0].WhenLocal == new DateTime(2026, 11, 4, 22, 3, 0));
                Check("the code is read", one[0].Code == 0x141);
                Check("a single-dump report is not marked ambiguous", !one[0].CodeAmbiguous);
            }

            // Two dumps in one report: both are recorded, and the shared code is
            // flagged as ambiguous because it may belong to only one of them.
            var multi = new List<Ev2>();
            multi.Add(Wer(new DateTime(2026, 11, 5, 9, 37, 1), 0x141,
                "WATCHDOG-20261104-2203.dmp", "WATCHDOG-20261104-2247.dmp"));
            List<LiveKernelIncident> two = LiveKernelCodes.FromWerEvents(multi);
            Check("a report naming two dumps yields two incidents", two.Count == 2);
            if (two.Count == 2)
            {
                Check("a multi-dump code is flagged ambiguous",
                    two[0].CodeAmbiguous && two[1].CodeAmbiguous);
                Check("incidents come back oldest first",
                    two[0].WhenLocal < two[1].WhenLocal);
            }

            // A later single-dump report should win over the ambiguous guess.
            var refined = new List<Ev2>(multi);
            refined.Add(Wer(new DateTime(2026, 11, 5, 10, 0, 0), 0x1a8, "WATCHDOG-20261104-2247.dmp"));
            List<LiveKernelIncident> sharpened = LiveKernelCodes.FromWerEvents(refined);
            LiveKernelIncident later = Find(sharpened, "WATCHDOG-20261104-2247.dmp");
            Check("a single-dump report overrides an ambiguous code",
                later != null && later.Code == 0x1a8 && !later.CodeAmbiguous);

            // One report, one count - however many times it names the same file.
            //
            // A real WER message mentions a dump more than once: once in the bucket
            // line and again in the list of files it uploaded. Counting matches
            // instead of distinct names turned a single report into two, and
            // ReportCount is exactly the number that says whether a dump is being
            // re-reported from months ago or something is failing now.
            var twice = new Ev2();
            twice.TimeLocal = new DateTime(2026, 11, 5, 9, 37, 1);
            twice.Provider = "Windows Error Reporting";
            twice.Id = 1001;
            twice.Message =
                "Fault bucket LKD_0x141_Tdr:6_IMAGE_nvlddmkm.sys, type 0\r\n" +
                "Event Name: LiveKernelEvent\r\n" +
                "P1: 141\r\n" +
                "Attached files:\r\n" +
                @"\\?\C:\WINDOWS\LiveKernelReports\WATCHDOG\WATCHDOG-20261104-2203.dmp" + "\r\n" +
                "These files may be available here:\r\n" +
                @"\\?\C:\WINDOWS\LiveKernelReports\WATCHDOG\WATCHDOG-20261104-2203.dmp" + "\r\n";
            twice.FirstLine = EventLogx.FirstLine(twice.Message);

            var once = new List<Ev2>();
            once.Add(twice);
            List<LiveKernelIncident> counted = LiveKernelCodes.FromWerEvents(once);
            Check("a report naming one dump twice yields one incident", counted.Count == 1);
            if (counted.Count == 1)
            {
                Check("a report naming one dump twice counts as one report",
                      counted[0].ReportCount == 1);
                Check("naming one dump twice does not make the code ambiguous",
                      !counted[0].CodeAmbiguous);
            }

            // And the retry count still accumulates across separate reports.
            var twiceThenAgain = new List<Ev2>(once);
            twiceThenAgain.Add(Wer(new DateTime(2026, 11, 6, 8, 0, 0), 0x141, "WATCHDOG-20261104-2203.dmp"));
            List<LiveKernelIncident> acc = LiveKernelCodes.FromWerEvents(twiceThenAgain);
            Check("retries across separate reports still add up",
                  acc.Count == 1 && acc[0].ReportCount == 2);

            // Reports with no LiveKernelEvent in them are ignored entirely.
            var noise = new List<Ev2>();
            Ev2 appCrash = Wer(new DateTime(2026, 11, 3, 23, 52, 50), 0, "");
            appCrash.Message = "Fault bucket 1234, type 4\nEvent Name: APPCRASH\nP1: blender.exe";
            noise.Add(appCrash);
            Check("non-LiveKernelEvent reports are ignored",
                LiveKernelCodes.FromWerEvents(noise).Count == 0);
        }

        /// <summary>
        /// Step 4 is the step that destroys unsaved work, and it acts on a pid taken
        /// from a sample seconds earlier. These hold the last check in place.
        /// </summary>
        private static void KillGuardRefusals()
        {
            System.Diagnostics.Process self = System.Diagnostics.Process.GetCurrentProcess();
            string myName = self.ProcessName;
            var none = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            Check("the watchdog refuses to kill itself",
                  KillGuard.WhyNotKillable(self.Id, myName, none) != null);
            Check("system pids are refused", KillGuard.WhyNotKillable(4, "System", none) != null);
            Check("pid 0 is refused", KillGuard.WhyNotKillable(0, "Idle", none) != null);

            // A pid nobody is using. Scan upward from a high number so the test does
            // not depend on a particular one being free.
            int freePid = 0;
            for (int candidate = 999000; candidate < 999400; candidate += 4)
            {
                try { using (System.Diagnostics.Process.GetProcessById(candidate)) { } }
                catch (ArgumentException) { freePid = candidate; break; }
                catch (Exception) { }
            }
            Check("a pid that no longer exists is refused",
                  freePid == 0 || KillGuard.WhyNotKillable(freePid, "anything", none) != null);

            // A real process of our own, so the answer can be checked in both
            // directions. Without the positive case a guard that refused everything
            // would pass every check here - and a step 4 that never kills anything is
            // a broken rung, not a safe one.
            System.Diagnostics.Process child = null;
            try
            {
                var psi = new System.Diagnostics.ProcessStartInfo("cmd.exe", "/c ping -n 30 127.0.0.1");
                psi.UseShellExecute = false;
                psi.CreateNoWindow = true;
                psi.RedirectStandardOutput = true;
                child = System.Diagnostics.Process.Start(psi);

                string liveName = child.ProcessName;

                Check("a pid that is still what was sampled is allowed",
                      KillGuard.WhyNotKillable(child.Id, liveName, none) == null);

                Check("a pid whose process is no longer the sampled one is refused",
                      KillGuard.WhyNotKillable(child.Id, "something-else-entirely", none) != null);

                string why = KillGuard.WhyNotKillable(child.Id, "something-else-entirely", none);
                Check("the refusal says the pid was reused",
                      why != null && why.IndexOf("reused", StringComparison.OrdinalIgnoreCase) >= 0);

                // The never-kill list is applied to the name the process has now, not
                // the one that was sampled - which is the whole point of re-reading it.
                var protectedNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                protectedNames.Add(liveName);
                Check("a live name on the never-kill list is refused",
                      KillGuard.WhyNotKillable(child.Id, liveName, protectedNames) != null);
            }
            catch (Exception ex)
            {
                Check("could start a child process to test the kill guard against: " +
                      Logx.Describe(ex), false);
            }
            finally
            {
                if (child != null)
                {
                    try { if (!child.HasExited) child.Kill(); } catch (Exception) { }
                    try { child.Dispose(); } catch (Exception) { }
                }
            }
        }

        /// <summary>
        /// The kill switch, which until now nothing tested.
        ///
        /// An outside reviewer inverted the DISABLE check in Governor.CheckArmed,
        /// rebuilt, and this suite still reported every check passing. The brake
        /// is the one control a person reaches for when the machine is already
        /// misbehaving; it cannot be the part with no coverage.
        /// </summary>
        private static void KillSwitchIsChecked()
        {
            Config cfg = Config.Defaults();
            DateTime now = DateTime.UtcNow;

            string dir = Path.Combine(Path.GetTempPath(), "cp-selftest-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dir);
            string savedRoot = Paths.RootOverride;
            // Put the suite's own sandbox back afterwards, not the real file: the
            // run ends by asserting that the live state was never the target.
            string savedState = StateStore.CurrentPath;
            try
            {
                Paths.RootOverride = dir;
                StateStore.RedirectTo(Path.Combine(dir, "state.json"));

                var gov = new Governor(StateStore.Load());

                Check("with no DISABLE file the ladder is armed", gov.CheckArmed(cfg, now).Allowed);
                Check("and ArmedNow agrees", gov.ArmedNow(cfg));

                File.WriteAllText(Paths.DisableFile, "");
                Check("creating DISABLE disarms the ladder", !gov.CheckArmed(cfg, now).Allowed);
                Check("and ArmedNow sees it immediately", !gov.ArmedNow(cfg));
                Check("the reason names the file",
                      gov.CheckArmed(cfg, now).Reason.IndexOf("DISABLE", StringComparison.OrdinalIgnoreCase) >= 0);

                File.Delete(Paths.DisableFile);
                Check("removing DISABLE arms it again", gov.CheckArmed(cfg, now).Allowed);
            }
            finally
            {
                Paths.RootOverride = savedRoot;
                StateStore.RedirectTo(savedState);
                try { Directory.Delete(dir, true); } catch (Exception) { }
            }
        }

        /// <summary>
        /// A reboot timestamp in the future must not count against the limits.
        ///
        /// The old query had a lower bound only, so one such entry satisfied both
        /// the hourly and the daily window and kept satisfying them - taking the
        /// automatic reboot away and never giving it back. The comment above the
        /// old test said it must not count the future; the test never tried one.
        /// </summary>
        private static void RebootWindowBounds()
        {
            DateTime now = DateTime.UtcNow;

            var st = new WatchdogState();
            st.RebootsUtc.Add(now.AddMinutes(-10));
            st.RebootsUtc.Add(now.AddHours(1));      // the future one

            Check("a future reboot is not counted in the last hour",
                  st.RebootsBetween(now.AddHours(-1), now) == 1);
            Check("a future reboot is not counted in the last day",
                  st.RebootsBetween(now.AddDays(-1), now) == 1);
            Check("the unbounded query still counts it, which is why nothing safety-critical uses it",
                  st.RebootsSince(now.AddHours(-1)) == 2);

            Check("pruning removes the future entry", st.PruneFuture(now) == 1);
            Check("and leaves the real one", st.RebootsUtc.Count == 1);

            var edge = new WatchdogState();
            edge.RebootsUtc.Add(now);
            Check("a reboot recorded right now still counts",
                  edge.RebootsBetween(now.AddHours(-1), now) == 1);
            Check("a few seconds of clock jitter is not treated as the future",
                  edge.PruneFuture(now.AddSeconds(-2)) == 0);
        }

        /// <summary>
        /// Config values that are the wrong shape must not quietly become
        /// instructions. "neverKill": "dwm" used to clear every soft protection,
        /// and waitSeconds accepted int.MaxValue, which parked the ladder for
        /// sixty-eight years on whichever rung it had reached.
        /// </summary>
        private static void ConfigValidation()
        {
            string dir = Path.Combine(Path.GetTempPath(), "cp-selftest-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dir);
            try
            {
                string f = Path.Combine(dir, "config.json");

                File.WriteAllText(f, "{\"neverKill\": \"dwm\"}");
                Check("a string where neverKill wants a list keeps the defaults",
                      Config.Load(f).NeverKill.Contains("dwm"));

                File.WriteAllText(f, "{\"neverKill\": null}");
                Check("null for neverKill keeps the defaults", Config.Load(f).NeverKill.Contains("dwm"));

                File.WriteAllText(f, "{\"neverKill\": {}}");
                Check("an object for neverKill keeps the defaults", Config.Load(f).NeverKill.Contains("dwm"));

                File.WriteAllText(f, "{\"neverKill\": []}");
                Config empty = Config.Load(f);
                Check("an explicit empty list still means what it says", !empty.NeverKill.Contains("dwm"));
                Check("and the kill floor survives it", empty.NeverKill.Contains("lsass"));

                File.WriteAllText(f, "{\"ladder\":{\"step1_beepAndLog\":{\"waitSeconds\":2147483647}}}");
                Check("waitSeconds is clamped at the top",
                      Config.Load(f).Step1BeepAndLog.WaitSeconds == LadderStepConfig.MaxWaitSeconds);

                File.WriteAllText(f, "{\"ladder\":{\"step1_beepAndLog\":{\"waitSeconds\":-5}}}");
                Check("and at the bottom",
                      Config.Load(f).Step1BeepAndLog.WaitSeconds == LadderStepConfig.MinWaitSeconds);

                // The reload that metadata missed: Observe and Recover are the same
                // length, so a mode switch leaves the file byte-count unchanged.
                File.WriteAllText(f, "{\"mode\":\"Observe\"}");
                DateTime stamp = File.GetLastWriteTimeUtc(f);
                var watcher = new ConfigWatcher(f);
                Check("the watcher starts on what the file says", watcher.Current.Mode == WatchdogMode.Observe);

                File.WriteAllText(f, "{\"mode\":\"Recover\"}");
                File.SetLastWriteTimeUtc(f, stamp);   // same length, same timestamp
                Check("a same-length edit with an unchanged timestamp is still noticed", watcher.Refresh());
                Check("and the new mode is the one in the file", watcher.Current.Mode == WatchdogMode.Recover);
            }
            finally
            {
                try { Directory.Delete(dir, true); } catch (Exception) { }
            }
        }

        /// <summary>
        /// rollback.json is writable by anyone who can write ProgramData, and
        /// rollback runs elevated. Only the values this program manages may be
        /// touched, whatever the file says.
        /// </summary>
        private static void RollbackAllowlist()
        {
            Check("a value Crash_protect hardens is managed",
                  Hardening.IsManaged(@"SYSTEM\CurrentControlSet\Control\CrashControl", "CrashDumpEnabled"));
            Check("one it only touches with -Tdr is still managed",
                  Hardening.IsManaged(@"SYSTEM\CurrentControlSet\Control\GraphicsDrivers", "TdrDelay"));
            Check("one it only touches with -NoFastStartup is still managed",
                  Hardening.IsManaged(@"SYSTEM\CurrentControlSet\Control\Session Manager\Power", "HiberbootEnabled"));
            Check("case does not matter",
                  Hardening.IsManaged(@"system\currentcontrolset\control\crashcontrol", "crashdumpenabled"));

            Check("disabling UAC is not something it manages",
                  !Hardening.IsManaged(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA"));
            Check("nor a service's ImagePath",
                  !Hardening.IsManaged(@"SYSTEM\CurrentControlSet\Services\AnyService", "ImagePath"));
            Check("nor the right key with the wrong value name",
                  !Hardening.IsManaged(@"SYSTEM\CurrentControlSet\Control\CrashControl", "SomethingElse"));
            Check("nor an empty key", !Hardening.IsManaged("", "CrashDumpEnabled"));
            Check("nor an empty name",
                  !Hardening.IsManaged(@"SYSTEM\CurrentControlSet\Control\CrashControl", ""));
            Check("nor null", !Hardening.IsManaged(null, null));

            // The decision Rollback actually makes, not just the lookup behind it.
            // Testing only IsManaged let a mutation that deleted the check from
            // the caller pass the whole suite.
            var ok = new Dictionary<string, object>();
            ok["key"] = @"SYSTEM\CurrentControlSet\Control\CrashControl";
            ok["name"] = "CrashDumpEnabled";
            ok["had"] = true;
            ok["value"] = 3;
            Check("a genuine entry is rolled back", Hardening.WhyNotRollbackable(ok) == null);

            var uac = new Dictionary<string, object>();
            uac["key"] = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
            uac["name"] = "EnableLUA";
            uac["had"] = true;
            uac["value"] = 0;
            Check("an entry that would disable UAC is refused",
                  Hardening.WhyNotRollbackable(uac) != null);

            var del = new Dictionary<string, object>();
            del["key"] = @"SYSTEM\CurrentControlSet\Services\Dnscache";
            del["name"] = "ImagePath";
            del["had"] = false;
            Check("an entry that would delete another service's ImagePath is refused",
                  Hardening.WhyNotRollbackable(del) != null);

            var blank = new Dictionary<string, object>();
            blank["key"] = "";
            blank["name"] = "";
            Check("an entry with no key or name is refused", Hardening.WhyNotRollbackable(blank) != null);
            Check("a null entry is refused", Hardening.WhyNotRollbackable(null) != null);

            // And the loop that acts on them: a writer and a remover that only
            // record what they were asked to do, so the test sees exactly what
            // would have reached the registry.
            var written = new List<string>();
            var deleted = new List<string>();
            Action<string, string, int> fakeWrite = delegate(string k, string n, int v)
            {
                written.Add(k + "|" + n + "|" + v.ToString(CultureInfo.InvariantCulture));
            };
            Action<string, string> fakeDelete = delegate(string k, string n) { deleted.Add(k + "|" + n); };

            int[] counts = Hardening.ApplyRollbackEntries(new object[] { ok, uac, del, blank }, fakeWrite, fakeDelete);

            Check("only the genuine entry was written", written.Count == 1);
            Check("and it was the one Crash_protect manages",
                  written.Count == 1 && written[0].IndexOf("CrashDumpEnabled", StringComparison.Ordinal) >= 0);
            Check("nothing was deleted", deleted.Count == 0);
            Check("the UAC entry never reached the registry",
                  written.Find(delegate(string w) { return w.IndexOf("EnableLUA", StringComparison.Ordinal) >= 0; }) == null);
            Check("the ImagePath deletion never reached the registry",
                  deleted.Find(delegate(string w) { return w.IndexOf("ImagePath", StringComparison.Ordinal) >= 0; }) == null);
            Check("the three bad entries were counted as refused", counts[2] == 3);
            Check("and one was restored", counts[0] == 1);
        }

        /// <summary>
        /// FlightReader.Tail with a count of zero or less. RemoveRange(0, count+1)
        /// on a list that short throws, and nothing here used to ask.
        /// </summary>
        private static void FlightTailBounds()
        {
            string dir = Path.Combine(Path.GetTempPath(), "cp-selftest-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dir);
            string savedRoot = Paths.RootOverride;
            try
            {
                Paths.RootOverride = dir;
                Directory.CreateDirectory(Paths.FlightDir);

                string today = Paths.FlightFileFor(DateTime.Now);
                var sb = new System.Text.StringBuilder();
                for (int i = 0; i < 5; i++)
                {
                    var s2 = new FlightSample();
                    s2.Utc = DateTime.UtcNow.AddSeconds(-5 + i);
                    s2.ProbeSeq = i;
                    sb.AppendLine(s2.ToJsonLine());
                }
                File.WriteAllText(today, sb.ToString());

                Check("Tail(0) returns nothing instead of throwing", FlightReader.Tail(0).Count == 0);
                Check("Tail(-1) returns nothing instead of throwing", FlightReader.Tail(-1).Count == 0);
                Check("Tail(int.MinValue) returns nothing instead of throwing",
                      FlightReader.Tail(int.MinValue).Count == 0);
                Check("Tail(1) returns one line", FlightReader.Tail(1).Count == 1);
                Check("Tail(3) returns three", FlightReader.Tail(3).Count == 3);
                Check("asking for more than exists returns what exists",
                      FlightReader.Tail(500).Count == 5);
                Check("Tail(1) returns the newest line",
                      FlightReader.Tail(1)[0].IndexOf("\"seq\":4", StringComparison.Ordinal) >= 0);
            }
            finally
            {
                Paths.RootOverride = savedRoot;
                try { Directory.Delete(dir, true); } catch (Exception) { }
            }
        }

        /// <summary>
        /// An event in the last 90 seconds of a session belongs to that session,
        /// not to the boot that follows it.
        /// </summary>
        private static void SessionBoundaries()
        {
            var r = new AnalysisResult();

            var one = new BootSession();
            one.StartLocal = new DateTime(2026, 12, 1, 10, 0, 0);
            one.EndLocal = new DateTime(2026, 12, 1, 11, 0, 0);
            r.Sessions.Add(one);

            var two = new BootSession();
            two.StartLocal = new DateTime(2026, 12, 1, 11, 0, 0);
            two.EndLocal = new DateTime(2026, 12, 1, 12, 0, 0);
            r.Sessions.Add(two);

            Check("an event 50s before a session ends belongs to that session",
                  Analyzer.SessionContainingForTest(r, one.EndLocal.Value.AddSeconds(-50)) == one);
            Check("an event in the middle belongs to its session",
                  Analyzer.SessionContainingForTest(r, new DateTime(2026, 12, 1, 10, 30, 0)) == one);
            Check("an event just after a session starts belongs to it",
                  Analyzer.SessionContainingForTest(r, two.StartLocal.AddSeconds(1)) == two);
            Check("the boot burst just before a session start still attaches to it",
                  Analyzer.SessionContainingForTest(r, one.StartLocal.AddSeconds(-30)) == one);
        }

        private static LiveKernelIncident Find(List<LiveKernelIncident> list, string dump)
        {
            foreach (LiveKernelIncident k in list)
            {
                if (string.Equals(k.DumpFile, dump, StringComparison.OrdinalIgnoreCase)) return k;
            }
            return null;
        }

        /// <summary>Builds a WER Application-log record in the shape Windows writes.</summary>
        private static Ev2 Wer(DateTime when, int p1, params string[] dumps)
        {
            var e = new Ev2();
            e.TimeLocal = when;
            e.Provider = "Windows Error Reporting";
            e.Id = 1001;

            var sb = new System.Text.StringBuilder();
            sb.AppendLine("Fault bucket , type 0");
            sb.AppendLine("Event Name: LiveKernelEvent");
            sb.AppendLine("Response: Not available");
            sb.AppendLine();
            sb.AppendLine("Problem signature:");
            sb.AppendLine("P1: " + p1.ToString("x", CultureInfo.InvariantCulture));
            sb.AppendLine("P2: ffffa885a903b3d0");
            sb.AppendLine();
            sb.AppendLine("Attached files:");
            foreach (string d in dumps)
            {
                if (!string.IsNullOrEmpty(d))
                    sb.AppendLine(@"\\?\C:\WINDOWS\LiveKernelReports\WATCHDOG\" + d);
            }
            e.Message = sb.ToString();
            e.FirstLine = EventLogx.FirstLine(e.Message);
            return e;
        }

        private static void GpuInstanceParsing()
        {
            GpuEngineSample s;

            Check("a GPU engine instance name parses",
                GpuSampler.TryParseInstance(
                    "pid_2388_luid_0x00000000_0x000125F1_phys_0_eng_0_engtype_3D", out s));
            Check("the pid is read", s.Pid == 2388);
            Check("the luid is read", s.Luid == "0x00000000_0x000125F1");
            Check("the engine index is read", s.Engine == 0);
            Check("the engine type is read", s.EngineType == "3D");

            Check("a multi-word engine type parses",
                GpuSampler.TryParseInstance(
                    "pid_4_luid_0x00000000_0x000125F1_phys_0_eng_1_engtype_VideoDecode", out s));
            Check("the multi-word engine type is read", s.EngineType == "VideoDecode");

            Check("a second physical engine is read",
                GpuSampler.TryParseInstance(
                    "pid_900_luid_0x00000000_0x0000ABCD_phys_1_eng_3_engtype_Copy", out s)
                && s.Engine == 3);

            Check("a non-GPU instance name is rejected",
                !GpuSampler.TryParseInstance("_Total", out s));
            Check("a truncated name is rejected",
                !GpuSampler.TryParseInstance("pid_2388_luid_0x0", out s));
            Check("a non-numeric pid is rejected",
                !GpuSampler.TryParseInstance(
                    "pid_xx_luid_0x00000000_0x000125F1_phys_0_eng_0_engtype_3D", out s));

            // Aggregation must attribute the busiest engine, not the last one seen.
            var samples = new List<GpuEngineSample>();
            samples.Add(Engine(100, "3D", 5.0));
            samples.Add(Engine(100, "Copy", 40.0));
            samples.Add(Engine(100, "VideoDecode", 2.0));
            List<GpuProcessUsage> byProc = GpuSampler.ByProcess(samples, 5);
            Check("per-process totals add up", byProc.Count == 1 && Near(byProc[0].Total, 47.0));
            Check("the busiest engine is named, not the last one",
                byProc[0].TopEngineType == "Copy");

            // Sorting must put the heaviest consumer first, which is what step 4 kills.
            var two = new List<GpuEngineSample>();
            two.Add(Engine(1, "3D", 10.0));
            two.Add(Engine(2, "3D", 90.0));
            List<GpuProcessUsage> ordered = GpuSampler.ByProcess(two, 5);
            Check("the heaviest GPU consumer sorts first",
                ordered.Count == 2 && ordered[0].Pid == 2);
        }

        private static GpuEngineSample Engine(int pid, string type, double pct)
        {
            var s = new GpuEngineSample();
            s.Pid = pid;
            s.Luid = "0x00000000_0x000125F1";
            s.EngineType = type;
            s.Utilization = pct;
            return s;
        }

        // ---- config ------------------------------------------------------------

        private static void NeverKillList()
        {
            Config c = Config.Defaults();
            Check("the defaults protect dwm", c.NeverKill.Contains("dwm"));
            Check("the defaults protect csrss", c.NeverKill.Contains("csrss"));

            // Everything below goes through Config.Load and a real file, which is the
            // path a user's edit actually takes.

            // An empty list in config.json means "protect only the floor". That is a
            // different instruction from leaving the field out, and Load has to tell
            // them apart or the setting lies again.
            Config present = Config.Load(WriteTempConfig("{\"neverKill\":[]}"));
            Check("an explicit empty list drops the soft defaults", !present.NeverKill.Contains("dwm"));
            Check("an explicit empty list keeps the floor", present.NeverKill.Contains("csrss"));

            // The floor survives whatever the config says.
            foreach (string floor in Config.KillFloor)
                Check("the kill floor keeps " + floor, present.NeverKill.Contains(floor));

            // Matching must ignore case: process names come from Windows in any case.
            Check("the list matches regardless of case", present.NeverKill.Contains("LSASS"));

            Config nulled = Config.Load(WriteTempConfig("{\"neverKill\":null}"));
            Check("an explicit null list still leaves the floor", nulled.NeverKill.Contains("lsass"));

            Config absent = Config.Load(WriteTempConfig("{\"mode\":\"Observe\"}"));
            Check("leaving the field out keeps the soft defaults", absent.NeverKill.Contains("dwm"));

            Config replaced = Config.Load(WriteTempConfig("{\"neverKill\":[\"blender\"]}"));
            Check("a replacement list takes effect", replaced.NeverKill.Contains("blender"));
            Check("a replacement list drops what it omits", !replaced.NeverKill.Contains("explorer"));

            // Malformed JSON must fail safe: Observe mode, floor intact.
            Config broken = Config.Load(WriteTempConfig("{ this is not json"));
            Check("malformed config falls back to Observe", broken.Mode == WatchdogMode.Observe);
            Check("malformed config keeps the floor", broken.NeverKill.Contains("winlogon"));

            try { System.IO.File.Delete(TempConfigPath()); } catch (Exception) { }
        }

        private static string TempConfigPath()
        {
            return System.IO.Path.Combine(System.IO.Path.GetTempPath(),
                "crashprotect-selftest-config.json");
        }

        private static string WriteTempConfig(string json)
        {
            string path = TempConfigPath();
            System.IO.File.WriteAllText(path, json);
            return path;
        }

        // ---- privileges --------------------------------------------------------

        /// <summary>
        /// Exercises the token marshalling that the reboot step depends on.
        ///
        /// Step 5 enables SeShutdownPrivilege before asking Windows to restart, and
        /// that is the one code path that cannot be rehearsed - trying it for real
        /// reboots the machine. The risk in it is not the logic but the hand-written
        /// TOKEN_PRIVILEGES layout: get the struct size wrong and the call fails in a
        /// way nothing would notice until the day it was needed.
        /// </summary>
        private static void Privileges()
        {
            Check("TOKEN_PRIVILEGES marshals to the size Windows expects",
                System.Runtime.InteropServices.Marshal.SizeOf(typeof(Native.TOKEN_PRIVILEGES)) == 16);

            // An interactive account holds SeShutdownPrivilege, so a true result here
            // proves the whole call sequence works end to end.
            Check("SeShutdownPrivilege can be enabled",
                Native.EnablePrivilege(Native.SE_SHUTDOWN_NAME));

            // A name Windows does not know must be refused, not throw.
            Check("an unknown privilege name is refused without throwing",
                !Native.EnablePrivilege("SeNotARealPrivilege"));

            Check("uptime is readable and sane", Native.SystemUptime().TotalSeconds > 0);

            long avail, total;
            double frac = Native.FreeMemoryFraction(out avail, out total);
            Check("memory is readable", frac > 0 && frac <= 1 && total > 0 && avail > 0);

            InteropStringMarshalling();
        }

        /// <summary>
        /// Every interop struct with a string field must marshal as Unicode.
        ///
        /// This guards the worst bug found in this project. STARTUPINFO was declared
        /// without a CharSet, so its strings marshalled as ANSI while
        /// CreateProcessAsUserW read them as UTF-16. lpDesktop arrived as garbage, the
        /// agent could not attach to a window station and died with
        /// ERROR_DLL_INIT_FAILED before running any of its own code - yet
        /// CreateProcessAsUser still returned success, so the service believed it had
        /// started its own eyes. Nothing in the ordinary test suite could see it; it
        /// took a run as LocalSystem to surface.
        ///
        /// The check is by reflection so it covers any such struct added later, and it
        /// costs nothing to run.
        /// </summary>
        private static void InteropStringMarshalling()
        {
            const System.Reflection.BindingFlags All =
                System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.NonPublic |
                System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.Instance;

            var checkedTypes = new List<Type>();

            // Only structs that are actually handed to a native function matter. A
            // plain data struct with string fields - GpuEngineSample, say - is never
            // marshalled and its CharSet is irrelevant, so the set is built from the
            // P/Invoke signatures themselves rather than from "has a string in it".
            foreach (Type t in typeof(SessionLauncher).Assembly.GetTypes())
            {
                foreach (System.Reflection.MethodInfo m in t.GetMethods(All))
                {
                    if ((m.Attributes & System.Reflection.MethodAttributes.PinvokeImpl) == 0) continue;

                    foreach (System.Reflection.ParameterInfo p in m.GetParameters())
                    {
                        Type pt = p.ParameterType;
                        if (pt.IsByRef) pt = pt.GetElementType();
                        if (pt == null || !pt.IsValueType || pt.IsPrimitive || pt.IsEnum) continue;
                        if (checkedTypes.Contains(pt)) continue;
                        if (!HasStringField(pt)) continue;
                        checkedTypes.Add(pt);
                    }
                }
            }

            Check("found an interop struct with string fields to check", checkedTypes.Count > 0);

            foreach (Type t in checkedTypes)
            {
                Check(t.Name + " marshals its strings as Unicode",
                    t.StructLayoutAttribute != null &&
                    t.StructLayoutAttribute.CharSet == System.Runtime.InteropServices.CharSet.Unicode);
            }
        }

        private static bool HasStringField(Type t)
        {
            foreach (System.Reflection.FieldInfo f in t.GetFields(
                         System.Reflection.BindingFlags.Instance |
                         System.Reflection.BindingFlags.Public |
                         System.Reflection.BindingFlags.NonPublic))
            {
                if (f.FieldType == typeof(string)) return true;
            }
            return false;
        }

        /// <summary>
        /// A locked screen must never read as a hang.
        ///
        /// Windows gives the input desktop to Winlogon for the lock screen and for
        /// UAC, and the agent then cannot read the screen. Without this the heartbeat
        /// simply stops for as long as the screen stays locked, the detector calls it
        /// a wedged desktop after fifteen seconds, and Recover mode kills dwm, resets
        /// the GPU and reboots a machine whose owner only walked away.
        /// </summary>
        private static void LockedScreenIsNotAHang()
        {
            DateTime now = DateTime.UtcNow;

            var blocked = new HeartbeatSnapshot();
            blocked.Present = true;
            blocked.DesktopBlockedUtc = now.AddSeconds(-1);
            Check("a desktop blocked a second ago counts as blocked", blocked.DesktopBlocked(now));

            blocked.DesktopBlockedUtc = now.AddSeconds(-30);
            Check("a desktop blocked 30s ago no longer counts", !blocked.DesktopBlocked(now));

            blocked.DesktopBlockedUtc = DateTime.MinValue;
            Check("never-blocked does not count as blocked", !blocked.DesktopBlocked(now));

            // The whole point: stamps frozen long past the stall threshold, which on
            // its own is the "heartbeat stale" signature, must not be a hang while the
            // desktop is out of reach.
            var locked = new HeartbeatSnapshot();
            locked.Present = true;
            locked.AgentPid = System.Diagnostics.Process.GetCurrentProcess().Id;  // "alive"
            locked.LastGoodUtc = now.AddMinutes(-10);
            locked.ProbeEnterUtc = now.AddMinutes(-10);
            locked.ProbeSeq = 42;
            locked.DesktopBlockedUtc = now.AddSeconds(-1);
            locked.PumpAliveUtc = now.AddSeconds(-1);   // the process runs fine; only the desktop is away

            Config cfg = Config.Defaults();
            var sample = new FlightSample();
            sample.DwmResponding = true;
            var detector = new HangDetector(null);

            bool everStalled = false;
            for (int i = 0; i < cfg.ConsecutiveStallSamples + 10; i++)
            {
                HangVerdict v = detector.Evaluate(cfg, locked, now.AddSeconds(i), sample);
                // Keep the block fresh, as a real lock screen would.
                locked.DesktopBlockedUtc = now.AddSeconds(i);
                locked.PumpAliveUtc = now.AddSeconds(i);
                if (v.Stalled || v.Confirmed) { everStalled = true; break; }
            }
            Check("a locked screen never reads as a hang, however long it lasts", !everStalled);

            // The same locked screen with dwm no longer answering the service.
            //
            // This guard used to be reachable around: the dwm check runs outside the
            // chain the guard sits in, so it reached its own verdict after the lock
            // screen had already explained the silence. A screen locked for a while
            // is exactly when dwm goes idle, so the two arrive together, and the
            // ladder would have run on a machine whose owner only walked away.
            var lockedDarkDwm = new FlightSample();
            lockedDarkDwm.DwmResponding = false;

            var dLock = new HangDetector(null);
            bool lockedStalled = false;
            for (int i = 0; i < cfg.ConsecutiveStallSamples + 20; i++)
            {
                locked.DesktopBlockedUtc = now.AddSeconds(i);
                locked.PumpAliveUtc = now.AddSeconds(i);
                HangVerdict v = dLock.Evaluate(cfg, locked, now.AddSeconds(i), lockedDarkDwm);
                if (v.Stalled || v.Confirmed) { lockedStalled = true; break; }
            }
            Check("a locked screen is not a hang even when dwm stops answering too",
                  !lockedStalled);

            // And once the screen unlocks and the probe starts failing to run for real,
            // detection has to come back.
            var wedged = new HeartbeatSnapshot();
            wedged.Present = true;
            wedged.AgentPid = System.Diagnostics.Process.GetCurrentProcess().Id;
            wedged.LastGoodUtc = now.AddMinutes(-10);
            wedged.ProbeEnterUtc = now.AddSeconds(-1);     // entered, never came back
            wedged.ProbeSeq = 42;
            wedged.DesktopBlockedUtc = DateTime.MinValue;  // desktop is ours again
            wedged.PumpAliveUtc = now.AddSeconds(-1);      // the process is running, the UI thread is not

            var d2 = new HangDetector(null);
            HangVerdict w = d2.Evaluate(cfg, wedged, now, sample);
            Check("a real wedge is still detected once the desktop is reachable", w.Stalled);
        }

        /// <summary>
        /// The 2026-11-17 regression.
        ///
        /// At 14:07:52 the lid closed, Modern Standby suspended the agent, and the
        /// heartbeat froze for 245 seconds. Every guard that existed read healthy:
        /// the pid was alive, the desktop was reachable (the agent could no longer
        /// say otherwise), and dwm answered the service's message throughout.
        /// Fifteen samples later Recover mode killed dwm, reset both GPUs and
        /// rebooted a machine with nothing wrong with it.
        ///
        /// A suspended process and a wedged desktop differ in exactly one way that
        /// session 0 can observe: whether the process is still being scheduled.
        /// These checks hold that distinction in place.
        /// </summary>
        private static void SuspendedProcessIsNotAHang()
        {
            DateTime now = DateTime.UtcNow;
            Config cfg = Config.Defaults();

            // --- the measurement itself ------------------------------------------
            // The lead is pump-minus-heartbeat, never pump-minus-now: a suspension
            // freezes both stamps together whatever the clock says afterwards.
            var hb = new HeartbeatSnapshot();
            hb.Present = true;

            hb.LastGoodUtc = now.AddSeconds(-200);
            hb.PumpAliveUtc = now.AddSeconds(-200);
            Check("stamps frozen in the same instant show no lead, 200s later",
                  !hb.PumpOutlivedHeartbeat(cfg.UiStallSeconds));

            hb.LastGoodUtc = now.AddSeconds(-200);
            hb.PumpAliveUtc = now.AddSeconds(-197.8);   // the 11-06 00:34 mid-probe offset
            Check("a mid-probe freeze shows only its own small offset as lead",
                  !hb.PumpOutlivedHeartbeat(cfg.UiStallSeconds));

            hb.LastGoodUtc = now.AddSeconds(-200);
            hb.PumpAliveUtc = now.AddSeconds(-1);       // kept running the whole time
            Check("a pump thread that outlived the heartbeat shows a large lead",
                  hb.PumpOutlivedHeartbeat(cfg.UiStallSeconds));

            hb.PumpAliveUtc = DateTime.MinValue;
            Check("an agent that never stamped the pump field reads as not scheduled",
                  !hb.PumpOutlivedHeartbeat(cfg.UiStallSeconds));

            // --- 11-17 replayed, with the real numbers ---------------------------
            // Everything frozen together, the desktop reachable, dwm answering: the
            // exact state the machine was in when it rebooted itself.
            var lid = new HeartbeatSnapshot();
            lid.Present = true;
            lid.AgentPid = System.Diagnostics.Process.GetCurrentProcess().Id;
            lid.LastGoodUtc = now;
            lid.ProbeEnterUtc = now;
            lid.PumpAliveUtc = now;
            lid.ProbeSeq = 441;
            lid.SendMsgMs = 0;                            // last value written before the freeze
            lid.DesktopBlockedUtc = DateTime.MinValue;    // the agent could not report it

            var sample = new FlightSample();
            sample.DwmResponding = true;                  // dwm answered for all 245s

            var det = new HangDetector(null);
            bool everStalled = false;
            int maxStreak = 0;
            for (int i = 0; i < 250; i++)                 // the real freeze lasted 245s
            {
                HangVerdict v = det.Evaluate(cfg, lid, now.AddSeconds(i), sample);
                if (v.Streak > maxStreak) maxStreak = v.Streak;
                if (v.Stalled || v.Confirmed) { everStalled = true; break; }
            }
            Check("a lid closed for 245s never reads as a hang", !everStalled);
            Check("a lid closed for 245s never builds a streak", maxStreak == 0);

            // The same lid, with dwm no longer answering either.
            //
            // This is the case that needs the pump stamp and nothing else. On
            // 2026-11-17 dwm happened to keep answering for the whole 245s, so
            // requiring a corroborating signal would have been enough on its own -
            // but there is no reason to count on that. A display that has been
            // powered down can leave dwm just as idle as a wedged one looks, and
            // then the corroboration test passes and waves the ladder through.
            // Whether the process is being scheduled is the only question that
            // separates the two, so it has to be asked first and asked alone.
            var lidDarkDwm = new FlightSample();
            lidDarkDwm.DwmResponding = false;

            var det1b = new HangDetector(null);
            bool stalledWithDarkDwm = false;
            for (int i = 0; i < 250; i++)
            {
                HangVerdict v = det1b.Evaluate(cfg, lid, now.AddSeconds(i), lidDarkDwm);
                if (v.Stalled || v.Confirmed) { stalledWithDarkDwm = true; break; }
            }
            Check("a closed lid is not a hang even when dwm stops answering too",
                  !stalledWithDarkDwm);

            // --- suspended mid-probe --------------------------------------------
            // The trap: a process frozen between stamping ProbeEnter and stamping
            // LastGood keeps ProbeEnter permanently newer, which is the signature
            // StuckInsideProbe looks for. Only the order of the checks stops a closed
            // lid from reading as a blocked graphics call forever.
            var midProbe = new HeartbeatSnapshot();
            midProbe.Present = true;
            midProbe.AgentPid = System.Diagnostics.Process.GetCurrentProcess().Id;
            midProbe.LastGoodUtc = now.AddSeconds(-2.2);  // the 11-06 00:34 offset
            midProbe.ProbeEnterUtc = now;
            midProbe.PumpAliveUtc = now;
            midProbe.ProbeSeq = 441;
            midProbe.DesktopBlockedUtc = DateTime.MinValue;

            var det2 = new HangDetector(null);
            bool midStalled = false;
            for (int i = 0; i < 60; i++)
            {
                HangVerdict v = det2.Evaluate(cfg, midProbe, now.AddSeconds(i), sample);
                if (v.Stalled) { midStalled = true; break; }
            }
            Check("a process suspended mid-probe is not read as a blocked graphics call",
                  !midStalled);

            // --- the wedge must still be caught ---------------------------------
            // Same frozen heartbeat, but the pump thread keeps running and its send
            // to the agent's own window times out. That is a message loop that is not
            // pumping while the process is scheduled: a real wedge.
            var realWedge = new HeartbeatSnapshot();
            realWedge.Present = true;
            realWedge.AgentPid = System.Diagnostics.Process.GetCurrentProcess().Id;
            realWedge.LastGoodUtc = now.AddSeconds(-30);
            realWedge.ProbeEnterUtc = now.AddSeconds(-30);
            realWedge.ProbeSeq = 441;
            realWedge.SendMsgMs = -1;                     // the cross-thread send timed out
            realWedge.DesktopBlockedUtc = DateTime.MinValue;

            // Long enough to cover the detector's own warm-up: a freshly built
            // detector only starts counting the probe counter as stale from the
            // first sample it ever saw, so the streak cannot begin until that has
            // passed the threshold too. In the service this has always long since
            // elapsed; here it has to be waited out.
            var det3 = new HangDetector(null);
            bool caught = false;
            for (int i = 0; i < 60; i++)
            {
                realWedge.PumpAliveUtc = now.AddSeconds(i);   // the thread keeps running
                HangVerdict v = det3.Evaluate(cfg, realWedge, now.AddSeconds(i), sample);
                if (v.Confirmed) { caught = true; break; }
            }
            Check("a wedged message loop with a live pump thread is still confirmed", caught);

            // And via the session-0 signal alone, with no help from the agent.
            var dwmDead = new HeartbeatSnapshot();
            dwmDead.Present = true;
            dwmDead.AgentPid = System.Diagnostics.Process.GetCurrentProcess().Id;
            dwmDead.LastGoodUtc = now.AddSeconds(-30);
            dwmDead.ProbeEnterUtc = now.AddSeconds(-30);
            dwmDead.ProbeSeq = 441;
            dwmDead.SendMsgMs = 0;                        // the agent reports nothing wrong
            dwmDead.DesktopBlockedUtc = DateTime.MinValue;

            var deadDwm = new FlightSample();
            deadDwm.DwmResponding = false;                // measured entirely in session 0

            var det4 = new HangDetector(null);
            bool caughtByDwm = false;
            for (int i = 0; i < 60; i++)
            {
                dwmDead.PumpAliveUtc = now.AddSeconds(i);
                HangVerdict v = det4.Evaluate(cfg, dwmDead, now.AddSeconds(i), deadDwm);
                if (v.Confirmed) { caughtByDwm = true; break; }
            }
            Check("an unresponsive dwm confirms a stale heartbeat on its own", caughtByDwm);

            // --- and a bare stale heartbeat must NOT be enough -------------------
            // Scheduled, desktop reachable, its own message loop answering, dwm
            // answering: whatever stopped the timer, it is not a wedged desktop, and
            // rebooting would not fix it.
            var bare = new HeartbeatSnapshot();
            bare.Present = true;
            bare.AgentPid = System.Diagnostics.Process.GetCurrentProcess().Id;
            bare.LastGoodUtc = now.AddSeconds(-30);
            bare.ProbeEnterUtc = now.AddSeconds(-30);
            bare.ProbeSeq = 441;
            bare.SendMsgMs = 0;
            bare.DesktopBlockedUtc = DateTime.MinValue;

            var det5 = new HangDetector(null);
            bool bareStalled = false;
            for (int i = 0; i < 60; i++)
            {
                bare.PumpAliveUtc = now.AddSeconds(i);
                HangVerdict v = det5.Evaluate(cfg, bare, now.AddSeconds(i), sample);
                if (v.Stalled) { bareStalled = true; break; }
            }
            Check("a stale heartbeat with no corroborating signal is not a hang", !bareStalled);
        }

        // ---- report logic ------------------------------------------------------

        private static void SessionVerdicts()
        {
            // A dirty end with BugcheckCode 0 is the hard hang this tool exists for:
            // no blue screen, no dump, the log simply stops.
            var hang = new BootSession();
            hang.StartLocal = new DateTime(2026, 11, 4, 22, 6, 22);
            hang.EndLocal = new DateTime(2026, 11, 4, 22, 28, 55);
            hang.LastSignOfLifeLocal = new DateTime(2026, 11, 4, 22, 16, 47);
            hang.EndedDirty = true;
            hang.BugcheckCode = 0;
            Check("a dirty end with no bugcheck reads as a hard hang",
                hang.Verdict().IndexOf("HARD HANG", StringComparison.Ordinal) >= 0);
            Check("the silence is measured to the next boot",
                hang.SilenceBeforeEnd.HasValue &&
                Near(hang.SilenceBeforeEnd.Value.TotalSeconds, 12 * 60 + 8));

            // A real bugcheck must not be described as a hang; a dump should exist.
            var bsod = new BootSession();
            bsod.StartLocal = new DateTime(2026, 11, 4, 10, 0, 0);
            bsod.EndLocal = new DateTime(2026, 11, 4, 11, 0, 0);
            bsod.EndedDirty = true;
            bsod.BugcheckCode = 0x133;
            Check("a bugcheck reads as a blue screen",
                bsod.Verdict().IndexOf("BUGCHECK 0x133", StringComparison.Ordinal) >= 0);

            var clean = new BootSession();
            clean.StartLocal = new DateTime(2026, 11, 2, 10, 20, 0);
            clean.EndLocal = new DateTime(2026, 11, 2, 10, 31, 20);
            Check("a clean end reads as a clean shutdown",
                clean.Verdict().IndexOf("clean", StringComparison.Ordinal) >= 0);
            Check("a clean session reports no silence", !clean.SilenceBeforeEnd.HasValue);

            var running = new BootSession();
            running.StartLocal = DateTime.Now.AddHours(-3);
            Check("the current session reads as running", running.Verdict() == "running");
            Check("the current session is marked current", running.IsCurrent);

            // A last-alive stamp after the next boot would otherwise give a negative
            // silence; it must clamp to zero rather than print nonsense.
            var skewed = new BootSession();
            skewed.StartLocal = new DateTime(2026, 11, 4, 22, 0, 0);
            skewed.EndLocal = new DateTime(2026, 11, 4, 22, 10, 0);
            skewed.LastSignOfLifeLocal = new DateTime(2026, 11, 4, 22, 11, 0);
            skewed.EndedDirty = true;
            Check("a skewed timestamp cannot make silence negative",
                skewed.SilenceBeforeEnd.Value >= TimeSpan.Zero);
        }

        // ---- flight log --------------------------------------------------------

        private static void FlightRoundTrip()
        {
            var s = new FlightSample();
            s.Utc = new DateTime(2026, 11, 5, 7, 21, 10, 492, DateTimeKind.Utc);
            s.UptimeSeconds = 54326;
            s.CpuPercent = 4.5;
            s.MemAvailMB = 11425;
            s.HeartbeatPresent = true;
            s.HeartbeatAgeSec = 0.5;
            s.State = "idle";

            string line = s.ToJsonLine();
            Check("a flight line is a single JSON object",
                line.StartsWith("{", StringComparison.Ordinal) &&
                line.EndsWith("}", StringComparison.Ordinal) &&
                line.IndexOf('\n') < 0);

            DateTime back;
            Check("a flight line's timestamp reads back", FlightReader.TryStamp(line, out back));
            Check("the timestamp survives the round trip", back == s.Utc);

            // The reader skips half-written lines, which is what a power cut leaves.
            DateTime ignored;
            Check("a truncated line is rejected",
                !FlightReader.TryStamp("{\"ts\":\"2026-11-05T07:21:10", out ignored));

            // Text from a process name must not be able to break the line.
            var odd = new FlightSample();
            odd.Utc = s.Utc;
            odd.Note = "quote \" backslash \\ newline";
            string oddLine = odd.ToJsonLine();
            Check("quotes and backslashes in a note stay on one line",
                oddLine.IndexOf('\n') < 0 && oddLine.EndsWith("}", StringComparison.Ordinal));
            Check("the note is escaped, not dropped",
                oddLine.IndexOf("backslash", StringComparison.Ordinal) > 0);
        }

        // ---- plumbing ----------------------------------------------------------

        private static bool Near(double a, double b)
        {
            return Math.Abs(a - b) < 0.5;
        }

        private static void Check(string what, bool ok)
        {
            if (ok) { _passed++; return; }
            Failures.Add(what);
        }
    }
}
