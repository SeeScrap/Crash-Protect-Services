using System;
using System.IO;
using System.IO.MemoryMappedFiles;
using System.Security.AccessControl;
using System.Security.Principal;

namespace CrashProtect
{
    /// <summary>
    /// Shared-memory contract between the agent (writer, interactive session) and the
    /// service (reader, session 0).
    ///
    /// The agent records two timestamps per tick: <c>ProbeEnter</c> just before it
    /// calls into the graphics stack, and <c>LastGood</c> only after every probe has
    /// returned. The gap between them is what distinguishes the two failure modes
    /// that matter:
    ///
    ///   agent process gone        -> no pid, both stamps frozen
    ///   agent blocked in the GPU  -> ProbeEnter fresh, LastGood stale  &lt;= a real wedge
    ///   machine merely idle       -> both fresh, because the probe still completes
    ///
    /// All fields are 8-byte aligned longs, so each read and write is atomic on x64
    /// and no lock is needed across the process boundary.
    /// </summary>
    public static class Heartbeat
    {
        public const long Magic = 0x43505F48425F0002; // "CP_HB_" v2
        public const int Capacity = 256;

        public const int OffMagic = 0;
        public const int OffLastGood = 8;
        public const int OffProbeEnter = 16;
        public const int OffAgentPid = 24;
        public const int OffSessionId = 32;
        public const int OffDwmFlushMs = 40;
        public const int OffBitBltMs = 48;
        public const int OffSendMsgMs = 56;
        public const int OffFailures = 64;

        /// <summary>
        /// Stamped by the agent's pump-watcher thread at the top of every iteration,
        /// before the send that may block.
        ///
        /// This is the field that tells a wedge from a suspension. Both freeze the
        /// probe, and from session 0 they are indistinguishable without it: the
        /// process still exists, the input desktop still looks reachable, and the
        /// heartbeat simply stops. The one thing that differs is whether the process
        /// is being scheduled at all, and only a thread outside the message loop can
        /// answer that.
        ///
        /// On 2026-11-17 at 14:07:52 the lid closed, Modern Standby suspended the
        /// agent, and every existing guard read healthy: pid alive, desktop
        /// reachable, dwm answering. Fifteen samples later the ladder killed dwm,
        /// reset both GPUs and rebooted a machine that had nothing wrong with it.
        ///
        /// Offset 72 was a retired slot, reused here because the layout is a contract
        /// between two processes and this is the same size and alignment. An agent
        /// that predates this field never writes it, so it reads as zero, which means
        /// "not being scheduled" - detection goes quiet rather than firing wrongly.
        /// That is the right way round for mismatched binaries.
        /// </summary>
        public const int OffPumpAlive = 72;
        public const int OffProbeSeq = 80;
        /// <summary>
        /// When the agent last found the input desktop out of reach - the lock screen
        /// or a UAC prompt. While that is true the graphics probe cannot run, and its
        /// failure says nothing about whether the graphics stack is healthy.
        /// </summary>
        public const int OffDesktopBlocked = 88;

        /// <summary>
        /// Creates the global mapping. Only the service calls this: a normal user
        /// account lacks SeCreateGlobalPrivilege, so the agent could not create a
        /// name in the Global namespace itself. The DACL therefore has to hand write
        /// access back to interactive users explicitly.
        /// </summary>
        public static MemoryMappedFile CreateForService()
        {
            var security = new MemoryMappedFileSecurity();

            security.AddAccessRule(new AccessRule<MemoryMappedFileRights>(
                new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                MemoryMappedFileRights.FullControl, AccessControlType.Allow));

            security.AddAccessRule(new AccessRule<MemoryMappedFileRights>(
                new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                MemoryMappedFileRights.FullControl, AccessControlType.Allow));

            // Read + write so the agent can post heartbeats without elevation.
            security.AddAccessRule(new AccessRule<MemoryMappedFileRights>(
                new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null),
                MemoryMappedFileRights.ReadWrite, AccessControlType.Allow));

            MemoryMappedFile mmf;
            try
            {
                mmf = MemoryMappedFile.CreateNew(Paths.HeartbeatMapName, Capacity,
                        MemoryMappedFileAccess.ReadWrite, MemoryMappedFileOptions.None,
                        security, HandleInheritability.None);
            }
            catch (IOException)
            {
                // A previous instance left the section behind; reuse it.
                mmf = MemoryMappedFile.OpenExisting(Paths.HeartbeatMapName,
                        MemoryMappedFileRights.ReadWrite);
            }

            using (var acc = mmf.CreateViewAccessor(0, Capacity))
            {
                acc.Write(OffMagic, Magic);
            }
            return mmf;
        }

        /// <summary>Opens the mapping the service published. Returns null until it exists.</summary>
        public static MemoryMappedFile TryOpen(MemoryMappedFileRights rights)
        {
            try
            {
                return MemoryMappedFile.OpenExisting(Paths.HeartbeatMapName, rights);
            }
            catch (FileNotFoundException) { return null; }
            catch (UnauthorizedAccessException) { return null; }
        }
    }

    /// <summary>A decoded heartbeat, as the service and the CLI see it.</summary>
    public sealed class HeartbeatSnapshot
    {
        public bool Present;             // mapping exists and carries the right magic
        public int AgentPid;
        public int SessionId;
        public DateTime LastGoodUtc;
        public DateTime ProbeEnterUtc;
        public long DwmFlushMs;
        public long BitBltMs;
        public long SendMsgMs;
        public long Failures;
        public long ProbeSeq;
        public DateTime DesktopBlockedUtc;
        public DateTime PumpAliveUtc;

        /// <summary>
        /// True when the agent reported, within the last few seconds, that the input
        /// desktop was not reachable. The graphics probe is meaningless then, so no
        /// conclusion about a hang can be drawn from it.
        /// </summary>
        public bool DesktopBlocked(DateTime nowUtc)
        {
            if (DesktopBlockedUtc == DateTime.MinValue) return false;
            return (nowUtc - DesktopBlockedUtc).TotalSeconds <= 4;
        }

        /// <summary>
        /// How much longer the pump thread went on running than the probe did:
        /// <c>PumpAlive - LastGood</c>, in seconds.
        ///
        /// This, and not the age of the pump stamp, is the measurement that separates
        /// a wedge from a suspension. The question is never "did the pump run
        /// recently" - it is "did the process keep being scheduled after the
        /// heartbeat stopped":
        ///
        ///   wedged message loop  the pump thread keeps stamping while the probe
        ///                        stands still, so this grows without bound
        ///   suspended process    both stamps froze in the same instant, so this
        ///                        stays at whatever it was, near zero, forever
        ///
        /// Comparing the stamp against the clock instead would need a tolerance
        /// window, and any window is a few seconds during which a suspended process
        /// still looks scheduled. Comparing the two stamps against each other needs
        /// no window at all and does not drift with how long the stall lasts.
        /// </summary>
        public double PumpLeadSeconds
        {
            get
            {
                if (PumpAliveUtc == DateTime.MinValue || LastGoodUtc == DateTime.MinValue) return 0;
                return (PumpAliveUtc - LastGoodUtc).TotalSeconds;
            }
        }

        /// <summary>
        /// True when the pump thread outlived the heartbeat by more than the stall
        /// threshold: the process is being scheduled and its message loop is not.
        ///
        /// False when the agent never stamped the field, which is what an agent built
        /// before this contract looks like. Detection then goes quiet rather than
        /// firing on a signal nobody is publishing - the right way round for
        /// mismatched binaries.
        /// </summary>
        public bool PumpOutlivedHeartbeat(double stallSeconds)
        {
            if (PumpAliveUtc == DateTime.MinValue) return false;
            return PumpLeadSeconds > stallSeconds;
        }

        public double PumpAliveAgeSeconds(DateTime nowUtc)
        {
            if (PumpAliveUtc == DateTime.MinValue) return double.MaxValue;
            return (nowUtc - PumpAliveUtc).TotalSeconds;
        }

        public double LastGoodAgeSeconds(DateTime nowUtc)
        {
            if (LastGoodUtc == DateTime.MinValue) return double.MaxValue;
            return (nowUtc - LastGoodUtc).TotalSeconds;
        }

        public double ProbeEnterAgeSeconds(DateTime nowUtc)
        {
            if (ProbeEnterUtc == DateTime.MinValue) return double.MaxValue;
            return (nowUtc - ProbeEnterUtc).TotalSeconds;
        }

        /// <summary>
        /// True when the agent entered a probe recently but has not come out of it:
        /// the signature of a blocked graphics call rather than a dead agent.
        /// </summary>
        public bool StuckInsideProbe(DateTime nowUtc, double stallSeconds)
        {
            return LastGoodAgeSeconds(nowUtc) > stallSeconds
                && ProbeEnterAgeSeconds(nowUtc) < LastGoodAgeSeconds(nowUtc) - 0.5;
        }

        public static HeartbeatSnapshot Read(MemoryMappedViewAccessor acc)
        {
            var s = new HeartbeatSnapshot();
            if (acc == null) return s;
            try
            {
                if (acc.ReadInt64(Heartbeat.OffMagic) != Heartbeat.Magic) return s;
                s.Present = true;
                s.LastGoodUtc = FromTicks(acc.ReadInt64(Heartbeat.OffLastGood));
                s.ProbeEnterUtc = FromTicks(acc.ReadInt64(Heartbeat.OffProbeEnter));
                s.AgentPid = (int)acc.ReadInt64(Heartbeat.OffAgentPid);
                s.SessionId = (int)acc.ReadInt64(Heartbeat.OffSessionId);
                s.DwmFlushMs = acc.ReadInt64(Heartbeat.OffDwmFlushMs);
                s.BitBltMs = acc.ReadInt64(Heartbeat.OffBitBltMs);
                s.SendMsgMs = acc.ReadInt64(Heartbeat.OffSendMsgMs);
                s.Failures = acc.ReadInt64(Heartbeat.OffFailures);
                s.ProbeSeq = acc.ReadInt64(Heartbeat.OffProbeSeq);
                s.DesktopBlockedUtc = FromTicks(acc.ReadInt64(Heartbeat.OffDesktopBlocked));
                s.PumpAliveUtc = FromTicks(acc.ReadInt64(Heartbeat.OffPumpAlive));
            }
            catch (Exception)
            {
                s.Present = false;
            }
            return s;
        }

        private static DateTime FromTicks(long ticks)
        {
            if (ticks <= 0 || ticks > DateTime.MaxValue.Ticks) return DateTime.MinValue;
            return new DateTime(ticks, DateTimeKind.Utc);
        }

        /// <summary>Whether a process with the recorded pid is still running.</summary>
        public bool AgentProcessAlive()
        {
            if (AgentPid <= 0) return false;
            try
            {
                using (System.Diagnostics.Process.GetProcessById(AgentPid)) { return true; }
            }
            catch (Exception) { return false; }
        }
    }
}
