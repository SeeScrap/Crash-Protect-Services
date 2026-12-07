using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;

namespace CrashProtect
{
    public sealed class DisplayDevice
    {
        public string InstanceId = "";
        public string Description = "";
        public bool Disabled;

        public override string ToString()
        {
            return Description + "  [" + InstanceId + "]";
        }
    }

    /// <summary>
    /// Enumerating and resetting display adapters through SetupAPI and CfgMgr32.
    ///
    /// Disabling and re-enabling the device node is the heaviest of the graphics
    /// recovery options and the only one reachable without a WDDM-private API. It is
    /// the programmatic equivalent of the Win+Ctrl+Shift+B keystroke, except that
    /// keystroke asks the running driver to reset itself - which is no use when the
    /// driver is the thing that stopped answering - whereas this tears the device down
    /// and brings it back.
    /// </summary>
    public static class DeviceApi
    {
        private static readonly Guid GUID_DEVCLASS_DISPLAY =
            new Guid("4d36e968-e325-11ce-bfc1-08002be10318");

        private const uint DIGCF_PRESENT = 0x00000002;
        private const uint DIGCF_PROFILE = 0x00000008;

        private const uint SPDRP_DEVICEDESC = 0x00000000;
        private const uint SPDRP_FRIENDLYNAME = 0x0000000C;

        private const int CR_SUCCESS = 0;

        private const uint CM_PROB_DISABLED = 22;
        private const uint DN_HAS_PROBLEM = 0x00000400;

        [StructLayout(LayoutKind.Sequential)]
        private struct SP_DEVINFO_DATA
        {
            public uint cbSize;
            public Guid ClassGuid;
            public uint DevInst;
            public IntPtr Reserved;
        }

        [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr SetupDiGetClassDevsW(ref Guid classGuid, string enumerator,
            IntPtr hwndParent, uint flags);

        [DllImport("setupapi.dll", SetLastError = true)]
        private static extern bool SetupDiEnumDeviceInfo(IntPtr devInfoSet, uint index,
            ref SP_DEVINFO_DATA devInfoData);

        [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool SetupDiGetDeviceRegistryPropertyW(IntPtr devInfoSet,
            ref SP_DEVINFO_DATA devInfoData, uint property, out uint propertyRegDataType,
            StringBuilder propertyBuffer, uint propertyBufferSize, out uint requiredSize);

        [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool SetupDiGetDeviceInstanceIdW(IntPtr devInfoSet,
            ref SP_DEVINFO_DATA devInfoData, StringBuilder deviceInstanceId,
            uint deviceInstanceIdSize, out uint requiredSize);

        [DllImport("setupapi.dll", SetLastError = true)]
        private static extern bool SetupDiDestroyDeviceInfoList(IntPtr devInfoSet);

        [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
        private static extern int CM_Locate_DevNodeW(out uint devInst, string deviceId, uint flags);

        [DllImport("cfgmgr32.dll")]
        private static extern int CM_Disable_DevNode(uint devInst, uint flags);

        [DllImport("cfgmgr32.dll")]
        private static extern int CM_Enable_DevNode(uint devInst, uint flags);

        [DllImport("cfgmgr32.dll")]
        private static extern int CM_Get_DevNode_Status(out uint status, out uint problemNumber,
            uint devInst, uint flags);

        /// <summary>Lists the display adapters currently present.</summary>
        public static List<DisplayDevice> ListDisplayAdapters()
        {
            var result = new List<DisplayDevice>();
            Guid cls = GUID_DEVCLASS_DISPLAY;

            IntPtr set = SetupDiGetClassDevsW(ref cls, null, IntPtr.Zero, DIGCF_PRESENT | DIGCF_PROFILE);
            if (set == IntPtr.Zero || set == new IntPtr(-1)) return result;

            try
            {
                var info = new SP_DEVINFO_DATA();
                info.cbSize = (uint)Marshal.SizeOf(typeof(SP_DEVINFO_DATA));

                for (uint i = 0; SetupDiEnumDeviceInfo(set, i, ref info); i++)
                {
                    var d = new DisplayDevice();
                    d.Description = ReadProperty(set, ref info, SPDRP_FRIENDLYNAME);
                    if (string.IsNullOrEmpty(d.Description))
                        d.Description = ReadProperty(set, ref info, SPDRP_DEVICEDESC);

                    var sb = new StringBuilder(1024);
                    uint need;
                    if (SetupDiGetDeviceInstanceIdW(set, ref info, sb, (uint)sb.Capacity, out need))
                        d.InstanceId = sb.ToString();

                    uint status, problem;
                    if (CM_Get_DevNode_Status(out status, out problem, info.DevInst, 0) == CR_SUCCESS)
                    {
                        d.Disabled = (status & DN_HAS_PROBLEM) != 0 && problem == CM_PROB_DISABLED;
                    }

                    if (!string.IsNullOrEmpty(d.InstanceId)) result.Add(d);

                    info = new SP_DEVINFO_DATA();
                    info.cbSize = (uint)Marshal.SizeOf(typeof(SP_DEVINFO_DATA));
                }
            }
            finally
            {
                SetupDiDestroyDeviceInfoList(set);
            }
            return result;
        }

        private static string ReadProperty(IntPtr set, ref SP_DEVINFO_DATA info, uint prop)
        {
            try
            {
                var sb = new StringBuilder(512);
                uint type, need;
                if (SetupDiGetDeviceRegistryPropertyW(set, ref info, prop, out type, sb,
                        (uint)sb.Capacity * 2, out need))
                    return sb.ToString();
            }
            catch (Exception) { }
            return "";
        }

        /// <summary>
        /// Disables then re-enables one adapter. Returns null on success, or a
        /// description of what went wrong.
        ///
        /// If the disable succeeds and the enable does not, the machine is left
        /// without that adapter, so the enable is retried before giving up and the
        /// failure is reported loudly: the caller must escalate rather than assume the
        /// display came back.
        /// </summary>
        public static string ResetAdapter(DisplayDevice dev, int settleMs)
        {
            uint devInst;
            int cr = CM_Locate_DevNodeW(out devInst, dev.InstanceId, 0);
            if (cr != CR_SUCCESS) return "CM_Locate_DevNode failed (" + cr + ")";

            cr = CM_Disable_DevNode(devInst, 0);
            if (cr != CR_SUCCESS) return "CM_Disable_DevNode failed (" + cr + ")";

            // Everything from here runs inside try/finally.
            //
            // Between the disable and the enable the display adapter is off. If
            // anything escapes this method before the enable - the service being
            // stopped mid-reset, an exception out of Sleep, a thread abort - the
            // machine is left with a disabled graphics adapter and a black screen,
            // which is a far worse state than the hang this is trying to clear.
            // The finally block is the last chance to put it back.
            bool enabled = false;
            try
            {
                System.Threading.Thread.Sleep(settleMs);

                cr = CM_Enable_DevNode(devInst, 0);
                if (cr != CR_SUCCESS)
                {
                    for (int attempt = 0; attempt < 5 && cr != CR_SUCCESS; attempt++)
                    {
                        System.Threading.Thread.Sleep(1000);
                        // Re-locate: the devnode handle can be invalidated by the disable.
                        uint again;
                        if (CM_Locate_DevNodeW(out again, dev.InstanceId, 0) == CR_SUCCESS)
                            cr = CM_Enable_DevNode(again, 0);
                    }
                    if (cr != CR_SUCCESS)
                        return "DISABLED BUT COULD NOT RE-ENABLE (" + cr + ") - the adapter is still down";
                }
                enabled = true;
                return null;
            }
            finally
            {
                if (!enabled)
                {
                    // One unconditional attempt on the way out. It may well fail too,
                    // but leaving without trying guarantees the adapter stays off.
                    try
                    {
                        uint last;
                        if (CM_Locate_DevNodeW(out last, dev.InstanceId, 0) == CR_SUCCESS)
                            CM_Enable_DevNode(last, 0);
                    }
                    catch (Exception) { }
                }
            }
        }
    }
}
