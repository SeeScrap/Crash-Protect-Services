using System;
using System.Security.Principal;

namespace CrashProtect
{
    public static class Elevation
    {
        /// <summary>
        /// Whether this process runs with administrative rights. LocalSystem does, so
        /// the service passes; an ordinary prompt does not, which is why the CLI has to
        /// check before it offers to change the registry or reset a device.
        /// </summary>
        public static bool IsElevated()
        {
            try
            {
                using (WindowsIdentity id = WindowsIdentity.GetCurrent())
                {
                    return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
                }
            }
            catch (Exception)
            {
                return false;
            }
        }
    }
}
