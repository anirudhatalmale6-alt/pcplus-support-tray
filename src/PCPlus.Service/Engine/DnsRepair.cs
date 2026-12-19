using System.Net;
using System.Net.NetworkInformation;
using System.Text.Json;

namespace PCPlus.Service.Engine
{
    /// <summary>
    /// Safety net for the old local DNS filter (v5.4 - v5.23). That filter pointed Windows DNS at
    /// 127.0.0.1; if it was not shut down cleanly the PC could be left with no working DNS ("offline").
    /// The filter is disabled since v5.24 and this app never changes DNS any more.
    ///
    /// Rule (deliberately narrow so it can never break a working setup):
    ///   a network adapter uses 127.0.0.1 for DNS  AND  nothing on this PC answers DNS on port 53
    ///   => that adapter is broken, so put back the saved original DNS (original-dns.json) or DHCP.
    /// A PC that really runs a local DNS server (domain controller, Pi-hole, etc.) has a port-53
    /// listener and is left alone.
    /// </summary>
    public static class DnsRepair
    {
        private static readonly string BackupFile = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "PCPlusEndpoint", "original-dns.json");

        public static int Run(Action<string> log)
        {
            try
            {
                var broken = NetworkInterface.GetAllNetworkInterfaces()
                    .Where(n => n.OperationalStatus == OperationalStatus.Up
                             && n.NetworkInterfaceType != NetworkInterfaceType.Loopback)
                    .Where(n => n.GetIPProperties().DnsAddresses
                        .Any(a => a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork && IPAddress.IsLoopback(a)))
                    .ToList();
                if (broken.Count == 0) return 0;

                if (LocalDnsListening())
                {
                    log($"DNS check: {broken.Count} adapter(s) use 127.0.0.1 but a local DNS server is running - leaving them alone.");
                    return 0;
                }

                Dictionary<string, List<string>>? saved = null;
                try
                {
                    if (File.Exists(BackupFile))
                        saved = JsonSerializer.Deserialize<Dictionary<string, List<string>>>(File.ReadAllText(BackupFile));
                }
                catch { }

                foreach (var nic in broken)
                {
                    if (saved != null && saved.TryGetValue(nic.Name, out var servers) && servers.Count > 0)
                    {
                        Netsh($"interface ip set dns name=\"{nic.Name}\" static {servers[0]} primary");
                        for (int i = 1; i < servers.Count; i++)
                            Netsh($"interface ip add dns name=\"{nic.Name}\" {servers[i]} index={i + 1}");
                        log($"DNS repaired on '{nic.Name}': was 127.0.0.1 with nothing answering, restored {string.Join(", ", servers)}");
                    }
                    else
                    {
                        Netsh($"interface ip set dns name=\"{nic.Name}\" dhcp");
                        log($"DNS repaired on '{nic.Name}': was 127.0.0.1 with nothing answering, set back to automatic (DHCP)");
                    }
                }
                try { File.Delete(BackupFile); } catch { }
                return broken.Count;
            }
            catch (Exception ex)
            {
                log($"DNS check failed: {ex.Message}");
                return 0;
            }
        }

        private static bool LocalDnsListening()
        {
            try
            {
                var props = IPGlobalProperties.GetIPGlobalProperties();
                return props.GetActiveUdpListeners().Any(e => e.Port == 53)
                    || props.GetActiveTcpListeners().Any(e => e.Port == 53);
            }
            catch { return true; } // cannot tell -> do nothing
        }

        private static void Netsh(string args)
        {
            try
            {
                System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
                {
                    FileName = "netsh",
                    Arguments = args,
                    UseShellExecute = false,
                    CreateNoWindow = true
                })?.WaitForExit(10000);
            }
            catch { }
        }
    }
}
