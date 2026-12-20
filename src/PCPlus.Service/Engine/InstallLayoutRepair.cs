using System.Diagnostics;

namespace PCPlus.Service.Engine
{
    /// <summary>
    /// Updaters up to v5.27 copied new files into ...\Service\ instead of the install root, leaving
    /// ...\Service\Tray\, ...\Service\Service\ and many large backup folders behind, while the real
    /// tray (...\Tray\PCPlusTray.exe) stayed old. On start-up this moves a newer nested tray into place
    /// and removes the leftovers. Does nothing on a clean install.
    /// </summary>
    public static class InstallLayoutRepair
    {
        public static void Run(Action<string> log)
        {
            try
            {
                var serviceDir = Path.GetDirectoryName(Environment.ProcessPath);
                if (serviceDir == null || !string.Equals(Path.GetFileName(serviceDir), "Service", StringComparison.OrdinalIgnoreCase)) return;
                var root = Path.GetDirectoryName(serviceDir);
                if (root == null) return;

                var nestedTrayDir = Path.Combine(serviceDir, "Tray");
                var nestedTray = Path.Combine(nestedTrayDir, "PCPlusTray.exe");
                var rootTrayDir = Path.Combine(root, "Tray");
                var rootTray = Path.Combine(rootTrayDir, "PCPlusTray.exe");

                if (File.Exists(nestedTray) && (!File.Exists(rootTray) || Ver(nestedTray) > Ver(rootTray)))
                {
                    KillTray();
                    Directory.CreateDirectory(rootTrayDir);
                    foreach (var f in Directory.GetFiles(nestedTrayDir))
                        CopyWithRetry(f, Path.Combine(rootTrayDir, Path.GetFileName(f)));
                    log($"Install repair: tray v{Ver(rootTray)} moved into place ({rootTrayDir})");
                }

                // Leftovers from the old updater (only inside the Service folder)
                foreach (var junk in new[] { nestedTrayDir, Path.Combine(serviceDir, "Service"), Path.Combine(serviceDir, "browser-extension") })
                {
                    if (!Directory.Exists(junk)) continue;
                    if (junk == nestedTrayDir) KillTray(nestedTrayDir);
                    try { Directory.Delete(junk, true); log($"Install repair: removed leftover folder {junk}"); } catch { }
                }
                var backups = Directory.GetDirectories(serviceDir, "backup-*").OrderByDescending(Directory.GetLastWriteTimeUtc).ToList();
                foreach (var b in backups)
                {
                    try { Directory.Delete(b, true); log($"Install repair: removed old backup {b}"); } catch { }
                }
            }
            catch (Exception ex)
            {
                log($"Install repair skipped: {ex.Message}");
            }
        }

        private static Version Ver(string file)
        {
            try
            {
                var v = FileVersionInfo.GetVersionInfo(file).ProductVersion ?? "0";
                v = v.Split('+')[0];
                return Version.TryParse(v, out var parsed) ? parsed : new Version(0, 0);
            }
            catch { return new Version(0, 0); }
        }

        private static void KillTray(string? onlyUnder = null)
        {
            foreach (var p in Process.GetProcessesByName("PCPlusTray"))
            {
                try
                {
                    var path = p.MainModule?.FileName ?? "";
                    if (onlyUnder == null || path.StartsWith(onlyUnder, StringComparison.OrdinalIgnoreCase))
                    {
                        p.Kill();
                        p.WaitForExit(5000);
                    }
                }
                catch { }
                finally { p.Dispose(); }
            }
        }

        private static void CopyWithRetry(string src, string dst)
        {
            for (int i = 0; i < 5; i++)
            {
                try { File.Copy(src, dst, true); return; }
                catch { Thread.Sleep(1000); }
            }
        }
    }
}
