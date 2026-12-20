namespace PCPlus.Tray
{
    /// <summary>Small diagnostics log: %LocalAppData%\PCPlusComputing\tray.log</summary>
    internal static class TrayLog
    {
        public static void Write(string msg)
        {
            try
            {
                var dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "PCPlusComputing");
                Directory.CreateDirectory(dir);
                var f = Path.Combine(dir, "tray.log");
                if (File.Exists(f) && new FileInfo(f).Length > 512 * 1024) File.Delete(f);
                File.AppendAllText(f, $"{DateTime.Now:yyyy-MM-dd HH:mm:ss} {msg}{Environment.NewLine}");
            }
            catch { }
        }
    }
}
