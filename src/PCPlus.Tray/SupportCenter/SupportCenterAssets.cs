using System.Reflection;

namespace PCPlus.Tray.SupportCenter
{
    /// <summary>
    /// The Support Center page files (HTML/CSS/JS/images) are embedded in PCPlusTray.exe so the
    /// normal auto-update (which only copies .exe/.dll) always delivers them. They are unpacked
    /// once per version to %LocalAppData%\PCPlusComputing\SupportCenter\&lt;version&gt;.
    /// To change the design: replace files in SupportCenter/Assets and release a new version.
    /// </summary>
    internal static class SupportCenterAssets
    {
        private const string Prefix = "SC/";
        private static string? _dir;

        public static string Dir => _dir ??= Unpack();

        private static string Unpack()
        {
            var asm = Assembly.GetExecutingAssembly();
            var ver = asm.GetName().Version?.ToString() ?? "0";
            var root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "PCPlusComputing", "SupportCenter");
            var dir = Path.Combine(root, ver);
            Directory.CreateDirectory(dir);
            foreach (var name in asm.GetManifestResourceNames())
            {
                if (!name.StartsWith(Prefix, StringComparison.Ordinal)) continue;
                var file = Path.Combine(dir, name.Substring(Prefix.Length));
                using var src = asm.GetManifestResourceStream(name)!;
                var len = src.Length;
                if (File.Exists(file) && new FileInfo(file).Length == len) continue;
                using var dst = File.Create(file);
                src.CopyTo(dst);
            }
            // Remove page files left behind by older versions
            try
            {
                foreach (var old in Directory.GetDirectories(root))
                    if (!string.Equals(Path.GetFileName(old), ver, StringComparison.OrdinalIgnoreCase))
                        try { Directory.Delete(old, true); } catch { }
            }
            catch { }
            return dir;
        }

        /// <summary>True when the Microsoft Edge WebView2 runtime is installed (needed for the new window).</summary>
        public static bool WebViewAvailable()
        {
            try { return !string.IsNullOrEmpty(Microsoft.Web.WebView2.Core.CoreWebView2Environment.GetAvailableBrowserVersionString()); }
            catch { return false; }
        }
    }
}
