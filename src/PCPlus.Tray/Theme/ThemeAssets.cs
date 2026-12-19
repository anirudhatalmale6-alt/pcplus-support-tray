using System.Reflection;

namespace PCPlus.Tray.Theme
{
    /// <summary>Images for the V1.2.2 look (logo, sidebar art, header art, menu icons), embedded in the exe.</summary>
    internal static class ThemeAssets
    {
        private static readonly Dictionary<string, Image?> Cache = new();

        /// <summary>name = "SC/logo.jpg" (design files) or "ICON/dashboard.png" (menu icons).</summary>
        public static Image? Get(string name)
        {
            lock (Cache)
            {
                if (Cache.TryGetValue(name, out var img)) return img;
                try
                {
                    using var s = Assembly.GetExecutingAssembly().GetManifestResourceStream(name);
                    img = s == null ? null : Image.FromStream(new MemoryStream(ReadAll(s)));
                }
                catch { img = null; }
                Cache[name] = img;
                return img;
            }
        }

        private static byte[] ReadAll(Stream s)
        {
            using var ms = new MemoryStream();
            s.CopyTo(ms);
            return ms.ToArray();
        }
    }
}
