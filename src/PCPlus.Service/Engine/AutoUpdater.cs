using System.Diagnostics;
using System.IO.Compression;
using System.Net.Http.Json;
using System.Text.Json;
using PCPlus.Core.Interfaces;

namespace PCPlus.Service.Engine
{
    /// <summary>
    /// Automatic update checker and installer.
    /// Checks GitHub releases for new versions, downloads and installs silently.
    /// Restarts the service after update.
    /// </summary>
    public class AutoUpdater : IDisposable
    {
        private readonly ServiceConfig _config;
        private readonly ModuleEngine _engine;
        private Timer? _checkTimer;
        private bool _updateInProgress;
        private bool _disposed;

        private const string GITHUB_REPO = "anirudhatalmale6-alt/pcplus-support-tray";
        private const string UPDATE_CHECK_INTERVAL_HOURS = "6";

        public string CurrentVersion { get; }
        public string? LatestVersion { get; private set; }
        public bool UpdateAvailable { get; private set; }
        public DateTime LastChecked { get; private set; }
        public string UpdateStatus { get; private set; } = "idle";

        public AutoUpdater(ServiceConfig config, ModuleEngine engine)
        {
            _config = config;
            _engine = engine;
            CurrentVersion = typeof(AutoUpdater).Assembly.GetName().Version?.ToString(3) ?? "4.0.0";
        }

        public void Start()
        {
            // Check for updates on startup (after 2 minutes) then every 6 hours
            var interval = TimeSpan.FromHours(double.Parse(
                _config.GetValue("autoUpdateIntervalHours") ?? UPDATE_CHECK_INTERVAL_HOURS));

            _checkTimer = new Timer(async _ => await CheckForUpdateAsync(),
                null, TimeSpan.FromMinutes(2), interval);

            _engine.Log(LogLevel.Info, "auto-updater",
                $"Auto-updater started (current: v{CurrentVersion}, check interval: {interval.TotalHours}h)");
        }

        private bool _manual;
        private DateTime _lastManual = DateTime.MinValue;

        /// <summary>
        /// "Update now" from the tray button or the dashboard. Checks immediately and installs a newer
        /// version even when automatic install is off for this PC (a person asked for it).
        /// Returns a short sentence for the user.
        /// </summary>
        public async Task<string> UpdateNowAsync(string source)
        {
            if (_updateInProgress || UpdateStatus == "installing") return "An update is already being installed.";
            if ((DateTime.UtcNow - _lastManual).TotalSeconds < 20) return "Already checking, please wait a moment.";
            _lastManual = DateTime.UtcNow;
            UpdateLog($"update now requested ({source})");
            _manual = true;
            try { await CheckForUpdateAsync(); }
            finally { _manual = false; }
            return UpdateStatus switch
            {
                "installing" or "update_available" => $"Installing version {LatestVersion}. The PC Plus app will restart by itself in about a minute.",
                "up_to_date" => $"You have the latest version ({CurrentVersion}).",
                "gave_up" => $"Version {LatestVersion} could not be installed on this PC. Please contact PC Plus Computing.",
                _ => "Could not reach the update server. Please check the internet connection and try again."
            };
        }

        public async Task CheckForUpdateAsync()
        {
            if (_updateInProgress) return;

            try
            {
                UpdateStatus = "checking";
                LastChecked = DateTime.UtcNow;

                using var http = new HttpClient();
                http.DefaultRequestHeaders.Add("User-Agent", "PCPlus-Endpoint-Protection");
                http.Timeout = TimeSpan.FromSeconds(15);

                // Check GitHub releases API. Channel "beta" (config updateChannel) also takes pre-releases,
                // so a new version can be proven on PC Plus's own PCs before it becomes the public release.
                var beta = string.Equals(_config.GetValue("updateChannel"), "beta", StringComparison.OrdinalIgnoreCase);
                var response = await http.GetAsync(beta
                    ? $"https://api.github.com/repos/{GITHUB_REPO}/releases?per_page=5"
                    : $"https://api.github.com/repos/{GITHUB_REPO}/releases/latest");

                if (!response.IsSuccessStatusCode)
                {
                    UpdateStatus = "check_failed";
                    _engine.Log(LogLevel.Warning, "auto-updater",
                        $"Update check failed: {response.StatusCode}");
                    UpdateLog($"check failed: GitHub answered {(int)response.StatusCode}");
                    return;
                }

                var body = await response.Content.ReadFromJsonAsync<JsonElement>();
                var release = body;
                if (beta)
                {
                    var found = false;
                    foreach (var r in body.EnumerateArray())
                    {
                        if (r.TryGetProperty("draft", out var d) && d.GetBoolean()) continue;
                        release = r; found = true; break;
                    }
                    if (!found) { UpdateStatus = "up_to_date"; return; }
                }
                var tagName = release.GetProperty("tag_name").GetString() ?? "";
                var latestVer = tagName.TrimStart('v');
                LatestVersion = latestVer;

                if (IsNewerVersion(latestVer, CurrentVersion))
                {
                    UpdateAvailable = true;
                    UpdateStatus = "update_available";
                    _engine.Log(LogLevel.Info, "auto-updater",
                        $"Update available: v{CurrentVersion} -> v{latestVer}");

                    var autoInstallSetting = _config.GetValue("autoUpdateInstall");
                    var autoInstall = _manual || autoInstallSetting == null || autoInstallSetting.ToLower() != "false";
                    if (autoInstall)
                    {
                        // Loop guard: never retry the same version more than 3 times automatically
                        // (a person pressing "update now" gets one more try each time)
                        var attempts = CountAttempt(tagName, false);
                        if (attempts >= 3 && !_manual)
                        {
                            UpdateStatus = "gave_up";
                            UpdateLog($"check: v{CurrentVersion} -> {tagName} available, skipped (already tried {attempts} times)");
                            return;
                        }
                        CountAttempt(tagName, true);
                        UpdateLog($"check: v{CurrentVersion} -> {tagName} available, installing (attempt {attempts + 1})");
                        if (_manual)
                        {
                            UpdateStatus = "installing";
                            var rel = release.Clone();
                            _ = Task.Run(async () => { await Task.Delay(1500); await DownloadAndInstallAsync(rel); });
                        }
                        else await DownloadAndInstallAsync(release);
                    }
                    else
                    {
                        // Report update available to dashboard
                        _engine.Log(LogLevel.Info, "auto-updater",
                            $"Auto-install disabled. Update v{latestVer} available for manual install.");
                    }
                }
                else
                {
                    UpdateAvailable = false;
                    UpdateStatus = "up_to_date";
                    if ((DateTime.UtcNow - _lastOkLog).TotalHours >= 24)
                    {
                        _lastOkLog = DateTime.UtcNow;
                        UpdateLog($"check: v{CurrentVersion} is up to date (latest {tagName})");
                    }
                }
            }
            catch (Exception ex)
            {
                UpdateStatus = "check_failed";
                _engine.Log(LogLevel.Warning, "auto-updater", $"Update check error: {ex.Message}");
                UpdateLog($"check failed: {ex.Message}");
            }
        }

        private DateTime _lastOkLog = DateTime.MinValue;
        private static readonly string UpdateLogDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "PCPlusEndpoint", "Logs");

        /// <summary>One line per decision in Logs\updates.log, so update behaviour is visible on every PC.</summary>
        private static void UpdateLog(string msg)
        {
            try
            {
                Directory.CreateDirectory(UpdateLogDir);
                File.AppendAllText(Path.Combine(UpdateLogDir, "updates.log"), $"[{DateTime.Now:yyyy-MM-dd HH:mm:ss}] {msg}{Environment.NewLine}");
            }
            catch { }
        }

        /// <summary>How many install attempts were made for a version (and optionally record one more).</summary>
        private static int CountAttempt(string tag, bool add)
        {
            var file = Path.Combine(UpdateLogDir, "update-attempts.json");
            try
            {
                var map = File.Exists(file) ? JsonSerializer.Deserialize<Dictionary<string, int>>(File.ReadAllText(file)) ?? new() : new();
                map.TryGetValue(tag, out var n);
                if (add)
                {
                    map[tag] = n + 1;
                    Directory.CreateDirectory(UpdateLogDir);
                    File.WriteAllText(file, JsonSerializer.Serialize(map));
                }
                return n;
            }
            catch { return 0; }
        }

        private async Task DownloadAndInstallAsync(JsonElement release)
        {
            _updateInProgress = true;
            UpdateStatus = "downloading";

            try
            {
                var tagName = release.GetProperty("tag_name").GetString() ?? "";
                var assets = release.GetProperty("assets");

                // Find the endpoint installer ZIP asset
                string? downloadUrl = null;
                foreach (var asset in assets.EnumerateArray())
                {
                    var name = asset.GetProperty("name").GetString() ?? "";
                    if (name.EndsWith(".zip", StringComparison.OrdinalIgnoreCase) &&
                        name.Contains("Endpoint", StringComparison.OrdinalIgnoreCase) &&
                        name.Contains("Installer", StringComparison.OrdinalIgnoreCase))
                    {
                        downloadUrl = asset.GetProperty("browser_download_url").GetString();
                        break;
                    }
                }

                if (downloadUrl == null)
                {
                    UpdateStatus = "no_asset";
                    _engine.Log(LogLevel.Warning, "auto-updater", "No downloadable asset found in release");
                    return;
                }

                // Download to temp
                var tempDir = Path.Combine(Path.GetTempPath(), "pcplus-update");
                Directory.CreateDirectory(tempDir);
                var zipPath = Path.Combine(tempDir, $"update-{tagName}.zip");

                using var http = new HttpClient();
                http.DefaultRequestHeaders.Add("User-Agent", "PCPlus-Endpoint-Protection");
                http.Timeout = TimeSpan.FromMinutes(5);

                _engine.Log(LogLevel.Info, "auto-updater", $"Downloading update {tagName}...");
                var data = await http.GetByteArrayAsync(downloadUrl);
                await File.WriteAllBytesAsync(zipPath, data);

                _engine.Log(LogLevel.Info, "auto-updater",
                    $"Downloaded {data.Length / 1024 / 1024}MB. Installing...");

                UpdateStatus = "installing";

                // Extract to staging directory
                var stagingDir = Path.Combine(tempDir, "staging");
                if (Directory.Exists(stagingDir)) Directory.Delete(stagingDir, true);
                ZipFile.ExtractToDirectory(zipPath, stagingDir);

                // Create update script that will:
                // 1. Stop the service
                // 2. Copy new files over old ones
                // 3. Start the service
                // Detect actual install path from the running executable's location
                // Install root = the folder that holds Service\ and Tray\ (the service runs from ...\Service).
                // Versions up to 5.27 used the Service folder itself as the root, so updates landed one
                // folder too deep and silently never took effect. Fixed here.
                var serviceDir = Path.GetDirectoryName(Environment.ProcessPath)
                    ?? Path.GetDirectoryName(typeof(AutoUpdater).Assembly.Location)
                    ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "PC Plus", "Endpoint Protection", "Service");
                var installRoot = string.Equals(Path.GetFileName(serviceDir), "Service", StringComparison.OrdinalIgnoreCase)
                    ? (Path.GetDirectoryName(serviceDir) ?? serviceDir) : serviceDir;
                var newVer = tagName.TrimStart('v');
                var scriptPath = Path.Combine(tempDir, "apply-update.ps1");
                var logDirPs = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "PCPlusEndpoint", "Logs");

                var updateScript = $@"
# PC Plus Auto-Update Script (5.28+: correct folders + version check + rollback)
Start-Sleep -Seconds 3
$ErrorActionPreference = 'Stop'
$root = '{installRoot}'
$sourceDir = '{stagingDir}'
$backupDir = Join-Path $root 'backup-{CurrentVersion}'
$logDir = '{logDirPs}'
if (-not (Test-Path $logDir)) {{ New-Item -Path $logDir -ItemType Directory -Force | Out-Null }}
function Log($m) {{ Add-Content -Path (Join-Path $logDir 'updates.log') -Value ""[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] $m"" }}

function Dest($file) {{
    $rel = $file.FullName.Substring($sourceDir.Length + 1)
    if ($rel -like 'Service\*') {{ return Join-Path (Join-Path $root 'Service') $rel.Substring(8) }}
    if ($rel -like 'Tray\*') {{ return Join-Path (Join-Path $root 'Tray') $rel.Substring(5) }}
    if ($rel -notlike '*\*' -and @('.exe','.dll','.pdb','.json') -contains $file.Extension.ToLower()) {{ return Join-Path (Join-Path $root 'Service') $rel }}
    return Join-Path $root $rel
}}

try {{
    Get-Process -Name 'PCPlusTray' -ErrorAction SilentlyContinue | Stop-Process -Force
    Start-Sleep -Seconds 1
    Stop-Service -Name 'PCPlusEndpoint' -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2

    # Backup current program files (Service + Tray only), keep just this one backup
    Get-ChildItem -Path $root -Directory -Filter 'backup-*' -ErrorAction SilentlyContinue | Where-Object {{ $_.FullName -ne $backupDir }} | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
    foreach ($sub in 'Service','Tray') {{
        $src = Join-Path $root $sub
        if (Test-Path $src) {{
            Get-ChildItem -Path $src -File -ErrorAction SilentlyContinue | ForEach-Object {{
                $d = Join-Path (Join-Path $backupDir $sub) $_.Name
                New-Item -Path (Split-Path $d -Parent) -ItemType Directory -Force | Out-Null
                Copy-Item -Path $_.FullName -Destination $d -Force
            }}
        }}
    }}

    # Copy new files into the right folders
    foreach ($file in (Get-ChildItem -Path $sourceDir -Recurse -File)) {{
        $destPath = Dest $file
        $destDir = Split-Path $destPath -Parent
        if (-not (Test-Path $destDir)) {{ New-Item -Path $destDir -ItemType Directory -Force | Out-Null }}
        Copy-Item -Path $file.FullName -Destination $destPath -Force
    }}

    # Verify the new version is really in place
    $svcExe = Join-Path $root 'Service\PCPlusService.exe'
    $ver = (Get-Item $svcExe).VersionInfo.ProductVersion
    if (-not $ver -or -not $ver.StartsWith('{newVer}')) {{ throw ""service file is v$ver after copy, expected {newVer}"" }}

    Start-Service -Name 'PCPlusEndpoint' -ErrorAction SilentlyContinue
    Log 'Updated from v{CurrentVersion} to {tagName} - SUCCESS (verified)'
}} catch {{
    if (Test-Path $backupDir) {{
        foreach ($sub in 'Service','Tray') {{
            $b = Join-Path $backupDir $sub
            if (Test-Path $b) {{ Copy-Item -Path ""$b\*"" -Destination (Join-Path $root $sub) -Force -ErrorAction SilentlyContinue }}
        }}
    }}
    Start-Service -Name 'PCPlusEndpoint' -ErrorAction SilentlyContinue
    Log ""Update to {tagName} FAILED - rolled back: $_""
}} finally {{
    Remove-Item -Path '{zipPath}' -Force -ErrorAction SilentlyContinue
    Remove-Item -Path $sourceDir -Recurse -Force -ErrorAction SilentlyContinue
}}
";

                await File.WriteAllTextAsync(scriptPath, updateScript);

                // Launch update script detached (will stop this service, copy files, restart)
                var psi = new ProcessStartInfo
                {
                    FileName = "powershell.exe",
                    Arguments = $"-ExecutionPolicy Bypass -WindowStyle Hidden -File \"{scriptPath}\"",
                    UseShellExecute = false,
                    CreateNoWindow = true
                };
                Process.Start(psi);

                UpdateStatus = "update_applied";
                _engine.Log(LogLevel.Info, "auto-updater",
                    $"Update script launched. Service will restart with v{tagName}.");
            }
            catch (Exception ex)
            {
                UpdateStatus = "install_failed";
                _engine.Log(LogLevel.Error, "auto-updater", $"Update install failed: {ex.Message}");
            }
            finally
            {
                _updateInProgress = false;
            }
        }

        private static bool IsNewerVersion(string latest, string current)
        {
            try
            {
                var latestParts = latest.Split('.').Select(int.Parse).ToArray();
                var currentParts = current.Split('.').Select(int.Parse).ToArray();

                for (int i = 0; i < Math.Min(latestParts.Length, currentParts.Length); i++)
                {
                    if (latestParts[i] > currentParts[i]) return true;
                    if (latestParts[i] < currentParts[i]) return false;
                }
                return latestParts.Length > currentParts.Length;
            }
            catch { return false; }
        }

        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            _checkTimer?.Dispose();
        }
    }
}
