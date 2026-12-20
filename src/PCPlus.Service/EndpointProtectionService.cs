using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using PCPlus.Core.Interfaces;
using PCPlus.Core.Licensing;
using PCPlus.Service.Engine;
using PCPlus.Service.Modules.Health;
using PCPlus.Service.Modules.Security;
using PCPlus.Service.Modules.Ransomware;
using PCPlus.Service.Modules.Maintenance;
using PCPlus.Service.Modules.Policy;
using PCPlus.Service.Modules.CustomerValue;
using PCPlus.Service.Modules.Phishing;
using PCPlus.Service.Modules.Telemetry;
using PCPlus.Service.Modules.Reporting;
using PCPlus.Service.Modules.NetworkSecurity;

namespace PCPlus.Service
{
    /// <summary>
    /// The hosted service that runs as a Windows Service.
    /// Initializes the module engine, loads license, starts all modules,
    /// and connects to the central dashboard for phone-home reporting.
    /// </summary>
    public class EndpointProtectionService : BackgroundService
    {
        private readonly ModuleEngine _engine;
        private readonly ServiceConfig _config;
        private readonly ILogger<EndpointProtectionService> _logger;
        private DashboardClient? _dashboardClient;
        private AutoUpdater? _autoUpdater;
        private TrayWatchdog? _trayWatchdog;

        public EndpointProtectionService(
            ModuleEngine engine,
            ServiceConfig config,
            ILogger<EndpointProtectionService> logger)
        {
            _engine = engine;
            _config = config;
            _logger = logger;

            _engine.OnLog += (module, msg) => _logger.LogInformation("[{Module}] {Message}", module, msg);
            _engine.OnAlert += alert =>
                _logger.LogWarning("[ALERT][{Module}] {Title}: {Message}",
                    alert.ModuleId, alert.Title, alert.Message);
        }

        protected override async Task ExecuteAsync(CancellationToken stoppingToken)
        {
            _logger.LogInformation("PC Plus Endpoint Protection Service starting...");

            // Put a tray left in the wrong folder by older updaters back in place (no-op on clean installs)
            InstallLayoutRepair.Run(msg => _logger.LogWarning("{Msg}", msg));

            // Safety net: fix DNS left on 127.0.0.1 by the old local DNS filter (no-op on healthy PCs)
            DnsRepair.Run(msg => _logger.LogWarning("{Msg}", msg));

            // Load and validate license
            var licenseManager = new LicenseManager();
            var license = licenseManager.LoadLicense();

            // Fallback: if license is Free but config.json has a higher tier, use config
            if (license.Tier == LicenseTier.Free)
            {
                var configTier = _config.ActiveTier;
                if (configTier > LicenseTier.Free)
                {
                    license = new PCPlus.Core.Models.LicenseInfo
                    {
                        IsValid = true,
                        Tier = configTier,
                        StatusMessage = $"Config override: {configTier}"
                    };
                    _logger.LogInformation("License overridden by config.json: {Tier}", configTier);
                }
            }

            // A tier set by PC Plus on the dashboard always wins (Free <-> paid managed centrally)
            if (!string.IsNullOrEmpty(_config.DashboardTier))
            {
                var dashTier = LicenseManager.ParseTierName(_config.DashboardTier);
                license = new PCPlus.Core.Models.LicenseInfo
                {
                    IsValid = true,
                    Tier = dashTier,
                    StatusMessage = "Set by PC Plus dashboard"
                };
                _logger.LogInformation("License set by dashboard: {Tier}", dashTier);
            }

            _engine.License = license;

            _logger.LogInformation("License: Tier={Tier}, Valid={Valid}, Device={DeviceId}",
                license.Tier, license.IsValid, LicenseManager.GenerateDeviceId()[..8] + "...");

            // Register all modules
            _engine.RegisterModule(new HealthModule());
            _engine.RegisterModule(new SecurityModule());
            _engine.RegisterModule(new RansomwareModule());
            _engine.RegisterModule(new MaintenanceModule());
            _engine.RegisterModule(new PolicyModule());
            _engine.RegisterModule(new CustomerValueModule());
            _engine.RegisterModule(new PhishingModule());
            _engine.RegisterModule(new TelemetryModule());
            _engine.RegisterModule(new ProtectionReportModule());
            _engine.RegisterModule(new NetworkSecurityModule());

            // Start the engine (will start eligible modules based on license)
            await _engine.StartAsync(stoppingToken);

            // Start dashboard phone-home client
            _dashboardClient = new DashboardClient(_config, _engine);
            _dashboardClient.Start();

            // Start auto-updater
            _autoUpdater = new AutoUpdater(_config, _engine);
            _autoUpdater.Start();
            var updater = _autoUpdater;
            _engine.UpdateNowHandler = () => updater.UpdateNowAsync("tray");
            _dashboardClient.UpdateNowHandler = () => updater.UpdateNowAsync("dashboard");

            // Start tray watchdog (auto-restarts tray if it crashes)
            _trayWatchdog = new TrayWatchdog(_config, _engine);
            _trayWatchdog.Start();

            _logger.LogInformation("PC Plus Endpoint Protection Service is running.");

            // First Install Audit - auto-run security scan on first deployment
            var firstRunFlag = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                "PCPlusEndpoint", ".first_audit_done");
            if (!File.Exists(firstRunFlag))
            {
                _logger.LogInformation("First install detected - running initial security audit...");
                try
                {
                    await Task.Delay(10000, stoppingToken); // Wait 10s for modules to settle
                    var secModule = _engine.GetModule("security");
                    if (secModule != null)
                    {
                        var result = await secModule.HandleCommandAsync(new PCPlus.Core.Models.ModuleCommand
                        {
                            ModuleId = "security",
                            Action = "RunSecurityScan",
                            Parameters = new Dictionary<string, string> { ["source"] = "first_install_audit" },
                            Timestamp = DateTime.UtcNow
                        });
                        _logger.LogInformation("First install audit complete: {Result}", result.Message);
                    }
                    // Mark as done so it doesn't re-run on service restart
                    Directory.CreateDirectory(Path.GetDirectoryName(firstRunFlag)!);
                    await File.WriteAllTextAsync(firstRunFlag, DateTime.UtcNow.ToString("o"), stoppingToken);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    _logger.LogWarning(ex, "First install audit failed - will retry on next start");
                }
            }

            // Periodic license validation (every 6 hours)
            using var licenseValidationTimer = new PeriodicTimer(TimeSpan.FromHours(6));
            try
            {
                while (await licenseValidationTimer.WaitForNextTickAsync(stoppingToken))
                {
                    DnsRepair.Run(msg => _logger.LogWarning("{Msg}", msg));
                    if (!string.IsNullOrEmpty(_config.LicenseServerUrl) && string.IsNullOrEmpty(_config.DashboardTier))
                    {
                        var valid = await licenseManager.ValidateAsync();
                        _engine.License = licenseManager.CurrentLicense;
                        _logger.LogInformation("License validation: {Result}", valid ? "OK" : "Failed");
                    }
                }
            }
            catch (OperationCanceledException) { }

            // Stopping
            _trayWatchdog?.Dispose();
            _autoUpdater?.Dispose();
            _dashboardClient?.Dispose();
            await _engine.StopAsync();
            _logger.LogInformation("PC Plus Endpoint Protection Service stopped.");
        }
    }
}
