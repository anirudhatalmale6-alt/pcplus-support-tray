#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Updates PC Plus Endpoint Protection on this PC to a release from GitHub (or a local package).
    Safe to run on any PC: old versions, broken updates (nested Service\Service folders),
    or a PC where the service was removed but the files are still there.

.EXAMPLES
    Update-PCPlusEndpoint.ps1                     # latest PUBLIC release
    Update-PCPlusEndpoint.ps1 -Beta               # newest release incl. beta, and keep this PC on the beta channel
    Update-PCPlusEndpoint.ps1 -Version v5.28.0    # a specific release
    Update-PCPlusEndpoint.ps1 -ZipPath C:\x.zip   # a package already on the PC

    Tactical RMM: run as a PowerShell script, as SYSTEM, timeout 600. Add -Beta in "Script Arguments" for beta PCs.

    What it does: download -> stop service + tray -> keep ONE backup -> copy Service and Tray into place
    -> clean leftovers -> repair config (dashboard address) -> (re)register + start service -> verify version
    -> start the tray for the signed-in user. If the new version does not start, it puts the backup back.
#>
param(
    [string]$Version = "",
    [switch]$Beta,
    [string]$ZipPath = ""
)

$ErrorActionPreference = "Stop"
$Repo        = "anirudhatalmale6-alt/pcplus-support-tray"
$ServiceName = "PCPlusEndpoint"
$Root        = "$env:ProgramFiles\PC Plus\Endpoint Protection"
$SvcDir      = "$Root\Service"
$TrayDir     = "$Root\Tray"
$DataDir     = "$env:ProgramData\PCPlusEndpoint"
$ConfigPath  = "$DataDir\config.json"
$DefaultDash = "https://dashboard.pcpluscomputing.com"
# Outside the PC Plus data folder (the running service protects that one); unique per run
$Work        = "$env:windir\Temp\pcplus-update-script-$(Get-Date -Format yyyyMMddHHmmss)"
$LogFile     = "$DataDir\Logs\updates.log"

New-Item -ItemType Directory -Force -Path "$DataDir\Logs", $SvcDir, $TrayDir | Out-Null
function Log([string]$m) {
    $line = "[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] [script] $m"
    Write-Output $line
    Add-Content -Path $LogFile -Value $line -ErrorAction SilentlyContinue
}
# Copies one folder's files; a file Windows has locked (running exe, antivirus scan) is renamed aside first,
# which Windows allows even while it is in use, then replaced. Renamed leftovers are removed on the next run.
function Copy-Robust([string]$from, [string]$to, [switch]$Recurse) {
    New-Item -ItemType Directory -Force -Path $to | Out-Null
    foreach ($item in Get-ChildItem $from) {
        $dest = Join-Path $to $item.Name
        if ($item.PSIsContainer) { if ($Recurse) { Copy-Robust $item.FullName $dest -Recurse }; continue }
        if ($item.Extension -eq '.ps1') { continue }
        for ($i = 1; $i -le 5; $i++) {
            try { Copy-Item $item.FullName $dest -Force -ErrorAction Stop; break }
            catch {
                if ($i -eq 5) { throw }
                Get-Process PCPlusTray -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
                if (Test-Path $dest) { try { Rename-Item $dest "$($item.Name).old-$(Get-Random)" -Force -ErrorAction Stop } catch { } }
                Start-Sleep -Seconds 2
            }
        }
    }
}
function FileVer([string]$p) {
    if (Test-Path $p) { return ((Get-Item $p).VersionInfo.ProductVersion -split '\+')[0] } else { return "" }
}

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$oldVer = FileVer "$SvcDir\PCPlusService.exe"
if (-not $oldVer) { $oldVer = FileVer "$Root\PCPlusService.exe" }
Log "Update started on $env:COMPUTERNAME. Installed: v$(if ($oldVer) { $oldVer } else { 'none' })"

# ---- 1. Get the package ----
Get-ChildItem "$env:windir\Temp" -Directory -Filter "pcplus-update-script-*" -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path $Work | Out-Null
$zip = "$Work\package.zip"
if ($ZipPath) {
    Copy-Item $ZipPath $zip
    $tag = "local package"
} else {
    $h = @{ "User-Agent" = "PCPlus-Update-Script" }
    if ($Version)  { $rel = Invoke-RestMethod "https://api.github.com/repos/$Repo/releases/tags/$Version" -Headers $h -UseBasicParsing }
    elseif ($Beta) { $rel = (Invoke-RestMethod "https://api.github.com/repos/$Repo/releases?per_page=5" -Headers $h -UseBasicParsing) | Where-Object { -not $_.draft } | Select-Object -First 1 }
    else           { $rel = Invoke-RestMethod "https://api.github.com/repos/$Repo/releases/latest" -Headers $h -UseBasicParsing }
    $tag = $rel.tag_name
    $asset = $rel.assets | Where-Object { $_.name -eq "PCPlusEndpoint-Installer.zip" } | Select-Object -First 1
    if (-not $asset) { throw "Release $tag has no PCPlusEndpoint-Installer.zip" }
    Log "Downloading $tag ($([math]::Round($asset.size / 1MB, 1)) MB)"
    Invoke-WebRequest $asset.browser_download_url -OutFile $zip -UseBasicParsing
}
Expand-Archive $zip -DestinationPath "$Work\pkg" -Force
$pkg = "$Work\pkg"
# Package layouts: ROOT (5.28+: service files at the top, Tray\ folder) or older (Service\ + Tray\ folders)
$pkgSvc  = if (Test-Path "$pkg\PCPlusService.exe") { $pkg } elseif (Test-Path "$pkg\Service\PCPlusService.exe") { "$pkg\Service" } else { "" }
$pkgTray = if (Test-Path "$pkg\Tray\PCPlusTray.exe") { "$pkg\Tray" } else { "" }
if (-not $pkgSvc -or -not $pkgTray) { throw "Package does not contain PCPlusService.exe and Tray\PCPlusTray.exe" }
$newVer = FileVer "$pkgSvc\PCPlusService.exe"
Log "Package $tag contains v$newVer"

# ---- 2. Stop service and tray ----
$svc = Get-Service $ServiceName -ErrorAction SilentlyContinue
# Disabled while files are swapped, so Windows' "restart on failure" can't bring the old one back mid-copy
if ($svc) { sc.exe config $ServiceName start= disabled | Out-Null }
# Safety net: whatever fails from here on, the service is never left disabled or stopped
trap {
    Log "Unexpected error: $($_.Exception.Message)"
    sc.exe config $ServiceName start= auto | Out-Null
    Start-Service $ServiceName -ErrorAction SilentlyContinue
    Log "Service put back on (v$(FileVer "$SvcDir\PCPlusService.exe"))"
    exit 1
}
if ($svc -and $svc.Status -ne 'Stopped') {
    Log "Stopping service"
    Stop-Service $ServiceName -Force -ErrorAction SilentlyContinue
    $t = (Get-Date).AddSeconds(30)
    while ((Get-Service $ServiceName).Status -ne 'Stopped' -and (Get-Date) -lt $t) { Start-Sleep 1 }
}
Get-Process PCPlusService, PCPlusTray -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
$t = (Get-Date).AddSeconds(20)
while ((Get-Process PCPlusService, PCPlusTray -ErrorAction SilentlyContinue) -and (Get-Date) -lt $t) { Start-Sleep 1 }
Get-ChildItem $SvcDir, $TrayDir -Filter "*.old-*" -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue

# ---- 3. One backup (replaces older backups) ----
Get-ChildItem $Root -Directory -Filter "backup-*" -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
$backup = "$Root\backup-$(if ($oldVer) { $oldVer } else { 'none' })"
New-Item -ItemType Directory -Force -Path "$backup\Service", "$backup\Tray" | Out-Null
Get-ChildItem $SvcDir -File -ErrorAction SilentlyContinue | Copy-Item -Destination "$backup\Service" -Force
Get-ChildItem $TrayDir -File -ErrorAction SilentlyContinue | Copy-Item -Destination "$backup\Tray" -Force
Log "Backup kept in $backup"

# ---- 4. Copy new files + clean leftovers of the old broken updater ----
function Restore-Backup {
    Log "Restoring backup"
    Copy-Robust "$backup\Service" $SvcDir
    Copy-Robust "$backup\Tray" $TrayDir
}
try {
    Copy-Robust $pkgSvc $SvcDir      # files only (sub-folders of the package root are Tray etc.)
    Copy-Robust $pkgTray $TrayDir -Recurse
    if (Test-Path "$pkg\browser-extension") { Copy-Robust "$pkg\browser-extension" "$Root\browser-extension" -Recurse }
} catch {
    Log "Copy failed: $($_.Exception.Message)"
    try { Restore-Backup } catch { Log "Restore problem: $($_.Exception.Message)" }
    sc.exe config $ServiceName start= auto | Out-Null
    Start-Service $ServiceName -ErrorAction SilentlyContinue
    Log "Service put back on (v$(FileVer "$SvcDir\PCPlusService.exe"))"
    exit 1
}
foreach ($d in "Tray", "Service", "browser-extension") {
    if (Test-Path "$SvcDir\$d") { Remove-Item "$SvcDir\$d" -Recurse -Force -ErrorAction SilentlyContinue }
}
Get-ChildItem $SvcDir -Directory -Filter "backup-*" -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
foreach ($f in "PCPlusService.exe", "PCPlusTray.exe") {   # very old installs had exes in the root folder
    if (Test-Path "$Root\$f") { Remove-Item "$Root\$f" -Force -ErrorAction SilentlyContinue }
}

# ---- 5. Config repair (keeps every existing setting) ----
$cfg = @{}
if (Test-Path $ConfigPath) {
    try { (Get-Content $ConfigPath -Raw | ConvertFrom-Json).PSObject.Properties | ForEach-Object { $cfg[$_.Name] = $_.Value } }
    catch { Log "config.json unreadable, keeping a copy"; Copy-Item $ConfigPath "$ConfigPath.bad" -Force }
}
if (-not ("$($cfg['dashboardApiUrl'])" -match '^https?://')) {
    Log "Dashboard address was '$($cfg['dashboardApiUrl'])' -> $DefaultDash"
    $cfg['dashboardApiUrl'] = $DefaultDash
}
if ($Beta) { $cfg['updateChannel'] = "beta" }
[IO.File]::WriteAllText($ConfigPath, ($cfg | ConvertTo-Json -Depth 5), (New-Object Text.UTF8Encoding($false)))

# ---- 6. Service registration (re-created if missing or pointing somewhere else) ----
$exe = "$SvcDir\PCPlusService.exe"
$wmi = Get-CimInstance Win32_Service -Filter "Name='$ServiceName'" -ErrorAction SilentlyContinue
if ($wmi -and ($wmi.PathName.Trim('"') -ne $exe)) {
    Log "Service pointed to $($wmi.PathName), re-registering"
    sc.exe delete $ServiceName | Out-Null
    Start-Sleep 2
    $wmi = $null
}
if (-not $wmi) {
    Log "Registering service"
    sc.exe create $ServiceName binPath= "`"$exe`"" start= auto DisplayName= "PC Plus Endpoint Protection" | Out-Null
    sc.exe description $ServiceName "PC Plus Endpoint Protection - Security monitoring, ransomware defense, and system health." | Out-Null
}
sc.exe config $ServiceName start= auto | Out-Null
sc.exe failure $ServiceName reset= 86400 actions= restart/5000/restart/10000/restart/30000 | Out-Null

# ---- 7. Start + verify (roll back if the new version does not run) ----
function Start-And-Check {
    Start-Service $ServiceName -ErrorAction SilentlyContinue
    $t = (Get-Date).AddSeconds(45)
    while ((Get-Service $ServiceName).Status -ne 'Running' -and (Get-Date) -lt $t) { Start-Sleep 2 }
    Start-Sleep 8
    return ((Get-Service $ServiceName).Status -eq 'Running')
}
$ok = Start-And-Check
$running = FileVer $exe
if (-not $ok -or $running -ne $newVer) {
    Log "New version did not start (status $((Get-Service $ServiceName).Status), file v$running). Rolling back."
    Stop-Service $ServiceName -Force -ErrorAction SilentlyContinue
    Start-Sleep 3
    Restore-Backup
    Start-And-Check | Out-Null
    Log "Rolled back to v$(FileVer $exe)"
    exit 1
}

# ---- 8. Tray: auto-start for every user + start it now in the signed-in session ----
$trayExe = "$TrayDir\PCPlusTray.exe"
Set-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" -Name "PCPlusEndpoint" -Value "`"$trayExe`"" -ErrorAction SilentlyContinue
$taskXml = @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>Launch PC Plus Tray</Description></RegistrationInfo>
  <Triggers/>
  <Principals><Principal id="Author"><GroupId>S-1-5-32-545</GroupId><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
  <Settings><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries></Settings>
  <Actions><Exec><Command>$trayExe</Command></Exec></Actions>
</Task>
"@
$x = "$Work\tray-task.xml"
$taskXml | Out-File $x -Encoding Unicode -Force
schtasks /Create /TN PCPlusTrayLaunch /XML $x /F 2>$null | Out-Null
schtasks /Run /TN PCPlusTrayLaunch 2>$null | Out-Null

Remove-Item $Work -Recurse -Force -ErrorAction SilentlyContinue
Log "SUCCESS: v$(if ($oldVer) { $oldVer } else { 'none' }) -> v$running (service running, tray v$(FileVer $trayExe))$(if ($Beta) { ', beta channel' })"
