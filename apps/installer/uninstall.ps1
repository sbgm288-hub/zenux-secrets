# Zenux Uninstaller
 iex| iex

Set-StrictMode -Off
$ErrorActionPreference = "SilentlyContinue"

$ZENUX_DIR = "$HOME\.zenux"
$SRC_DIR   = "$ZENUX_DIR\src"
# #472: clear the file the installer writes now, and the file older installs wrote.
$SETTINGS_FILES = @(
    "$HOME\.claude\settings.json",
    "$HOME\.claude\settings.local.json"
)
$CA_CERT   = "$ZENUX_DIR\ca\ca.crt"
$TASK_NAME = "ZenuxProxy"

function Write-Step($msg) { Write-Host "`n[ZENUX] $msg" -ForegroundColor Cyan }
function Write-Ok($msg)   { Write-Host "  OK  $msg" -ForegroundColor Green }

# >>> zenux-settings-helpers (extracted verbatim by test-settings-merge.ps1 - keep the markers)
# ConvertFrom-Json -AsHashtable is PowerShell 7+ only. On Windows PowerShell 5.1 it
# throws, and the previous code caught that and wrote an EMPTY object back over the
# user's Claude settings file. These helpers work on both, never silently discard the
# file, and touch only Zenux's own hook entries.
function ConvertTo-ZenuxHashtable($obj) {
    if ($null -eq $obj) { return $null }
    if ($obj -is [System.Collections.IDictionary]) {
        $h = @{}
        foreach ($k in @($obj.Keys)) { $h[$k] = ConvertTo-ZenuxHashtable $obj[$k] }
        return $h
    }
    if ($obj -is [System.Management.Automation.PSCustomObject]) {
        $h = @{}
        foreach ($p in $obj.PSObject.Properties) { $h[$p.Name] = ConvertTo-ZenuxHashtable $p.Value }
        return $h
    }
    if ($obj -is [string]) { return $obj }
    if ($obj -is [System.Collections.IEnumerable]) {
        $list = @()
        foreach ($item in $obj) { $list += ,(ConvertTo-ZenuxHashtable $item) }
        return ,$list
    }
    return $obj
}

# Throws on unparseable JSON. Callers MUST decide what to do - never fall back to @{},
# because the next write would destroy whatever the user had.
function Read-ClaudeSettings($path) {
    if (-not (Test-Path $path)) { return @{} }
    $raw = Get-Content $path -Raw
    if ([string]::IsNullOrWhiteSpace($raw)) { return @{} }
    return (ConvertTo-ZenuxHashtable ($raw | ConvertFrom-Json))
}

function Save-ClaudeSettings($path, $settings) {
    if (Test-Path $path) { Copy-Item $path "$path.zenux-backup" -Force }
    $settings | ConvertTo-Json -Depth 10 | Set-Content $path -Encoding utf8
}

function Test-ZenuxHookEntry($entry) {
    if ($null -eq $entry) { return $false }
    if (-not ($entry -is [System.Collections.IDictionary])) { return $false }
    if (-not $entry.ContainsKey("hooks")) { return $false }
    foreach ($h in @($entry["hooks"])) {
        if ($h -is [System.Collections.IDictionary] -and $h.ContainsKey("command")) {
            if ([string]$h["command"] -match "znxr-|zenux") { return $true }
        }
    }
    return $false
}

# Idempotent: replaces Zenux's own entry for this event, leaves every other hook alone.
function Set-ZenuxHook($settings, $eventName, $matcher, $command) {
    if (-not $settings.ContainsKey("hooks")) { $settings["hooks"] = @{} }
    $kept = @()
    if ($settings["hooks"].ContainsKey($eventName)) {
        foreach ($e in @($settings["hooks"][$eventName])) {
            if (-not (Test-ZenuxHookEntry $e)) { $kept += ,$e }
        }
    }
    $kept += ,@{ matcher = $matcher; hooks = @(@{ type = "command"; command = $command }) }
    $settings["hooks"][$eventName] = $kept
    return $settings
}

function Remove-ZenuxHooks($settings) {
    if (-not ($settings -is [System.Collections.IDictionary])) { return $settings }
    if (-not $settings.ContainsKey("hooks")) { return $settings }
    $hooks = $settings["hooks"]
    if (-not ($hooks -is [System.Collections.IDictionary])) { return $settings }
    foreach ($eventName in @($hooks.Keys)) {
        $kept = @()
        foreach ($e in @($hooks[$eventName])) {
            if (-not (Test-ZenuxHookEntry $e)) { $kept += ,$e }
        }
        if ($kept.Count -eq 0) { $hooks.Remove($eventName) } else { $hooks[$eventName] = $kept }
    }
    if (@($hooks.Keys).Count -eq 0) { $settings.Remove("hooks") }
    return $settings
}
# <<< zenux-settings-helpers

# -- 1. Stop proxy and daemon processes ---------------------------------------

Write-Step "Stopping Zenux processes..."

# Stop scheduled task + kill any running instance
Stop-ScheduledTask -TaskName $TASK_NAME
Unregister-ScheduledTask -TaskName $TASK_NAME -Confirm:$false
Write-Ok "Scheduled task removed"

# Kill proxy process by PID file
$pidFile = "$ZENUX_DIR\proxy.pid"
if (Test-Path $pidFile) {
    $pid_ = [int](Get-Content $pidFile -Raw).Trim()
    try { Stop-Process -Id $pid_ -Force } catch {}
    Remove-Item $pidFile -Force
}

# Kill daemon by PID file
$daemonPid = "$ZENUX_DIR\daemon.pid"
if (Test-Path $daemonPid) {
    $pid_ = [int](Get-Content $daemonPid -Raw).Trim()
    try { Stop-Process -Id $pid_ -Force } catch {}
    Remove-Item $daemonPid -Force
}

# Fallback: kill any ts-node processes running znxr scripts
Get-WmiObject Win32_Process | Where-Object {
    $_.CommandLine -like "*znxr-proxy*" -or $_.CommandLine -like "*znxr-daemon*"
} | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }

Write-Ok "Processes stopped"

# -- 2. Remove hooks from Claude Code settings ---------------------------------

Write-Step "Removing hooks from Claude Code settings..."

foreach ($settingsPath in $SETTINGS_FILES) {
    if (-not (Test-Path $settingsPath)) { continue }
    try {
        $json = Read-ClaudeSettings $settingsPath
        $before = ($json | ConvertTo-Json -Depth 10)
        $json = Remove-ZenuxHooks $json
        $after = ($json | ConvertTo-Json -Depth 10)
        if ($before -ne $after) {
            Save-ClaudeSettings $settingsPath $json
            Write-Ok "Zenux hooks removed from $settingsPath (other hooks left in place)"
        } else {
            Write-Ok "No Zenux hooks found in $settingsPath"
        }
    } catch {
        # The old code warned and moved on, which meant uninstall silently left Zenux
        # wired into every tool call. Say so loudly instead.
        Write-Host "  ERR Could not update $settingsPath ($_)." -ForegroundColor Red
        Write-Host "      ZENUX HOOKS ARE STILL ACTIVE - remove the znxr entries manually." -ForegroundColor Red
    }
}

# -- 3. Remove CA from Windows trust store -------------------------------------

Write-Step "Removing Zenux CA from Windows trust store..."

if (Test-Path $CA_CERT) {
    # Find the cert by subject and delete it
    $thumb = (Get-PfxCertificate -FilePath $CA_CERT -ErrorAction SilentlyContinue).Thumbprint
    if ($thumb) {
        Get-ChildItem Cert:\CurrentUser\Root | Where-Object { $_.Thumbprint -eq $thumb } |
            Remove-Item -Force
        Write-Ok "CA removed (thumbprint $thumb)"
    } else {
        # Fallback: certutil
        certutil -delstore -user Root "Zenux Local CA" | Out-Null
        Write-Ok "CA removed via certutil"
    }
} else {
    Write-Ok "CA cert not found - skipping"
}

# -- 3b. Remove the zenux command (#263) ---------------------------------------

Write-Step "Removing the zenux command..."

$CLI_DIR = "$ZENUX_DIR\cli"
$PATH_TOOL = "$ZENUX_DIR\bin\zenux-path.ps1"
if (Test-Path $PATH_TOOL) {
    $null = & powershell -NoProfile -ExecutionPolicy Bypass -File $PATH_TOOL -Action remove -Entry $CLI_DIR
    Write-Ok "$CLI_DIR removed from your user PATH"
} else {
    Write-Ok "No zenux PATH helper found - if $CLI_DIR is on your user PATH, remove it by hand"
}
if (Test-Path $CLI_DIR) { Remove-Item $CLI_DIR -Recurse -Force; Write-Ok "Removed $CLI_DIR" }

# -- 4. Ask before deleting vault ---------------------------------------------

Write-Host ""
$answer = Read-Host "[ZENUX] Delete the vault and all intercepted tokens? (~/.zenux) [y/N]"
if ($answer -match "^[Yy]$") {
    Remove-Item $ZENUX_DIR -Recurse -Force
    Write-Ok "Vault deleted"
} else {
    Write-Ok "Vault kept at $ZENUX_DIR"
}

# -- Done ----------------------------------------------------------------------

Write-Host ""
Write-Host "=====================================================" -ForegroundColor Green
Write-Host "  Zenux has been fully removed." -ForegroundColor Green
Write-Host "  Your Claude Code sessions are no longer intercepted." -ForegroundColor Green
Write-Host "=====================================================" -ForegroundColor Green
Write-Host ""
