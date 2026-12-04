# Zenux Installer - Windows
# Run in a NORMAL PowerShell window (not inside a Claude Code session):
#   irm https://zenux-secrets.vercel.app/install.ps1 | iex
#
# Same model as install.sh on Linux/macOS (#263): download the self-contained daemon
# bundle, verify it against the published SHA-256, extract it, and let znxr-connect.js
# do the wiring. No git clone, no npm install, no ts-node - the bundle is prebuilt.
#
# Windows runs the NODE hook, not the Go one, and that is by design: build-tarball.sh
# cross-compiles linux/darwin x amd64/arm64 only, and znxr-connect.ts's selectPreCmd()
# resolves goos to '' on win32 and returns the Node command. The gate is never silently
# disabled by a missing binary.

Set-StrictMode -Off
$ErrorActionPreference = "Stop"

$ZENUX_DIR = "$HOME\.zenux"
$BIN       = "$ZENUX_DIR\bin"
# #472: Claude reads settings.json for every project. settings.local.json applies only
# when the project root is $HOME.
$SETTINGS  = "$HOME\.claude\settings.json"
$LEGACY_SETTINGS = "$HOME\.claude\settings.local.json"
$URL       = if ($env:ZENUX_TARBALL_URL) { $env:ZENUX_TARBALL_URL } else {
    "https://zenux-secrets.vercel.app/zenux-daemon.tgz"
}

function Write-Step($msg) { Write-Host "`n[zenux] $msg" -ForegroundColor Cyan }
function Write-Ok($msg)   { Write-Host "  OK  $msg" -ForegroundColor Green }
function Write-Fail($msg) { Write-Host "  ERR $msg" -ForegroundColor Red; exit 1 }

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

# -- 0. Prerequisites ----------------------------------------------------------

Write-Step "Checking prerequisites..."

if ($env:CLAUDECODE) {
    Write-Fail "Run this in a normal PowerShell window, not inside Claude Code - it has to wire the hooks the session already loaded."
}
if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
    Write-Fail "Node.js not found. Install it from https://nodejs.org and re-run."
}
$nodeMajor = 0
try { $nodeMajor = [int]((node -p "process.versions.node.split('.')[0]") 2>$null) } catch { }
if ($nodeMajor -lt 18) {
    Write-Fail "Node 18+ is required (found $(node --version)). Install a newer Node from https://nodejs.org and re-run."
}
# tar.exe has shipped in Windows 10 1803+ and Windows 11. Checked rather than assumed,
# because the failure without it is a confusing extract error three steps later.
if (-not (Get-Command tar -ErrorAction SilentlyContinue)) {
    Write-Fail "tar not found. It ships with Windows 10 1803+ and Windows 11 - update Windows, or extract $URL to $BIN by hand and re-run."
}
Write-Ok "Node $(node --version), tar found"

Write-Host "[zenux] Zenux is open source under the MIT License."

# -- 1. Download and verify the bundle ----------------------------------------

Write-Step "Downloading daemon bundle..."

$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("zenux-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $tmp | Out-Null
$tgz = "$tmp\zenux-daemon.tgz"

try {
    Invoke-WebRequest -Uri $URL -OutFile $tgz -UseBasicParsing
} catch {
    Write-Fail "Download failed: $URL`n      $_"
}

# --- BEGIN CHECKSUM VERIFY (#98) ---
# Same guarantee as install.sh: verify the bundle against its published SHA-256 before
# extracting anything. Defends against post-deploy tampering / CDN cache poisoning - not
# against a compromised origin, since the hash comes from the same host (see SECURITY.md).
# Fails closed: no checksum, no match, no extraction.
try {
    Invoke-WebRequest -Uri "$URL.sha256" -OutFile "$tgz.sha256" -UseBasicParsing
} catch {
    Write-Fail "Failed to fetch checksum: $URL.sha256`n      $_"
}
$expected = ((Get-Content "$tgz.sha256" -Raw).Trim() -split '\s+')[0]
$actual   = (Get-FileHash $tgz -Algorithm SHA256).Hash.ToLower()
if ([string]::IsNullOrWhiteSpace($expected) -or $actual -ne $expected.ToLower()) {
    Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
    Write-Fail "checksum mismatch - downloaded bundle does not match published SHA-256, aborting`n      expected $expected`n      actual   $actual"
}
Write-Ok "checksum verified ($actual)"
# --- END CHECKSUM VERIFY (#98) ---

# -- 2. Extract ----------------------------------------------------------------

Write-Step "Installing to $BIN..."

New-Item -ItemType Directory -Force -Path $BIN | Out-Null
# Clear only the bundle's own files. Anything else under ~/.zenux (vault.db, vault.key,
# audit.jsonl) lives one level up and is never touched by a re-install.
Get-ChildItem $BIN -Force -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue

& tar -xzf $tgz -C $BIN
if ($LASTEXITCODE -ne 0) { Write-Fail "extract failed" }
if (-not (Test-Path "$BIN\znxr-connect.js")) { Write-Fail "bundle incomplete (no znxr-connect.js)" }
Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
Write-Ok "bundle extracted"

# -- 3. Let the connector wire everything --------------------------------------
#
# The connector is the one implementation of "wire the hooks, start the daemon, verify it
# answers" and it is the same code every platform runs. Anything Windows-specific it cannot
# do (autostart) it degrades from on its own and says so.

Write-Step "Wiring Claude Code hooks and starting the daemon..."

& node "$BIN\znxr-connect.js"
$connectRc = $LASTEXITCODE

if ($connectRc -ne 0) {
    # Fall back to writing the hook entries directly, so a connector that failed on the
    # daemon/autostart half does not leave the gate unwired. The helpers above never
    # discard the user's other hooks and keep a backup.
    Write-Host "  WARN connector exited $connectRc - wiring hooks directly as a fallback" -ForegroundColor Yellow
    New-Item -ItemType Directory -Force -Path "$HOME\.claude" | Out-Null
    try {
        $settings = Read-ClaudeSettings $SETTINGS
    } catch {
        Write-Fail ("Could not parse $SETTINGS ($_).`n" +
            "      Zenux will NOT overwrite it. Fix the JSON (or move the file aside) and re-run.")
    }
    $settings = Set-ZenuxHook $settings "PreToolUse"       "*" "node `"$BIN\znxr-hook.js`""
    $settings = Set-ZenuxHook $settings "PostToolUse"      "*" "node `"$BIN\znxr-post-hook.js`""
    $settings = Set-ZenuxHook $settings "UserPromptSubmit" "*" "node `"$BIN\znxr-prompt-hook.js`""
    Save-ClaudeSettings $SETTINGS $settings
    Write-Ok "hooks written to $SETTINGS (existing settings preserved; backup at $SETTINGS.zenux-backup)"
    if (Test-Path $LEGACY_SETTINGS) {
        try {
            $legacy = Read-ClaudeSettings $LEGACY_SETTINGS
            $before = ($legacy | ConvertTo-Json -Depth 10)
            $legacy = Remove-ZenuxHooks $legacy
            if ($before -ne ($legacy | ConvertTo-Json -Depth 10)) {
                Save-ClaudeSettings $LEGACY_SETTINGS $legacy
                Write-Ok "Zenux hooks removed from $LEGACY_SETTINGS (it only covered one project)"
            }
        } catch {
            Write-Host "  WARN could not migrate $LEGACY_SETTINGS ($_). Remove the znxr entries by hand." -ForegroundColor Yellow
        }
    }
    Write-Host "  Start the daemon yourself with:  node `"$BIN\znxr-daemon.js`"" -ForegroundColor Yellow
}

# -- 4. The `zenux` command (#263) ---------------------------------------------
#
# zenux.cmd lives in its own folder, not in $BIN: $BIN also holds the bash `zenux` launcher,
# which has no extension and must never be what a Windows shell resolves. Only the USER Path
# is changed (zenux-path.ps1, idempotent), and this session gets the folder too, so
# `zenux verify` works right away in this window.

$CLI_DIR = "$ZENUX_DIR\cli"
$zenuxCmd = $false
if ((Test-Path "$BIN\zenux.cmd") -and (Test-Path "$BIN\znxr-wincli.js") -and (Test-Path "$BIN\zenux-path.ps1")) {
    New-Item -ItemType Directory -Force -Path $CLI_DIR | Out-Null
    Copy-Item "$BIN\zenux.cmd" "$CLI_DIR\zenux.cmd" -Force
    $null = & powershell -NoProfile -ExecutionPolicy Bypass -File "$BIN\zenux-path.ps1" -Action add -Entry $CLI_DIR
    if ($LASTEXITCODE -eq 0) {
        $zenuxCmd = $true
        $inSession = @($env:Path -split ';' | Where-Object { $_.TrimEnd('\') -ieq $CLI_DIR })
        if ($inSession.Count -eq 0) { $env:Path = "$env:Path;$CLI_DIR" }
        Write-Ok "zenux command installed -> $CLI_DIR\zenux.cmd (on your user PATH)"
    } else {
        Write-Host "  WARN could not add $CLI_DIR to your user PATH - use the node commands below" -ForegroundColor Yellow
    }
}

# -- Done ----------------------------------------------------------------------

Write-Host ""
Write-Host "=====================================================" -ForegroundColor Green
Write-Host "  Zenux is installed. Restart Claude Code so the hooks load." -ForegroundColor Green
Write-Host ""
if ($zenuxCmd) {
    Write-Host "  Prove it:   zenux verify"
    Write-Host "  Am I protected right now?   zenux status"
    Write-Host "  Customer dashboard: https://zenux-dashboard.vercel.app"
    Write-Host "  Local protection diagnostics: http://127.0.0.1:14323"
    Write-Host "  If your own app 401s:  zenux restore --list"
    Write-Host "  Uninstall:  zenux uninstall"
    Write-Host ""
    Write-Host "  This window already has the zenux command; new terminals get it automatically."
} else {
    Write-Host "  Prove it:   node `"$BIN\znxr-verify.js`""
    Write-Host "  Customer dashboard: https://zenux-dashboard.vercel.app"
    Write-Host "  Local protection diagnostics: http://127.0.0.1:14323"
    Write-Host "  If your own app 401s:  node `"$BIN\znxr-restore.js`" --list"
    Write-Host "  Uninstall:  node `"$BIN\znxr-uninstall.js`""
}
Write-Host "=====================================================" -ForegroundColor Green
Write-Host ""
