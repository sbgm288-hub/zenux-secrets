# Tests for the Claude-settings helpers used by install.ps1 and uninstall.ps1 (#172).
#
# The helpers are extracted VERBATIM from install.ps1 between the
# "zenux-settings-helpers" markers, so this test cannot drift from what actually
# ships. It never touches the real ~/.claude/settings.local.json - every case runs
# against a temp file, and the temp directory is removed at the end.
#
# Run: powershell -NoProfile -ExecutionPolicy Bypass -File apps/installer/test-settings-merge.ps1
# Works on Windows PowerShell 5.1 (the version the bug was about) and on 7+.

$ErrorActionPreference = "Stop"

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$installer = Join-Path $here "install.ps1"
if (-not (Test-Path $installer)) { Write-Host "FAIL cannot find install.ps1 next to this test" -ForegroundColor Red; exit 1 }

$src = Get-Content $installer -Raw
$m = [regex]::Match($src, "(?s)# >>> zenux-settings-helpers.*?# <<< zenux-settings-helpers")
if (-not $m.Success) {
    Write-Host "FAIL helper markers not found in install.ps1 - did someone remove them?" -ForegroundColor Red
    exit 1
}

# Every script must carry the same helper block; drift between them is the bug class
# that produced #172 in the first place.
foreach ($peer in @("uninstall.ps1")) {
    $p = Join-Path $here $peer
    if (-not (Test-Path $p)) { continue }
    $pm = [regex]::Match((Get-Content $p -Raw), "(?s)# >>> zenux-settings-helpers.*?# <<< zenux-settings-helpers")
    if (-not $pm.Success) { Write-Host "FAIL $peer has no helper block" -ForegroundColor Red; exit 1 }
    if ($pm.Value.Replace("`r`n","`n") -ne $m.Value.Replace("`r`n","`n")) {
        Write-Host "FAIL $peer helper block differs from install.ps1 - re-sync them" -ForegroundColor Red
        exit 1
    }
}

$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("zenux-settings-test-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $tmp | Out-Null
$helperFile = Join-Path $tmp "helpers.ps1"
Set-Content -Path $helperFile -Value $m.Value -Encoding ascii
. $helperFile

$pass = 0
$fail = 0
function Check($cond, $msg, $detail) {
    if ($cond) { $script:pass++; Write-Host ("  PASS  " + $msg) -ForegroundColor Green }
    else { $script:fail++; Write-Host ("  FAIL  " + $msg + "  " + $detail) -ForegroundColor Red }
}

$HOOK_PRE  = 'ts-node --transpile-only "C:\Users\x\.zenux\src\daemon\znxr-hook.ts"'
$HOOK_POST = 'ts-node --transpile-only "C:\Users\x\.zenux\src\daemon\znxr-post-hook.ts"'

function New-SettingsFile($name, $content) {
    $p = Join-Path $tmp $name
    Set-Content -Path $p -Value $content -Encoding utf8
    return $p
}

Write-Host ""
Write-Host "zenux settings-merge tests (PowerShell $($PSVersionTable.PSVersion))"
Write-Host ""

# --- 1. unrelated keys survive an install ------------------------------------
Write-Host "1. install preserves the user's other settings"
$f = New-SettingsFile "a.json" @'
{
  "permissions": { "allow": ["Bash(npm run *)"], "deny": ["Read(./secrets/**)"] },
  "env": { "FOO": "bar" },
  "model": "opus"
}
'@
$s = Read-ClaudeSettings $f
$s = Set-ZenuxHook $s "PreToolUse" "Write|Edit" $HOOK_PRE
$s = Set-ZenuxHook $s "PostToolUse" "*" $HOOK_POST
Save-ClaudeSettings $f $s
$after = Get-Content $f -Raw | ConvertFrom-Json
Check ($after.permissions.allow[0] -eq "Bash(npm run *)") "permissions.allow preserved" "got: $($after.permissions.allow -join ',')"
Check ($after.permissions.deny[0] -eq "Read(./secrets/**)") "permissions.deny preserved" ""
Check ($after.env.FOO -eq "bar") "env preserved" ""
Check ($after.model -eq "opus") "unrelated scalar key preserved" ""
Check ($null -ne $after.hooks.PreToolUse) "Zenux PreToolUse hook written" ""
Check (Test-Path "$f.zenux-backup") "backup written next to the settings file" ""

# --- 2. foreign hooks in the same event survive ------------------------------
Write-Host ""
Write-Host "2. install keeps other tools' hooks"
$f2 = New-SettingsFile "b.json" @'
{
  "hooks": {
    "PreToolUse": [
      { "matcher": "Write", "hooks": [{ "type": "command", "command": "my-linter --fix" }] }
    ],
    "SessionStart": [
      { "matcher": "*", "hooks": [{ "type": "command", "command": "echo hi" }] }
    ]
  }
}
'@
$s2 = Read-ClaudeSettings $f2
$s2 = Set-ZenuxHook $s2 "PreToolUse" "Write|Edit" $HOOK_PRE
Save-ClaudeSettings $f2 $s2
$a2 = Get-Content $f2 -Raw | ConvertFrom-Json
$cmds2 = @($a2.hooks.PreToolUse | ForEach-Object { $_.hooks[0].command })
Check ($cmds2 -contains "my-linter --fix") "foreign PreToolUse hook kept" "got: $($cmds2 -join ' | ')"
Check (@($cmds2 | Where-Object { $_ -match "znxr-hook" }).Count -eq 1) "exactly one Zenux entry added" "got: $($cmds2 -join ' | ')"
Check ($a2.hooks.SessionStart[0].hooks[0].command -eq "echo hi") "unrelated hook event untouched" ""

# --- 3. idempotence ----------------------------------------------------------
Write-Host ""
Write-Host "3. re-running install does not duplicate Zenux entries"
$s3 = Read-ClaudeSettings $f2
$s3 = Set-ZenuxHook $s3 "PreToolUse" "Write|Edit" $HOOK_PRE
Save-ClaudeSettings $f2 $s3
$a3 = Get-Content $f2 -Raw | ConvertFrom-Json
$cmds3 = @($a3.hooks.PreToolUse | ForEach-Object { $_.hooks[0].command })
Check (@($cmds3 | Where-Object { $_ -match "znxr-hook" }).Count -eq 1) "still exactly one Zenux entry after 2nd install" "got: $($cmds3 -join ' | ')"
Check ($cmds3 -contains "my-linter --fix") "foreign hook still there after 2nd install" ""

# --- 4. unparseable settings must throw, never silently reset ----------------
Write-Host ""
Write-Host "4. broken JSON throws instead of being replaced with {}"
$f4 = New-SettingsFile "c.json" '{ "permissions": { "allow": [ }'
$before4 = Get-Content $f4 -Raw
$threw = $false
try { $null = Read-ClaudeSettings $f4 } catch { $threw = $true }
Check $threw "Read-ClaudeSettings throws on invalid JSON" "(callers turn this into an abort)"
Check ((Get-Content $f4 -Raw) -eq $before4) "the broken file was left byte-identical" ""

# --- 5. empty file is an empty object, not an error -------------------------
Write-Host ""
Write-Host "5. empty settings file is treated as {}"
$f5 = New-SettingsFile "d.json" ""
$ok5 = $true
try { $s5 = Read-ClaudeSettings $f5 } catch { $ok5 = $false }
Check ($ok5 -and $s5 -is [System.Collections.IDictionary] -and @($s5.Keys).Count -eq 0) "empty file -> empty hashtable" ""

# --- 6. uninstall removes only Zenux ---------------------------------------
Write-Host ""
Write-Host "6. uninstall removes Zenux hooks and nothing else"
$f6 = New-SettingsFile "e.json" @'
{
  "env": { "KEEP": "me" },
  "hooks": {
    "PreToolUse": [
      { "matcher": "Write", "hooks": [{ "type": "command", "command": "my-linter --fix" }] },
      { "matcher": "Write|Edit", "hooks": [{ "type": "command", "command": "ts-node znxr-hook.ts" }] }
    ],
    "PostToolUse": [
      { "matcher": "*", "hooks": [{ "type": "command", "command": "ts-node znxr-post-hook.ts" }] }
    ]
  }
}
'@
$s6 = Read-ClaudeSettings $f6
$s6 = Remove-ZenuxHooks $s6
Save-ClaudeSettings $f6 $s6
$a6 = Get-Content $f6 -Raw | ConvertFrom-Json
$cmds6 = @($a6.hooks.PreToolUse | ForEach-Object { $_.hooks[0].command })
Check ($cmds6 -contains "my-linter --fix") "foreign hook survives uninstall" "got: $($cmds6 -join ' | ')"
Check (@($cmds6 | Where-Object { $_ -match "znxr" }).Count -eq 0) "Zenux PreToolUse entry removed" ""
Check ($null -eq $a6.hooks.PostToolUse) "event with only Zenux entries removed entirely" ""
Check ($a6.env.KEEP -eq "me") "unrelated keys survive uninstall" ""

# --- 7. uninstall on a settings file with no Zenux hooks is a no-op --------
Write-Host ""
Write-Host "7. uninstall with nothing of ours changes nothing"
$f7 = New-SettingsFile "f.json" '{ "hooks": { "PreToolUse": [ { "matcher": "Write", "hooks": [ { "type": "command", "command": "my-linter" } ] } ] } }'
$s7 = Read-ClaudeSettings $f7
$json7Before = ($s7 | ConvertTo-Json -Depth 10)
$s7 = Remove-ZenuxHooks $s7
$json7After = ($s7 | ConvertTo-Json -Depth 10)
Check ($json7Before -eq $json7After) "no-op when no Zenux hooks present" ""

# --- 8. hooks key disappears when it only ever held Zenux ------------------
Write-Host ""
Write-Host "8. hooks key is dropped when Zenux was its only content"
$f8 = New-SettingsFile "g.json" '{ "model": "opus", "hooks": { "PreToolUse": [ { "matcher": "*", "hooks": [ { "type": "command", "command": "znxr-hook.ts" } ] } ] } }'
$s8 = Remove-ZenuxHooks (Read-ClaudeSettings $f8)
Save-ClaudeSettings $f8 $s8
$a8 = Get-Content $f8 -Raw | ConvertFrom-Json
Check ($null -eq $a8.hooks) "empty hooks object removed" ""
Check ($a8.model -eq "opus") "rest of the file intact" ""

# --- cleanup ---------------------------------------------------------------
Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
Write-Host ""
Check (-not (Test-Path $tmp)) "temp files cleaned up" ""

Write-Host ""
Write-Host ("{0} passed, {1} failed" -f $pass, $fail)
if ($fail -gt 0) { exit 1 }
exit 0
