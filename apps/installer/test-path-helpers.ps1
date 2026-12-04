# Tests for the Windows `zenux` command (#263): zenux-path.ps1 and zenux.cmd.
# Run by the installer-powershell CI job. Touches only a scratch key under HKCU\Software and a
# scratch folder in %TEMP%; the real user Path is never read or written.
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File apps/installer/test-path-helpers.ps1

$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$tool = Join-Path $here "zenux-path.ps1"
$fail = 0
function Check($cond, $msg) {
    if ($cond) { Write-Host ("PASS " + $msg) } else { Write-Host ("FAIL " + $msg); $script:fail++ }
}

# -- pure helpers, extracted between the markers ------------------------------
$src = Get-Content $tool -Raw
$start = $src.IndexOf("# >>> zenux-path-helpers")
$end = $src.IndexOf("# <<< zenux-path-helpers")
Check (($start -ge 0) -and ($end -gt $start)) "helper markers present in zenux-path.ps1"
. ([ScriptBlock]::Create($src.Substring($start, $end - $start)))

$e = "C:\Users\a\.zenux\cli"
Check ((Add-ZenuxPathEntry "" $e) -eq $e) "add to an empty Path"
Check ((Add-ZenuxPathEntry "C:\x;C:\y" $e) -eq "C:\x;C:\y;$e") "add appends, keeps order"
Check ((Add-ZenuxPathEntry "C:\x;" $e) -eq "C:\x;$e") "add does not leave a double semicolon"
Check ((Add-ZenuxPathEntry "C:\x;$e" $e) -eq "C:\x;$e") "add is idempotent"
Check ((Add-ZenuxPathEntry "C:\x;C:\USERS\A\.ZENUX\CLI\" $e) -eq "C:\x;C:\USERS\A\.ZENUX\CLI\") "add matches case-insensitively and ignores a trailing backslash"
Check ((Remove-ZenuxPathEntry "C:\x;$e;C:\y" $e) -eq "C:\x;C:\y") "remove keeps the other entries in order"
Check ((Remove-ZenuxPathEntry "C:\x;C:\y" $e) -eq "C:\x;C:\y") "remove is a no-op when absent"
Check ((Remove-ZenuxPathEntry $e $e) -eq "") "remove of the only entry leaves an empty Path"
Check ((Remove-ZenuxPathEntry "%USERPROFILE%\bin;$e" $e) -eq "%USERPROFILE%\bin") "remove leaves %VARS% unexpanded"

# -- registry round trip on a scratch key -------------------------------------
$keyPath = "Software\ZenuxPathTest-" + [Guid]::NewGuid().ToString("N")
$key = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($keyPath)
$seed = "%USERPROFILE%\tools;C:\Other"
$key.SetValue("Path", $seed, [Microsoft.Win32.RegistryValueKind]::ExpandString)
$key.Close()
function Read-Scratch {
    $k = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($keyPath)
    $v = $k.GetValue("Path", "", [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    $kind = $k.GetValueKind("Path")
    $k.Close()
    return @($v, $kind)
}
try {
    $o = & powershell -NoProfile -ExecutionPolicy Bypass -File $tool -Action add -Entry $e -KeyPath $keyPath
    $r = Read-Scratch
    Check ($o -contains "changed") "add reports a change"
    Check ($r[0] -eq "$seed;$e") "add writes the entry after the existing ones"
    Check ($r[1] -eq [Microsoft.Win32.RegistryValueKind]::ExpandString) "add keeps the value kind (ExpandString)"
    $o = & powershell -NoProfile -ExecutionPolicy Bypass -File $tool -Action add -Entry $e -KeyPath $keyPath
    Check (($o -contains "unchanged") -and ((Read-Scratch)[0] -eq "$seed;$e")) "a second add changes nothing"
    $o = & powershell -NoProfile -ExecutionPolicy Bypass -File $tool -Action remove -Entry $e -KeyPath $keyPath
    Check ((Read-Scratch)[0] -eq $seed) "remove restores the original value exactly"
    $o = & powershell -NoProfile -ExecutionPolicy Bypass -File $tool -Action remove -Entry $e -KeyPath $keyPath
    Check ($o -contains "unchanged") "a second remove changes nothing"
} finally {
    [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKeyTree($keyPath, $false)
}

# -- zenux.cmd forwards arguments and the exit code ---------------------------
$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("zenux-cmd-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path "$tmp\cli", "$tmp\bin" | Out-Null
Copy-Item (Join-Path $here "zenux.cmd") "$tmp\cli\zenux.cmd"
Set-Content "$tmp\bin\znxr-wincli.js" -Encoding ascii -Value 'process.stdout.write(JSON.stringify(process.argv.slice(2))); process.exit(4)'
try {
    $out = & cmd /c "`"$tmp\cli\zenux.cmd`" verify --flag `"two words`""
    $code = $LASTEXITCODE
    $argv = $out | ConvertFrom-Json
    Check (($argv.Count -eq 3) -and ($argv[0] -eq "verify") -and ($argv[2] -eq "two words")) "zenux.cmd passes the subcommand and quoted arguments through"
    Check ($code -eq 4) "zenux.cmd returns znxr-wincli.js's exit code"

    # `zenux uninstall` through the shim: the uninstaller leaves cli\uninstalled instead of
    # deleting the running batch file, and the shim removes its own folder on the way out.
    Set-Content "$tmp\bin\znxr-wincli.js" -Encoding ascii -Value 'require("fs").writeFileSync(require("path").join(__dirname, "..", "cli", "uninstalled"), ""); process.exit(0)'
    $out = & cmd /c "`"$tmp\cli\zenux.cmd`" uninstall 2>&1"
    $code = $LASTEXITCODE
    Check (-not (Test-Path "$tmp\cli")) "after uninstall the shim removes its own folder"
    Check (-not ("$out" -match "cannot be found")) "no 'batch file cannot be found' error"
    Check ($code -eq 0) "uninstall through the shim exits 0"
    # Guard: the shim deletes its folder only when that folder is named "cli". A copy of
    # zenux.cmd placed anywhere else must never remove its folder, even next to a marker.
    New-Item -ItemType Directory -Force -Path "$tmp\other" | Out-Null
    Copy-Item (Join-Path $here "zenux.cmd") "$tmp\other\zenux.cmd"
    New-Item -ItemType Directory -Force -Path "$tmp\other\..\bin" | Out-Null
    Set-Content "$tmp\other\uninstalled" -Value ""
    Set-Content "$tmp\bin\znxr-wincli.js" -Encoding ascii -Value 'process.exit(0)'
    $out = & cmd /c "`"$tmp\other\zenux.cmd`" uninstall 2>&1"
    Check (Test-Path "$tmp\other\zenux.cmd") "a copy outside a cli folder never deletes its own folder"
} finally {
    Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
}

if ($fail -gt 0) { Write-Host "$fail check(s) failed"; exit 1 }
Write-Host "all checks passed"
