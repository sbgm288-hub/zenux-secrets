# Zenux: add or remove the `zenux` command folder on the USER Path (#263).
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File zenux-path.ps1 -Action add    -Entry <dir>
#   powershell -NoProfile -ExecutionPolicy Bypass -File zenux-path.ps1 -Action remove -Entry <dir>
#
# Shipped in the bundle so install.ps1, uninstall.ps1 and znxr-uninstall.js share one
# implementation. Only HKCU\Environment is touched, never the machine Path. The value is read
# with DoNotExpandEnvironmentNames and written back with its original kind, so entries such as
# %USERPROFILE%\bin stay unexpanded. Both actions are idempotent.
param(
    [ValidateSet("add", "remove")][string]$Action = "add",
    [Parameter(Mandatory = $true)][string]$Entry,
    # Tests point this at a scratch key under HKCU; a real install uses the default.
    [string]$KeyPath = "Environment"
)

Set-StrictMode -Version 2

# >>> zenux-path-helpers (extracted verbatim by test-path-helpers.ps1 - keep the markers)
function Test-ZenuxSamePath([string]$a, [string]$b) {
    if ([string]::IsNullOrWhiteSpace($a) -or [string]::IsNullOrWhiteSpace($b)) { return $false }
    return ($a.Trim().TrimEnd('\') -ieq $b.Trim().TrimEnd('\'))
}

# Returns the new Path string. Unchanged (same string) when the entry is already present.
function Add-ZenuxPathEntry([string]$current, [string]$entry) {
    if ($null -eq $current) { $current = "" }
    foreach ($p in ($current -split ';')) {
        if (Test-ZenuxSamePath $p $entry) { return $current }
    }
    $trimmed = $current.TrimEnd(';')
    if ($trimmed -eq "") { return $entry }
    return "$trimmed;$entry"
}

# Returns the Path string without the entry. Every other entry is kept, in order.
function Remove-ZenuxPathEntry([string]$current, [string]$entry) {
    if ($null -eq $current) { return "" }
    $kept = @()
    $removed = $false
    foreach ($p in ($current -split ';')) {
        if (Test-ZenuxSamePath $p $entry) { $removed = $true; continue }
        $kept += $p
    }
    if (-not $removed) { return $current }
    return (($kept | Where-Object { $_ -ne "" }) -join ';')
}
# <<< zenux-path-helpers

$key = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($KeyPath)
try {
    $raw = $key.GetValue("Path", "", [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    $kind = [Microsoft.Win32.RegistryValueKind]::ExpandString
    if ($null -ne $key.GetValue("Path")) { $kind = $key.GetValueKind("Path") }

    if ($Action -eq "add") { $new = Add-ZenuxPathEntry $raw $Entry }
    else { $new = Remove-ZenuxPathEntry $raw $Entry }

    if ($new -ceq $raw) {
        Write-Output "unchanged"
        exit 0
    }
    if ($new -eq "") { $key.DeleteValue("Path", $false) }
    else { $key.SetValue("Path", $new, $kind) }
} finally {
    $key.Close()
}

# Tell running programs (Explorer, new terminals) that the environment changed. Setting and
# clearing a throwaway variable through .NET broadcasts WM_SETTINGCHANGE without touching Path.
if ($KeyPath -eq "Environment") {
    [Environment]::SetEnvironmentVariable("ZENUX_PATH_REFRESH", "1", "User")
    [Environment]::SetEnvironmentVariable("ZENUX_PATH_REFRESH", $null, "User")
}
Write-Output "changed"
