<#
.SYNOPSIS
Writes a release manifest (SHA256SUMS.txt) for libextupdate.

.DESCRIPTION
Walks -Dir and writes one "<sha256>  <path>" line per file (UTF-8 without BOM, LF line endings,
ordinal-sorted, '/' separators relative to -Dir). Upload the resulting manifest as a release
asset next to the release zip (and/or loose files).

Excluded by default: Python caches (__pycache__/, *.pyc), debug symbols (*.pdb), .extupdate/,
.git/, and -Out itself. Rejects symlinks / reparse points, invalid Windows filenames,
case-insensitive duplicate paths, and empty release trees.

.EXAMPLE
powershell -NoProfile -ExecutionPolicy Bypass -File tools/make_manifest.ps1 -Dir build/stage -Out dist/SHA256SUMS.txt

.EXAMPLE
& tools/make_manifest.ps1 -Dir build/stage -Out dist/SHA256SUMS.txt -Exclude '\.map$','^debug/'
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$Dir,

    [Parameter(Mandatory = $true)]
    [string]$Out,

    [string[]]$Exclude = @()
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Fail([string]$Message) {
    [Console]::Error.WriteLine("make_manifest: $Message")
    exit 1
}

if ([string]::IsNullOrWhiteSpace($Dir) -or -not (Test-Path -LiteralPath $Dir -PathType Container)) {
    Fail "$Dir is not a folder"
}
if ([string]::IsNullOrWhiteSpace($Out)) {
    Fail "output path is empty"
}

$rootDir = (Resolve-Path -LiteralPath $Dir).ProviderPath
if ($rootDir.Length -gt 3 -and $rootDir.EndsWith('\')) {
    $rootDir = $rootDir.TrimEnd('\')
}

if ([System.IO.Path]::IsPathRooted($Out)) {
    $outPath = [System.IO.Path]::GetFullPath($Out)
} else {
    $outPath = [System.IO.Path]::GetFullPath([System.IO.Path]::Combine((Get-Location).ProviderPath, $Out))
}

$defaultExcludes = @(
    '(^|/)__pycache__/',
    '\.pyc$',
    '\.pdb$',
    '(^|/)\.extupdate(/|$)',
    '(^|/)\.git(/|$)'
)

$userExcludes = New-Object 'System.Collections.Generic.List[string]'
if ($null -ne $Exclude) {
    foreach ($item in $Exclude) {
        if (-not [string]::IsNullOrEmpty($item)) {
            $userExcludes.Add($item)
        }
    }
}

function Test-Excluded([string]$Rel, [string]$RelLower) {
    foreach ($re in $defaultExcludes) {
        if ([System.Text.RegularExpressions.Regex]::IsMatch($RelLower, $re)) {
            return $true
        }
    }
    foreach ($re in $userExcludes) {
        if ([System.Text.RegularExpressions.Regex]::IsMatch($Rel, $re)) {
            return $true
        }
    }
    return $false
}

# Iteratively walk $rootDir without following reparse points (symlinks / junctions).
$files = New-Object 'System.Collections.Generic.List[object]'
$stack = New-Object 'System.Collections.Generic.Stack[object]'
$stack.Push([pscustomobject]@{
    DirInfo = New-Object System.IO.DirectoryInfo($rootDir)
    Prefix  = ''
})

while ($stack.Count -gt 0) {
    $cur = $stack.Pop()
    try {
        $entries = $cur.DirInfo.GetFileSystemInfos()
    } catch {
        Fail "cannot read folder '$($cur.DirInfo.FullName)': $($_.Exception.Message)"
    }

    foreach ($entry in $entries) {
        $rel = if ($cur.Prefix.Length -eq 0) { $entry.Name } else { "$($cur.Prefix)/$($entry.Name)" }
        $relLower = $rel.ToLowerInvariant()
        $isReparse = (($entry.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)
        $isDir = (($entry.Attributes -band [System.IO.FileAttributes]::Directory) -ne 0)

        if ($isReparse) {
            if (-not $isDir -and [string]::Equals($entry.FullName, $outPath, [System.StringComparison]::OrdinalIgnoreCase)) {
                continue
            }
            if (Test-Excluded $rel $relLower) {
                continue
            }
            Fail "symlinks are not allowed in release tree: '$rel'"
        }

        if ($isDir) {
            # Guaranteed-excluded subtrees (.git, .extupdate) need not be traversed.
            if ([System.Text.RegularExpressions.Regex]::IsMatch($relLower, '(^|/)\.(git|extupdate)(/|$)')) {
                continue
            }
            $stack.Push([pscustomobject]@{
                DirInfo = [System.IO.DirectoryInfo]$entry
                Prefix  = $rel
            })
            continue
        }

        if ([string]::Equals($entry.FullName, $outPath, [System.StringComparison]::OrdinalIgnoreCase)) {
            continue
        }
        if (Test-Excluded $rel $relLower) {
            continue
        }

        $files.Add([pscustomobject]@{
            Rel      = $rel
            RelLower = $relLower
            Full     = $entry.FullName
        })
    }
}

if ($files.Count -eq 0) {
    Fail "no files under $rootDir"
}

# Ordinal (byte-order) sort by relative path.
$arr = $files.ToArray()
[System.Array]::Sort($arr, [System.Comparison[object]]{
    param($a, $b)
    [System.StringComparer]::Ordinal.Compare($a.Rel, $b.Rel)
})

$seenLower = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
$sb = New-Object System.Text.StringBuilder
$sha256 = [System.Security.Cryptography.SHA256]::Create()

try {
    foreach ($item in $arr) {
        $f = $item.Rel
        $fLower = $item.RelLower
        $full = $item.Full

        if (-not (Test-Path -LiteralPath $full -PathType Leaf)) {
            Fail "unreadable or symlinked file '$f'"
        }
        $attrs = [System.IO.File]::GetAttributes($full)
        if (($attrs -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            Fail "unreadable or symlinked file '$f'"
        }

        if ([System.Text.RegularExpressions.Regex]::IsMatch($f, '[\r\n:<>"|?*]') -or
            [System.Text.RegularExpressions.Regex]::IsMatch($f, '(^|/)\.\.?(/|$)') -or
            [System.Text.RegularExpressions.Regex]::IsMatch($f, '[. ](/|$)') -or
            [System.Text.RegularExpressions.Regex]::IsMatch($fLower, '(^|/)(con|prn|aux|nul|com[0-9]|lpt[0-9])(\.|/|$)') -or
            [System.Text.RegularExpressions.Regex]::IsMatch($fLower, '(^|/)extupd~[0-9]+(\.|/|$)')) {
            Fail "unusable file name '$f'"
        }

        if (-not $seenLower.Add($fLower)) {
            Fail "case-insensitive duplicate path '$f'"
        }

        try {
            $stream = [System.IO.File]::OpenRead($full)
            try {
                $hashBytes = $sha256.ComputeHash($stream)
            } finally {
                $stream.Dispose()
            }
        } catch {
            Fail "failed to hash '$f': $($_.Exception.Message)"
        }

        $hex = [System.BitConverter]::ToString($hashBytes).Replace('-', '').ToLowerInvariant()
        [void]$sb.Append($hex)
        [void]$sb.Append('  ')
        [void]$sb.Append($f)
        [void]$sb.Append("`n")
    }
} finally {
    $sha256.Dispose()
}

$outParent = [System.IO.Path]::GetDirectoryName($outPath)
if (-not [string]::IsNullOrEmpty($outParent) -and -not (Test-Path -LiteralPath $outParent -PathType Container)) {
    [void][System.IO.Directory]::CreateDirectory($outParent)
}

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($outPath, $sb.ToString(), $utf8NoBom)
Write-Output "make_manifest: $outPath ($($arr.Length) files)"
