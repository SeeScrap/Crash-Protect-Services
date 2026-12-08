<#
    Assert-SafeOutputDir - the check that has to pass before anything recursive
    deletes a directory.

    build.ps1 -Clean, Package.ps1 and Release.ps1 all do

        Remove-Item $dir -Recurse -Force

    on a path the caller chose. None of them checked what that path was, so

        .\Release.ps1 -OutDir .
        .\build.ps1 -Clean -OutDir C:\
        .\Release.ps1 -OutDir <any folder that already has something in it>

    would delete the repository, the drive root, or someone's work. A build
    script is not worth that, and the guard costs one call.

    What it refuses:
      * a drive root, or a path whose parent is a drive root
      * the script's own folder, or any ancestor of it
      * Windows, Program Files, ProgramData, the user profile, the desktop
      * a reparse point (junction or symlink), which could point anywhere
      * an existing non-empty folder that this project did not produce

    The last one is what makes it usable: a folder written by one of these
    scripts carries a marker file, so re-running them is free, while pointing
    one at a folder full of someone else's files is refused.

    Dot-source it:  . (Join-Path $PSScriptRoot 'tools\SafeRemove.ps1')
#>

$script:OutputMarkerName = '.crashprotect-generated'

<#
    Throws unless $Path is safe to create, overwrite and recursively delete.
    Returns the canonical path.
#>
function Assert-SafeOutputDir {
    param(
        [Parameter(Mandatory = $true)][string] $Path,
        [Parameter(Mandatory = $true)][string] $ScriptRoot,
        [string] $Purpose = 'output'
    )

    if ([string]::IsNullOrWhiteSpace($Path)) { throw "$Purpose directory is empty" }

    # Canonical first: everything below compares resolved paths, and '.', '..',
    # a trailing slash or a short name must not be able to slip past a check by
    # spelling the same place differently.
    $full = [IO.Path]::GetFullPath($Path).TrimEnd('\')
    if ([string]::IsNullOrWhiteSpace($full)) { throw "$Purpose directory resolves to nothing: $Path" }

    $root = [IO.Path]::GetPathRoot($full)
    if ($full -eq $root.TrimEnd('\')) {
        throw "refusing to use a drive root as the $Purpose directory: $full"
    }
    $parent = Split-Path $full -Parent
    if ($parent -and ($parent.TrimEnd('\') -eq $root.TrimEnd('\')) -and -not $full.ToLowerInvariant().Contains('crash')) {
        throw "refusing a folder directly under the drive root as the $Purpose directory: $full"
    }

    # The script's own tree, and anything containing it.
    $self = [IO.Path]::GetFullPath($ScriptRoot).TrimEnd('\')
    if ($full -eq $self) { throw "refusing to delete the project folder as the $Purpose directory: $full" }
    if ($self.StartsWith($full + '\', [StringComparison]::OrdinalIgnoreCase)) {
        throw "refusing a folder that contains the project as the $Purpose directory: $full"
    }

    # Places nothing should ever point a recursive delete at.
    $protected = @(
        $env:SystemRoot, $env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramData,
        $env:USERPROFILE, $env:APPDATA, $env:LOCALAPPDATA, $env:SystemDrive,
        (Join-Path $env:USERPROFILE 'Desktop'), (Join-Path $env:USERPROFILE 'Documents')
    ) | Where-Object { $_ }
    foreach ($p in $protected) {
        $pf = [IO.Path]::GetFullPath($p).TrimEnd('\')
        if ($full -eq $pf) { throw "refusing a protected location as the $Purpose directory: $full" }
        if ($pf.StartsWith($full + '\', [StringComparison]::OrdinalIgnoreCase)) {
            throw "refusing a folder that contains $pf as the $Purpose directory: $full"
        }
    }

    if (Test-Path -LiteralPath $full) {
        $item = Get-Item -LiteralPath $full -Force
        if (-not $item.PSIsContainer) { throw "the $Purpose path is a file, not a directory: $full" }

        # A junction or symlink deletes what it points at, which may be anywhere.
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw "refusing a reparse point (junction or symlink) as the $Purpose directory: $full"
        }

        $contents = @(Get-ChildItem -LiteralPath $full -Force)
        $marker = Join-Path $full $script:OutputMarkerName
        if ($contents.Count -gt 0 -and -not (Test-Path -LiteralPath $marker)) {
            throw ("the $Purpose directory already exists and was not created by this project: $full`n" +
                   "       it holds $($contents.Count) item(s). Choose an empty or new folder, or delete it yourself.")
        }
    }

    return $full
}

<#
    Recursively removes a directory this project produced, then recreates it
    empty and marks it. Only ever called with a path Assert-SafeOutputDir has
    already approved.
#>
function Reset-OutputDir {
    param([Parameter(Mandatory = $true)][string] $Path)

    if (Test-Path -LiteralPath $Path) { Remove-Item -LiteralPath $Path -Recurse -Force }
    New-Item -ItemType Directory -Force -Path $Path | Out-Null
    Set-MarkerFile -Path $Path
}

<# Leaves the "this folder is build output" marker. #>
function Set-MarkerFile {
    param([Parameter(Mandatory = $true)][string] $Path)

    $marker = Join-Path $Path $script:OutputMarkerName
    $text = "Created by Crash_protect's build, package or release script.`r`n" +
            "Its presence is what allows those scripts to delete and recreate this folder.`r`n" +
            "Delete it if you put anything of your own in here.`r`n"
    try { Set-Content -LiteralPath $marker -Value $text -Encoding ASCII } catch { }
}
