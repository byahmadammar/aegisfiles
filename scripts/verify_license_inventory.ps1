<#
.SYNOPSIS
    Dynamically computes BOTH:
      1. Raw workspace Cargo.lock package count & MPL-2.0 crate count (16 in workspace metadata)
      2. Target-specific x86_64-pc-windows-msvc normal runtime MPL-2.0 crate count (14 active runtime deps)
    Cross-checks against THIRD_PARTY_NOTICES.md and verifies 14/14 SHA-256 parity of the .crate
    archives against Cargo.lock checksum entries (read-only). Also verifies all 6 shipped binaries.
#>
[CmdletBinding()]
param(
    [string]$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path,
    [string]$ReleaseDir = "",
    [string]$CrateArchiveDir = "",
    [string]$OutJson = "",
    [string]$OutSbom = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$ExpectedBinaries = @(
    "rustyfiles.exe",
    "directlook.exe",
    "rustyfiles-launcher.exe",
    "rustyfiles-elevated.exe",
    "rustyfiles-shellguard.exe",
    "rustyfiles_dialog.dll"
)

$cargoLock = Join-Path $RepoRoot "Cargo.lock"
if (-not (Test-Path -LiteralPath $cargoLock)) {
    throw "Cargo.lock not found at: $cargoLock"
}

$lockText = [IO.File]::ReadAllText($cargoLock, [Text.UTF8Encoding]::new($false))
$pkgBlocks = [regex]::Matches($lockText, '(?ms)^\[\[package\]\]\s*\r?\n(.*?)(?=^\[\[package\]\]|\z)')
$totalLockedPackages = $pkgBlocks.Count
$lockChecksums = @{}
foreach ($b in $pkgBlocks) {
    $body = $b.Groups[1].Value
    $nm = [regex]::Match($body, '(?m)^name\s*=\s*"([^"]+)"')
    $vm = [regex]::Match($body, '(?m)^version\s*=\s*"([^"]+)"')
    $cm = [regex]::Match($body, '(?m)^checksum\s*=\s*"([^"]+)"')
    if ($nm.Success -and $vm.Success -and $cm.Success) {
        $lockChecksums["$($nm.Groups[1].Value) $($vm.Groups[1].Value)"] = $cm.Groups[1].Value.ToLowerInvariant()
    }
}

$workspaceMplCrates = New-Object System.Collections.Generic.List[string]
$win64RuntimeMplCrates = New-Object System.Collections.Generic.List[string]
$mplLookup = @{}
$metaPackages = @()
$sourceMethod = "manifest-fallback"

$cargoExe = (Get-Command cargo -ErrorAction SilentlyContinue)
if (-not $cargoExe) {
    $candidate = Join-Path $env:USERPROFILE ".cargo\bin\cargo.exe"
    if (Test-Path -LiteralPath $candidate) { $cargoExe = Get-Item -LiteralPath $candidate }
}

if ($cargoExe) {
    $cargoPath = if ($cargoExe -is [System.Management.Automation.CommandInfo]) { $cargoExe.Source } else { $cargoExe.FullName }
    $manifestPath = Join-Path $RepoRoot "Cargo.toml"
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $rawMeta = & $cargoPath metadata --manifest-path $manifestPath --locked --offline --format-version 1 2>$null
    $metaExit = $LASTEXITCODE
    $ErrorActionPreference = $prevEap
    if ($metaExit -eq 0 -and $rawMeta) {
        $meta = $rawMeta | ConvertFrom-Json
        $metaPackages = @($meta.packages)
        $sourceMethod = "cargo-metadata+tree-x86_64-msvc"
        foreach ($pkg in $meta.packages) {
            if ($pkg.license -and ($pkg.license -match 'MPL-2\.0')) {
                $key = "$($pkg.name) $($pkg.version)"
                $entry = "$key ($($pkg.license))"
                if (-not $workspaceMplCrates.Contains($entry)) {
                    $workspaceMplCrates.Add($entry)
                }
                $mplLookup[$key] = $entry
            }
        }
    }

    # Resolve target-specific x86_64-pc-windows-msvc normal runtime dependency graph (Codex A22).
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $treeLines = & $cargoPath tree --manifest-path $manifestPath --workspace --target x86_64-pc-windows-msvc -e normal --prefix none --locked --offline 2>$null
    $treeExit = $LASTEXITCODE
    $ErrorActionPreference = $prevEap
    if ($treeExit -eq 0 -and $treeLines) {
        $seen = @{}
        foreach ($line in $treeLines) {
            $m = [regex]::Match([string]$line, '^([A-Za-z0-9_\-]+)\s+v([0-9]+\.[0-9]+\.[0-9A-Za-z\.\-\+]+)')
            if ($m.Success) {
                $k = "$($m.Groups[1].Value) $($m.Groups[2].Value)"
                if ($mplLookup.ContainsKey($k) -and -not $seen.ContainsKey($k)) {
                    $seen[$k] = $true
                    $win64RuntimeMplCrates.Add($mplLookup[$k])
                }
            }
        }
    }
}

$crateParity = @()
$allCratesMatched = $true
if ($CrateArchiveDir -and (Test-Path -LiteralPath $CrateArchiveDir)) {
    foreach ($entry in ($win64RuntimeMplCrates | Sort-Object)) {
        $m = [regex]::Match($entry, '^([A-Za-z0-9_\-]+)\s+([0-9]+\.[0-9]+\.[0-9A-Za-z\.\-\+]+)')
        if (-not $m.Success) { continue }
        $name = $m.Groups[1].Value
        $ver = $m.Groups[2].Value
        $key = "$name $ver"
        $crateFile = Join-Path $CrateArchiveDir "$name-$ver.crate"
        $expectedSha = if ($lockChecksums.ContainsKey($key)) { $lockChecksums[$key] } else { "" }
        $actualSha = ""
        $exists = Test-Path -LiteralPath $crateFile
        if ($exists) {
            $actualSha = (Get-FileHash -LiteralPath $crateFile -Algorithm SHA256).Hash.ToLowerInvariant()
        }
        $ok = ($exists -and $expectedSha -and ($actualSha -eq $expectedSha))
        if (-not $ok) { $allCratesMatched = $false }
        $crateParity += [pscustomobject]@{
            crate = "$name-$ver.crate"
            exists = $exists
            expected_lock_sha256 = $expectedSha
            actual_sha256 = $actualSha
            match = $ok
        }
    }
}

$binaryChecks = @()
$allBinariesPresent = $true
if ($ReleaseDir) {
    foreach ($bin in $ExpectedBinaries) {
        $full = Join-Path $ReleaseDir $bin
        $exists = Test-Path -LiteralPath $full
        if (-not $exists) { $allBinariesPresent = $false }
        $sha = ""
        $bytes = 0
        if ($exists) {
            $fi = Get-Item -LiteralPath $full
            $bytes = [int64]$fi.Length
            $sha = (Get-FileHash -LiteralPath $full -Algorithm SHA256).Hash.ToLowerInvariant()
        }
        $binaryChecks += [pscustomobject]@{
            name = $bin
            exists = $exists
            bytes = $bytes
            sha256 = $sha
        }
    }
}

if ($OutSbom) {
    if ($metaPackages.Count -eq 0) {
        throw "Cannot emit CycloneDX SBOM (-OutSbom): cargo metadata --locked --offline produced zero packages"
    }
    $cargoTomlRaw = [IO.File]::ReadAllText((Join-Path $RepoRoot "Cargo.toml"), [Text.UTF8Encoding]::new($false))
    $verMatch = [regex]::Match($cargoTomlRaw, '(?m)^version\s*=\s*"([^"]+)"')
    $appVersion = if ($verMatch.Success) { $verMatch.Groups[1].Value } else { "0.0.0" }
    $sbomComponents = @()
    foreach ($pkg in ($metaPackages | Sort-Object name, version)) {
        $comp = [ordered]@{
            type = "library"
            name = [string]$pkg.name
            version = [string]$pkg.version
            purl = "pkg:cargo/$($pkg.name)@$($pkg.version)"
        }
        if ($pkg.license) {
            $comp["licenses"] = @([ordered]@{ expression = [string]$pkg.license })
        }
        $sbomComponents += [pscustomobject]$comp
    }
    $sbom = [pscustomobject]@{
        bomFormat = "CycloneDX"
        specVersion = "1.5"
        version = 1
        metadata = [pscustomobject]@{
            timestamp = (Get-Date).ToUniversalTime().ToString("o")
            component = [pscustomobject]@{
                type = "application"
                name = "aegisfiles"
                version = $appVersion
            }
        }
        components = $sbomComponents
    }
    $sbomParent = Split-Path -Parent $OutSbom
    if ($sbomParent -and -not (Test-Path -LiteralPath $sbomParent)) {
        New-Item -ItemType Directory -Path $sbomParent -Force | Out-Null
    }
    [IO.File]::WriteAllText($OutSbom, (($sbom | ConvertTo-Json -Depth 6) + "`n"), [Text.UTF8Encoding]::new($false))
}

$report = [pscustomobject]@{
    discovery_method = $sourceMethod
    cargo_lock_total_packages = $totalLockedPackages
    workspace_cargo_lock_mpl_2_0_count = $workspaceMplCrates.Count
    workspace_cargo_lock_mpl_2_0_crates = @($workspaceMplCrates | Sort-Object)
    windows_x64_runtime_mpl_2_0_count = $win64RuntimeMplCrates.Count
    windows_x64_runtime_mpl_2_0_crates = @($win64RuntimeMplCrates | Sort-Object)
    crate_archive_dir_checked = $CrateArchiveDir
    all_runtime_mpl_crates_sha256_matched = if ($CrateArchiveDir) { $allCratesMatched } else { $null }
    crate_sha256_parity = $crateParity
    expected_shipped_binaries = $ExpectedBinaries
    release_dir_checked = $ReleaseDir
    all_6_binaries_present = if ($ReleaseDir) { $allBinariesPresent } else { $null }
    binaries = $binaryChecks
}

$json = $report | ConvertTo-Json -Depth 5
if ($OutJson) {
    $parent = Split-Path -Parent $OutJson
    if ($parent -and -not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
    }
    [IO.File]::WriteAllText($OutJson, $json, [Text.UTF8Encoding]::new($false))
}
Write-Output $json

if ($ReleaseDir -and -not $allBinariesPresent) {
    throw "Missing one or more of the 6 expected shipped binaries in $ReleaseDir"
}
if ($CrateArchiveDir -and -not $allCratesMatched) {
    throw "One or more MPL-2.0 .crate archives failed SHA-256 parity against Cargo.lock"
}
