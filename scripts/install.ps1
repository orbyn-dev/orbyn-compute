$ErrorActionPreference = "Stop"

$ReleaseBase = if ($env:ORBYN_COMPUTE_RELEASE_URL) { $env:ORBYN_COMPUTE_RELEASE_URL } else { "https://compute.orbyn.dev/releases" }
$Version = if ($env:ORBYN_COMPUTE_VERSION) { $env:ORBYN_COMPUTE_VERSION } else { "latest" }
$InstallDir = if ($env:ORBYN_COMPUTE_INSTALL_DIR) { $env:ORBYN_COMPUTE_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "Programs\orbyn-compute" }

$Arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString().ToLowerInvariant()
switch ($Arch) {
    "x64" { $TargetArch = "x86_64" }
    "arm64" { $TargetArch = "aarch64" }
    default { throw "Unsupported Windows architecture: $Arch" }
}

$Archive = "orbyn-compute-$TargetArch-pc-windows-msvc.zip"
$BaseUrl = "$ReleaseBase/$Version"
$TempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("orbyn-compute-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $TempDir -Force | Out-Null

try {
    $ArchivePath = Join-Path $TempDir $Archive
    $SumsPath = Join-Path $TempDir "SHA256SUMS"

    Write-Host "Downloading $Archive and SHA256SUMS from $BaseUrl..."
    Invoke-WebRequest -Uri "$BaseUrl/$Archive" -OutFile $ArchivePath -UseBasicParsing
    Invoke-WebRequest -Uri "$BaseUrl/SHA256SUMS" -OutFile $SumsPath -UseBasicParsing

    $ExpectedHash = $null
    foreach ($Line in Get-Content $SumsPath) {
        $Parts = $Line.Trim() -split "\s+"
        if ($Parts.Length -ge 2 -and ($Parts[1] -eq $Archive -or $Parts[1] -eq "*$Archive")) {
            $ExpectedHash = $Parts[0].ToLowerInvariant()
            break
        }
    }
    if (-not $ExpectedHash) {
        throw "Checksum for $Archive not found in SHA256SUMS"
    }

    $ActualHash = (Get-FileHash -Path $ArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($ActualHash -ne $ExpectedHash) {
        throw "SHA-256 mismatch for $Archive (expected $ExpectedHash, got $ActualHash)"
    }

    Expand-Archive -Path $ArchivePath -DestinationPath $TempDir -Force
    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    $ExeDest = Join-Path $InstallDir "orbyn-compute.exe"
    Copy-Item -Path (Join-Path $TempDir "orbyn-compute.exe") -Destination $ExeDest -Force

    # Initialize default role=client config if missing (never overwrites existing node-policy.toml).
    try { & $ExeDest node init --role client --if-missing | Out-Null } catch {}

    Write-Host "Installed orbyn-compute.exe to $ExeDest (default role=client)."
    Write-Host "Next steps:"
    Write-Host "  1. Add $InstallDir to your user PATH if needed."
    Write-Host "  2. Sign in: orbyn-compute login --email <you@example.com>"
    Write-Host "  3. (Optional) To share this machine as a compute node:"
    Write-Host "     orbyn-compute node init --role both --mode shared --cpu 4 --ram 8GiB"
    Write-Host "     orbyn-compute service install"
}
finally {
    if (Test-Path $TempDir) {
        Remove-Item -Path $TempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
