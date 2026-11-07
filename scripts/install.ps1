<#
.SYNOPSIS
    Flowscope Universal Windows Installer (PowerShell)
.DESCRIPTION
    Downloads, verifies SHA-256 checksum, extracts, and installs the Flowscope binary
    for Windows (x86_64) and adds the installation directory to the user PATH.
.EXAMPLE
    irm https://raw.githubusercontent.com/bsommers/flowscope/master/scripts/install.ps1 | iex
.EXAMPLE
    .\scripts\install.ps1 -Version v0.4.4 -InstallDir "$env:LOCALAPPDATA\Programs\Flowscope\bin"
#>
param(
    [string]$Version = "",
    [string]$InstallDir = ""
)

$ErrorActionPreference = "Stop"

$RepoAuthoritative = "bsommers/flowscope"
$RepoFallback = "nonontic/flowscope"
$DefaultVersion = "v0.4.6"  # release-version-check: keep in sync with Cargo.toml

if ([string]::IsNullOrWhiteSpace($InstallDir)) {
    if (-not [string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
        $InstallDir = Join-Path $env:LOCALAPPDATA "Programs\Flowscope\bin"
    } else {
        $InstallDir = Join-Path $HOME ".flowscope\bin"
    }
}

if (-not (Test-Path -Path $InstallDir)) {
    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
}

# Resolve release tag
if ([string]::IsNullOrWhiteSpace($Version)) {
    try {
        $Headers = @{ "Accept" = "application/vnd.github+json" }
        if (-not [string]::IsNullOrWhiteSpace($env:GH_TOKEN)) {
            $Headers["Authorization"] = "Bearer $($env:GH_TOKEN)"
        } elseif (-not [string]::IsNullOrWhiteSpace($env:GITHUB_TOKEN)) {
            $Headers["Authorization"] = "Bearer $($env:GITHUB_TOKEN)"
        }
        $ReleaseInfo = Invoke-RestMethod -Uri "https://api.github.com/repos/$RepoAuthoritative/releases/latest" -Headers $Headers -TimeoutSec 10
        if ($ReleaseInfo -and $ReleaseInfo.tag_name) {
            $Version = $ReleaseInfo.tag_name
        }
    } catch {
        $Version = $null
    }
    if ([string]::IsNullOrWhiteSpace($Version)) {
        Write-Warning "Could not resolve the latest release from the GitHub API; falling back to $DefaultVersion"
        $Version = $DefaultVersion
    }
}

if ($Version.StartsWith("v")) {
    $TagName = $Version
} else {
    $TagName = "v$Version"
}

$Targets = @("x86_64-pc-windows-msvc", "x86_64-pc-windows-gnu")

Write-Host "==> Flowscope Windows Installer" -ForegroundColor Cyan
Write-Host "    Version:      $TagName"
Write-Host "    Destination:  $InstallDir"
Write-Host ""

$TempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("flowscope_install_" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $TempDir -Force | Out-Null

try {
    $DownloadedArchive = $null
    $SelectedTarget = $null

    foreach ($TargetTriple in $Targets) {
        $ArchiveName = "flowscope-$TagName-$TargetTriple.zip"
        $ArchivePath = Join-Path $TempDir $ArchiveName
        $ChecksumPath = "$ArchivePath.sha256"

        # 1. Try gh CLI if authenticated
        if ((Get-Command gh -ErrorAction SilentlyContinue)) {
            foreach ($Repo in @($RepoAuthoritative, $RepoFallback)) {
                try {
                    & gh release download $TagName --repo $Repo -p $ArchiveName --dir $TempDir 2>$null
                    if (Test-Path $ArchivePath) {
                        & gh release download $TagName --repo $Repo -p "$ArchiveName.sha256" --dir $TempDir 2>$null
                        $DownloadedArchive = $ArchivePath
                        $SelectedTarget = $TargetTriple
                        break
                    }
                } catch {}
            }
        }

        if ($DownloadedArchive) { break }

        # 2. Try HTTPS download via Invoke-WebRequest
        foreach ($Repo in @($RepoAuthoritative, $RepoFallback)) {
            $DownloadUrl = "https://github.com/$Repo/releases/download/$TagName/$ArchiveName"
            $ChecksumUrl = "$DownloadUrl.sha256"
            $Headers = @{}
            if (-not [string]::IsNullOrWhiteSpace($env:GH_TOKEN)) {
                $Headers["Authorization"] = "token $($env:GH_TOKEN)"
            } elseif (-not [string]::IsNullOrWhiteSpace($env:GITHUB_TOKEN)) {
                $Headers["Authorization"] = "token $($env:GITHUB_TOKEN)"
            }
            try {
                Invoke-WebRequest -Uri $DownloadUrl -OutFile $ArchivePath -Headers $Headers -UseBasicParsing
                if (Test-Path $ArchivePath) {
                    try {
                        Invoke-WebRequest -Uri $ChecksumUrl -OutFile $ChecksumPath -Headers $Headers -UseBasicParsing
                    } catch {}
                    $DownloadedArchive = $ArchivePath
                    $SelectedTarget = $TargetTriple
                    break
                }
            } catch {}
        }

        if ($DownloadedArchive) { break }
    }

    if (-not $DownloadedArchive) {
        Write-Error "Failed to download Flowscope Windows archive for $TagName from GitHub Releases."
        exit 1
    }

    # Verify SHA-256 checksum if present
    $ChecksumFile = "$DownloadedArchive.sha256"
    if (Test-Path $ChecksumFile) {
        $ExpectedHash = ((Get-Content $ChecksumFile -Raw).Trim() -split '\s+')[0].ToLowerInvariant()
        $ActualHash = (Get-FileHash -Path $DownloadedArchive -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($ExpectedHash -and ($ExpectedHash -ne $ActualHash)) {
            Write-Error "SHA-256 checksum mismatch! Expected $ExpectedHash, got $ActualHash."
            exit 1
        }
        Write-Host "==> Verified SHA-256 checksum ($ActualHash)" -ForegroundColor Green
    }

    Write-Host "==> Extracting archive..."
    $ExtractDir = Join-Path $TempDir "extracted"
    Expand-Archive -Path $DownloadedArchive -DestinationPath $ExtractDir -Force

    $BinaryCandidate = Get-ChildItem -Path $ExtractDir -Filter "flowscope.exe" -Recurse | Select-Object -First 1
    if (-not $BinaryCandidate) {
        Write-Error "flowscope.exe not found inside the downloaded release archive."
        exit 1
    }

    $DestBinary = Join-Path $InstallDir "flowscope.exe"
    Copy-Item -Path $BinaryCandidate.FullName -Destination $DestBinary -Force
    Write-Host "✓ Installed flowscope.exe to $DestBinary" -ForegroundColor Green

    # Add to User PATH if not already present
    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    if ([string]::IsNullOrWhiteSpace($UserPath)) {
        $UserPath = ""
    }
    $PathEntries = $UserPath -split ';' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
    if ($PathEntries -notcontains $InstallDir) {
        $NewUserPath = ($PathEntries + $InstallDir) -join ';'
        [Environment]::SetEnvironmentVariable("Path", $NewUserPath, "User")
        $env:Path = "$env:Path;$InstallDir"
        Write-Host "✓ Added $InstallDir to your User PATH." -ForegroundColor Green
    }

    Write-Host ""
    Write-Host "Run 'flowscope --help' to get started!" -ForegroundColor Cyan
} finally {
    if (Test-Path $TempDir) {
        Remove-Item -Path $TempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
