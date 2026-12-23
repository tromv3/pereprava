# Downloads the pinned upstream release, verifies GitHub's SHA-256 digest,
# and extracts only the expected AAR. Run with normal Windows network access.
$ErrorActionPreference = 'Stop'
$tag = 'v26.12.22'
$base = 'https://api.github.com/repos/XTLS/libXray/releases/tags/'
$release = Invoke-RestMethod -Uri ($base + $tag) -Headers @{ 'User-Agent' = 'Pereprava-Android'; Accept = 'application/vnd.github+json' } -TimeoutSec 30
$assets = @($release.assets | Where-Object name -eq 'libxray-android.zip')
if ($release.tag_name -ne $tag -or $assets.Count -ne 1) { throw 'Expected pinned Android release asset not found' }
$asset = $assets[0]
if ($asset.digest -notmatch '^sha256:([a-fA-F0-9]{64})$') { throw 'Upstream asset does not publish a SHA-256 digest' }
$expected = $Matches[1]
$url = "https://github.com/XTLS/libXray/releases/download/$tag/libxray-android.zip"
if ($asset.browser_download_url -ne $url) { throw 'Unexpected asset URL' }
$root = Split-Path -Parent $PSScriptRoot
$work = Join-Path $root ('build/core-download/' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force $work | Out-Null
$zip = Join-Path $work 'libxray-android.zip'
Invoke-WebRequest -Uri $url -OutFile $zip -TimeoutSec 300
if ((Get-Item -LiteralPath $zip).Length -ne $asset.size -or (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash -ne $expected) { throw 'Release ZIP integrity check failed' }
Add-Type -AssemblyName System.IO.Compression.FileSystem
$archive = [IO.Compression.ZipFile]::OpenRead($zip)
try {
    $entries = @($archive.Entries | Where-Object FullName -eq 'libxray-android/libXray.aar')
    if ($entries.Count -ne 1) { throw 'Unexpected release ZIP layout' }
    $aar = Join-Path $work 'libXray.aar'
    [IO.Compression.ZipFileExtensions]::ExtractToFile($entries[0],$aar)
} finally { $archive.Dispose() }
$libs = Join-Path $root 'app/libs'
New-Item -ItemType Directory -Force $libs | Out-Null
$target = Join-Path $libs 'libXray.aar'
Copy-Item -LiteralPath $aar -Destination $target -Force
Write-Output "Verified libXray $tag archive SHA256: $expected"
Write-Output "Core AAR: $target"
