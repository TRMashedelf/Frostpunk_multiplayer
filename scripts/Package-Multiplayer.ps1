param(
    [string]$BuildDirectory='artifacts/player-package',
    [string]$Version
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$root=Split-Path $PSScriptRoot -Parent
$build=Join-Path $root $BuildDirectory
if ([string]::IsNullOrWhiteSpace($Version)) {
    $packageSuffix=Get-Date -Format 'yyyyMMdd-HHmmss'
} else {
    if ($Version -notmatch '^v?[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?$') {
        throw "Invalid package version: $Version"
    }
    $packageSuffix=$Version.TrimStart('v')
    $packageSuffix='v'+$packageSuffix
}
$destination=Join-Path $root ('dist/Frostpunk-Multiplayer-'+$packageSuffix)
$archive=$destination+'.zip'
$archiveChecksum=$archive+'.sha256'
if (Test-Path -LiteralPath $destination) {
    throw "Package directory already exists: $destination"
}
if (Test-Path -LiteralPath $archive) {
    throw "Package archive already exists: $archive"
}
New-Item -ItemType Directory -Path $destination | Out-Null
$releaseFiles=@(
    'FrostpunkMultiplayerLauncher.exe',
    'FrostMenuMod.dll',
    'FrostBridgeNet.exe',
    'steam_api64.dll',
    'steam_appid.txt'
)
foreach($name in $releaseFiles) {
    $source=Join-Path $build $name
    if (-not (Test-Path -LiteralPath $source -PathType Leaf)) {
        throw "Required release file is missing: $source"
    }
    if ((Get-Item -LiteralPath $source).Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
        throw "Release files must not be symbolic links or reparse points: $source"
    }
    Copy-Item -LiteralPath $source -Destination $destination
}

$steamApi=Join-Path $destination 'steam_api64.dll'
$steamSignature=Get-AuthenticodeSignature -LiteralPath $steamApi
if ($steamSignature.Status -ne [System.Management.Automation.SignatureStatus]::Valid -or
    -not $steamSignature.SignerCertificate -or
    $steamSignature.SignerCertificate.Subject -notmatch 'O=Valve Corp\.') {
    throw 'steam_api64.dll is not signed by Valve Corporation; refusing to package it.'
}

foreach($document in 'README.txt','SECURITY.txt') {
    Copy-Item -LiteralPath (Join-Path $root ('packaging/'+$document)) -Destination $destination
}

$manifestFiles=$releaseFiles + @('README.txt','SECURITY.txt')
$manifestLines=foreach($name in $manifestFiles) {
    $hash=(Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $destination $name)).Hash.ToLowerInvariant()
    "$hash  $name"
}
$utf8NoBom=[System.Text.UTF8Encoding]::new($false)
[System.IO.File]::WriteAllLines((Join-Path $destination 'SHA256SUMS.txt'), $manifestLines, $utf8NoBom)

Compress-Archive -LiteralPath $destination -DestinationPath $archive -CompressionLevel Optimal

Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip=[System.IO.Compression.ZipFile]::OpenRead($archive)
try {
    $prefix=(Split-Path $destination -Leaf)+'/'
    $expected=@($manifestFiles + 'SHA256SUMS.txt' | ForEach-Object { $prefix+$_ } | Sort-Object)
    $actual=@($zip.Entries | Where-Object { $_.Name } | ForEach-Object { $_.FullName.Replace([char]92,[char]47) } | Sort-Object)
    if (Compare-Object -ReferenceObject $expected -DifferenceObject $actual) {
        throw 'The ZIP contents do not match the public release allowlist.'
    }
} finally {
    $zip.Dispose()
}

$zipHash=(Get-FileHash -Algorithm SHA256 -LiteralPath $archive).Hash.ToLowerInvariant()
[System.IO.File]::WriteAllText($archiveChecksum, "$zipHash  $(Split-Path $archive -Leaf)`r`n", $utf8NoBom)
Write-Output $destination
Write-Output $archive
Write-Output $archiveChecksum
