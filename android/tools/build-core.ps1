# Windows experimental build, with the official verified libXray release.
param(
    [string]$Sdk = "$env:LOCALAPPDATA\Android\Sdk",
    [string]$Jdk = 'E:\soft\AndroidStudio\jbr'
)
$ErrorActionPreference = 'Stop'
& "$PSScriptRoot/fetch-core.ps1"
$root = Split-Path -Parent $PSScriptRoot
& "$PSScriptRoot/build-preview.ps1" -Sdk $Sdk -Jdk $Jdk -Platform 'android-35' -BuildTools '35.0.0' -CoreAar "$root/app/libs/libXray.aar"
