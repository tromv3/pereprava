# Offline debug APK; an explicitly supplied libXray AAR enables the experimental core.
param(
    [Parameter(Mandatory=$true)][string]$Sdk,
    [Parameter(Mandatory=$true)][string]$Jdk,
    [Parameter(Mandatory=$true)][string]$Platform,
    [Parameter(Mandatory=$true)][string]$BuildTools,
    [string]$CoreAar,
    [string]$OutputDirectory,
    [switch]$DeviceBuild
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$tools = Join-Path $Sdk "build-tools/$BuildTools"
$androidJar = Join-Path $Sdk "platforms/$Platform/android.jar"
$env:JAVA_HOME = $Jdk
$out = if ($OutputDirectory) { $OutputDirectory } else { Join-Path $root 'build/offline-preview' }
$run = Join-Path $out ([Guid]::NewGuid().ToString('N'))
$classes = Join-Path $run 'classes'
$dex = Join-Path $run 'dex'
New-Item -ItemType Directory -Force $classes,$dex | Out-Null
function Run([string]$exe, [string[]]$arguments) {
    & $exe @arguments
    if ($LASTEXITCODE -ne 0) { throw "$exe failed ($LASTEXITCODE)" }
}
$src = @(Get-ChildItem "$root/app/src/main/java" -Recurse -Filter '*.java' | ForEach-Object FullName)
$qr = Join-Path $root 'build/zxing-core-3.5.3.jar'
if (!(Test-Path $qr)) {
    New-Item -ItemType Directory -Force "$root/build" | Out-Null
    Invoke-WebRequest -UseBasicParsing https://repo.maven.apache.org/maven2/com/google/zxing/core/3.5.3/core-3.5.3.jar -OutFile $qr
}
if ((Get-FileHash $qr).Hash -ne '8D8064C1636FDAEF7189DD9055C7D59950A8940A12F2293956446EC3C109FD82') { throw 'ZXing checksum mismatch' }
Run "$Jdk/bin/javac.exe" (@('-encoding','UTF-8','--release','17','-cp',"$androidJar;$qr",'-d',$classes) + $src)
Run "$Jdk/bin/jar.exe" @('cf',"$run/classes.jar",'-C',$classes,'.')
$inputs = @("$run/classes.jar",$qr)
$native = Join-Path $run 'native'
if ($CoreAar) {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive = [IO.Compression.ZipFile]::OpenRead((Resolve-Path -LiteralPath $CoreAar).Path)
    try {
        $jar = $archive.GetEntry('classes.jar')
        if (!$jar) { throw 'AAR does not contain classes.jar' }
        $coreJar = Join-Path $run 'core.jar'
        [IO.Compression.ZipFileExtensions]::ExtractToFile($jar,$coreJar)
        $inputs += $coreJar
        $abis = @()
        foreach ($entry in $archive.Entries) {
            if ($entry.FullName -match '^jni/(arm64-v8a|armeabi-v7a|x86|x86_64)/(lib[A-Za-z0-9_.-]+\.so)$') {
                $abi = $Matches[1]; $name = $Matches[2]
                $dir = Join-Path $native "lib/$abi"
                New-Item -ItemType Directory -Force $dir | Out-Null
                [IO.Compression.ZipFileExtensions]::ExtractToFile($entry,(Join-Path $dir $name))
                if ($name -eq 'libgojni.so') { $abis += $abi }
            } elseif ($entry.Name -and $entry.FullName -match '^(assets|res|libs)/') {
                throw "AAR contains unsupported additional payload: $($entry.FullName). Use Gradle."
            }
        }
        if ('x86_64' -notin $abis -or 'arm64-v8a' -notin $abis) { throw 'AAR must contain libgojni.so for x86_64 and arm64-v8a' }
        $entries = @(& "$Jdk/bin/jar.exe" tf $coreJar)
        if ($LASTEXITCODE -ne 0 -or !($entries -match '^(libXray|libxray)/LibXray\.class$')) { throw 'libXray Java binding missing' }
    } finally { $archive.Dispose() }
}
Run "$tools/d8.bat" (@('--min-api','26','--lib',$androidJar,'--output',$dex) + $inputs)
# Gradle normally inserts the namespace and SDK levels into the manifest.
[xml]$manifest = Get-Content "$root/app/src/main/AndroidManifest.xml" -Raw -Encoding UTF8
$manifest.DocumentElement.SetAttribute('package','org.pereprava.mobile')
$alwaysOn = $manifest.SelectSingleNode("//meta-data[@*[local-name()='name']='android.net.VpnService.SUPPORTS_ALWAYS_ON']")
$alwaysOn.SetAttribute('value','http://schemas.android.com/apk/res/android',([bool]$CoreAar).ToString().ToLowerInvariant()) | Out-Null
if ($CoreAar) { $manifest.manifest.application.SetAttribute('extractNativeLibs','http://schemas.android.com/apk/res/android','true') }
$manifest.Save("$run/AndroidManifest.xml")
$version = if ($CoreAar) { '0.9.10' } else { '0.1.0-profile-preview' }
$code = if ($CoreAar) { '18' } else { '1' }
$linkArgs = @('link','-I',$androidJar,'--manifest',"$run/AndroidManifest.xml",'--min-sdk-version','26','--target-sdk-version','35','--version-code',$code,'--version-name',$version,'-o',"$run/unsigned.apk")
if (!$DeviceBuild) { $linkArgs += '--debug-mode' }
Run "$tools/aapt2.exe" @('compile','--dir',"$root/app/src/main/res",'-o',"$run/resources.zip")
Run "$tools/aapt2.exe" ($linkArgs + @("$run/resources.zip"))
foreach ($file in Get-ChildItem $dex -Filter 'classes*.dex') {
    Run "$Jdk/bin/jar.exe" @('uf',"$run/unsigned.apk",'-C',$dex,$file.Name)
}
if ($CoreAar) { Run "$Jdk/bin/jar.exe" @('uf',"$run/unsigned.apk",'-C',$native,'lib') }
Run "$tools/zipalign.exe" @('-f','4',"$run/unsigned.apk","$run/aligned.apk")
$key = Join-Path $out 'preview-debug.jks'
if (-not (Test-Path -LiteralPath $key)) {
    Run "$Jdk/bin/keytool.exe" @('-genkeypair','-keystore',$key,'-storepass','android','-keypass','android','-alias','preview','-keyalg','RSA','-keysize','2048','-validity','3650','-dname','CN=Pereprava Offline Preview')
}
$apk = Join-Path $out $(if ($CoreAar) { 'pereprava-core-preview.apk' } else { 'pereprava-profile-preview.apk' })
Run "$tools/apksigner.bat" @('sign','--ks',$key,'--ks-key-alias','preview','--ks-pass','pass:android','--key-pass','pass:android','--out',$apk,"$run/aligned.apk")
Run "$tools/apksigner.bat" @('verify','--verbose',$apk)
Write-Output "Preview APK ($version): $apk"
