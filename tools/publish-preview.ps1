# Publish the reviewed source snapshot without updating main or uploading binaries/keys.
param([string]$Tag='v0.9.0-preview.1', [switch]$Publish)
$ErrorActionPreference='Stop'
if($Tag -notmatch '^v[0-9]+\.[0-9]+\.[0-9]+-preview\.[0-9]+$'){throw 'Invalid preview tag'}
Set-Location (Split-Path -Parent $PSScriptRoot)
function Invoke-Git([string[]]$Arguments){ & git.exe @Arguments; if($LASTEXITCODE -ne 0){throw "Git failed: $($Arguments -join ' ')"} }
$branch="preview/$Tag"
$files=@(
    '.github/workflows/preview-release.yml'
    '.github/workflows/release.yml'
    '.github/workflows/tests.yml'
    'android/.gitignore'
    'android/app/build.gradle'
    'android/app/src/main/AndroidManifest.xml'
    'android/app/src/main/java/org/pereprava/mobile/AndroidCore.java'
    'android/app/src/main/java/org/pereprava/mobile/MainActivity.java'
    'android/app/src/main/java/org/pereprava/mobile/MobileCoreConfig.java'
    'android/app/src/main/java/org/pereprava/mobile/NetworkProbe.java'
    'android/app/src/main/java/org/pereprava/mobile/PerepravaVpnService.java'
    'android/app/src/main/java/org/pereprava/mobile/Profile.java'
    'android/app/src/main/java/org/pereprava/mobile/ProfileStore.java'
    'android/app/src/main/java/org/pereprava/mobile/SplitRules.java'
    'android/app/src/main/java/org/pereprava/mobile/SplitStore.java'
    'android/app/src/test/java/org/pereprava/mobile/ProfileTest.java'
    'android/build.gradle'
    'android/README.md'
    'android/settings.gradle'
    'android/tools/build-core.ps1'
    'android/tools/build-preview.ps1'
    'android/tools/fetch-core.ps1'
    'android/tools/ProfileSmoke.java'
    'app/app_client.go'
    'app/app_test.go'
    'app/app.go'
    'app/frontend/src/main.js'
    'app/frontend/wailsjs/go/main/App.d.ts'
    'app/frontend/wailsjs/go/main/App.js'
    'app/frontend/wailsjs/go/models.ts'
    'app/go.mod'
    'app/internal/bundle/files/exitctl'
    'app/internal/client/client_test.go'
    'app/internal/client/config.go'
    'app/internal/client/exclusions_test.go'
    'app/internal/client/exclusions.go'
    'app/internal/client/processes_linux.go'
    'app/internal/client/processes_other.go'
    'app/internal/client/processes_windows.go'
    'app/internal/client/real_xray_test.go'
    'app/internal/client/runner.go'
    'app/internal/store/store.go'
    'app/internal/xraydist/xraydist_test.go'
    'app/internal/xraydist/xraydist.go'
    'app/wails.json'
    'docs/ROADMAP.md'
    'exitctl'
    'README.md'
    'tests/test_exitctl.py'
    'tests/test_interface_namespace.sh'
    'tests/test_real_xray.py'
    'tests/test_xray_loopback.py'
    'tools/publish-preview.ps1'
)
if ((git remote get-url origin) -notmatch '^https://github\.com/tromv3/pereprava(?:\.git)?$'){throw 'Unexpected origin'}
$current=(git branch --show-current).Trim()
if($current -notin @('main',$branch)){throw "Unexpected current branch: $current"}
& git diff --cached --quiet
if($LASTEXITCODE -ne 0){throw 'Existing staged changes: review them before publication'}
$changed=@(git diff --name-only; git ls-files --others --exclude-standard)
$extra=@($changed|Where-Object {$_ -notin $files})
if($extra.Count){throw "Unreviewed paths: $($extra -join ', ')"}
$changed | ForEach-Object {Write-Host $_}
if(-not $Publish -and (Read-Host "Publish reviewed source to $branch? Type YES") -cne 'YES'){return}
if($current -eq 'main'){ Invoke-Git @('switch','-c',$branch) }
if($changed.Count){ Invoke-Git (@('add','--')+$changed); Invoke-Git @('commit','-m','Переправа 0.9: предварительная версия Android и раздельная маршрутизация') }
Invoke-Git @('push','-u','origin',$branch)
Write-Host "Preview workflow: https://github.com/tromv3/pereprava/actions"
