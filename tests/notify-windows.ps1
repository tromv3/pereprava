# Run in a Windows PowerShell desktop session with notifications permitted.
# Produces four TEST toasts under a dedicated application ID.
$ErrorActionPreference = 'Stop'
Push-Location (Join-Path $PSScriptRoot '../app')
try {
    go build -tags notifycheck,desktop,production -o build/bin/pp-notifycheck.exe ./cmd/notifycheck
    if ($LASTEXITCODE) { throw 'Build failed' }
    $output = & ./build/bin/pp-notifycheck.exe
    $output
    if ($LASTEXITCODE -or "$output" -notmatch 'TEST [0-9]+') { throw 'Probe failed' }
    $marker = $Matches[0]
    $history = [Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType=WindowsRuntime]::History
    for ($i=0; $i -lt 10; $i++) {
        $received = foreach ($n in $history.GetHistory('pp-notifycheck.exe')) {
            $xml = $n.Content.GetXml()
            if ($xml.Contains($marker)) {
                if ($xml.Contains('Xray')) { 'failure' }
                elseif ($xml.Contains('SSH')) { 'ssh' }
                else { 'recovery' }
            }
        }
        if ($received.Count -ge 4) { break }
        Start-Sleep -Seconds 1
    }
    # WinRT returns newest first.
    if (($received -join ',') -ne 'recovery,failure,recovery,failure') {
        throw "Unexpected Windows delivery: $received"
    }
    Write-Output 'PASS Windows Notification Center: two failures and two recoveries'
} finally {
    Pop-Location
}
