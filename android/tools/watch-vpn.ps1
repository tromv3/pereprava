# Observe the test emulator from outside the VPN process. Never start the app
# here: opening its activity would invalidate the restart measurement.
param(
    [string]$Adb = 'adb',
    [ValidatePattern('^emulator-[0-9]+$')][string]$Serial = 'emulator-5554',
    [ValidateRange(1,86400)][int]$Seconds = 90,
    [ValidateRange(1,3600)][int]$IntervalSeconds = 2,
    [switch]$Memory
)
$ErrorActionPreference = 'Stop'
$probe = @'
echo "boot=$(getprop sys.boot_completed) user=$(am get-started-user-state 0) pid=$(pidof org.pereprava.mobile) xrayPid=$(pidof org.pereprava.mobile:xray) lockdown=$(settings get secure always_on_vpn_lockdown)"
dumpsys activity services org.pereprava.mobile | grep -E 'app=null|startRequested=|startCommandResult=|Restarting services'
dumpsys connectivity | grep 'VPN CONNECTED' | grep 'org.pereprava.mobile' | grep -o -E 'network\{[0-9]+\}|InterfaceName: tun[0-9]*'
'@
if ($Memory) {
    $probe += "`n" + @'
dumpsys deviceidle | grep -E 'mScreenOn=|mState='
for name in org.pereprava.mobile org.pereprava.mobile:xray; do
    proc=$(pidof "$name")
    if [ -n "$proc" ]; then
        echo "$name pid=$proc KiB"
        dumpsys meminfo "$proc" | grep 'TOTAL PSS:'
    fi
done
'@
}
$probe += "`nexit 0"
$timer = [Diagnostics.Stopwatch]::StartNew()
do {
    $result = & $Adb -s $Serial shell ($probe.Replace("`r",''))
    if ($LASTEXITCODE -ne 0) { throw "ADB unavailable for $Serial" }
    '{0,6:N1}s {1}' -f $timer.Elapsed.TotalSeconds, ($result -join ' ')
    $remaining = $Seconds - $timer.Elapsed.TotalSeconds
    if ($remaining -le 0) { break }
    Start-Sleep -Milliseconds ([int](1000 * [Math]::Min([double]$IntervalSeconds, $remaining)))
} while ($true)
# Event history may include earlier tests in the same boot. Compare timestamps.
& $Adb -s $Serial logcat -b events -d -s am_proc_start am_proc_died am_schedule_service_restart |
    Select-String 'org\.pereprava\.mobile\b'
& $Adb -s $Serial logcat -b system -d -s ActivityManager:W |
    Select-String 'Exception when unbinding service org\.pereprava\.mobile/' -Context 0,1
