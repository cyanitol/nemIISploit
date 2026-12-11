# patch.ps1 - attempt to patch the nemi lab VM via Windows Update.
# Logs progress to C:\inetpub\wwwroot\patch-status.txt so the host can poll it
# through the hostfwd (http://127.0.0.1:8080/patch-status.txt).
$ErrorActionPreference = 'Continue'
$stat = 'C:\inetpub\wwwroot\patch-status.txt'
$ires = $null

function Log([string]$m) {
    $line = '[{0}] {1}' -f (Get-Date -Format 'HH:mm:ss'), $m
    Add-Content -Path $stat -Value $line
    Write-Host $line
}

Set-Content -Path $stat -Value '=== nemi lab patch attempt ==='
Log 'enabling Windows Update service'
try {
    Set-Service wuauserv -StartupType Manual
    Start-Service wuauserv
    Log ('wuauserv: ' + (Get-Service wuauserv).Status)
} catch { Log ('service error: ' + $_.Exception.Message) }

Log 'checking internet reachability'
try {
    $r = Invoke-WebRequest -Uri 'https://www.microsoft.com/' -UseBasicParsing -TimeoutSec 20
    Log ('internet OK, HTTP ' + [int]$r.StatusCode)
} catch { Log ('internet check failed: ' + $_.Exception.Message) }

Log 'searching Windows Update (can take several minutes)'
try {
    $session  = New-Object -ComObject Microsoft.Update.Session
    $searcher = $session.CreateUpdateSearcher()
    $result   = $searcher.Search("IsInstalled=0 and Type='Software'")
    Log ('found ' + $result.Updates.Count + ' update(s)')
    $n = 0
    foreach ($u in $result.Updates) { Log ('  [' + $n + '] ' + $u.Title); $n++ }

    $coll = New-Object -ComObject Microsoft.Update.UpdateColl
    foreach ($u in $result.Updates) {
        if ($u.Title -match '\.NET') { [void]$coll.Add($u) }
    }
    Log ('selected ' + $coll.Count + ' .NET update(s)')
    if ($coll.Count -gt 0) {
        Log 'downloading'
        $dl = $session.CreateUpdateDownloader()
        $dl.Updates = $coll
        $dres = $dl.Download()
        Log ('download result code: ' + $dres.ResultCode)
        Log 'installing'
        $inst = $session.CreateUpdateInstaller()
        $inst.Updates = $coll
        $ires = $inst.Install()
        Log ('install result code: ' + $ires.ResultCode)
        for ($i = 0; $i -lt $coll.Count; $i++) {
            Log ('  ' + $coll.Item($i).Title + ' -> ' + $ires.GetUpdateResult($i).ResultCode)
        }
        Log ('reboot required: ' + $ires.RebootRequired)
    }
} catch {
    Log ('ERROR: ' + $_.Exception.Message)
}

Log 'installed hotfixes (latest 10):'
Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 10 | ForEach-Object {
    Log ('  ' + $_.HotFixID + ' ' + $_.Description + ' ' + $_.InstalledOn)
}
$rel = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction SilentlyContinue).Release
Log ('.NET Release: ' + $rel)
Log 'done'

if ($ires -and $ires.RebootRequired) {
    Log 'rebooting in 10 seconds'
    Start-Sleep -Seconds 10
    Restart-Computer -Force
}
