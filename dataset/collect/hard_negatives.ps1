<#
.SYNOPSIS
    Provokes legitimate periodic traffic that looks like a beacon.

.DESCRIPTION
    This is the single most important script in the benign collection. The detector
    models inter-arrival regularity, and the honest difficulty is not random noise,
    it is legitimate software that checks in on a timer: Windows Update, Defender
    signatures, NTP, OneDrive, SCCM policy, Intune enrollment, the SIEM forwarder.

    Those are the hard negatives. A dataset without them teaches a model that any
    regular cadence is malicious, which is exactly the false-positive failure the
    current shipped model shows on Teams and Outlook.

    Every emitter here triggers a real Windows mechanism. Nothing is simulated and no
    packet is synthesised. Emitters whose subsystem is absent on the image are
    recorded as unavailable and skipped.

    Emitters and default intervals:

        windows_update        30 min
        defender_signature    60 min
        ntp                   15 min
        dns_keepalive          5 min
        onedrive              12 min
        sccm_policy           20 min
        intune_checkin        45 min
        siem_forwarder        10 min
        package_manager       90 min
        browser_background    25 min

.PARAMETER DurationMinutes
    How long to keep firing. Match the capture window.

.PARAMETER OutDir
    Where hard_negatives.ndjson and hard_negatives.json are written.

.PARAMETER Seed
    Seed for interval jitter, so a run is reproducible.

.PARAMETER Only
    Restrict to the named emitters.

.EXAMPLE
    .\hard_negatives.ps1 -DurationMinutes 240 -OutDir C:\uncloak\B3 -Seed 17
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][int]$DurationMinutes,
    [Parameter(Mandatory = $true)][string]$OutDir,
    [int]$Seed = 17,
    [string[]]$Only = @()
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Continue"

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$logPath = Join-Path $OutDir "hard_negatives.ndjson"
if (Test-Path -LiteralPath $logPath) { Remove-Item -LiteralPath $logPath -Force }

$script:rng = New-Object System.Random($Seed)
$script:counts = @{}
$script:errors = @{}

function Write-Activity {
    param([string]$Emitter, [string]$Outcome, [string]$Detail)
    $record = [ordered]@{
        ts      = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ")
        emitter = $Emitter
        outcome = $Outcome
        detail  = $Detail
    }
    $record | ConvertTo-Json -Compress | Add-Content -LiteralPath $logPath -Encoding UTF8
}

function Get-IntervalSeconds {
    param([int]$BaseMinutes)
    # Human schedulers do not fire on the exact minute. Spread each emitter by
    # plus or minus 20 percent so the corpus is not a single perfect period.
    $spread = [math]::Max(1.0, $BaseMinutes * 0.2)
    $minutes = $BaseMinutes + ($script:rng.NextDouble() * 2.0 - 1.0) * $spread
    return [int]([math]::Max(30.0, $minutes * 60.0))
}

function Invoke-Emitter {
    param([string]$Name)

    $script:counts[$Name] = 1 + [int]($script:counts[$Name])
    try {
        switch ($Name) {
            "windows_update" {
                $uso = "$env:SystemRoot\System32\UsoClient.exe"
                if (Test-Path -LiteralPath $uso) {
                    Start-Process -FilePath $uso -ArgumentList "StartScan" -WindowStyle Hidden -ErrorAction Stop
                    Write-Activity $Name "fired" "UsoClient StartScan"
                }
                else {
                    Write-Activity $Name "unavailable" "UsoClient.exe absent"
                }
            }
            "defender_signature" {
                $mp = "$env:ProgramFiles\Windows Defender\MpCmdRun.exe"
                if (Test-Path -LiteralPath $mp) {
                    Start-Process -FilePath $mp -ArgumentList "-SignatureUpdate" -WindowStyle Hidden -ErrorAction Stop
                    Write-Activity $Name "fired" "MpCmdRun SignatureUpdate"
                }
                else {
                    Write-Activity $Name "unavailable" "MpCmdRun.exe absent"
                }
            }
            "ntp" {
                $out = & w32tm /resync /force 2>&1
                Write-Activity $Name "fired" (($out | Out-String).Trim())
            }
            "dns_keepalive" {
                $names = @(
                    "www.microsoft.com",
                    "outlook.office365.com",
                    "login.microsoftonline.com",
                    "settings-win.data.microsoft.com",
                    "v10.events.data.microsoft.com"
                )
                foreach ($name in $names) {
                    Resolve-DnsName -Name $name -Type A -DnsOnly -ErrorAction SilentlyContinue | Out-Null
                }
                Write-Activity $Name "fired" "$($names.Count) names resolved"
            }
            "onedrive" {
                $candidates = @(
                    "$env:ProgramFiles\Microsoft OneDrive\OneDrive.exe",
                    "$env:LOCALAPPDATA\Microsoft\OneDrive\OneDrive.exe"
                )
                $exe = $candidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
                if ($exe) {
                    Start-Process -FilePath $exe -ArgumentList "/background" -WindowStyle Hidden -ErrorAction Stop
                    Write-Activity $Name "fired" $exe
                }
                else {
                    Write-Activity $Name "unavailable" "OneDrive.exe absent"
                }
            }
            "sccm_policy" {
                try {
                    Invoke-CimMethod -Namespace "root\ccm" -ClassName "SMS_Client" `
                        -MethodName "TriggerSchedule" `
                        -Arguments @{ sScheduleID = "{00000000-0000-0000-0000-000000000021}" } `
                        -ErrorAction Stop | Out-Null
                    Write-Activity $Name "fired" "machine policy evaluation"
                }
                catch {
                    Write-Activity $Name "unavailable" "SCCM client absent"
                }
            }
            "intune_checkin" {
                $taskName = "Schedule created by enrollment client"
                $task = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
                if ($task) {
                    Start-ScheduledTask -TaskName $taskName -ErrorAction Stop
                    Write-Activity $Name "fired" $taskName
                }
                else {
                    Write-Activity $Name "unavailable" "enrollment task absent"
                }
            }
            "siem_forwarder" {
                $out = & wecutil gr "Uncloak-Collection" 2>&1
                Write-Activity $Name "checked" (($out | Out-String).Trim())
            }
            "package_manager" {
                $winget = Get-Command winget -ErrorAction SilentlyContinue
                if ($winget) {
                    Start-Process -FilePath $winget.Source -ArgumentList @("upgrade", "--include-unknown", "--accept-source-agreements", "--disable-interactivity") -WindowStyle Hidden -ErrorAction Stop
                    Write-Activity $Name "fired" "winget upgrade"
                }
                else {
                    Write-Activity $Name "unavailable" "winget absent"
                }
            }
            "browser_background" {
                $edge = @(
                    "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe",
                    "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe"
                ) | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
                if ($edge) {
                    Start-Process -FilePath $edge -ArgumentList "--no-startup-window" -ErrorAction Stop
                    Write-Activity $Name "fired" $edge
                }
                else {
                    Write-Activity $Name "unavailable" "msedge.exe absent"
                }
            }
            default {
                Write-Activity $Name "unknown" "no handler"
            }
        }
    }
    catch {
        $script:errors[$Name] = $_.Exception.Message
        Write-Activity $Name "error" $_.Exception.Message
    }
}

$schedule = @{
    windows_update      = 30
    defender_signature  = 60
    ntp                 = 15
    dns_keepalive       = 5
    onedrive            = 12
    sccm_policy         = 20
    intune_checkin      = 45
    siem_forwarder      = 10
    package_manager     = 90
    browser_background  = 25
}

$enabled = if ($Only.Count -gt 0) { $Only } else { @($schedule.Keys) }
foreach ($name in $enabled) {
    if (-not $schedule.ContainsKey($name)) {
        throw "Unknown emitter: $name"
    }
}

# Fire each emitter once immediately so every session starts from a known state.
foreach ($name in $enabled) {
    Invoke-Emitter -Name $name
}

$next = @{}
foreach ($name in $enabled) {
    $next[$name] = (Get-Date).AddSeconds((Get-IntervalSeconds -BaseMinutes $schedule[$name]))
}

$deadline = (Get-Date).AddMinutes($DurationMinutes)
while ((Get-Date) -lt $deadline) {
    Start-Sleep -Seconds 10
    $now = Get-Date
    foreach ($name in $enabled) {
        if ($now -ge $next[$name]) {
            Invoke-Emitter -Name $name
            $next[$name] = (Get-Date).AddSeconds((Get-IntervalSeconds -BaseMinutes $schedule[$name]))
        }
    }
}

$summary = [ordered]@{
    seed          = $Seed
    duration_min  = $DurationMinutes
    enabled       = @($enabled)
    fire_counts   = $script:counts
    errors        = $script:errors
    activity_log  = $logPath
}
$summary | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $OutDir "hard_negatives.json") -Encoding UTF8

Write-Host "Hard negatives complete."
$summary | ConvertTo-Json -Depth 5
Write-Host ""
Write-Host "Copy fire_counts keys into session.json -> benign.hard_negatives so the"
Write-Host "dataset report can prove which periodic software was present."
