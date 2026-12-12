<#
.SYNOPSIS
    Collects one labelled Uncloak capture session on the Windows guest.

.DESCRIPTION
    Produces, inside -OutDir:

        capture.etl          raw pktmon capture during the window
        capture.pcapng       converted capture, the file the extractor reads
        sysmon_eid3.csv      Sysmon Event ID 3 records, TCP only
        images.csv           image path plus Authenticode status
        session.json         manifest matching dataset/schema/manifest.schema.json

    Uses pktmon, which ships with Windows 10 1809 and later, so no third-party
    capture driver is needed. Packet payloads are kept whole (snap length 0)
    because payload size is a model feature, not a debugging convenience.

    Process attribution comes from Sysmon, not from the capture. pktmon records
    bytes, Sysmon records which image opened the socket, and the extractor joins
    them on the 5-tuple. Keep Sysmon installed and its configuration loaded for
    the whole session, otherwise the session degrades to cadence-only features.

.PARAMETER OutDir
    Destination directory for the session artefacts.

.PARAMETER SessionId
    Unique identifier, for example B3-20261215-office.

.PARAMETER Label
    0 for benign activity, 1 for C2 activity.

.PARAMETER HostId
    Stable host identifier. Never reuse it across machines, folds are grouped on it.

.PARAMETER OsFamily
    win10, win11, win-server-2022 or win-server-2025.

.PARAMETER Persona
    Workload that drove this session.

.PARAMETER DurationMinutes
    Capture length in minutes.

.PARAMETER C2Profile
    Optional path to the JSON profile used by dataset/c2/beacon.py. When present it
    is embedded in the manifest so the run is reproducible.

.PARAMETER StopFile
    When this file exists the capture ends early. Lets an orchestrator stop a run.

.EXAMPLE
    .\capture_win.ps1 -OutDir C:\uncloak\B3 -SessionId B3-20261215-office `
        -Label 0 -HostId B3 -OsFamily win10 -Persona office -DurationMinutes 240

.EXAMPLE
    .\capture_win.ps1 -OutDir C:\uncloak\C7 -SessionId C7-fam3-anti-mad-01 `
        -Label 1 -HostId C7 -OsFamily win11 -Persona office -DurationMinutes 90 `
        -C2Profile .\profiles\fam3_anti_mad.json
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$OutDir,
    [Parameter(Mandatory = $true)][string]$SessionId,
    [Parameter(Mandatory = $true)][ValidateSet(0, 1)][int]$Label,
    [Parameter(Mandatory = $true)][string]$HostId,
    [Parameter(Mandatory = $true)][ValidateSet("win10", "win11", "win-server-2022", "win-server-2025")][string]$OsFamily,
    [Parameter(Mandatory = $true)][ValidateSet("office", "developer", "sysadmin", "finance", "media", "kiosk", "mixed")][string]$Persona,
    [int]$DurationMinutes = 240,
    [string]$C2Profile = "",
    [string]$Framework = "custom",
    [string]$FrameworkVersion = "uncloak-lab",
    [string]$StopFile = "",
    [string]$PersonaVariant = "",
    # pktmon caps an ETL at 512 MB and then wraps, silently discarding the start
    # of the window. Full packets reach that cap on a busy host well inside an
    # hour. 512 bytes keeps Ethernet, IP, TCP, the TLS ClientHello (and therefore
    # SNI) and DNS payloads, while keeping an hour-long ETL far below the cap.
    [int]$PktSize = 512,
    [int]$MinFreeGb = 20
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Write-Step {
    param([string]$Message)
    Write-Host ("[{0}] {1}" -f (Get-Date -Format "HH:mm:ss"), $Message)
}

function Assert-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "capture_win.ps1 needs an elevated shell: pktmon and the Sysmon log both require it."
    }
}

function Assert-DiskHeadroom {
    param([string]$Path, [int]$MinimumGb)
    $resolved = (Resolve-Path -LiteralPath $Path).Path
    $root = [System.IO.Path]::GetPathRoot($resolved)
    $driveLetter = $root.TrimEnd("\").TrimEnd(":")
    $drive = Get-PSDrive -Name $driveLetter -ErrorAction Stop
    $freeGb = [math]::Round($drive.Free / 1GB, 1)
    if ($freeGb -lt $MinimumGb) {
        throw "Only $freeGb GB free on $root, $MinimumGb GB required. A full disk corrupts the capture and the guest."
    }
    Write-Step "Disk headroom on $root : $freeGb GB free"
}

function Assert-Tools {
    foreach ($tool in @("pktmon")) {
        if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) {
            throw "$tool not found. It ships with Windows 10 1809 and later, so this build is too old."
        }
    }
    $version = (Get-Item (Get-Command pktmon).Source).VersionInfo.FileVersion
    Write-Step "pktmon version $version"
    return $version
}

function Assert-Sysmon {
    try {
        $log = Get-WinEvent -ListLog "Microsoft-Windows-Sysmon/Operational" -ErrorAction Stop
    }
    catch {
        throw "The Sysmon operational log is missing. Install Sysmon with dataset/collect/sysmon_config.xml before collecting, otherwise process attribution is lost."
    }
    if (-not $log.IsEnabled) {
        throw "The Sysmon operational log is disabled. Enable it before collecting."
    }
    Write-Step "Sysmon log enabled, $($log.RecordCount) existing records"
}

function Export-SysmonTcp {
    param([datetime]$Start, [datetime]$End, [string]$Path)
    $records = 0
    $rows = [System.Collections.Generic.List[object]]::new()
    $filter = @{
        LogName   = "Microsoft-Windows-Sysmon/Operational"
        Id        = 3
        StartTime = $Start
        EndTime   = $End
    }
    try {
        $events = Get-WinEvent -FilterHashtable $filter -ErrorAction Stop
    }
    catch {
        Write-Step "No Sysmon Event ID 3 in the window: $($_.Exception.Message)"
        $events = @()
    }

    foreach ($event in $events) {
        $xml = [xml]$event.ToXml()
        $data = @{}
        foreach ($node in $xml.Event.EventData.Data) {
            $value = if ($node.InnerText) { $node.InnerText } else { $node.'#text' }
            $data[$node.Name] = $value
        }
        if ($data["Protocol"] -ne "tcp") { continue }
        $rows.Add([pscustomobject]@{
            UtcTime             = $data["UtcTime"]
            ProcessGuid         = $data["ProcessGuid"]
            ProcessId           = $data["ProcessId"]
            Image               = $data["Image"]
            SourceIp            = $data["SourceIp"]
            SourcePort          = $data["SourcePort"]
            DestinationIp       = $data["DestinationIp"]
            DestinationPort     = $data["DestinationPort"]
            Initiated           = $data["Initiated"]
            DestinationHostname = $data["DestinationHostname"]
        })
        $records++
    }

    if ($rows.Count -gt 0) {
        $rows | Export-Csv -LiteralPath $Path -NoTypeInformation -Encoding UTF8
    }
    else {
        # Always leave a readable header so the extractor can tell "no traffic"
        # apart from "the export step never ran".
        Set-Content -LiteralPath $Path -Encoding UTF8 -Value `
            '"UtcTime","ProcessGuid","ProcessId","Image","SourceIp","SourcePort","DestinationIp","DestinationPort","Initiated","DestinationHostname"'
    }
    Write-Step "Sysmon TCP records exported: $records -> $Path"
    return $records
}

function Export-Images {
    param([string]$SysmonCsv, [string]$Path)
    $images = @()
    if ((Test-Path -LiteralPath $SysmonCsv) -and (Get-Item -LiteralPath $SysmonCsv).Length -gt 0) {
        try {
            $images = @(Import-Csv -LiteralPath $SysmonCsv |
                Where-Object { $_.Image } |
                Select-Object -ExpandProperty Image -Unique)
        }
        catch {
            Write-Step "Image list could not be read: $($_.Exception.Message)"
            $images = @()
        }
    }

    $rows = [System.Collections.Generic.List[object]]::new()
    foreach ($image in $images) {
        # Sysmon emits sentinels such as "<unknown process>" and occasionally a
        # truncated path. Both make Test-Path throw on illegal characters, and a
        # single throw during a long loop used to stall the whole manifest write.
        if ([string]::IsNullOrWhiteSpace($image)) { continue }
        if ($image -notmatch '^[A-Za-z]:\\') { continue }
        if ($image -match '[<>|"?*]') { continue }
        if ($rows.Count -ge 200) { break }

        $status = "UnknownError"
        try {
            if (Test-Path -LiteralPath $image -PathType Leaf -ErrorAction Stop) {
                $status = (Get-AuthenticodeSignature -LiteralPath $image).Status.ToString()
            }
            else {
                $status = "Missing"
            }
        }
        catch {
            $status = "UnknownError"
        }
        $rows.Add([pscustomobject]@{ Image = $image; SignatureStatus = $status })
    }

    if ($rows.Count -gt 0) {
        $rows | Export-Csv -LiteralPath $Path -NoTypeInformation -Encoding UTF8
    }
    else {
        Set-Content -LiteralPath $Path -Encoding UTF8 -Value '"Image","SignatureStatus"'
    }
    Write-Step "Image signature table written: $($rows.Count) images -> $Path"
    return $rows.Count
}

# ---------------------------------------------------------------------------
# Preconditions
# ---------------------------------------------------------------------------
Assert-Administrator
Assert-Tools | Out-Null
Assert-Sysmon

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
Assert-DiskHeadroom -Path $OutDir -MinimumGb $MinFreeGb

if ($DurationMinutes -le 0 -or $DurationMinutes -gt 480) {
    throw "DurationMinutes must be between 1 and 480. Longer sessions belong in several manifests, not one huge file."
}

$etlPath = Join-Path $OutDir "capture.etl"
$pcapPath = Join-Path $OutDir "capture.pcapng"
$sysmonCsv = Join-Path $OutDir "sysmon_eid3.csv"
$imagesCsv = Join-Path $OutDir "images.csv"
$manifestPath = Join-Path $OutDir "session.json"

foreach ($stale in @($etlPath, $pcapPath, $sysmonCsv, $imagesCsv)) {
    if (Test-Path -LiteralPath $stale) { Remove-Item -LiteralPath $stale -Force }
}

$os = Get-CimInstance Win32_OperatingSystem
$build = "$($os.Version).$((Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion").UBR)"
$startedUtc = (Get-Date).ToUniversalTime()

# ---------------------------------------------------------------------------
# Capture
# ---------------------------------------------------------------------------
Write-Step "Clearing existing pktmon filters"
& pktmon filter remove | Out-Null
# TCP and UDP both. Filtering to TCP alone silently drops DNS, NTP and QUIC,
# which removes the two strongest benign signals in the corpus (resolver names
# and browser QUIC sessions) and makes every DNS lookup look like silence.
& pktmon filter add -t TCP | Out-Null
& pktmon filter add -t UDP | Out-Null

Write-Step "Starting capture -> $etlPath (pkt-size $PktSize)"
& pktmon start --capture --pkt-size $PktSize --file $etlPath | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw "pktmon start failed with exit code $LASTEXITCODE"
}

$deadline = (Get-Date).AddMinutes($DurationMinutes)
Write-Step "Capturing for $DurationMinutes minutes, ends at $($deadline.ToString('HH:mm:ss'))"

try {
    while ((Get-Date) -lt $deadline) {
        if ($StopFile -and (Test-Path -LiteralPath $StopFile)) {
            Write-Step "Stop file detected, ending capture early"
            break
        }
        Start-Sleep -Seconds 5
    }
}
finally {
    Write-Step "Stopping capture"
    & pktmon stop | Out-Null
}

# A 512 MB ETL means pktmon wrapped and the beginning of the window is gone.
# That is silent data loss, so it is reported loudly rather than converted into a
# capture whose first minutes are missing.
$etlInfo = Get-Item -LiteralPath $etlPath -ErrorAction SilentlyContinue
if ($etlInfo -and $etlInfo.Length -ge 500MB) {
    Write-Step "WARNING: ETL reached the pktmon cap ($([int]($etlInfo.Length / 1MB)) MB). The start of the window was overwritten. Lower -PktSize or shorten -DurationMinutes."
}

$endedUtc = (Get-Date).ToUniversalTime()

# ---------------------------------------------------------------------------
# Conversion and attribution
# ---------------------------------------------------------------------------
Write-Step "Converting ETL to pcapng"
& pktmon etl2pcap $etlPath -o $pcapPath | Out-Null
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $pcapPath)) {
    throw "pktmon etl2pcap failed with exit code $LASTEXITCODE"
}

$pcap = Get-Item -LiteralPath $pcapPath
if ($pcap.Length -eq 0) {
    throw "The converted capture is empty. Nothing was sent during the session."
}

$sysmonCount = Export-SysmonTcp -Start $startedUtc.AddMinutes(-2) -End $endedUtc.AddMinutes(2) -Path $sysmonCsv
Export-Images -SysmonCsv $sysmonCsv -Path $imagesCsv

$hash = (Get-FileHash -LiteralPath $pcapPath -Algorithm SHA256).Hash.ToLowerInvariant()

# ---------------------------------------------------------------------------
# Manifest
# ---------------------------------------------------------------------------
$manifest = [ordered]@{
    session_id  = $SessionId
    label       = $Label
    host_id     = $HostId
    os_family   = $OsFamily
    os_build    = $build
    persona     = $Persona
    started_utc = $startedUtc.ToString("yyyy-MM-ddTHH:mm:ssZ")
    ended_utc   = $endedUtc.ToString("yyyy-MM-ddTHH:mm:ssZ")
    pcap        = $pcapPath
    pcap_sha256 = $hash
    pcap_bytes  = $pcap.Length
    sysmon_csv  = $sysmonCsv
    proc_metadata = ""
    collector   = [ordered]@{
        tool        = "pktmon"
        tool_version = (Get-Item (Get-Command pktmon).Source).VersionInfo.FileVersion
        filter      = "tcp+udp"
        snap_length = $PktSize
        interface   = "all"
    }
    c2          = $null
    benign      = $null
    quality     = [ordered]@{
        outage_detected = $false
        largest_gap_s   = 0
        notes           = "$sysmonCount Sysmon TCP records"
    }
}

if ($PersonaVariant) { $manifest["persona_variant"] = $PersonaVariant }

if ($Label -eq 1) {
    if (-not $C2Profile -or -not (Test-Path -LiteralPath $C2Profile)) {
        throw "Label 1 requires -C2Profile pointing at the JSON profile used for this run."
    }
    $profile = Get-Content -LiteralPath $C2Profile -Raw | ConvertFrom-Json
    $manifest["c2"] = [ordered]@{
        framework         = $Framework
        framework_version = $FrameworkVersion
        family            = $profile.family
        profile_name      = $profile.name
        sleep_base_s      = [double]$profile.sleep_base_s
        jitter_pct        = [double]$profile.jitter_pct * 100.0
        transport         = $profile.transport
        destination_mode  = "direct_ip"
        tls_fingerprint_mode = "library_default"
        implant_path      = ""
        implant_sha256    = ""
    }
}
else {
    $manifest["benign"] = [ordered]@{
        hard_negatives    = @()
        screensaver_locked = $false
        interactive_user   = $true
    }
}

$manifest | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $manifestPath -Encoding UTF8

& pktmon filter remove | Out-Null

Write-Step "Session written: $manifestPath"
Write-Host ""
Write-Host "Next, on the collection host:"
Write-Host "  python dataset/collect/proc_metadata.py --images $imagesCsv --out $(Join-Path $OutDir 'proc_metadata.json')"
Write-Host "  python dataset/extract/burst_extract.py --pcap $pcapPath --session-id $SessionId ``"
Write-Host "      --label $Label --host-id $HostId --os-family $OsFamily --persona $Persona ``"
Write-Host "      --db dataset/work/bursts.db --sysmon $sysmonCsv ``"
Write-Host "      --proc-metadata $(Join-Path $OutDir 'proc_metadata.json')"
