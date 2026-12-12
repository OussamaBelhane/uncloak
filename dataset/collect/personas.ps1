<#
.SYNOPSIS
    Drives realistic benign workloads on the Windows guest for one session.

.DESCRIPTION
    Benign data is only worth collecting if the host actually behaves like a host.
    A VM sitting idle at the desktop produces near-zero traffic and teaches the
    model nothing about enterprise noise.

    This script does not fabricate packets. It launches real applications and real
    Windows mechanisms, so every byte in the capture is produced by software that a
    real user would run. Anything missing on the image is skipped and recorded in
    activity.ndjson, which the operator then copies into session.json under
    benign.hard_negatives.

    Personas:

        office      Outlook, Teams, Edge, OneDrive, Word/Excel via COM
        developer   git, pip, Docker, VS Code, HTTPS package traffic
        sysadmin    PowerShell remoting, monitoring dashboards, RDP
        finance     large workbooks, ERP web app, printing, OneDrive
        media       Edge streaming, Teams presence, large transfers
        kiosk       single kiosk browser with a refreshing dashboard

.PARAMETER Persona
    Workload to run.

.PARAMETER DurationMinutes
    How long to keep the workload running. Match the capture window.

.PARAMETER OutDir
    Where activity.ndjson is written.

.PARAMETER Seed
    Seed for the scheduling jitter, so a session can be replayed.

.EXAMPLE
    .\personas.ps1 -Persona office -DurationMinutes 240 -OutDir C:\uncloak\B3 -Seed 17
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][ValidateSet("office", "developer", "sysadmin", "finance", "media", "kiosk")][string]$Persona,
    [Parameter(Mandatory = $true)][int]$DurationMinutes,
    [Parameter(Mandatory = $true)][string]$OutDir,
    [int]$Seed = 17
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Continue"

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$logPath = Join-Path $OutDir "activity.ndjson"
if (Test-Path -LiteralPath $logPath) { Remove-Item -LiteralPath $logPath -Force }

$script:rng = New-Object System.Random($Seed)
$script:deadline = (Get-Date).AddMinutes($DurationMinutes)
$script:installed = @{}
$script:missing = [System.Collections.Generic.List[string]]::new()

function Write-Activity {
    param([string]$Kind, [string]$Detail)
    $record = [ordered]@{
        ts     = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ")
        kind   = $Kind
        detail = $Detail
    }
    $record | ConvertTo-Json -Compress | Add-Content -LiteralPath $logPath -Encoding UTF8
}

function Resolve-Executable {
    param([string]$Name, [string[]]$Candidates)
    if ($script:installed.ContainsKey($Name)) { return $script:installed[$Name] }    foreach ($candidate in $Candidates) {
        foreach ($resolved in @(Resolve-Path -Path $candidate -ErrorAction SilentlyContinue)) {
            $script:installed[$Name] = $resolved.Path
            return $resolved.Path
        }
    }
    $command = Get-Command $Name -ErrorAction SilentlyContinue
    if ($command) {
        $script:installed[$Name] = $command.Source
        return $command.Source
    }
    $script:installed[$Name] = $null
    if (-not $script:missing.Contains($Name)) { $script:missing.Add($Name) }
    Write-Activity "missing" $Name
    return $null
}

function Invoke-Quiet {
    param([string]$Name, [string]$FilePath, [string[]]$ArgumentList = @(), [int]$WaitSeconds = 0, [switch]$Hidden)
    if (-not $FilePath) { return }
    $params = @{ FilePath = $FilePath; PassThru = $true }
    if ($ArgumentList.Count -gt 0) { $params["ArgumentList"] = $ArgumentList }
    if ($Hidden) { $params["WindowStyle"] = "Hidden" }
    try {
        $process = Start-Process @params
        Write-Activity "launch" "$Name pid=$($process.Id)"
        if ($WaitSeconds -gt 0) {
            $process | Wait-Process -Timeout $WaitSeconds -ErrorAction SilentlyContinue
        }
    }
    catch {
        Write-Activity "failure" "$Name $($_.Exception.Message)"
    }
}

function Invoke-HttpBurst {
    param([string]$Name, [string[]]$Urls, [int]$Count = 5)
    # Invoke-WebRequest sends Expect: 100-continue, which several Office 365
    # front ends answer with 417 before the body is read. The request still
    # works through a browser, so leaving this on manufactures failures that
    # do not exist in real user traffic.
    [System.Net.ServicePointManager]::Expect100Continue = $false
    foreach ($url in $Urls) {
        for ($i = 0; $i -lt $Count; $i++) {
            try {
                $response = Invoke-WebRequest -Uri $url -UseBasicParsing -TimeoutSec 20 -ErrorAction Stop
                Write-Activity "http" "$Name $url status=$($response.StatusCode) bytes=$($response.RawContentLength)"
            }
            catch {
                Write-Activity "http-failure" "$Name $url $($_.Exception.Message)"
            }
            Start-Sleep -Milliseconds (300 + $script:rng.Next(0, 1200))
        }
    }
}

function Invoke-Workbook {
    param([string]$Root)
    try {
        $excel = New-Object -ComObject Excel.Application
        $excel.Visible = $false
        $excel.DisplayAlerts = $false
        $book = $excel.Workbooks.Add()
        $sheet = $book.Worksheets.Item(1)
        for ($row = 1; $row -le 4000; $row++) {
            $sheet.Cells.Item($row, 1) = "row-$row"
            $sheet.Cells.Item($row, 2) = $script:rng.Next(1, 100000)
            $sheet.Cells.Item($row, 3) = "=B$row*1.19"
        }
        $path = Join-Path $Root ("workbook-{0}.xlsx" -f (Get-Date -Format "HHmmss"))
        $book.SaveAs($path)
        $book.Close($false)
        $excel.Quit()
        [System.Runtime.InteropServices.Marshal]::ReleaseComObject($excel) | Out-Null
        Write-Activity "workbook" $path
    }
    catch {
        Write-Activity "dependency-missing" "Excel COM $($_.Exception.Message)"
        $script:missing.Add("excel")
    }
}

function Invoke-DockerImage {
    $docker = Resolve-Executable -Name "docker" -Candidates @("C:\Program Files\Docker\Docker\resources\bin\docker.exe")
    if (-not $docker) { return }
    $images = @("alpine:3.20", "python:3.12-slim", "node:22-alpine")
    $image = $images[$script:rng.Next(0, $images.Count)]
    Invoke-Quiet -Name "docker-pull" -FilePath $docker -ArgumentList @("pull", $image) -WaitSeconds 180 -Hidden
}

function Invoke-GitClone {
    $git = Resolve-Executable -Name "git" -Candidates @("C:\Program Files\Git\cmd\git.exe")
    if (-not $git) { return }
    $repos = @(
        "https://github.com/python/cpython.git",
        "https://github.com/rust-lang/rust.git",
        "https://github.com/torvalds/linux.git"
    )
    $repo = $repos[$script:rng.Next(0, $repos.Count)]
    $target = Join-Path $env:TEMP ("clone-{0}" -f $script:rng.Next(1000, 9999))
    Invoke-Quiet -Name "git-clone" -FilePath $git -ArgumentList @("clone", "--depth", "1", "--filter=blob:none", $repo, $target) -WaitSeconds 240 -Hidden
}

function Invoke-PipInstall {
    $python = Resolve-Executable -Name "python" -Candidates @("C:\Python312\python.exe", "C:\Python311\python.exe")
    if (-not $python) { return }
    $packages = @("requests", "pandas", "httpx", "pydantic", "rich")
    $package = $packages[$script:rng.Next(0, $packages.Count)]
    Invoke-Quiet -Name "pip-install" -FilePath $python -ArgumentList @("-m", "pip", "install", "--upgrade", $package) -WaitSeconds 180 -Hidden
}

function Invoke-RemoteAdmin {
    $targets = @("10.10.20.11", "10.10.20.12", "10.10.20.13")
    $target = $targets[$script:rng.Next(0, $targets.Count)]
    try {
        Invoke-Command -ComputerName $target -ScriptBlock { Get-Service | Select-Object -First 5 } -ErrorAction Stop | Out-Null
        Write-Activity "winrm" $target
    }
    catch {
        Write-Activity "winrm-failure" "$target $($_.Exception.Message)"
    }
}

function Invoke-PrintJob {
    $document = Join-Path $env:TEMP ("print-{0}.txt" -f $script:rng.Next(1000, 9999))
    ("Uncloak finance print sample " * 400) | Set-Content -LiteralPath $document -Encoding UTF8
    try {
        Start-Process -FilePath "notepad.exe" -ArgumentList "/p", $document -WindowStyle Hidden -Wait
        Write-Activity "print" $document
    }
    catch {
        Write-Activity "print-failure" $($_.Exception.Message)
    }
}

# ---------------------------------------------------------------------------
# Persona definitions
# ---------------------------------------------------------------------------
$edge = @(
    "C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    "C:\Program Files\Microsoft\Edge\Application\msedge.exe"
)
$teams = @(
    "C:\Program Files\WindowsApps\MSTeams\ms-teams.exe",
    "C:\Users\*\AppData\Local\Microsoft\WindowsApps\ms-teams.exe",
    "C:\Program Files (x86)\Microsoft\Teams\current\Teams.exe"
)
$outlook = @("C:\Program Files\Microsoft Office\root\Office16\OUTLOOK.EXE")
$onedrive = @("C:\Program Files\Microsoft OneDrive\OneDrive.exe", "C:\Users\*\AppData\Local\Microsoft\OneDrive\OneDrive.exe")
$code = @("C:\Users\*\AppData\Local\Programs\Microsoft VS Code\Code.exe", "C:\Program Files\Microsoft VS Code\Code.exe")

$officeUrls = @(
    "https://outlook.office365.com/mail/",
    "https://teams.microsoft.com/",
    "https://www.office.com/",
    "https://login.microsoftonline.com/"
)
$developerUrls = @(
    "https://pypi.org/simple/",
    "https://registry.npmjs.org/",
    "https://github.com/",
    "https://stackoverflow.com/"
)
$sysadminUrls = @(
    "https://portal.azure.com/",
    "https://admin.microsoft.com/",
    "https://grafana.internal.example/",
    "https://www.virustotal.com/"
)
$financeUrls = @(
    "https://www.office.com/",
    "https://erp.internal.example/",
    "https://www.sap.com/"
)
$mediaUrls = @(
    "https://www.youtube.com/",
    "https://open.spotify.com/",
    "https://www.netflix.com/"
)
$kioskUrls = @("https://dashboard.internal.example/")

Write-Activity "persona" "$Persona seed=$Seed duration=${DurationMinutes}m"

$round = 0
while ((Get-Date) -lt $script:deadline) {
    $round++
    Write-Activity "round" "$round"

    switch ($Persona) {
        "office" {
            Invoke-Quiet -Name "outlook" -FilePath (Resolve-Executable -Name "outlook" -Candidates $outlook) -Hidden
            Invoke-Quiet -Name "teams" -FilePath (Resolve-Executable -Name "teams" -Candidates $teams) -Hidden
            Invoke-Quiet -Name "onedrive" -FilePath (Resolve-Executable -Name "onedrive" -Candidates $onedrive) -ArgumentList @("/background") -Hidden
            Invoke-HttpBurst -Name "office-web" -Urls $officeUrls -Count 2
            if ($round % 3 -eq 0) { Invoke-Workbook -Root $env:TEMP }
            Invoke-Quiet -Name "edge" -FilePath (Resolve-Executable -Name "msedge" -Candidates $edge) -ArgumentList @("--new-window", $officeUrls[0]) -Hidden
        }
        "developer" {
            Invoke-Quiet -Name "vscode" -FilePath (Resolve-Executable -Name "code" -Candidates $code) -ArgumentList @("--new-window") -Hidden
            Invoke-GitClone
            Invoke-PipInstall
            Invoke-DockerImage
            Invoke-HttpBurst -Name "dev-web" -Urls $developerUrls -Count 2
            Invoke-Quiet -Name "edge" -FilePath (Resolve-Executable -Name "msedge" -Candidates $edge) -ArgumentList @("--new-window", $developerUrls[0]) -Hidden
        }
        "sysadmin" {
            Invoke-RemoteAdmin
            Invoke-HttpBurst -Name "admin-web" -Urls $sysadminUrls -Count 2
            Invoke-Quiet -Name "edge" -FilePath (Resolve-Executable -Name "msedge" -Candidates $edge) -ArgumentList @("--new-window", $sysadminUrls[0]) -Hidden
            if ($round % 4 -eq 0) { Invoke-Quiet -Name "mstsc" -FilePath (Resolve-Executable -Name "mstsc" -Candidates @("C:\Windows\System32\mstsc.exe")) -ArgumentList @("/v:10.10.20.11") }
        }
        "finance" {
            Invoke-Workbook -Root $env:TEMP
            Invoke-HttpBurst -Name "finance-web" -Urls $financeUrls -Count 3
            Invoke-Quiet -Name "onedrive" -FilePath (Resolve-Executable -Name "onedrive" -Candidates $onedrive) -ArgumentList @("/background") -Hidden
            if ($round % 2 -eq 0) { Invoke-PrintJob }
        }
        "media" {
            Invoke-Quiet -Name "teams" -FilePath (Resolve-Executable -Name "teams" -Candidates $teams) -Hidden
            Invoke-Quiet -Name "edge" -FilePath (Resolve-Executable -Name "msedge" -Candidates $edge) -ArgumentList @("--new-window", $mediaUrls[0], "--autoplay-policy=no-user-gesture-required") -Hidden
            Invoke-HttpBurst -Name "media-web" -Urls $mediaUrls -Count 3
        }
        "kiosk" {
            Invoke-Quiet -Name "edge-kiosk" -FilePath (Resolve-Executable -Name "msedge" -Candidates $edge) -ArgumentList @("--kiosk", $kioskUrls[0]) -Hidden
            Invoke-HttpBurst -Name "kiosk-web" -Urls $kioskUrls -Count 6
        }
    }

    # Real user cadence is not metronomic. Vary the pause between rounds.
    $pauseSeconds = 20 + $script:rng.Next(0, 90)
    Start-Sleep -Seconds $pauseSeconds
}

Write-Activity "complete" "rounds=$round"

$summary = [ordered]@{
    persona        = $Persona
    seed           = $Seed
    rounds         = $round
    duration_min   = $DurationMinutes
    missing        = @($script:missing | Sort-Object -Unique)
    activity_log   = $logPath
}
$summary | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $OutDir "activity_summary.json") -Encoding UTF8
$summary | ConvertTo-Json -Depth 4
