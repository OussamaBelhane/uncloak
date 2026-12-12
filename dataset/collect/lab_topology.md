# Lab topology

This document describes the machines used to produce the corpus, the network that
isolates them, and the disk budget. It exists so a reviewer can reproduce the
collection and so nobody repeats the mistake of collecting on a single reused
image.

## Why six hosts and not one

The legacy corpus was built from 24 benign captures that came from a handful of
traces. Two of its problems follow directly from that:

- windows from the same capture dominated several cross-validation folds, so the
  reported score measured memorisation;
- every benign row shared the same machine's software mix, so the model learned one
  host's noise instead of a distribution of noise.

Both are fixed by splitting on `host_id`, which only works if distinct hosts
actually exist.

## Host matrix

| Host | OS | Build | Persona | vCPU | RAM | Disk | Role |
|------|----|-------|---------|------|-----|------|------|
| B1 | Windows 11 23H2 | 22631 | office | 4 | 8 GB | 80 GB | Outlook, Teams, Edge, OneDrive, Office |
| B2 | Windows 11 23H2 | 22631 | developer | 6 | 12 GB | 120 GB | git, pip, Docker, VS Code |
| B3 | Windows 10 22H2 | 19045 | finance | 4 | 8 GB | 80 GB | Excel, ERP web app, printing |
| B4 | Windows 10 22H2 | 19045 | sysadmin | 4 | 8 GB | 80 GB | WinRM, monitoring, RDP |
| B5 | Windows 11 23H2 | 22631 | media | 4 | 8 GB | 80 GB | Streaming, Teams presence |
| B6 | Windows 10 22H2 | 19045 | kiosk | 2 | 4 GB | 60 GB | Kiosk browser, minimal user |

C2 sessions run on a separate pair of throwaway guests, never on the benign hosts:

| Host | OS | Purpose |
|------|----|---------|
| C1 | Windows 11 23H2 | implant host for Sliver and custom families |
| C2 | Windows 10 22H2 | implant host for Cobalt Strike and Mythic |

Reusing a benign host for C2 work contaminates its baseline. Once an implant has
run on `B1`, every later capture from `B1` carries the implant's artefacts: service
entries, scheduled tasks, firewall rules, and a changed DNS cache.

Include the Windows Server 2022 image only if server-side behaviour matters for the
product. It currently does not, because the agent ships to endpoints.

## Network isolation

```
                    +----------------------------------+
                    |  lab-gw  10.10.10.1/24           |
                    |  dnsmasq + NAT, no inbound       |
                    +----------------+-----------------+
                                     |
              +----------------------+----------------------+
              |                                             |
    +---------+----------+                       +----------+---------+
    |  VLAN 10           |                       |  VLAN 20           |
    |  benign hosts      |                       |  C2 hosts          |
    |  10.10.10.0/24     |                       |  10.10.20.0/24     |
    +--------------------+                       +--------------------+
              |                                             |
    +---------+----------+                       +----------+---------+
    |  capture host      |                       |  listener          |
    |  10.10.10.250      |                       |  10.10.10.10       |
    +--------------------+                       +--------------------+
```

Rules:

1. **No route to the internet from VLAN 20.** C2 traffic must terminate on the lab
   listener, never on a real address. `dataset/c2/beacon.py` enforces this at the
   application layer by refusing any destination that is not loopback or RFC1918.
2. **VLAN 10 has NAT but no port forwarding.** Benign hosts need the internet for
   Windows Update, Office 365 and NuGet, which is the point of the personas.
3. **The capture host spans both VLANs** and runs `dumpcap` on a mirrored port, or
   receives captures copied from each guest when pktmon is used. Exactly one capture
   source per session, so timestamps stay comparable.
4. **DNS on VLAN 20 resolves only lab names.** A C2 profile with a domain must
   resolve to the listener, and that mapping must be recorded in the manifest.

## Disk budget

| Item | Size each | Count | Total |
|------|-----------|-------|-------|
| Base image qcow2 (thin) | 25 GB virtual | 2 | ~12 GB actual |
| Per-host overlay | 40 GB virtual | 8 | ~30 GB actual |
| Snapshots, two per host | 8 GB | 16 | ~40 GB |
| Captures, 240 min at 20-80 Mbps | 3-9 GB | ~60 | ~300 GB |
| Burst store SQLite | - | - | ~6 GB |

Total: **approximately 390 GB**, dominated by captures.

The machine that produced the toolkit has 40 GB free. That is the hard blocker and
the reason no capture has been recorded yet. Options, in order of preference:

1. Add a dedicated data disk (500 GB) and symlink `dataset/work` onto it.
2. Reduce scope to B1, B2, C1, C2 and 90 minute sessions first. That fits in about
   120 GB and already clears the minimum gates.
3. Run the pipeline on a workstation or server with the required capacity.

Do not attempt a capture at 90 percent disk usage. A full disk during a 240 minute
session corrupts the guest and loses the session.

## Guest preparation

Every guest, once, before any collection:

1. Install Sysmon with `dataset/collect/sysmon_config.xml`.
2. Disable Windows Update auto-restart: `Set-ItemProperty HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU -Name NoAutoRebootWithLoggedOnUsers -Value 1`.
3. Disable the screensaver and sleep: `powercfg /change standby-timeout-ac 0` and
   `powercfg /change monitor-timeout-ac 0`.
4. Set the clock source and confirm `w32tm /query /status` reports synchronised.
   Cadence features are meaningless against a drifting clock.
5. Take a clean snapshot. Every session starts from that snapshot so sessions do not
   inherit each other's artefacts.
6. Confirm `pktmon` exists and `pktmon etl2pcap` works on a five second test capture.

## Session naming

```
<host>-<yyyymmdd>-<persona>-<nn>       benign
C<host>-<yyyymmdd>-<family>-<nn>       C2
```

Examples: `B1-20261215-office-01`, `C1-20261218-anti-mad-03`.

The session id is used as the fold group in training. It must be unique, and it must
never be edited after the manifest is written.
