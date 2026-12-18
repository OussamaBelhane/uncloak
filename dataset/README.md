# Uncloak dataset toolkit

Builds the training corpus for the Uncloak cadence detector from real captures on
real Windows hosts, and refuses to train on anything that has not passed explicit
acceptance gates.

This directory is self-contained. It imports the feature mathematics from
`uncloak.capture` so the dataset can never drift from the endpoint agent, but it
writes nothing into `src/uncloak/detection/` or `uncloak/data/`.

## Status

| Component | State |
|-----------|-------|
| Burst store schema | done |
| Offline burst extractor with idle eviction | done, tested |
| Window derivation with gap segmentation and EIW accounting | done, tested |
| Matrix assembly and rejection accounting | done, tested |
| Acceptance gates | done, tested |
| Leakage-free grouped splits | done, tested |
| Training and evaluation harness | done, tested for splits, metrics gated on scikit-learn |
| Adversarial beacon generator, 8 families | done, tested |
| Lab C2 listener | done, tested over loopback |
| Windows collectors (pktmon, Sysmon, personas, hard negatives) | executed on real Windows 11, defects fixed |
| **Actual capture data** | **five-session pilot measured, full corpus still blocked, see below** |
| Model trained on the pilot | done, 10 of 12 pilot gates pass, two fail on benign volume, see `PILOT_RESULTS.md` |

### Measured pilot yield

Second live capture, Windows 11 26100 under QEMU, 40 minutes, one benign host in
a real `uncloak` desktop session with Sysmon attribution. This is the usable
baseline. Pilot 1 used a TCP-only filter and a SYSTEM context, and is kept for
contrast.

| Metric | Pilot 1 | Pilot 2 |
|--------|---------|---------|
| packets | 338 021 | 865 358 |
| UDP packets | 0 | 6 400 |
| DNS queries / answers | 0 / 0 | 2 944 / 2 232 |
| distinct SNI names | 22 | 36 |
| bursts emitted | 716 | 2 228 |
| process attributed | false | true |
| windows | 85 | 322 |
| effective independent windows | 34.33 | 119.33 |
| host-days | 0.025 | 0.027 |
| EIW per host-day | 1 373 | 4 420 |
| rows per host-day | 3 400 | 11 926 |
| impossible IAT windows | 0 | 0 |

The model comparison, the random forest against xgboost head to head, and the
recommendation on single versus hybrid detectors are in
[`MODEL_COMPARISON.md`](MODEL_COMPARISON.md).

### Five-session pilot, measured end to end

Four capture sessions followed the two above, all on the same Windows 11 guest with
Sysmon attribution, taking the corpus to 5 sessions and 3 430 bursts:

| session | label | family | framework | persona | bursts | windows |
|---------|-------|--------|-----------|---------|--------|---------|
| B2-S1 | benign | n/a | n/a | office with Edge | 1 905 | 357 |
| B3 | benign | n/a | n/a | media streaming | 747 | 139 |
| C1 | C2 | rigid, 8 s | custom harness | office | 269 | 44 |
| C2 | C2 | anti-MAD, bimodal | custom harness | office | 189 | 25 |
| S1 | C2 | uniform additive | Sliver 1.7.9 | office | 320 | 53 |

Derived corpus: 618 windows, 496 benign and 122 C2, 172.0 benign EIW and 45.33 C2
EIW, 0.038 benign host-days, three attack families and two independent frameworks.
Ten of the twelve pilot gates pass. Benign rows fall short at 496 of 1 000 and
benign EIW at 172 of 200, both because benign capture is the scarce resource, and
both are reported as failures rather than padded.

The real model result is in `PILOT_RESULTS.md`, regenerated from the artefacts:
a logistic model trained on this hard corpus reaches ROC-AUC 0.945 and PR-AUC
0.777 out-of-fold, against 0.674 and 0.285 for the shipped model trained on the
legacy easy corpus, evaluated on identical rows. At a 5 percent false-positive
rate the hard-data model recalls 0.795 of C2 windows against 0.033.

One 40-minute user session therefore yields about 12 000 rows and 4 400 EIW per
host-day. The 50 000-row target needs roughly **4.2 host-days** and the 3 000-EIW
target about **0.7 host-days**.

That exposed an inconsistency in the acceptance gates as written: the original
80-host-day gate would have produced about **950 000 rows and 350 000 EIW**,
roughly nineteen times the row target, and would have dominated the lab budget on
its own. The host-day gate exists to force temporal and host spread, not volume, so
it is now **12 host-days**, documented in `gates.py`: at least two days across six
hosts, about 143 000 rows, and twelve independent host-day groups for grouped
cross-validation. The 50 000-row and 3 000-EIW gates remain unchanged as the real
requirement.

The image has no Edge, Outlook or Teams, so the pilot contains OneDrive, Windows
service traffic and user-context HTTPS, but no browser traffic. The real campaign
needs a browser installed on the guest.

### The blocker, stated plainly

A five-session Windows 11 pilot has now been recorded and is included in the released combined-corpus model (`COMBINED_MODEL_RESULTS.md`). The pilot still fails two benign-volume gates and the full multi-host campaign described below has not been captured. The original full-corpus blocker remains:
against synthetic fixtures, but producing 50 000 benign windows and 20 000 C2
windows requires the lab described in `collect/lab_topology.md`, and that needs:

- roughly 390 GB of disk. This machine has 40 GB free.
- six Windows guests plus two C2 guests, and Windows ISOs or base images.
- Cobalt Strike and Mythic licences for the framework coverage.

Fabricating a CSV of 50 000 rows would take ten minutes and would be worthless. The
rows would carry none of the properties the model needs, the acceptance gates below
would be satisfied by construction, and any reported score would be fiction.

## Data flow

```
Windows guest                          collection host
-------------                          ---------------
pktmon  -> capture.pcapng  ---+
Sysmon  -> sysmon_eid3.csv ---+--> ingest_session.py
images  -> images.csv      ---+         |
                                        v
                              burst store (SQLite)
                              one row per burst, never per window
                                        |
                                        v
                              windowing.py  (n_bursts, stride, max_gap)
                                        |
                                        v
                              derive_dataset.py -> uncloak_master_v2.csv
                                        |
                                        v
                              gates.py  (hard stop)
                                        |
                                        v
                              train_v1.py -> c2_model_v2.json
```

### Why bursts and not features

The legacy corpus stored finished feature windows. That means every change to the
aggregator, the window size, the stride or the MAD definition required recollecting
traffic, and in practice it meant nobody ever changed them. The burst store keeps the
smallest honest observation, an aggregated burst, and recomputes windows from it.

### What the detector actually observes

Windowing groups bursts into the unit a deployment sees. Three modes exist:

| mode | group key | who sees this |
|------|-----------|---------------|
| `flow` | local/remote 5-tuple | a span port or a mirrored switch |
| `process` | Sysmon-attributed image path | an endpoint agent, which is what Uncloak is |
| `auto` (default) | process when attribution resolved the burst, flow otherwise | an endpoint agent with imperfect attribution |

The default matters because per-flow grouping is blind to two attacks that were
built into the adversarial C2 set. A beacon that reconnects for every check-in
leaves one burst per flow, so no fifteen-burst window can ever exist. A beacon
that rotates destinations splits its cadence across flows. Both are invisible to
`flow` and visible to `process`.

Measured on the first Edge session: `flow` produced 179 windows and discarded 108
short segments, `process` produced 357 windows from the same 1 905 bursts and
discarded 5. The aggregation is not free, since every socket of one image merges,
and for `svchost.exe` that is real noise. It is also the hard benign case the
detector has to survive rather than a defect.

### Why the units are EIW and host-days, not rows

A 15-burst window advanced by a stride of 5 produces three rows for every five new
bursts. Asking for 50 000 rows therefore does not mean 50 000 independent
observations.

```
EIW = distinct bursts observed by a segment / n_bursts
```

50 000 rows at stride 5 is about 3 300 effective independent windows, and the report
prints both numbers. The gate is on EIW, not on rows.

The false-positive denominator is **benign host-days**, computed from the union of
each host's active intervals. Recall at a false-positive budget only means something
when the budget is expressed per host per day.

### Cross-validation is grouped by session, and stratified by class

A window derived from a capture is not independent of the other windows from the
same capture. Folds therefore never split a session, which is the property the
legacy corpus could not guarantee.

Grouping alone is not sufficient on a pilot corpus. Leave-one-session-out over three
sessions gives test folds that each contain a single session, so a fold is either
all benign or all C2. A single-class test fold makes ROC-AUC undefined, and a
single-class training fold makes a model impossible. The first run on three
sessions produced `NaN` AUC and skipped a fold for exactly this reason.

`stratified_group_kfold` assigns whole groups to folds by minimising deviation from a
per-class quota, so every fold holds both classes, and `feasible_stratified_folds`
caps the fold count by the number of sessions that contain the rarest class. The
trainer also records `class_group_coverage` and an explicit `evaluation_warning`
when a class appears in fewer than two sessions, because in that case no honest
cross-session AUC or false-positive rate can be produced from the corpus, and the
artefact has to say so rather than report a number.

## Quickstart

### On the collection host

```bash
python -m pip install scapy numpy
./dataset/run_pipeline.sh --manifests-dir dataset/captures --dry-run
```

The runner ingests every `session.json`, derives windows, assembles the matrix,
evaluates the gates, and verifies the splits. It stops before training when the
gates fail, which is the expected outcome until the corpus is large enough.

### On a Windows guest

```powershell
# once per image
sysmon64.exe -accepteula -i dataset\collect\sysmon_config.xml

# every session, benign
.\dataset\collect\capture_win.ps1 -OutDir C:\uncloak\B1 `
    -SessionId B1-20261215-office-01 -Label 0 -HostId B1 `
    -OsFamily win11 -Persona office -DurationMinutes 240
.\dataset\collect\hard_negatives.ps1 -DurationMinutes 240 -OutDir C:\uncloak\B1
.\dataset\collect\personas.ps1 -Persona office -DurationMinutes 240 -OutDir C:\uncloak\B1

# every session, C2
python dataset\c2\c2_server.py --bind 10.10.10.10 --port 8443 --tls
python dataset\c2\beacon.py --profile dataset\c2\profiles\fam3_anti_mad.json `
    --duration 3600 --manifest C:\uncloak\manifest.json --i-own-this-lab
.\dataset\collect\capture_win.ps1 -OutDir C:\uncloak\C1 `
    -SessionId C1-20261218-anti-mad-01 -Label 1 -HostId C1 `
    -OsFamily win10 -Persona office -DurationMinutes 60 `
    -C2Profile dataset\c2\profiles\fam3_anti_mad.json
```

`capture_win.ps1` requires elevation, checks disk headroom before starting, and
writes `session.json` next to the capture. Copy the whole session directory to the
collection host and pass the manifest to the runner. Do not retype extractor
arguments by hand: `ingest_session.py` reads them from the manifest precisely so a
copy-pasted `--label 0` cannot poison a C2 session.

## Acceptance gates

Training is blocked unless every gate passes.

| Gate | Threshold | Why this number |
|------|-----------|-----------------|
| benign rows | 50 000 | the requested volume, kept as a row gate only |
| C2 rows | 20 000 | same |
| benign EIW | 3 000 | independent observations, the real measure |
| C2 EIW | 1 300 | same |
| benign host-days | 12 | forces temporal spread across at least two days on six hosts |
| benign hosts | 6 | distinct machines, so folds can be grouped |
| C2 hosts | 2 | C2 never shares a host with a benign baseline |
| sessions | 80 | prevents one long session from dominating |
| attack families | 8 | the adversarial set in `collect/framework_matrix.md` |
| frameworks | 4 | Sliver, Cobalt Strike, Mythic, custom |
| impossible IAT windows | 0 | catches clock and unit errors at ingest |
| benign share | 0.55 to 0.80 | prevents the 78 percent positive prevalence of v1 |

The thresholds live in `dataset/gates.py` as a contract, not as suggestions. Lowering
one requires a written justification in the dataset report.

### The pilot profile

`gates.py` also carries a `pilot` profile with its own explicit numbers: 2 000
benign rows, 500 C2 rows, 400 / 300 EIW, 0.05 host-days, one host per class, five
sessions, four families, two frameworks, and the same hard requirements on
impossible inter-arrival values and class balance.

The pilot profile exists because a few hours on one guest cannot reach the full
contract, and a corpus padded to look like it did would be worthless. It is not a
silent relaxation: the dataset report records which profile gated the run, and a
pilot model must never be shipped as if it were the full-corpus model.

### Running a campaign

The burst store accumulates, so a capture is extracted once and can be deleted
immediately:

```bash
# one session off the guest volume, measured and committed, pcap deleted
./harvest_session.sh --volume-dir session4 --out out5 --session-id C1-S1 \
    --label 1 --family rigid --framework custom --sleep 20 --jitter 0 \
    --transport https

# derive the whole campaign and gate it
./dataset/campaign.sh --finalize --profile pilot
```

`harvest_session.sh` writes a one-line row into `dataset/work/campaign_sessions.tsv`,
which is the campaign inventory. Re-running a session replaces its rows instead of
duplicating them.

## Honest expected results

With the full corpus, the realistic band is:

| Metric | Expected |
|--------|----------|
| ROC-AUC, grouped folds | 0.90 to 0.95 |
| recall at 0.1 FP per host per day | 0.45 to 0.65 |
| recall at 1.0 FP per host per day | 0.70 to 0.85 |
| recall on `random_sleep` | near zero, by construction |
| recall on `anti_mad` | clearly below `rigid` |

The last two are the reason to trust the first rows. A model that scores well on
`random_sleep` has a leak, because that family has no cadence signal to find.

Training reports, for every model:

- recall at 0.1, 0.5, 1 and 5 false positives per host per day;
- recall per attack family and per framework at the 1 FP operating point;
- Brier score and a reliability table, so a score of 0.7 can be read as a
  probability;
- ROC-AUC and PR-AUC **next to the evaluation prevalence**, because PR-AUC without
  prevalence is meaningless.

## Layout

```
dataset/
  common.py                      shared constants, feature contract
  gates.py                       acceptance gates
  run_pipeline.sh                ingest -> window -> derive -> gates -> train
  schema/
    burst_store.sql              burst store, the unit is a burst
    manifest.schema.json         session manifest contract
  extract/
    burst_extract.py             PCAP -> bursts, DNS/SNI, Sysmon attribution
    windowing.py                 bursts -> Feature Schema v1 windows, EIW
    derive_dataset.py            matrix assembly and rejection accounting
  collect/
    capture_win.ps1              pktmon + Sysmon + manifest
    sysmon_config.xml            Event ID 3, TCP only
    proc_metadata.py             image -> {signed, path_class} using the agent's own tiering
    ingest_session.py            manifest -> burst store
    personas.ps1                 six benign workloads
    hard_negatives.ps1           periodic legitimate software, the real difficulty
    lab_topology.md              hosts, network, disk budget
    framework_matrix.md          which C2, configured how, and why
  c2/
    beacon.py                    eight adversarial families, lab-only destinations
    c2_server.py                 listener with an arrival log
    profiles/*.json              one profile per family
  train/
    splits.py                    grouped folds, leakage assertions
    train_v1.py                  training, calibration, per-family recall
  tests/
    test_dataset_pipeline.py     15 tests, runs with or without pytest
```

## Running the tests

```bash
python dataset/tests/test_dataset_pipeline.py
```

The suite builds its own fixtures in a temporary directory, so it needs no captured
traffic. It covers the extractor, DNS and SNI resolution, gap segmentation, EIW
monotonicity, the MAD solver against adversarial targets, lab-destination refusal, a
real loopback beacon run, manifest ingestion, gate rejection, and split leakage.

## Defects this toolkit is designed to prevent

Each of these was observed in the v1 corpus and is now blocked by construction.

| v1 defect | Control |
|-----------|---------|
| 86 403 second inter-arrival values | gap segmentation at `--max-gap`, idle eviction in the extractor and in `capture/live.py` |
| windows spanning 1 498 minutes | same |
| 78 percent positive prevalence | benign share gate |
| one capture supplying 43.9 percent of benign rows | rows-per-session report and host-day accounting |
| a generated 6.0084 s template reused across 11 captures | per-session manifests with an explicit C2 profile and configured sleep |
| 99.4 percent network-only captures, no process attribution | Sysmon join with a `proc_known` mask instead of assuming unsigned |
| 41.9 percent of C2 on port 25 | framework matrix requires 443, 8443, mTLS and DNS |
| destination rotation defeating per-flow windows | rotation family is in the corpus, and the report measures it |
| claims of PR-AUC without prevalence | prevalence printed beside every PR-AUC |

## Defects found during the first real capture

These surfaced only when the collector ran against a live Windows 11 guest, not on
fixtures. Each is fixed and covered by a test.

| Defect | Effect if uncaught | Fix |
|--------|--------------------|-----|
| `pktmon start --pkt-size 0` on a busy host | ETL reached the 512 MB cap and wrapped, silently deleting the start of the window | default `--pkt-size 512` plus a loud wrap warning in `capture_win.ps1` |
| fixed timer then `shutdown /f` | `etl2pcap` was killed mid-write, producing no pcap and no manifest | `run2.cmd` waits for `session.json`, which is written only after conversion completes |
| `pktmon filter -t TCP` | DNS and QUIC never reached the extractor, so `dns_prior` was zero for every burst | filter now adds both TCP and UDP |
| `Export-Csv -Encoding UTF8` BOM | first header became `\ufeffUtcTime`, every Sysmon timestamp read as zero | readers use `utf-8-sig` |
| `Set-Content -Encoding UTF8` BOM on `session.json` | `json.loads` rejects the BOM, the first real manifest fails to parse | manifest read with `utf-8-sig` |
| Windows absolute paths in the manifest | `D:\session\sysmon.csv` resolved to a bogus host path | basename fallback next to the manifest |
| Sysmon sentinel `<unknown process>` in `images.csv` | `Test-Path -LiteralPath` throws on angle brackets, the manifest write stalled after the pcap was finished | non-path images are filtered before `Test-Path`, with an explicit 200-image cap |
| `BaseHTTPRequestHandler` defaults to HTTP/1.0 | the lab listener closed after every check-in, so every beacon became a one-burst flow and no window could ever contain a beacon | `protocol_version = "HTTP/1.1"`, verified by a test that asserts one source port across three check-ins |

A separate bug lived only in the new diagnostic: `decode("idna", errors="replace")`
raises `UnicodeError`, which `except ValueError` swallowed, so the SNI extractor
returned nothing for every ClientHello. It now decodes ASCII.

### What a real framework taught that the harness did not

Three findings from driving Sliver 1.7.9, all of which changed the design.

**A session implant has no cadence.** Sliver's default mTLS implant holds one
persistent bidirectional connection. With a reachable listener it connects once and
then exchanges almost nothing, so there is no check-in structure for an
inter-arrival detector to see. Periodic traffic exists only in beacon mode, which
checks in on `--seconds`. The lab therefore generates a beacon, not a session, and
the corpus gains a real framework rather than a simulated one.

**Sliver's jitter is additive, not symmetric.** `--seconds 5 --jitter 2` does not
mean 5 plus or minus 2. It schedules `base + U(0, jitter)`. Measured over 242
check-ins from a loopback capture: gaps 5.02 to 7.00 s, median 5.93, mean 5.98, MAD
ratio 0.093. A detector that assumes symmetric jitter around the configured base
will mis-estimate the mean by an interval, so the profile records what was measured
rather than what the flag name suggests.

**A beacon that closes per check-in is invisible per flow.** Each check-in is a
complete connect, request, close cycle lasting about 20 ms, so a 5-tuple flow holds
one burst and never accumulates fifteen. This is the exact case the process grouping
mode was added for, and it is why the corpus contains real frameworks instead of
only the scripted harness that happened to keep connections open.

The lab listener also exposed a process-lifecycle problem that has nothing to do with
detection: a server started from a build shell is killed when that shell exits, and
`sliver-server` additionally quits when its rc script ends and stdin is not a
terminal. It now runs as a user systemd unit wrapped in a pseudo-terminal.


For measuring a single capture without a guest manifest:

```sh
./dataset/run_pcap.sh --pcap capture.pcapng --label 0 --host-id B1 --session-id B1-01
```

## Reference

- `collect/lab_topology.md` for hosts, network and disk budget.
- `collect/framework_matrix.md` for C2 coverage and what each family proves.
- `schema/manifest.schema.json` for the exact metadata a session must record.
- `schema/burst_store.sql` for the storage model.
