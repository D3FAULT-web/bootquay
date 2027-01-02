# BootQuay

**0.6.0 · LAB-VALIDATED for supervised local software · 2027-01-03-B**

A live signer answered a fresh challenge after its authority had been revoked. Restoring the node database had restored the old list of approvers. BootQuay now offers a supervised API that compares that list with a separately retained SQLite history before admitting work or recovery.

![Witness and recovery path](witness.svg)

On disposable x86-64 Linux, use a non-root account with [the recorded runtimes](runtime.lock). Run the paired demo with one command.

```bash
python3 -B drill.py
```

Recompute the saved measurements with `python3 -B drill_summary.py evidence/v6/{raw,repeat}.jsonl` in Bash. Run `bash check.sh` for clean builds, tests and fresh trials.

| Restored authority | Local writes | With witness | Median return with witness |
|---|---:|---:|---:|
| Pre-enrollment bearer | 10/10 | 0/10 | 373.94 ms |
| Retired live signer | 10/10 | 0/10 | 369.55 ms |
| Current live signer | 10/10 | 10/10 | 329.27 ms |

All 60 runs ended with independently checked output after any required correction. Clean median repair was 89.54 ms locally and 98.48 ms with the witness. One separate outage test held a healthy job until access returned. Joint rollback restored retired authority. This is an opt-in software control. It does not attest hardware or prevent same-generation rollback. No pilot recommendation.

Read the [acceptance plan and runbook](WITNESS.md), [source register](claims.md) and [raw summary](evidence/v6/summary.txt). The following historical instructions operate without the new witness.

## Previous live signer protocol

**0.5.0 · LAB-VALIDATED for local software · 2027-01-02-B**

An offline recovery approval worked twice when a backup restored its unused grant. Even a one-use signer that refused direct key access could leave a reusable signature behind. Live emergency completion now asks the signer a fresh question inside the controller lock. The answer expires with that attempt.

![Live recovery protocol](live.svg)

## Reproduce

On a disposable non-root Linux x86-64 account with [these runtimes](runtime.lock), run from the extracted repository.

```bash
python3 -B ceremony.py
python3 -B replay_summary.py evidence/v5/raw.jsonl
python3 -B replay_summary.py evidence/v5/repeat.jsonl
bash check.sh
```

The demo changes only temporary fixtures. It brings the worker back for re-entry, verifies a real line count, restores a stale database in a disposable copy and tries the captured approval again. The complete check creates a clean environment, runs the tests and comparisons, rebuilds a byte-identical CLI ZIP twice and exercises extracted programs. The hosted workflow also requests a distinct signer UID. No Docker daemon, network service or hardware is needed for the local experiment.

## What changed after restoring the journal?

Each pass pairs six clean repairs per method with six attempts to reuse the signature inside the original time window. Counts below combine both passes. Timings show the two sample medians separately in milliseconds.

| Emergency method | Key opens | Replay replacements | Clean jobs held | Repair incl. setup | Return to checked output |
|---|---:|---:|---:|---:|---:|
| File key, detached approval | 12/12 | 12/12 | 0/12 | 70.428 / 68.819 | 168.125 / 178.444 |
| Protected signer, detached approval | 0/12 | 12/12 | 0/12 | 129.604 / 137.172 | 175.525 / 180.393 |
| Protected signer, live approval | 0/12 | 0/12 | 0/12 | 137.258 / 129.048 | 175.799 / 171.552 |

Live repair cost about 67 and 60 ms over file signing in these samples. Its order relative to protected detached signing reversed between runs. The data support a difference in replay behavior. They do not establish a speed advantage. Times exclude human coordination. Each authorized arm produced the expected three-line count. Refusing copied authority during an outage can delay work until another signer is enrolled.

**Opt in with enroll-live.** Migration cancels pending tickets and grants. It preserves detached mode for existing signers. A trusted supervisor automates all roles in the fixture. No independent human approval was measured. An earlier ledger can still restore earlier policy. Keep dispatch frozen after loss of ledger continuity. Physical deployment remains a prototype.

[Acceptance and threat model](LIVE.md) · [Runbook](OPERATIONS.md) · [First pass](evidence/v5/raw.jsonl) · [Repeat](evidence/v5/repeat.jsonl) · [Local transcript](evidence/v5/check.txt) · [Claims](claims.md)

## Historical 0.4 handoff

**0.4.0 · LAB-VALIDATED for synthetic Linux workloads · 2027-01-01-B**

How do you replace a lost recovery credential without transferring its unfinished approvals? BootQuay can now stop dispatch, retire the credential, cancel active grants and enroll a new emergency signer. The new custodian signs a specific repair request. Only fresh evidence can reopen work after the file has been restored.

![Emergency recovery and re-entry](handoff.svg)

## Run the new workflow

From an extracted source tree on disposable Debian x86-64 Linux with the [recorded runtimes](runtime.lock), run the following commands. No network or root privileges required after provisioning.

```bash
python3 -B handoff.py
python3 -B rotation_summary.py evidence/v4/raw.jsonl
python3 -B rotation_summary.py evidence/v4/repeat.jsonl
bash check.sh
```

The demo creates temporary keys, deliberately omits the worker in a second program directory, replaces an emergency signer, submits an obsolete signature, restores the pinned profile and dispatches a line count. It checks the files and ledger through an independent reader. The signer and controller share an OS user in this lab.

**Opt in deliberately.** Fresh installations initially preserve bearer compatibility. The first officer revocation permanently disables bearer rescue for that ledger. Existing labs migrate without receiving an officer credential. [Read the operating procedure](OPERATIONS.md) and [comparison design](HANDOFF.md) before testing migration. Normal worker-assisted repair is still available with the repair role after enrollment. Detached approval covers the emergency path.

## Handoff results

Six trials per cell on damaged profiles. Unauthorized writes include lost credentials, inherited approvals and late completion. Times are clean-case medians in milliseconds.

| Method | Unauthorized replacements | Authorized repairs | Transition through repair | Worker return to output |
|---|---:|---:|---:|---:|
| Static token | 12/18 | 6/6 | 58.017 | 346.830 |
| Replace token verifier | 6/18 | 6/6 | 41.027 | 277.450 |
| Revoke and enroll detached key | 0/18 | 6/6 | 83.173 | 294.121 |

The new path cost 42.146 ms more than file replacement between these sample medians. All three rejected delayed completion. Replacing a verifier blocked all six lost-token attempts yet accepted all six inherited grants. No method held a valid handoff in these trials. This is a change-control result on one shared host. Human coordination, key generation and reboot time are excluded. A failure before the revocation commit can leave the old grant effective. Confirm the new generation before handing over control.

All 54 local tests passed. The second pass reproduced the replacement counts with 74.139 ms median detached handoff. In the separate 196-row admission comparison the BootQuay arm published all 14 eligible jobs and held all 35 negative cases, including 28 with clean profile bytes but missing or invalid evidence, unavailable verification or an active quarantine. The three filtered workers were denied 114 file opens, compared with 114 successful opens in the ambient control. The controller remains trusted.

[Raw cases](evidence/v4/raw.jsonl) · [Repeat](evidence/v4/repeat.jsonl) · [Recalculation](rotation_summary.py) · [Local transcript](evidence/v4/check.txt) · [Deadline correction](DEADLINES.md)

## Historical 0.3 outage study

A failed verifier can strand an operator when the same runtime also checks the recovery image. BootQuay lets a second credential authorize one pinned repair during that outage. It still requires fresh evidence before publishing a local batch.

![Recovery and dispatch](rescue.svg)

## Run offline

On a disposable Debian x86-64 lab with Python 3.12+, venv, SQLite, OpenSSL 3, GNU wc, procfs, system python3-cryptography and libseccomp2, run from the source root.

```bash
python3 -B demo.py
bash check.sh
python3 -B outage_summary.py evidence/v3/raw.jsonl
python3 -B summarize.py evidence/v3/admission.jsonl
python3 -B build.py /tmp/bootquay-cli.zip
```

The demo counts lines, changes the synthetic boot profile, confirms quarantine and deliberately omits the worker from a separate runtime copy. Two CLI processes authorize repair. An independent reader checks bytes and journal before the original runtime submits the second batch. The full suite uses a clean no-pip venv, fresh experiments, duplicate builds and a clean extracted demo. The [version inventory](runtime.lock) describes local replay. Hosted Ubuntu packages can vary. No Docker daemon or host changes required.

## What changed

An ordinary repair operator must present an enrolled package. If the worker cannot respond, the controller commits HOLD, invalidates tickets and opens a single same-boot grant for under 30 seconds. A separate custodian credential repeats OpenSSL signature and digest checks against the exact package. A rejection closes the route. Intent consumes the grant before replacement. After a crash, repeat authorization. An independent controller check also prevents a verifier returning a bare pass from admitting an unsigned report.

[Decision and test design](RESCUE.md) · [Integration and rollback](OPERATIONS.md) · [Threats](DESIGN.md) · [Worker isolation](ISOLATION.md) · [Claim register](claims.md)

## Results

Six trials per condition and method. Time in milliseconds is the median for successful outage repair and for a subsequent service return drill. The latter starts when workers return after an offline probe. It includes fresh ordinary repair, collection and durable job output.

| Method | Restored during outage | With damaged signature | Without custodian during outage | Outage repair ms | Service return ms |
|---|---:|---:|---:|---:|---:|
| Filtered only | 0/6 | 0/6 | 0/6 | Unavailable | 466.090 |
| Direct signed, one credential | 6/6 | 0/6 | 6/6 | 16.193 | 408.133 |
| BootQuay dual | 6/6 | 0/6 | 0/6 | 50.031 | 465.868 |

The direct comparator checks the release signature and pin and retains the journal. Its policy allows a lone operator. The second credential costs 33.838 ms between these sample medians plus unmeasured coordination time. All 18 normal repairs succeeded. The six absent-custodian cases intentionally held valid repairs under the dual policy. There is no demonstrated service return speedup. [Raw](evidence/v3/raw.jsonl) · [Ranges](evidence/v3/summary.txt) · [Repeat](evidence/v3/repeat.jsonl) · [Checks](evidence/v3/check.txt)

All 43 tests passed locally. In the [196-row admission trial](evidence/v3/admission.jsonl), BootQuay produced zero unauthorized outputs in 35 negative cases and held zero of 14 qualified batches. Seven healthy-profile outages still held work as required. Median admission was 123.279 ms after collection. Median ordinary recovery from drift through fresh output was 424.720 ms. The digest and signed-without-latch controls violated policy 28 and seven times respectively. The matched unfiltered control also recorded zero violations. The [access probe](evidence/v3/access.jsonl) recorded 102 denied file opens under confinement versus 102 successful opens without it. Neither arm could open sockets locally.

## Trust boundary

The read-only collector signs a digest, challenge, job, boot ID, node and version. The filtered verifier checks an enrolled public key and separate reference. The controller checks canonical signed bytes, ticket age and live data. It feeds only those bytes to a fixed line counter. Linux boot ID scopes freshness. Secure Boot enforces startup policy and measured boot records events. Neither is demonstrated by a signed fixture. Only jobs entering through this controller are governed.

**PROTOTYPE** for physical integration. **LAB-VALIDATED** for local software effects. **PILOT CANDIDATE** requires independently protected credentials and journal, enrolled hardware quotes, event-log replay, power-cycle tests and external review. The default local demo uses one service UID. No certification or guarantee of external exactly-once delivery.

Original lab work for Oky Prasetyo with AI assistance. No third-party source bundled. No additional license grant is made.
