# BootQuay

**0.2.0 · LAB-VALIDATED for a local software fixture · 2026-12-30-B**

A failed check leaves a question behind. Who authorized this node to return? BootQuay keeps that question in SQLite until a recovery operator reinstalls a pinned image. A second, independent check still has to succeed before the next batch can publish.

![Local recovery and admission](architecture.svg)

## Run offline

From the project root on Debian x86-64 with Python 3.12+, venv, SQLite, OpenSSL 3, GNU wc, procfs, system python3-cryptography and libseccomp2, run `python3 -B demo.py`. The demo creates a temporary lab, finishes one job, changes a synthetic boot profile, observes denial, restores the signed image, verifies state and completes a second job. Nothing is installed on a host. No network or root privileges required.

Use `bash check.sh` for a clean no-pip environment, tests, stored-data verification, fresh benchmark, two byte-identical builds and a clean extracted CLI smoke test. Run `python3 -B summarize.py evidence/v2/raw.jsonl` to recompute the table. See [runtime lock](runtime.lock), [isolation decision](ISOLATION.md), [original design](DESIGN.md), [operations](OPERATIONS.md) and [claims](claims.md). Runtime ZIP build command is `python3 build.py /tmp/bootquay-cli.zip`.

## A deliberately small control boundary

The collector signs a synthetic profile digest, job, challenge, node, schema and Linux boot ID. The verifier subprocess checks the enrolled public key and separate reference. The gate owns single-use tickets and refuses age outside [0,30) seconds on CLOCK_BOOTTIME at entry and after appraisal. A valid signature establishes software key possession. A boot ID only scopes a request to an OS session. The fixture's secure_boot_requested field proves nothing about firmware. No event log, PCR, Secure Boot state or TPM quote is collected.

The fixed worker counts lines in precisely the bytes just checked. A successful decision produces a real fsynced output. This controls only jobs submitted through this gate. For duplicate completed IDs the response is an acknowledgement of prior completion, never permission for a new effect. A new job requires a fresh ticket. A repair cannot run a job. Audit and worker effects are checked independently by inspect_lab.py.

## What the controller can see

Three short-lived processes receive different byte snapshots. After trusted startup they cannot open paths. The controller checks the verifier's exit status as well as its answer and repeats the package signature check itself. Only the controller can authorize the fixed worker or install the recovered file through this protocol. All roles still run under one Unix UID.

A matched test opened each of 15 lab files for reading and writing from each role. The unfiltered control succeeded 90 times. The filtered processes received EPERM on all 90 attempts. Fork succeeded three times in the control and failed three times with the filter. Both groups failed to create local sockets, so that comparison is inconclusive. [Access records](evidence/v2/access.jsonl) · [Recompute](access_summary.py)

## What the experiments show

Seven repeats per synthetic case and method produced 196 rows. The table gives medians in ms. [Ranges](evidence/v2/summary.txt) · [Raw rows](evidence/v2/raw.jsonl) · [Independent replay](evidence/v2/check.txt)

| Method | Unauthorized outputs / 35 | Healthy or recovery held / 14 | Decision to output | Restore to new output |
|---|---:|---:|---:|---:|
| Pinned digest | 28 | 0 | 4.6044 | 3.8911 |
| Signed, no persistent hold | 7 | 0 | 115.4022 | 367.1833 |
| Signed, persistent hold, no filter | 0 | 0 | 121.5079 | 498.8538 |
| BootQuay 0.2 | 0 | 0 | 109.4459 | 419.5143 |

Policy requires denial on missing evidence, invalid signature, verifier outage, changed bytes and manual return after drift. The signed comparator clears only the hold before requesting another ticket. It allowed seven manual returns. The matched unfiltered comparator retains the hold. It made the same decisions as BootQuay while retaining far more file access. Of 42 clean-profile attempts, BootQuay held 28 due to missing or invalid evidence, outage or manual return. These include seven outage holds. All seven ordinary and seven authorized recovery jobs completed.

The decision clock starts after evidence preparation and includes durable output. Recovery starts after drift denial and includes repair, new evidence where required and output. No operator delay, host reboot, key provisioning or independent inspection enters either timer. Methods rotate deterministically. Keys and challenges use OS randomness. The local median differences against the matched control were −12.0620 and −79.3395 ms. Ranges overlap, the test control runs from a temporary source copy and seven samples cannot establish a speedup. The digest control checks a local pin and restores a pinned copy.

## Release boundary

33 tests passed locally, covering migration, wrong enrollment, duplicate fields, absent filter library, partial verdict followed by process death, four controller exit points, twelve competing submissions and image rollback. The CLI distribution contains no benchmark bypass. An interrupted computation may repeat before publication. Exactly-once external execution is outside scope.

**PROTOTYPE** describes the physical integration design. **LAB-VALIDATED** covers synthetic evidence, software confinement and local effects. **PILOT CANDIDATE** requires independent identities and key custody, hardware provenance, event-log replay, power-cycle testing, protected remote audit and independent review. No certification or production use.

Original lab work for Oky Prasetyo with AI assistance. No third-party source bundled. No additional license grant is made.
