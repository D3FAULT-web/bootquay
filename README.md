# BootQuay

**0.1.0 · LAB-VALIDATED for a local software fixture · 2026-12-29-B**

A failed check leaves a question behind. Who authorized this node to return? BootQuay keeps that question in SQLite until a recovery operator reinstalls a pinned image. A second, independent check still has to succeed before the next batch can publish.

![Local recovery and admission](architecture.svg)

## Run offline

From the project root on Linux with Python 3.12, venv, SQLite, OpenSSL 3 and GNU wc, run `python3 -B demo.py`. The demo creates a temporary lab, finishes one job, changes a synthetic boot profile, observes denial, restores the signed image, verifies state and completes a second job. Nothing is installed on a host. No network or root privileges required.

Use `bash check.sh` for a clean no-pip environment, tests, stored-data verification, fresh benchmark, two byte-identical builds and a clean extracted CLI smoke test. Run `python3 -B summarize.py evidence/raw.jsonl` to recompute the table. See [runtime lock](runtime.lock), [decision record](DESIGN.md), [operations](OPERATIONS.md) and [claims](claims.md). Runtime ZIP build command is `python3 build.py /tmp/bootquay-cli.zip`.

## A deliberately small control boundary

The collector signs a synthetic profile digest, job, challenge, node, schema and Linux boot ID. The verifier subprocess checks the enrolled public key and separate reference. The gate owns single-use tickets and refuses age outside [0,30) seconds on CLOCK_BOOTTIME at entry and after appraisal. A valid signature establishes software key possession. A boot ID only scopes a request to an OS session. The fixture's secure_boot_requested field proves nothing about firmware. No event log, PCR, Secure Boot state or TPM quote is collected.

The fixed worker counts lines in precisely the bytes just checked. A successful decision produces a real fsynced output. This controls only jobs submitted through this gate. For duplicate completed IDs the response is an acknowledgement of prior completion, never permission for a new effect. A new job requires a fresh ticket. A repair cannot run a job. Audit and worker effects are checked independently by inspect_lab.py.

## What the experiments show

Each method saw seven repeats of seven synthetic cases in fresh labs, 147 rows. Timing in ms is the median of seven, with min and max in [the summary](evidence/summary.txt). A separate replay has its own times. No estimates of fleet risk.

| Method | Outputs against policy / 35 | Normal or controlled recovery held / 14 | Healthy decision to output | Restore to new output |
|---|---:|---:|---:|---:|
| Direct pinned digest | 28 | 0 | 2.7886 | 3.2357 |
| Signed without persistent hold | 7 | 0 | 65.2212 | 91.8355 |
| BootQuay | 0 | 0 | 72.3352 | 90.0123 |

Policy requires denial on missing evidence, invalid signature, unavailable verifier, changed bytes and manual return after drift. The digest approach caught drift. The signed comparator uses the same verifier, SQLite tickets, freshness, live check and signed repair, with the hold cleared before a new challenge in the benchmark only. It rejected all but manual return. The seven extra holds are the cost of requiring operator recovery. Across 42 clean-input attempts including impaired evidence, BootQuay held 28, including seven during outage. No claim that every hold prevented an attack.

The decision clock starts after evidence preparation and includes the worker and durable publication. Recovery starts after drift denial and includes local repair, new evidence where required and output. No operator delay, machine reboot, key provisioning or independent inspection in the timers. The digest arm restores a pinned copy. The signed arms restore a signed pinned copy. The benchmark rotates method order deterministically, uses OS randomness for disposable keys and challenges and saves no secrets. The small recovery difference between signed arms is inconclusive. The benchmark is a policy comparison, not a universal ranking.

## Release boundary

25 tests passed locally, including four abrupt process exit points, twelve competing submissions, schema migration, package damage and rollback. [Transcript](evidence/replay.log). An interrupted computation may repeat before publication. Exactly-once external execution is outside scope.

**PROTOTYPE** covers the proposed physical integration only. **LAB-VALIDATED** covers this software path. **PILOT CANDIDATE** requires isolated roles and verifier, hardware-backed provenance, event-log replay, power-cycle testing, protected remote audit and independent safety review. No certification or production use.

Original lab work for Oky Prasetyo with AI assistance. No third-party source bundled. No additional license grant is made.
