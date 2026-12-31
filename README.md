# BootQuay

**0.3.0 · LAB-VALIDATED for a local software fixture · 2026-12-31-B**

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

**PROTOTYPE** for physical integration. **LAB-VALIDATED** for local software effects. **PILOT CANDIDATE** requires independently protected credentials and journal, enrolled hardware quotes, event-log replay, power-cycle tests and external review. All lab credentials are under one service UID. No certification or guarantee of external exactly-once delivery.

Original lab work for Oky Prasetyo with AI assistance. No third-party source bundled. No additional license grant is made.
