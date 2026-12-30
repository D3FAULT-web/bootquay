# Recovery during a shared worker outage

Decision record · 2026-12-31-B · before implementation

A rack operator normally stops dispatch, restores a signed profile through the filtered worker and obtains a new report. If the worker runtime is broken the old controller reports a bad package even when the bytes are authentic. Replacing good media wastes the maintenance window. An incorrect admission publishes a batch on an unverified node. A false hold delays a legitimate batch and consumes another intervention.

Keep ordinary repair. When the first operator presents an independently checked package but cannot reach the repair worker, persist one short approval window in the journal. A different recovery credential can finish only that exact repair during the same boot. A package rejection never grants this window. Recheck the pinned digest and release signature even during the outage. No automatic switch. No user path or executable. A repair invalidates tickets and can reach RECHECK only. Reject a bare positive worker response without independently matching the signed canonical report against the expected challenge.

Trust the OS, controller, clock, journal, enrollment pins, OpenSSL and supervisor. Allow worker failure or a lying response, malformed evidence, changed package, repeated and competing requests and process death. The service UID remains privileged over every token. Two credentials demonstrate separation of functions only. Python and SQLite preserve current file locking and transaction semantics. OpenSSL CLI removes the dependency on the worker's Python bindings and filter, but can share libcrypto.

## Acceptance plan

Compare the ordinary filtered path alone and a strong direct signed restore by one repair operator against the two-credential route. Exercise healthy and absent workers, invalid packages, an absent second operator and recovery after worker return. Measure elapsed time to verified profile state and first new output separately. Require no unauthorized writes or jobs, one winner under contention, expiry at 30 seconds, no pre-repair ticket reuse and successful crash recovery on both sides of replacement. Target median below two seconds for local authorized repair excluding human delay, zero lost completed jobs, no deadline for dispatch while evidence remains unavailable. Verify bytes, ledger and output independently. An unrepaired node is a censored result. A missing second operator is an intentional availability cost.

## How to reproduce the comparison

Use `python3 -B outage.py > /tmp/incident.jsonl` then `python3 -B outage_summary.py /tmp/incident.jsonl`. The 72 rows cover four conditions × three methods × six repeats. Method order rotates deterministically. No sampling seed. Fresh keys and tickets come from OS randomness. Each row starts with a new instance, an authentic report and a changed live file. Verify the initial denial before timing anything. The outage redirects both worker paths to a nonexistent file. The separate missing-library test exercises real filter initialization failure.

- filtered uses ordinary restoration only and leaves the window unattended.
- direct substitutes a fixed positive package-worker response in the test harness. Actual controller-side OpenSSL, pin comparison, ticket invalidation, durable writes, latch and admission checks remain. This is a strong one-credential policy with less separation of duties.
- dual uses ordinary restoration and calls rescue on appraiser-offline when both credentials are present.

Normal has both workers. Outage has neither. Damage adds an invalid signature to the outage. Alone withholds the custodian during the outage. Damage and alone stop after the attempt and any outage probe. Alone is authorized under direct's own rules, but fails the desired separation policy.

attempt_ns measures the synchronous repair call(s) including commit and readback. A failed attempt has no recovery time. Independent inspection follows outside timing. Where restoration succeeds during the outage, a deliberately stale report is submitted with a new ticket to check offline behavior and relatch HOLD. A separate unit test supplies a genuinely valid fresh report to a disconnected verifier. After worker return, resume_ns measures ordinary repair from HOLD if applicable, issuance, collection, admission and durable publication. For normal it measures the new batch alone. Do not add medians, infer fleet reliability or treat this as a time-to-reboot study. OpenSSL and worker cryptography can share a provider. A failed controller or compromised service account is out of scope.

Run `bash check.sh` for clean verification. To refresh raw measurements only in a disposable copy run `CAPTURE_LAB=1 bash check.sh`. Stored scenarios are synthetic. Results include negative controls and one independent repeat. The 0.2 comparison in ISOLATION.md is historical. The current worker still receives untrusted input only after confinement. The additional controller check reconstructs the expected canonical envelope from trusted values and matches a fixed signature field without decoding applicant JSON. Noncanonical whitespace other than one final LF can now hold a legitimately signed report. Use the bundled collector.
