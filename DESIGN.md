# Decision record · 2026-12-29-B · before implementation

A rack operator needs to restart a batch on a repaired node. The legacy procedure is to compare an image checksum, replace the file and restart. A false allow publishes output from an untrusted environment. A false hold delays one batch and consumes on-call time. Fail closed even during verifier outage, preserve a narrow path to restore the pinned image. No production changes.

The isolated Linux lab owns one synthetic boot profile and a fixed local inventory job. Trust the OS, exclusive service directory, offline release authority, enrolled collector and verifier code. Treat reports, package bytes, role claims and retries as hostile. Process separation alone gives no privilege isolation within one UID. Use Python stdlib for state, file descriptors, processes and locking, SQLite for transactions, OpenSSL for Ed25519. No boot hardware available.

Invariants
- Only a fresh, single-use, enrolled report matching the reference and current input may publish a new job result. Bind to job and boot session. No stale green flag.
- A denial latches quarantine. Repair invalidates outstanding challenges before any write. Only the pinned, signed bytes may be installed. Recheck independently before work. Recovery cannot admit.
- One durable output per job ID. Record intent before side effects. Reconcile process death conservatively. Never rerun a committed job after restart.
- Compare a direct live digest check and a signed, nonce-bound check with durable replay protection and the same live digest check but no quarantine latch. Measure decision through output, and restore through first new output including fresh collection. Report availability cost separately.

Acceptance for lab release requires zero unauthorized outputs on the specified negative suite, no blocked healthy controls in fresh labs, one publication under concurrent retries, exact restored bytes, recovery through process death, replay denied after restart, rollback to the pinned version and median local restore to fresh output below two seconds. Real power loss, compromised OS, shared tenancy, firmware integrity and hardware provenance remain outside this grade.
