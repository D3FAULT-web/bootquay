# Decision record 2026-12-30-B · before implementation

A rack operator dispatches a fixed batch. In 0.1 a service UID launched a verifier with ambient access to its local journal, tokens and signing key. An application role check alone cannot prevent an unexpected file operation by a helper. An incorrect allow may publish on an unapproved node. An incorrect hold delays work and needs a repair operator. Keep the existing fail-closed policy.

## Proposed boundary

Use a Linux kernel syscall allowlist after trusted startup and before consuming input. Send byte snapshots over private pipes, with one fixed process role per invocation. The controller keeps the only filesystem authority to commit effects. Separate collection, evidence verification and package appraisal. Retain authenticated human roles and the existing durable state machine. Service UID, provisioning, pinned inputs, runtime, pre-filter code, kernel and honest appraisal logic remain trusted. This is process confinement on one UID. It cannot establish hardware provenance, stop a dishonest verdict or protect against controller compromise.

## Acceptance

- No path opens for any of the three helpers, including private node key, reference, profile, database, package and role tokens. Test read and write opens against existing files and a positive unconfined control. Test sockets and process creation. Deny on filter failure, malformed input, wrong enrollment and interrupted verification. No production fallback.
- A damaged package must leave the current profile untouched. Retry interrupted restoration, reject previous tickets and require new evidence. Independently match bytes, completion count and journal status after concurrent runs and process death.
- Compare a pinned digest and a signed fresh-ticket gate without persistent quarantine using the same scenarios as 0.1. Add a matched signed, latched process control without filtering for isolation cost. Seven repeats per case, zero unauthorized publications and zero normal or authorized recovery holds for the new gate. Target median local restore through fresh output below two seconds. Exclude human delay.
- Rebuild twice, extract and run in a new directory. Preserve the old evidence separately. No firmware, VM or TPM claim.

## Implemented interface

The trusted launcher passes fixed snapshots to one fresh process per operation. A minimal environment and Python -ISB exclude user startup hooks. The worker loads installed code and its crypto provider, sets core, CPU and address-space limits, checks for a single thread and closes descriptors above stderr. libseccomp installs a default EPERM policy before reading stdin. Allowed operations support memory management, timing, entropy, signals, scheduling, exit and pipe I/O. See worker.py for the exact list. No filter disable switch exists in the CLI archive. The trusted launchers must be protected as strictly as the controller.

| Role | Received by pipe | Reply |
|---|---|---|
| Collector | Challenge, profile bytes, lab private key | Signed evidence |
| Verifier | Challenge, report, enrolled public key, pinned digest | One exact verdict |
| Package appraiser | Image, signature, release public key, pinned digest | Approval or rejection |

A 48 KiB envelope caps hex-encoded inputs. The parent limits replies to 4 KiB and waits at most three seconds for I/O and exit. It discards replies on process failure. Only a successful verification can proceed to the second freshness check and live digest comparison. The controller repeats package verification with OpenSSL on the same candidate bytes before any installation. The package worker has no install operation. All three workers use the same filter. Their authority differs by the data passed in, with distinct process lifetimes and no separate Unix accounts.

## Failure analysis

- A missing verifier produces offline and HOLD. If only that verifier is down, repair still works. Loss of the common filter or crypto runtime disables all filtered roles. The current recovery API reports this as bad-package, also used for invalid images. Inspect runtime readiness before blaming the package. Reinstall trusted dependencies and rerun checks in isolation. Never bypass the filter.
- A compromised collector can disclose its software key through its reply. A dishonest verifier could falsely approve a report for a matching live profile. Neither threat is solved by limiting file opens. The controller, same-UID outsiders, runtime startup and physical host remain a single trust domain. The local audit is mutable.
- The measurement represents synthetic file bytes. Real secure boot enforcement, measured boot event replay and device provenance require an independently enrolled platform. No emulator, hardware, OS reboot or power loss was exercised. The crash tests terminate processes. Storage exhaustion and stale journal restores remain unsafe.

## Test method

probe.py starts diagnostic workers with the production bootstrap and role functions. Each performs a successful operation before attempting read-only and write-only opens on fifteen existing files, without reading contents, truncating or writing. The test harness supplies path names only for these diagnostics. Fork and local socket creation are tested separately without connecting. controls.py generates a temporary test copy with only filter installation removed, retaining the same process limits and pipe protocol. It also supplies the matched benchmark control. No control script is part of the runtime ZIP.

The initial positive-control assumption for AF_UNIX failed. Even the unfiltered process returned EPERM on this host. The retained data records both results. A host may already restrict socket creation. File opens and fork had successful positive controls. Direct access via file descriptors passed in deliberately is outside the open test. The envelope field test independently checks which snapshots the launcher sends.
