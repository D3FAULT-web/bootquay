# Lab runbook

Use an unprivileged Linux account with a trusted PATH, private parent directory, umask 077, local filesystem supporting flock, rename and fsync, and a clean environment. Never run on a production path. Do not give clients shell access. Lab role tokens are generated together for demonstration. Access to the service UID defeats role isolation. Before any wider deployment separate key custody, enrollment, release authority, recovery and verifier identities and authenticate the transport.

## CLI integration

Run from the source directory. Use a fresh empty parent from mktemp and choose a nonexistent lab child. Example in Bash with jq-free extraction:

```bash
set -eu
umask 077
parent=$(mktemp -d)
r="$parent/lab"
python3 -B gate.py "$r" init
ctl() {
  role=$1
  shift
  { cat "$r/$role.token"; printf '\n'; cat; } | python3 -B gate.py "$r" "$@"
}
q=$(ctl dispatch issue batch1 </dev/null)
nonce=$(printf '%s' "$q" | python3 -c 'import json,sys;print(json.load(sys.stdin)["nonce"])')
printf '%s' "$q" | python3 -B collect.py "$r" | ctl dispatch run batch1 "$nonce"
ctl observer audit </dev/null
python3 -B inspect_lab.py "$r" READY batch1
```

Never log tokens or challenges. First stdin line is the role token, followed by report bytes for run. A supervisor must check exit code and JSON. Exit 2 indicates a rejected request. Any exception, timeout, nonzero status or unknown response means stop dispatch. Use lower-case alphanumeric job IDs of 1–32 characters, unique for the lifetime of a lab. A duplicate acknowledgement must never trigger another worker.

## Incident and continuity procedure

1. Freeze dispatch on HOLD or RESTORING. Inspect the observer stream and storage. Preserve a read-only incident copy under restricted access. Verify release public key and reference against independent enrollment records. Escalate on changed trust files, output conflicts, database corruption or unknown version. Never edit SQLite to clear a hold.
2. With the lab helper use `ctl repair restore </dev/null`. Only image and image.sig under the lab root are accepted against the pinned digest and public key. The recovery authority cannot change the target path or reference. RESTORING is committed before replacement. Retry restore after interruption. The verifier may remain offline during repair. Dispatch still depends on it.
3. Inspect profile against the pinned original and check mode RECHECK. Request a new challenge, recollect and submit. After an outage repeat repair if the new attempt latched another denial. Verify output bytes and audit sequence. The test oracle expects exactly the completed IDs as arguments.
4. If a worker died with pending intent, the next authenticated call reconciles matching output or latches HOLD on missing output. Conflicting output needs forensic intervention. Never use this protocol for an irreversible external action.

## Backup, rollback, monitoring and maintenance

Keep an offline versioned copy of image and image.sig separate from the protected public key and reference. To roll back a bad local profile, restore the enrolled package from backup, run repair and collect fresh evidence. test_backup_restore_image and test_rollback exercise those bytes. Back up the stopped lab directory encrypted with restricted access for forensics. Never resume dispatch from stale database backups because they could reopen tickets. Full database disaster recovery is untested. Re-enroll a fresh lab after losing the journal and reconcile job IDs externally first.

Monitor the last 100 audit rows by sequence, Unix nanoseconds, role, job, reason and report digest. Export before rotation and alert on gaps, offline, forbidden, repeated drift, pending intent, low space and schema errors. The local log is mutable by the service UID. A six-second lock wait, 4 KiB input bounds, child timeouts, 8192-page database limit and 10000 total ticket ceiling bound a disposable instance. Plan retirement before 80% of either cap. A full disk can stop repair. Reserve space externally. Bound subprocess and file counts with OS quotas. No automatic pruning or network listener.

Before each release review upstream advisories and checkout pin, replay tests on the target OS, test upgrade on an offline copy, rotate lab keys by reprovisioning and rehearse rollback. Schema 1 to 2 adds report digests transactionally. Unknown future schemas stop operation. No in-place downgrade. Keep older binaries with matching archival state for offline inspection only.

## 0.2 upgrade and hardening

For Debian-family x86-64 Linux provision system python3, python3-venv, python3-cryptography, libseccomp2, coreutils and openssl from trusted distro repositories. Use the measured versions in runtime.lock for replay. The worker uses /usr/bin/python3 and /usr/lib/python3/dist-packages directly. CI tests a second, rolling distro environment. Keep the source and OS packages read-only to the service, clear Python environment overrides, deny interactive access, and restrict the controller account to the lab. No Docker daemon is needed. Use a disposable lab and run bash check.sh before enrolling data. No general command launcher is provided.

Stop intake, wait for outstanding work, record completed IDs, take the restricted offline copy described above and check journal integrity. Schema 2 and wire format 1 are unchanged. Rehearse with new fixtures first. The tested rollback restores the pinned profile and package, not the application binary or a historical database. On failed deployment keep dispatch frozen and reprovision on known-good code with external reconciliation. Never silently downgrade to unfiltered execution.

Alert on rising offline and bad-package counts together, which may signal loss of a shared dependency. Run python3 -B probe.py in a fresh disposable test environment after runtime changes. Expect EPERM for all filtered opens. Stop if an ambient file open fails because the comparison no longer establishes the effect. Recheck kernel ABI, provider startup, syscall allowlist and distro security updates on each image change. Do not log envelopes, private keys or tokens.

## 0.3 outage procedure

Use the Bash helper above only inside an isolated lab. Stop dispatch before repair. On restore exit 2 read the JSON reason. With set -e, capture the failure in an if block. Never automate the second credential. For appraiser-offline confirm the loss independently and check enrollment, package fingerprint and incident authorization. Only on a fresh 0.3 enrollment have the custodian run `ctl custodian rescue </dev/null` within 30 seconds of window creation. The supervisor supplies its own credential through stdin. Never pass secrets on argv. Confirm rescue-intent then restored in the audit stream. A new repair attempt replaces an old grant. Expired grants are inert until checked or replaced. A replay after success returns no-window. Use observer state and readback to distinguish a lost acknowledgement.

On bad-package check media, pin, public key and OpenSSL diagnostics. A nonzero OpenSSL verification exit may include provider errors. Missing executable or timeout yields openssl-unavailable. Missing files yield package-unreadable. On appraiser-disagrees, uncorroborated, package-changed or a failed signature preserve the affected instance and investigate. None authorizes rescue. On RESTORING after interruption keep dispatch stopped, recheck storage, then repeat from repair with fresh authority. Replacing the exact pinned profile again is safe in the lab. Confirm profile bytes, permissions and journal before requesting new evidence. Do not probe dispatch while the verifier is down. Such a probe latches HOLD again.

Schema 3 adds a single-row window. Opening a v2 lab migrates the journal without issuing a new credential. Ordinary repair still works. Rescue requires a new disposable enrollment. Never create a custodian hash from an untrusted request. Reconcile old jobs externally before retiring an instance. Do not run old binaries against the migrated journal. Keep default umask 077, read-only program files and trusted immutable pins. Test restore and rejection on every OS update. Alert immediately on rescue-intent without completion, repeated window attempts, unexpected credential use or lost journal continuity. The window is checked before intent, not a deadline for disk I/O.

## 0.4 custody transfer

Use python3 -B handoff.py for a full synthetic run through separate CLI processes. The demo automates approval solely inside a temporary fixture. Keep actual key custody independent. The demonstration shares a UID. Signing takes place outside the node directory, which alone cannot prevent service account access.

1. Freeze intake, drain work, preserve audit and reconcile pending IDs. Stop writers and take a restricted consistent copy of the full lab including SQLite side files. Verify integrity and restore signed package files in an isolated rehearsal. Keep retired keys and tokens out of online backups. Do not roll back the ledger or replay a copied database to resume work. A stale snapshot can re-enable authority.
2. Schema 4 migration drops outstanding grants, retains history and adds custody history. Legacy labs without officer.hash report not-enrolled for officer operations. Use a new disposable initialization for officer enrollment, reconcile prior work externally and keep the old lab stopped. No automatic officer bootstrap on upgrade. An old binary rejects schema 4. The tested rollback is profile restoration and recovery of backed-up package bytes. Binary downgrade and full database disaster recovery are unvalidated.
3. For gate.py ROOT OP [EPOCH], the first stdin line is the matching 64-character token followed by LF, then the exact payload and EOF. Supply via protected descriptors, never process arguments. Observer audit gives the current epoch. Officer revoke CURRENT has empty payload. Confirm revoked, HOLD and the next epoch before declaring success. An interruption before commit can leave the old grant usable. Keep isolation in place until confirmed. A racing completion that already holds the lock can win.
4. Officer enroll NEXT takes one canonical OpenSSL Ed25519 public PEM including final LF. Confirm origin and fingerprint independently against the new signer. Never accept an applicant-selected key. For lost acknowledgments inspect audit before retry. Avoid sharing any bearer. Verify the next higher epoch. No return to bearer rescue. Repair restore now returns either a normal result or a JSON request during worker outage. A request alone is not a completed repair.
5. Independently verify node context, boot, action, incident, package and key fingerprint. Sign only the sorted compact JSON encoded by primitives.encode without LF, with the detached key using OpenSSL pkeyutl -sign -rawin. Repair complete takes exactly 64 binary signature bytes after the token line. Confirm restored, RECHECK and expected bytes. If interrupted in RESTORING, check bytes and obtain a new request. After worker recovery collect a fresh report, run one known job and check output independently. Keep HOLD on any inconsistency.
6. Alert on revocation, enrollment, stalled intent, repeated wrong-approval, retired-key, unavailable verifier, stale epochs, failed readback, clock anomalies and missing audit sequence. Require external immutable audit export before deployment. Cap caller rate and disk externally. Rotate the lab before 10,000 tickets or the 8192-page database ceiling. Review distro patches monthly and replay crash, delay, key loss and access tests on every change. Rehearse independent recovery quarterly. Stop use on authority rollback or loss of trusted pins.

## 0.5 live emergency runbook

Use a new non-root disposable lab with umask 077. Install the recorded distro packages from trusted media. Keep code and public pins read-only, isolate the service account, disable core collection and keep credentials out of logs. Run `python3 -B ceremony.py`. The two-account option is reserved for disposable hosted CI. Never grant the controller sudo in a deployment. Use a trusted process supervisor, distinct locked accounts and independent officer approval instead. Do not expose the Python API or token directory to untrusted clients.

1. Freeze intake and reconcile output IDs. Archive the closed database with all SQLite side files and protected references under restricted access. Keep a separate immutable record of the current epoch, key fingerprint and audit events. On migration to schema 5 pending windows and tickets are invalidated. Existing custody stays detached until an officer opts in. Never automatically elevate a legacy lab lacking officer enrollment.
2. Follow the revoke procedure above. Verify the resulting epoch. Replace enroll with enroll-live and use a new verified one-use signer. Check the observer's live flag, fingerprint and epoch. Live mode persists through subsequent revocation in this ledger. Enrollment cannot revert to detached. Record the result externally. If the officer credential is lost, isolate the lab and require supervised re-provisioning and reconciliation. There is no tested independent officer reset.
3. Ask repair to restore. On a grant, confirm scope and approve once. Run gate.py ROOT finish using the repair token line on a private pipe, keep stdin open, read one JSON challenge line, and relay it to the signer. Send exactly one raw 64-byte response in one write, then EOF. Parse the final result separately. Early errors may return only a reason. See ceremony.py for executable framing. The controller never needs the secret. Stale detached complete and bearer rescue are blocked.
4. Alert on live-rejected, live-unavailable, window-expired, a missing sequence, a signer restart or a stalled RESTORING. Preserve evidence, stop work and confirm scope before re-enrolling. Do not repeat a cached response. Verify RECHECK and package bytes, restore the normal worker, request a new ticket, and verify output independently. Monitor the storage and ticket limits above. Rate-limit ceremony attempts outside the gate.
5. The tested rollback restores a pinned profile and backed-up package. Rewind testing is a negative drill only. Never promote a restored database directly. Reconcile the external epoch and output list before re-provisioning. Without a trustworthy external record stay offline. A schema downgrade, a real disaster restore and power failure are untested. Repeat the incident and UID tests on kernel and interpreter updates, review upstream patches monthly and rehearse recovery quarterly.
