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
