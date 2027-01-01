# Reproduction notes

Use the recorded runtime.lock in a private non-root Linux lab. From the repository root, run the following commands.

```bash
for series in raw repeat; do
  python3 -B replay.py > "/tmp/$series.jsonl"
  python3 -B replay_summary.py "/tmp/$series.jsonl"
done
bash check.sh
```

The recorded timing samples include the kernel UID check. A subsequent cleanup change closes the parent's stdin pipe even after the signer has already died. This fixes a ResourceWarning observed during the killed-signer test. Cleanup follows the measured sections. The final clean export check includes the fix and another independently timed sample. Do not expect identical latencies. The intentionally vulnerable comparison arms apply real fixture replacements. No production data or keys are included.
