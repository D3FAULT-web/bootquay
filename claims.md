# Claim register

All links opened 2026-12-29 WIB. The references describe platform and protocol concepts. None certifies this implementation.

| Class | Claim and scope | Evidence |
|---|---|---|
| Source | Platform resilience includes protection, detection and recovery. | [NIST SP 800-193, May 2018, Abstract](https://csrc.nist.gov/pubs/sp/800/193/final) |
| Source | The verifier appraises evidence. A relying party makes its own decision. A nonce supports freshness when bound to evidence. | [RFC 9334, January 2023, §§3, 10.2](https://www.rfc-editor.org/rfc/rfc9334.html) |
| Source | Secure Boot validates startup components. Measured Boot records measurements for appraisal. | [Microsoft Learn, Windows 10/11, Secure Boot and Measured Boot sections, live edition](https://learn.microsoft.com/en-us/windows/security/operating-system-security/system-security/secure-the-windows-10-boot-process) |
| Source | Linux trusted keys can be sealed to selected PCR values. | [Linux kernel documentation, latest at access, Trusted and Encrypted Keys, TPM](https://www.kernel.org/doc/html/latest/security/keys/trusted-encrypted.html) |
| Source | The CLI exposes public-key signing and verification operations. | [OpenSSL 3.5 pkeyutl, Options and Notes](https://docs.openssl.org/3.5/man1/openssl-pkeyutl/) |
| Observed | All seven manual returns remained held in BootQuay. Every controlled recovery produced a fresh output. | [Rows](evidence/raw.jsonl), [aggregation](evidence/summary.txt), [second run](evidence/replay.log) |
| Inference | When authorized repair is required, checking only the latest signed state loses information about the intervention. | The two signed arms differ in latch behavior. A less strict policy can prefer availability. |
| Untested | Genuine boot provenance, physical recovery, power cuts, scale and service isolation. | No VM, vTPM, TPM, BIOS, BMC or production access. No conformity claim. |

## 0.2.0 evidence update · accessed 2026-12-30 WIB

The preceding observations belong to 0.1.0. Its five external links were reopened. The following sources and observations apply to this release.

| Class | Claim | Supporting section or data |
|---|---|---|
| Source | Syscall filtering reduces available kernel operations and needs additional information-flow protections. | [Linux kernel documentation, online edition, Seccomp BPF, Introduction and Usage](https://docs.kernel.org/userspace-api/seccomp_filter.html) |
| Source | A verifier may convey an appraisal to a relying party that applies its own policy. | [RFC 9334, January 2023, §5.2](https://www.rfc-editor.org/rfc/rfc9334.html) |
| Source | The library provides Ed25519 signing and verification, including InvalidSignature. | [cryptography 43.0.0, Signing and Verification](https://cryptography.io/en/43.0.0/hazmat/primitives/asymmetric/ed25519/) |
| Source | Resilience includes protection, detection and recovery. | [NIST SP 800-193, May 2018, Abstract](https://csrc.nist.gov/pubs/sp/800/193/final) |
| Observed | 90 denied path opens with successful matched controls. Socket controls also denied. | [Probe records](evidence/v2/access.jsonl), [counts](evidence/v2/access.txt) |
| Observed | Both latched gates met the publication policy in all 49 trials each. | [Trials](evidence/v2/raw.jsonl), [summary](evidence/v2/summary.txt), [replay](evidence/v2/check.txt) |
| Inference | Admission outcomes alone missed the difference in file access. Socket denial cannot be attributed to this filter on this host. | [Method and limits](ISOLATION.md) |
| Untested | Genuine platform state, malicious controller, cross-account isolation, persistent service operation, power failure and stale database recovery. | No conformity or deployment claim. |

## 0.3 update · accessed 2026-12-31 WIB

| Class | Claim | Support |
|---|---|---|
| Source | Protection, detection and recovery are complementary platform resilience goals. | [NIST SP 800-193, final May 2018, Abstract](https://csrc.nist.gov/pubs/sp/800/193/final) |
| Source | A nonce design requires tracked state. | [RFC 9334, January 2023, §10.2 and discussion of Figure 11](https://www.rfc-editor.org/rfc/rfc9334.html) |
| Source | OpenSSL supports Ed25519 verification with pkeyutl. | [OpenSSL 3.5, Options and ED25519 AND ED448 ALGORITHMS](https://docs.openssl.org/3.5/man1/openssl-pkeyutl/) |
| Observed | The two-credential route restored six profiles during six worker outages. No rescue proceeded with a damaged signature or absent second operator. | [Incident rows](evidence/v3/raw.jsonl), [derived results](evidence/v3/summary.txt), [fresh replay](evidence/v3/check.txt) |
| Inference | Removing the shared worker dependency can help stage repairs during downtime. The measurements do not establish shorter service downtime. | [Protocol and comparison](RESCUE.md) |
| Untested | Independent human identity, hardware identity, corrupted controller, loss of both crypto paths and physical recovery. | Software fixture only. |

## 0.4 · sources opened 2027-01-01 WIB

| Class | Bounded claim | Evidence |
|---|---|---|
| Source | A nonce can bind evidence to a recent request. The measurement itself can predate the signature. | [RFC 9334, January 2023, sections 10.2 and 10.4, Appendix A.2](https://www.rfc-editor.org/rfc/rfc9334.html) |
| Source | Resilience includes protection, detection and recovery. | [NIST SP 800-193, May 2018 final, abstract](https://csrc.nist.gov/pubs/sp/800/193/final) |
| Source | The command line supports Ed25519 one-shot signing and verification. | [OpenSSL 3.5 pkeyutl, ED25519 AND ED448 ALGORITHMS](https://docs.openssl.org/3.5/man1/openssl-pkeyutl/) |
| Source | SQLite explains how one rollback-journal transaction presents a single atomic result subject to storage assumptions. | [SQLite, Atomic Commit in SQLite, live unnumbered edition, sections 1–3](https://www.sqlite.org/atomiccommit.html) |
| Observation | The CI expiry assertion failed. Two synthetic equalities also failed locally on the earlier code. | [Job](https://github.com/D3FAULT-web/bootquay/actions/runs/52799683965/job/163433675165), [regressions](test_boundary.py), [notes](DEADLINES.md) |
| Observation | Replacing a credential file permitted six previously opened approvals. Revocation with cancellation prevented all six. | [Rows](evidence/v4/raw.jsonl), [statistics](evidence/v4/summary.txt), [second pass](evidence/v4/repeat.jsonl) |
| Inference | An officer should require confirmed cancellation of outstanding work before transferring authority. Atomic bearer rotation with cancellation might give similar results for this particular property. | [Conditions and controls](HANDOFF.md) |
| Untested | Independent OS identities, trusted external custody, whole-machine crash, firmware, physical or virtual TPM and rollback resistance of restored databases. | No production claim. |

## 0.5 • sources opened 2027-01-02 WIB

| Class | Claim and scope | Support |
|---|---|---|
| Source | An unpredictable challenge can date a signature relative to challenge generation. It does not date the underlying measurement. | [RFC 9334, January 2023, §§10.2 and 10.4](https://www.rfc-editor.org/rfc/rfc9334.html) |
| Source | Platform resilience includes protection, detection and secure recovery. This lab exercises a software analogy only. | [NIST SP 800-193, final May 2018, abstract](https://csrc.nist.gov/pubs/sp/800/193/final) |
| Source | Dereferencing a procfs descriptor link is subject to a ptrace access check. Dumpability affects tracing permissions. | [Linux man-pages 6.20, proc_pid_fd(5), Description](https://man7.org/linux/man-pages/man5/proc_pid_fd.5.html) and [PR_SET_DUMPABLE(2const), Description, Linux interface since 2.3.20](https://man7.org/linux/man-pages/man2/PR_SET_DUMPABLE.2const.html) |
| Observation | A protected detached signer denied key opens while previously captured approvals still restored the file after a ledger rewind. Live challenges rejected the copies in both passes. | [First pass](evidence/v5/raw.jsonl), [second pass](evidence/v5/repeat.jsonl), [calculation](replay_summary.py), [full local check](evidence/v5/check.txt) |
| Inference | Separating the secret and requiring fresh authority at the instant of use address distinct failures. | [Scope and controls](LIVE.md) |
| Untested | Whole-host rollback, long-lived independent custody, hardware evidence, external audit completeness and officer loss recovery. | No pilot claim. |

## 0.6.0 • accessed 2027-01-03 WIB

| Class | Scope | Basis |
|---|---|---|
| Source | A signed unpredictable nonce places signing after challenge issuance. Claims may be older. | [RFC 9334, January 2023, §10.2](https://www.rfc-editor.org/rfc/rfc9334.html) |
| Source | Recovery belongs alongside protection and detection. | [NIST SP 800-193, final May 2018, Abstract](https://csrc.nist.gov/pubs/sp/800/193/final) |
| Source | SQLite describes coordinated multi-file commit via a super-journal. Our two connections deliberately commit separately. | [SQLite 3, Atomic Commit, §5, live edition](https://www.sqlite.org/atomiccommit.html) |
| Observation | Unused live authority and bearer grants both allowed stale writes in the local arm. | [First pass](evidence/v6/raw.jsonl), [repeat](evidence/v6/repeat.jsonl), [summary](evidence/v6/summary.txt) |
| Inference | Keep authority history outside the node restore domain. Freshness of a response alone cannot show the signer is still authorized. | [Design and limits](WITNESS.md) |
| Untested | Independent physical custody, trusted firmware, TPM quotes, event log replay, common power loss, hostile service administrator. | Same-host software only. |
