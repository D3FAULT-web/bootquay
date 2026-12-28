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
