# Post-Quantum Cryptography (PQC)

## What
A large fault-tolerant quantum computer running Shor's algorithm would break RSA, Diffie-Hellman and elliptic-curve cryptography. Grover's algorithm gives a much smaller speed-up against symmetric keys and hashes. PQC replaces public-key algorithms with quantum-resistant ones. NIST standardized these in 2024:
- **ML-KEM** (FIPS 203, ex-Kyber): key encapsulation
- **ML-DSA** (FIPS 204, ex-Dilithium): signatures
- **SLH-DSA** (FIPS 205, ex-SPHINCS+): hash-based signatures

**FN-DSA** (Falcon, planned FIPS 206) and **HQC** (a second KEM, selected in March 2025) are further additions; neither standard was final when this was checked in December 2026.

## Why it matters
- **Harvest now, decrypt later**: traffic recorded today can be decrypted once quantum capability exists. Data that must stay secret for 10+ years is already at risk.
- Migrating cryptography across an organization takes years. NIST IR 8547, final since October 2026, deprecates quantum-vulnerable public-key algorithms (RSA, DH, ECDH, ECDSA, EdDSA) after 2030 and disallows them after 2035, whatever the key size. NSA CNSA 2.0 sets its own timeline for US national security systems.

## Attacks
- Shor's algorithm breaks RSA, DH, ECDSA, ECDH and Ed25519 (future).
- Grover's algorithm speeds up brute force on symmetric keys. In theory it halves the key strength in bits, but it runs poorly in parallel, so the practical risk to AES-128 is far lower than "64-bit" suggests. AES-256 is the simple choice for long-lived data.
- Near-term risk comes from implementation flaws in new PQC libraries (side channels), not from quantum computers.

## Defenses
1. **Inventory your cryptography (CBOM)**: find where RSA/ECC is used (TLS, SSH, code signing, VPN, JWT, PKI, HSMs, firmware).
2. **Crypto-agility**: centralize crypto in well-maintained libraries, and avoid hard-coded algorithms and key sizes so you can swap them later.
3. **Hybrid key exchange now**: X25519 + ML-KEM-768 (`X25519MLKEM768`). Supported in current Chrome, Firefox, Cloudflare, OpenSSL 3.5+, BoringSSL and OpenSSH 10 (`mlkem768x25519-sha256` default). Hybrid stays secure as long as either component holds.
4. **Symmetric**: use AES-256 and SHA-384/512 for long-lived secrets.
5. **Signatures**: plan PQC or hybrid for long-lived roots (firmware, code signing). Use stateful hash-based signatures (LMS/XMSS) only where their state management is controlled.
6. Prioritize systems by data lifetime and exposure.

## How to verify
- TLS: inspect the negotiated group in browser devtools (Security tab) or with `openssl s_client -groups X25519MLKEM768 -connect host:443`.
- SSH: OpenSSH 10.1 and later clients warn when the key exchange is not post-quantum; treat the warning as an inventory of servers to upgrade. `ssh -Q kex | grep -i mlkem` and check the server `KexAlgorithms`.
- Track CBOM coverage and the % of external endpoints offering hybrid key exchange.

## References
- NIST PQC: https://csrc.nist.gov/projects/post-quantum-cryptography
- NIST IR 8547 (transition timeline): https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf
- HQC selection: https://www.securityweek.com/nist-announces-hqc-as-fifth-standardized-post-quantum-algorithm/
- OpenSSH and post-quantum key exchange: https://www.openssh.com/pq.html
- NSA CNSA 2.0 FAQ
- Open Quantum Safe: https://openquantumsafe.org
- See also `kb/05-identity-crypto/cryptography.md`, `kb/05-identity-crypto/pki-and-tls.md`
