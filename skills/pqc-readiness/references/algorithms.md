# Algorithms, profiles and severity policy

## Contents
1. CNSA 2.0 algorithms (advisory Table I)
2. CNSA 1.0 algorithms (advisory Table II): interim only
3. What the advisory says to flag in the inventory
4. NIST PQC standards (commercial profile)
5. Transition timelines
6. Replacement map
7. Severity policy used by the scripts
8. Size impact of PQC
9. The advisory's own references

## 1. CNSA 2.0: target for National Security Systems (CNSS Policy 15, March 2025)

| Algorithm | Function | Spec | Parameters |
|---|---|---|---|
| AES | Symmetric encryption | FIPS 197 | 256-bit keys, all classification levels |
| ML-KEM (was CRYSTALS-Kyber) | Key establishment | FIPS 203 | ML-KEM-1024 |
| ML-DSA (was CRYSTALS-Dilithium) | Signatures, any use incl. firmware/software | FIPS 204 | ML-DSA-87 |
| SHA-2 | Hashing | FIPS 180-4 | SHA-384 or SHA-512 |
| LMS / XMSS | Signing firmware and software | NIST SP 800-208 | All parameters; LMS SHA-256/192 recommended |
| SHA-3 | Hardware-internal integrity only | FIPS 202 | SHA3-384/512, e.g. boot-up integrity checks |

## 2. CNSA 1.0: allowed as an interim step only (CNSS Policy 15, Oct 2016)

| Algorithm | Function | Spec | Parameters |
|---|---|---|---|
| AES | Symmetric | FIPS 197 | 256-bit |
| ECDH | Key establishment | NIST SP 800-56A | P-384 |
| ECDSA | Signatures | FIPS 186-4 | P-384 |
| SHA-2 | Hashing | FIPS 180-4 | SHA-384 |
| DH | Key establishment | RFC 3526 | ≥ 3072-bit modulus |
| RSA | Key establishment | NIST SP 800-56B | ≥ 3072-bit modulus |
| RSA | Signatures | FIPS 186-4 | ≥ 3072-bit modulus |

The advisory suggests CNSA 1.0 as an interim fix for systems that can't move to CNSA 2.0 yet
(Action 6), and for TLS 1.2 where TLS 1.3 isn't possible (Action 2).

## 3. What the advisory says to flag (Action 1)

Record, for each system, the algorithms used for **key establishment, signatures and certificates**.
Look especially for algorithms that are in neither CNSA 2.0 nor CNSA 1.0:

- DSA
- elliptic curves other than P-384 or P-521 for ECDH/ECDSA (P-256, secp256k1, Brainpool, X25519)
- EdDSA (Ed25519/Ed448)
- deprecated Diffie-Hellman groups (e.g. IKE groups 22–24, anything < 3072-bit for CNSA)
- pairing-based cryptography (BLS signatures, IBE)

Under the commercial profile, P-256, X25519, Ed25519 and RSA-2048 are still acceptable *today*,
but they are quantum-vulnerable and must be migrated on the NIST timeline.

## 4. NIST PQC standards (commercial profile)

| Standard | Algorithm | Notes |
|---|---|---|
| FIPS 203 | ML-KEM-512 / 768 / 1024 | Key encapsulation. ML-KEM-768 (often hybrid with X25519) is the common commercial choice |
| FIPS 204 | ML-DSA-44 / 65 / 87 | Lattice signatures, general purpose |
| FIPS 205 | SLH-DSA | Hash-based stateless signatures; large and slow but conservative; *not* in CNSA 2.0 |
| SP 800-208 | LMS / XMSS (and HSS/XMSS^MT) | Stateful hash-based; firmware/software signing; never reuse state |
| (in progress) | FN-DSA (Falcon), HQC | Additional signature and backup KEM standards being finalized |

**Hybrid** = classical + PQ combined so the result stays secure if either holds. In TLS 1.3 the
hybrid groups are `X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`. The advisory
points to RFC 10024 for hybrid key agreement in TLS 1.3. In SSH the hybrids are
`mlkem768x25519-sha256` and `sntrup761x25519-sha512`.

## 5. Transition timelines

**CNSA 2.0 (NSA):** "support and prefer" date, then "exclusively use" date. This table is from the earlier
editions of the CNSA 2.0 FAQ. Later editions add overall dates for National Security Systems: equipment and
services that cannot support CNSA 2.0 are to be phased out by 31 December 2030, and CNSA 2.0 algorithms are
mandatory by 31 December 2031 unless an exception applies. For NSS work, read the current FAQ (the advisory
cites the October 2026 edition) and use its dates.

| Category | Support & prefer by | Exclusively by |
|---|---|---|
| Software and firmware signing | 2025 | 2030 |
| Web browsers/servers, cloud services | 2025 | 2033 |
| Traditional networking equipment (VPNs, routers) | 2026 | 2030 |
| Operating systems | 2027 | 2033 |
| Niche equipment | 2030 | 2033 |
| Custom applications and legacy equipment | update or replace by 2033 | |

**NIST (commercial, NIST IR 8547):** quantum-vulnerable public-key algorithms (RSA, ECDSA, EdDSA, DH, ECDH,
at every key size and strength) are deprecated after 2030 and disallowed after 2035. P-256 is about 128-bit
strength classically, but that makes no difference against a quantum computer. Read the published IR 8547
for the exact scope and any exceptions.

**Mosca's rule of thumb:** if *data shelf-life + migration time > time until a cryptographically
relevant quantum computer*, that data is already at risk. That's the case for long-lived secrets
sent over classical key exchange today.

## 6. Replacement map

| Found today | Commercial target | CNSA 2.0 target |
|---|---|---|
| TLS ECDHE with X25519/P-256 only | add `X25519MLKEM768` (keep X25519 fallback) | `SecP384r1MLKEM1024` or `MLKEM1024` |
| TLS 1.0/1.1, SSLv3 | disable; TLS 1.2 + 1.3 | TLS 1.3 (TLS 1.2 only with CNSA 1.0 suites) |
| TLS 1.2 RSA key transport, 3DES, RC4, CBC-SHA1 | remove | remove |
| RSA-OAEP / ECIES / `nacl.box` / HPKE-X25519 in app code | hybrid KEM (ML-KEM-768 + X25519, e.g. X-Wing or HPKE with ML-KEM) + AEAD | ML-KEM-1024 + AES-256-GCM |
| RSA/ECDSA/EdDSA signatures (certs, JWT, APIs) | ML-DSA-65 (or composite) once the ecosystem supports it; meanwhile keep current, retire < 2048 | ML-DSA-87; interim RSA-3072/P-384 |
| Firmware / software signing | ML-DSA or LMS/XMSS | LMS/XMSS or ML-DSA-87 |
| SSH KEX curve25519/ecdh/dh | `mlkem768x25519-sha256` | ML-KEM-1024-based KEX when available; interim ecdh-sha2-nistp384 |
| SSH host/user keys | keep Ed25519/ECDSA; retire DSA, RSA < 3072, `ssh-rsa` (SHA-1) | P-384 interim; PQ keys when OpenSSH ships them |
| AES-128 | acceptable (prefer AES-256 for long-lived data) | AES-256 |
| SHA-256 | acceptable | SHA-384/512 |
| MD5, SHA-1 (security uses), DES/3DES, RC4, DSA, RSA < 2048, DH < 2048 | replace now | replace now |

## 7. Severity policy used by the scripts

| Severity | Meaning | Examples |
|---|---|---|
| critical | Broken or deprecated today, regardless of quantum | TLS ≤ 1.1, 3DES/RC4, RSA < 2048, SHA-1/MD5 signatures, private keys committed to a repo, JWT `none` |
| high | Quantum-vulnerable **key establishment** (harvest-now-decrypt-later), or a control disabled | TLS without a hybrid group, RSA key transport, ECDH/X25519 in app code, cert verification off, ECB mode; under CNSA: non-P-384 curves, RSA < 3072 |
| medium | Quantum-vulnerable **signatures/certificates**; weak but not broken hashes | RSA-2048 / P-256 / Ed25519 certs and JWT keys; MD5/SHA-1 of unknown purpose; EOL runtimes |
| low | PQC present but not at the profile's parameters; minor gaps | ML-KEM-768 under CNSA; OpenSSL 3.0 base images |
| info | Inventory facts | crypto libraries, explicit configs, certificate locations |
| ok | PQC or approved configuration present | hybrid groups negotiated, ML-DSA certs, Go ≥ 1.24 |

Findings under `test/`, `examples/`, `docs/`, `fixtures/` or vendored paths are downgraded one level.

## 8. Size impact of PQC (plan for it)

| Object | Size (bytes) | Classical comparison |
|---|---|---|
| ML-KEM-768 public key / ciphertext | 1184 / 1088 | X25519: 32 / 32 |
| ML-KEM-1024 public key / ciphertext | 1568 / 1568 | |
| ML-DSA-44 public key / signature | 1312 / 2420 | Ed25519: 32 / 64 |
| ML-DSA-65 public key / signature | 1952 / 3309 | ECDSA P-256: 64 / ~72 |
| ML-DSA-87 public key / signature | 2592 / 4627 | RSA-3072: 384 / 384 |

These sizes matter for JWTs in cookies and headers (often limited to 4–8 KB), UDP/QUIC packet sizes,
certificate chains, database columns and embedded devices.

## 9. The advisory's own references

Cite these in reports when a reader needs the primary source:

1. Committee on National Security Systems, *CNSS Policy 15: Use of Public Standards for Secure
   Information Sharing* (March 2025). Source of the CNSA 2.0 table.
2. NSA, *CNSA 2.0 and Quantum Computing FAQ*. Source of the transition timeline in §5.
3. CISA, NSA, NIST, *Strategy for Migrating to Automated Post-Quantum Cryptography Discovery and
   Inventory Tools*. Background for Action 1.
4. IETF, Internet-Draft *CNSA Suite 2.0 Profile for TLS 1.3* (`draft-becker-cnsa2-tls-profile`).
   Background for Action 2.
5. IETF, *RFC 10024: Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3*.
   The hybrid configuration the advisory points to.
6. ASD's ACSC, CISA, NSA, *Post-quantum questions to ask your vendors* (2026). Background for Action 5.

The advisory also ties the work to **Executive Order 14412** (accelerating PQC transition).
