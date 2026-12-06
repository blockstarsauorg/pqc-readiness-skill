# Action 5: update software, firmware, runtimes and libraries

## Contents
1. How to work through the list
2. Capability checks by component
3. Base images
4. Vendor questions (when no update exists)
5. Migrating application-level crypto
6. Crypto agility

Version facts go stale. The "check" column is the source of truth; the "PQ capability" column
tells you what to look for.

## 1. How to work through the list

1. Take the scanner's **Runtimes & base images** and **Dependencies** sections, plus products from the
   inventory (appliances, VPNs, HSMs, databases, SaaS).
2. For each: current version → is a PQC-capable version available? → upgrade path and risk.
3. Prioritize as the advisory says: widely deployed products, internet-facing systems, shared
   infrastructure.
4. Upgrade in a test environment first, then production.
5. **After upgrading, configure the approved profile.** Don't leave non-PQC defaults or an old
   explicit cipher/group list in place. Re-probe.
6. Anything that can't be upgraded goes into the risk register and mitigation plan (Action 6).

## 2. Capability checks by component

| Component | Check | PQ capability to look for |
|---|---|---|
| OpenSSL | `openssl version` | **3.5+**: ML-KEM, ML-DSA, SLH-DSA; default TLS groups include `X25519MLKEM768`. 3.0–3.4: none natively (oqs-provider can add it). 1.1.1 and older: EOL. |
| LibreSSL / macOS system `openssl` | `openssl version` | Older LibreSSL has no PQ; recent releases add `X25519MLKEM768` in libtls. Check the version; use OpenSSL 3.5+ for testing. |
| nginx / Apache / HAProxy | `nginx -V`, `httpd -V`, `haproxy -vv` | Whatever TLS library they are linked against. |
| OpenSSH | `ssh -V` | 9.0: sntrup761 hybrid; 9.9: `mlkem768x25519-sha256`; 10.0: ML-KEM hybrid is the default. |
| Go | `go version`, `go.mod` | 1.24+: `crypto/mlkem`, hybrid `X25519MLKEM768` on by default in `crypto/tls`. |
| Node.js | `node -p process.versions.openssl` | Needs bundled OpenSSL ≥ 3.5 for hybrid TLS groups. |
| Python | `python3 -c "import ssl;print(ssl.OPENSSL_VERSION)"` | Follows the linked OpenSSL. `cryptography` exposes what its OpenSSL backend has. |
| Java | `java -version` | JDK 24+: ML-KEM and ML-DSA APIs. Check release notes for hybrid TLS named groups. Bouncy Castle current releases: ML-KEM/ML-DSA/SLH-DSA. |
| .NET | `dotnet --info` | .NET 10: `MLKem`, `MLDsa`, `SlhDsa` (needs OS crypto support, e.g. OpenSSL 3.5 on Linux). |
| Rust | `cargo tree` | rustls + aws-lc-rs: hybrid in recent 0.23.x; `ml-kem` / `ml-dsa` crates for app crypto. |
| Browsers | version | Chrome and Firefox negotiate `X25519MLKEM768` by default in current versions; Safari on Apple OS 26. |
| Apple platforms | deployment target | OS 26: hybrid TLS in URLSession/Network.framework; CryptoKit ML-KEM/ML-DSA. |
| JS libraries | `package.json` | `@noble/post-quantum` provides ML-KEM/ML-DSA/SLH-DSA in pure JS. `crypto-js`, `node-forge`, `elliptic`, `node-rsa` have no PQ path. |
| Python libraries | `requirements.txt` | `pycrypto` is abandoned, so replace it. `liboqs-python` wraps Open Quantum Safe (research-grade; check its production caveats). |
| HSM / KMS | vendor docs/console | Check ML-KEM/ML-DSA key types and FIPS 140-3 status. Cloud KMS services have begun adding ML-DSA keys. |
| Network gear, VPN, firewalls, load-balancer appliances | firmware release notes | PQ IKEv2 / TLS support; note firmware version and support dates. |
| Databases and brokers | server version + client driver | TLS 1.3 support and the TLS library they are built on. |

## 3. Base images

`docker run --rm IMAGE openssl version` is the definitive check.

| Base | OpenSSL | Meaning |
|---|---|---|
| Debian 11 (bullseye), Ubuntu 20.04 and older, CentOS 7, Amazon Linux 2 | 1.1.1 or older | EOL crypto, no PQ path: upgrade the base |
| Debian 12 (bookworm), Ubuntu 22.04 / 24.04 | 3.0.x | No ML-KEM; fine for apps behind a PQ-capable proxy, not for terminating TLS with PQ |
| Debian 13 (trixie), Alpine ≥ 3.22 | 3.5.x | ML-KEM capable |

Language images (`node:XX`, `python:X.Y`) inherit the distro's OpenSSL for system tools, but Node
bundles its own OpenSSL, and Python wheels like `cryptography` bundle theirs too. Check each inside
the container.

## 4. Vendor questions (no update available)

Send these to vendors of products that lack a PQC-capable release (the advisory points to the
ASD/CISA/NSA "Post-quantum questions to ask your vendors" guide):

1. Which PQC algorithms and parameter sets do you support today (ML-KEM-768/1024, ML-DSA-65/87,
   LMS/XMSS), and in which protocols (TLS 1.3, SSH, IKEv2, code signing, data at rest)?
2. Is hybrid key exchange supported, and which groups (X25519MLKEM768, SecP384r1MLKEM1024)?
3. If not today: roadmap and dates? Will existing hardware get it by software/firmware update, or is
   a hardware refresh required?
4. Are algorithms configurable by the customer (crypto agility), and what are the defaults after upgrade?
5. Validation status (FIPS 140-3 / CAVP for the PQC implementations; CNSA 2.0 alignment if relevant)?
6. How are your own software/firmware updates signed, and when will that move to PQC signatures?
7. Which third-party crypto libraries do you embed, and at what versions?

Use the answers for procurement decisions and for the mitigation plan.

## 5. Migrating application-level crypto

Applies when the code itself does public-key encryption or key agreement (the scanner's "RSA key
transport", "ECDH", "X25519", `nacl.box`, ECIES, HPKE findings):

- Prefer moving the problem into a protocol that already has PQ: TLS 1.3 with a hybrid group, or SSH.
- Otherwise use a **hybrid KEM** (ML-KEM-768 + X25519, e.g. X-Wing, or HPKE with a PQ/hybrid KEM)
  from a maintained, reviewed library. Derive a symmetric key and encrypt with an AEAD (AES-256-GCM).
  Never implement ML-KEM/ML-DSA yourself, and never invent a combiner.
- Re-encrypt long-lived stored data that was protected by RSA/ECDH key wrapping, once the new
  scheme is in place. Data already captured in transit can't be fixed afterwards.
- Plan for sizes (see algorithms.md §8) and for both parties upgrading. Version the format so old
  and new can coexist during rollout.
- Blockchain signatures (secp256k1, Ed25519) are dictated by the chain or custodian. Record them and
  track the ecosystem's plan.

## 6. Crypto agility

Lower the cost of the next algorithm change:

- Put crypto behind one small internal module or interface. Don't call primitives all over the codebase.
- Store an algorithm/version identifier with every ciphertext, signature and key (`alg`, `kid`).
- Automate certificate issuance and key rotation.
- Keep algorithm choices in configuration, not code, and test with at least two.
- Add the scanner to CI (`crypto_scan.py . --fail-on high`) so new weak crypto doesn't slip in.
