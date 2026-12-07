# Post-Quantum Readiness: Demo Shop

Reference: NSA Cybersecurity Advisory PP-26-4956, "Immediate Actions to Push Toward Post-Quantum", December 2026

| Field | Value |
|---|---|
| Report ID | e07d02735087 |
| Profile | Commercial (NIST) |
| Tool version | 1.8.0 |
| End-of-life judged as of | 2026-12-07 (date of scan) |

| Field | Value |
|---|---|
| Project | app |
| Check-in | 2919eb3929 (2026-12-07) |
| Owner | @alice, @platform-team |
| Files read | 15 |

## 1. Result

**ACTION REQUIRED**

| Critical | High | Medium | Low | Checks passed |
|---|---|---|---|---|
| 6 | 15 | 12 | 3 | 1 of 18 |

## 2. Checklist

| No. | Check | What is checked | Result | Detail |
|---|---|---|---|---|
| **Step 1** | **Inventory** |  |  |  |
| 1 | What was scanned | Files and languages read | Info | 15 files |
| 2 | Cryptography libraries | Libraries declared in package manifests | Fail | 1 high, 1 medium |
| 3 | Algorithms in use, by purpose | Key establishment, signatures, certificates, other | Info | 31 recorded |
| 4 | Algorithms the advisory names | DSA, non-P-384/521 curves, EdDSA, old DH groups, pairing | Review | 2 of 5 present |
| **Step 2** | **TLS 1.3 and key exchange** |  |  |  |
| 5 | Connections with no encryption | Service URLs without TLS; database TLS switched off | Fail | 3 high, 2 low |
| 6 | Old TLS and SSL versions | SSL, TLS 1.0/1.1 allowed, or TLS 1.3 disabled | Fail | 2 critical |
| 7 | Post-quantum key exchange settings | Key-exchange lists without a hybrid ML-KEM group | Fail | 2 high, 1 medium |
| 8 | Weak TLS cipher settings | 3DES, RC4, NULL, export, RSA key transport | Fail | 1 critical, 1 high |
| 9 | Certificate checking switched off | TLS certificate verification disabled in code or settings | Fail | 1 high |
| 10 | SSH key exchange | Key-exchange, cipher and MAC lists | Fail | 1 high |
| 11 | VPN: IPsec, IKE and WireGuard | IPsec/IKE proposals and DH groups; WireGuard peers | N/A | not present |
| 12 | Wi-Fi | WEP, WPA1/TKIP, key management, frame protection | N/A | not present |
| 13 | Live servers (probe) | TLS versions, key-exchange groups, certificates | Not run | live check not run |
| 14 | Outbound links (from the running app) | Each service the app calls: plaintext, classical or hybrid | Not run | live check not run |
| **Step 3** | **Certificate authorities and roots** |  |  |  |
| 15 | CA certificates | Key size against the RSA-3072 / P-384 minimum | N/A | not present |
| **Step 4** | **Certificates, keys and signing** |  |  |  |
| 16 | Certificates | Certificate key type, size, signature, expiry | N/A | not present |
| 17 | Private keys in the repository | Key and keystore files committed with the code | Fail | 1 critical, 1 high |
| 18 | Login tokens and identity | JWT, SAML and Kerberos algorithms | Review | 1 medium |
| 19 | Digital signatures in code | RSA, ECDSA, EdDSA, DSA signing in code | Fail | 1 critical, 3 medium |
| 20 | SSH keys | Host and user key types | Review | 1 medium |
| 21 | Code and package signing | Signing steps in build and release scripts | Info | 1 recorded |
| **Step 5** | **Software and firmware updates** |  |  |  |
| 22 | Language runtimes | Node, Python, Go versions: end of life, PQ support | Review | 1 medium, 1 low |
| 23 | Container base images | Operating system and TLS library version | Review | 2 medium |
| 24 | Public-key encryption in application code | RSA encryption, ECDH, X25519, DH in application code | Fail | 2 high |
| 25 | Broken or outdated algorithms | DES, 3DES, RC4, ECB, MD5, SHA-1 | Fail | 1 high, 1 medium |
| 26 | Post-quantum cryptography already in use | ML-KEM, ML-DSA, SLH-DSA, LMS/XMSS, hybrid groups | Pass | 1 in place |
| **Step 6** | **Non-upgradable systems and detection** |  |  |  |
| 27 | Open critical and high findings | Each needs a fix, or a mitigation-plan entry with owner and date | Fail | 18 open |

## 3. Findings

| ID | Severity | Step | Priority system | Finding | Location | Fix |
|---|---|---|---|---|---|---|
| F-001 | Critical | 2 | Public API | Legacy TLS/SSL version | src/auth.js:9, svc/main.go:2 | Disable SSL and TLS 1.0/1.1. Allow TLS 1.3. |
| F-002 | Critical | 2 | Public API | nginx ssl_protocols: TLSv1 TLSv1.1 TLSv1.2 | deploy/nginx.conf:2 | Disable SSL and TLS 1.0/1.1. Allow TLS 1.3. |
| F-003 | Critical | 2 | Public API | nginx ssl_ciphers: Weak/broken TLS 1.2 cipher tokens enabled: DES-CBC3-SHA | deploy/nginx.conf:3 | Remove the weak suites; keep ECDHE with AES-GCM. |
| F-004 | Critical | 4 | - | Private key (RSA) | certs/server.key:1 | Rotate the key. Remove it from the repository and its history. |
| F-005 | Critical | 4 | - | RSA-1024 | src/util.py:2 | Replace now: broken or below minimum strength today. |
| F-006 | High | 2 | Public API | TLS groups: secp256r1, X25519 | svc/main.go:2 | List a hybrid group first (X25519MLKEM768; CNSA: SecP384r1MLKEM1024). Remove weak curves. |
| F-007 | High | 2 | Public API | nginx ssl_ecdh_curve: X25519, secp256r1 | deploy/nginx.conf:4 | List a hybrid group first (X25519MLKEM768; CNSA: SecP384r1MLKEM1024). Remove weak curves. |
| F-008 | High | 2 | Public API | nginx ssl_ciphers: RSA key-transport suites (no forward secrecy): AES128-SHA | deploy/nginx.conf:3 | Remove RSA key-transport suites; keep ECDHE suites only. |
| F-009 | High | 2 | Public API | SSH KexAlgorithms: curve25519-sha256, diffie-hellman-group14-sha256 | deploy/sshd_config:1 | Enable a hybrid key exchange (mlkem768x25519-sha256). Remove any algorithm marked broken. |
| F-010 | High | 1 | - | pycrypto 2.6.1 | requirements.txt | Replace abandoned libraries. Confirm the algorithms the others use. |
| F-011 | High | 2 | - | Database/TLS explicitly disabled in connection settings | src/config.ts:6 | Use the encrypted scheme (https, rediss, amqps, tls=true). |
| F-012 | High | 2 | - | Plaintext http:// to sms-gw.vendor-demo.io | src/config.ts:2 | Use the encrypted scheme (https, rediss, amqps, tls=true). |
| F-013 | High | 2 | - | Plaintext redis:// to cache.vendor-demo.io | src/config.ts:5 | Use the encrypted scheme (https, rediss, amqps, tls=true). |
| F-014 | High | 2 | - | Certificate verification disabled | src/auth.js:7, src/util.py:5 | Re-enable certificate verification. |
| F-015 | High | 4 | - | Private key (RSA) | test/fixtures/test.key:1 | Rotate the key. Remove it from the repository and its history. |
| F-016 | High | 5 | - | ECC P-256 key exchange | src/auth.js:4 | Replace with a hybrid ML-KEM scheme from a maintained library. |
| F-017 | High | 5 | - | RSA key transport | src/auth.js:6, src/util.py:3 | Replace with a hybrid ML-KEM scheme from a maintained library. |
| F-018 | High | 5 | - | ECB mode | src/util.py:6 | Use AES-256-GCM and SHA-384. Keep MD5/SHA-1 for non-security uses only. |
| F-019 | Medium | 2 | Public API | nginx ssl_ecdh_curve: X25519MLKEM768, secp224r1, X25519 | deploy/nginx-weakcurve.conf:2 | List a hybrid group first (X25519MLKEM768; CNSA: SecP384r1MLKEM1024). Remove weak curves. |
| F-020 | Medium | 4 | Public API | SSH host key: rsa | deploy/sshd_config:2 | Retire DSA, ssh-rsa (SHA-1) and RSA below 3072 bits. |
| F-021 | Medium | 5 | Public API | go 1.22 | svc/go.mod | Upgrade to a supported release whose TLS library has ML-KEM (OpenSSL 3.5+, Go 1.24+). |
| F-022 | Medium | 5 | Public API | node:16-bullseye | deploy/Dockerfile | Move to a supported base image with OpenSSL 3.5+. |
| F-023 | Medium | 5 | Public API | platformatic/node-caged:25-alpine | deploy/Dockerfile.api | Move to a supported base image with OpenSSL 3.5+. |
| F-024 | Medium | 1 | - | crypto-js ^4.1.1 | package.json | Replace abandoned libraries. Confirm the algorithms the others use. |
| F-025 | Medium | 4 | - | RSA RS256 (JWT) | .env:2, src/auth.js:3 | Keep tokens short-lived and rotate keys. Plan ML-DSA with the provider. |
| F-026 | Medium | 4 | - | ECC BrainpoolP256R1 (non-approved curve) | src/util.py:7 | Plan migration to ML-DSA. Retire DSA and non-approved curves. |
| F-027 | Medium | 4 | - | Pairing-based cryptography | src/util.py:8 | Plan migration to ML-DSA. Retire DSA and non-approved curves. |
| F-028 | Medium | 4 | - | RSA-2048 | src/auth.js:2 | Plan migration to ML-DSA. Retire DSA and non-approved curves. |
| F-029 | Medium | 5 | - | SHA-1 | src/util.py:4 | Use AES-256-GCM and SHA-384. Keep MD5/SHA-1 for non-security uses only. |
| F-030 | Low | 2 | - | Plaintext http:// to internal host 10.0.4.12 | src/config.ts:7 | Use the encrypted scheme (https, rediss, amqps, tls=true). |
| F-031 | Low | 2 | - | Plaintext http:// to internal host api | src/config.ts:4 | Use the encrypted scheme (https, rediss, amqps, tls=true). |
| F-032 | Low | 5 | - | node >=16 | package.json | Upgrade to a supported release whose TLS library has ML-KEM (OpenSSL 3.5+, Go 1.24+). |

### 3.1 What to do

| Problem | Findings | What to do | Then check |
|---|---|---|---|
| Old TLS and SSL versions | F-001, F-002 | 1. In the file shown, allow only TLS 1.2 and TLS 1.3. In nginx: ssl_protocols TLSv1.2 TLSv1.3; 2. In code, set the minimum version to TLS 1.2 and do not cap the maximum below TLS 1.3. 3. Reload or redeploy the server. | Run the probe on the server address. TLS 1.0 and 1.1 must not be accepted. |
| Weak TLS cipher settings | F-003, F-008 | 1. Remove the suites named in the finding: 3DES, RC4, NULL, export, and any suite without ECDHE. 2. Keep ECDHE suites with AES-GCM or ChaCha20 only. 3. Reload or redeploy the server. | Run the probe. No broken cipher or RSA key transport should be accepted. |
| Private keys in the repository | F-004, F-015 | 1. First find out what the key is used for. A test or example key that protects nothing: list it under dismissed in the context file with the reason, and stop here. 2. A real key: treat it as leaked. Create a new one, replace it everywhere it is used, and revoke the old key or its certificate. 3. Only then delete the file from the repository and from its history. 4. Keep keys in a secret manager or the hosting provider's secret settings. | Scan again. |
| Digital signatures in code | F-005, F-026 to F-028 | 1. RSA below 2048 bits or DSA: create a new key (RSA-3072 or P-384) and replace it now. 2. Otherwise no urgent change. List every place that verifies these signatures, so all sides can switch together. 3. Move to ML-DSA when your library supports it. | Scan again. |
| Post-quantum key exchange settings | F-006, F-007, F-019 | 1. Simplest: delete the line that lists curves or groups, so the library's own default applies. 2. If the list must stay, put X25519MLKEM768 first (strict profile: MLKEM1024) and remove weak curves. 3. Reload or redeploy the server. | Run the probe. X25519MLKEM768 should appear under PQ groups. |
| SSH key exchange | F-009 | 1. Update OpenSSH to 9.9 or newer. 2. In sshd_config, remove the KexAlgorithms line or put mlkem768x25519-sha256 first. Remove anything marked broken. 3. Test with sshd -t, then restart the SSH service. | Run the probe on ssh://host. It should list a PQ hybrid key exchange, and none of the ciphers, MACs or key exchanges named in the finding. |
| Cryptography libraries | F-010, F-024 | 1. Replace libraries marked abandoned or discontinued. 2. Update the others to their current versions. 3. Run the tests. | Scan again. |
| Connections with no encryption | F-011 to F-013, F-030, F-031 | 1. Change the address to its secure form: http to https, redis to rediss, amqp to amqps, ldap to ldaps. For MongoDB add tls=true. 2. Databases (PostgreSQL, MySQL, SQL Server): switch TLS on in the driver setting, for example sslmode=verify-full or Encrypt=true. 3. Make the same change wherever the address is set: .env files and the hosting provider's settings. 4. Change any password or key that was sent over the unencrypted link. | Scan again. For web, cache and queue addresses, run the outbound check on the server. For a database, confirm the driver's TLS setting; the outbound check does not test databases. |
| Certificate checking switched off | F-014 | 1. Remove the setting that switches certificate checking off. 2. If it was added for a self-signed certificate, install a proper certificate or trust your own CA instead. | Scan again, and confirm the connection still works. |
| Public-key encryption in application code | F-016, F-017 | 1. First find out what the encryption protects. Data that is stored, or that must stay secret from the servers in between, needs application encryption: keep it. 2. Where it must stay, move it to a maintained hybrid ML-KEM library. Do not write your own. 3. Only where it protects data in transit between two of your own services and nothing else: remove it and rely on TLS. 4. Re-encrypt long-lived stored data once the new scheme is in place. | Scan again. |
| Broken or outdated algorithms | F-018, F-029 | 1. Encryption (DES, 3DES, RC4, ECB mode): switch to AES-256-GCM. 2. Passwords: use a password hash built for the job (Argon2id, scrypt, bcrypt or PBKDF2). A plain hash such as SHA-256 is not enough. 3. Signatures and integrity checks: replace MD5 and SHA-1 with SHA-256 or stronger. 4. MD5 or SHA-1 used only for a cache key or checksum is not a risk: list it under dismissed in the context file with the reason. | Scan again. |
| SSH keys | F-020 | 1. Replace DSA keys and RSA keys below 3072 bits with new keys: ssh-keygen -t ed25519 2. Remove the old public keys from the servers. | Scan again. |
| Language runtimes | F-021, F-032 | 1. In the file shown, change the version to a supported release. 2. Build and run the tests. 3. Deploy to a test environment first, then to production. | Scan again. On the server, check the version. Node: node -p process.versions.openssl (needs 3.5 or newer). Python: python3 -c "import ssl; print(ssl.OPENSSL_VERSION)" (needs 3.5 or newer). Go: go version (needs 1.24 or newer). |
| Container base images | F-022, F-023 | 1. Change the FROM line to a supported base image. 2. Rebuild and run the tests. 3. Deploy to a test environment first, then to production. | Run: docker run --rm IMAGE openssl version. It should show 3.5 or newer. |
| Login tokens and identity | F-025 | 1. SHA-1 or 'none': change the algorithm now. 2. Otherwise no code change today. Keep tokens short-lived and rotate the signing keys. 3. Ask the identity provider when post-quantum signatures will be supported, and add it to the mitigation plan. | Scan again. |

Fix Critical first, then High. To have your AI assistant make a change, name the finding, for example: fix F-001. It changes nothing unless asked.

## 4. Inventory

### 4.1 Algorithms by purpose

| Purpose | Algorithm or setting | Places | Files |
|---|---|---|---|
| Key establishment | ECC P-256 key exchange | 1 | src/auth.js |
| Key establishment | RSA key transport | 2 | src/auth.js, src/util.py |
| Key establishment | SSH KexAlgorithms: curve25519-sha256, diffie-hellman-group14-sha256 | 1 | deploy/sshd_config |
| Key establishment | TLS groups: X25519MLKEM768, X25519 | 1 | svc/main.go |
| Key establishment | TLS groups: X25519MLKEM768, X25519, secp256r1 | 1 | src/auth.js |
| Key establishment | TLS groups: secp256r1, X25519 | 1 | svc/main.go |
| Key establishment | nginx ssl_ecdh_curve: X25519, secp256r1 | 1 | deploy/nginx.conf |
| Key establishment | nginx ssl_ecdh_curve: X25519MLKEM768, X25519, secp384r1 | 1 | deploy/nginx-good.conf |
| Key establishment | nginx ssl_ecdh_curve: X25519MLKEM768, secp224r1, X25519 | 1 | deploy/nginx-weakcurve.conf |
| Signatures and identity | Code / package signing process | 2 | ci/release.sh |
| Signatures and identity | ECC BrainpoolP256R1 (non-approved curve) | 1 | src/util.py |
| Signatures and identity | Pairing-based cryptography | 1 | src/util.py |
| Signatures and identity | RSA RS256 (JWT) | 2 | .env, src/auth.js |
| Signatures and identity | RSA-1024 | 1 | src/util.py |
| Signatures and identity | RSA-2048 | 1 | src/auth.js |
| Signatures and identity | SSH host key: rsa | 1 | deploy/sshd_config |
| Certificates and stored keys | Private key (RSA) | 2 | certs/server.key, test/fixtures/test.key |
| Transport settings | Certificate verification disabled | 2 | src/auth.js, src/util.py |
| Transport settings | Database/TLS explicitly disabled in connection settings | 1 | src/config.ts |
| Transport settings | Legacy TLS/SSL version | 2 | src/auth.js, svc/main.go |
| Transport settings | Plaintext http:// to internal host 10.0.4.12 | 1 | src/config.ts |
| Transport settings | Plaintext http:// to internal host api | 1 | src/config.ts |
| Transport settings | Plaintext http:// to sms-gw.vendor-demo.io | 1 | src/config.ts |
| Transport settings | Plaintext redis:// to cache.vendor-demo.io | 1 | src/config.ts |
| Transport settings | nginx ssl_ciphers: RSA key-transport suites (no forward secrecy): AES128-SHA | 1 | deploy/nginx.conf |
| Transport settings | nginx ssl_ciphers: Weak/broken TLS 1.2 cipher tokens enabled: DES-CBC3-SHA | 1 | deploy/nginx.conf |
| Transport settings | nginx ssl_protocols: TLSv1 TLSv1.1 TLSv1.2 | 1 | deploy/nginx.conf |
| Transport settings | nginx ssl_protocols: TLSv1.2 TLSv1.3 | 1 | deploy/nginx-good.conf |
| Hashing and symmetric encryption | ECB mode | 1 | src/util.py |
| Hashing and symmetric encryption | SHA-1 | 1 | src/util.py |
| Post-quantum (already in use) | Hybrid PQ key exchange (ML-KEM-768 / NTRU Prime) | 2 | src/auth.js, svc/main.go |

### 4.2 Algorithms named by the advisory

| Algorithm | Found | Places | Files |
|---|---|---|---|
| DSA | None | 0 |  |
| Elliptic curves other than P-384 / P-521 | Review | 9 | deploy/nginx-good.conf, deploy/nginx-weakcurve.conf, deploy/nginx.conf, deploy/sshd_config, src/auth.js |
| EdDSA (Ed25519 / Ed448) | None | 0 |  |
| Deprecated Diffie-Hellman groups | None | 0 |  |
| Pairing-based cryptography | Review | 1 | src/util.py |

### 4.3 Components

| Type | Component and version | Declared in | Status |
|---|---|---|---|
| Runtime | go 1.22 | svc/go.mod | Medium |
| Runtime | node >=16 | package.json | Low |
| Base image | debian:trixie-slim | deploy/Dockerfile | PQ-capable |
| Base image | node:16-bullseye | deploy/Dockerfile | Medium |
| Base image | platformatic/node-caged:25-alpine | deploy/Dockerfile.api | Medium |
| Base image | prom/node-exporter:v1.8.2 | deploy/docker-compose.yml | Recorded |
| Library | @noble/post-quantum ^0.2.0 | package.json | PQ-capable |
| Library | crypto-js ^4.1.1 | package.json | Medium |
| Library | github.com/cloudflare/circl v1.5.0 | svc/go.mod | PQ-capable |
| Library | jsonwebtoken ^9.0.0 | package.json | Recorded |
| Library | pycrypto 2.6.1 | requirements.txt | High |

## 5. Mitigation plan

| System | Owner | Affected algorithm | Criticality | Interim measure | Way forward | Milestone | Status |
|---|---|---|---|---|---|---|---|
| SMS gateway | Platform team | No TLS (plain HTTP) | High: all outbound SMS | None acceptable | Move to HTTPS, then rotate the gateway password | 2027-01-15 | Open |

## 6. Advisory requirements

| Ref | Requirement | Status | Evidence |
|---|---|---|---|
| Intro.1 | Do the actions in order: quick wins with the broadest reach first. | Built in | Report design |
| Intro.2 | Make this part of the organisation's planned, coordinated transition (Executive Order 14412). | Recorded | Context: Transition plan owner |
| 1.1 | Enumerate systems that use cryptography: TLS. | Open | Checklist 6, 7, 8, 13 |
| 1.2 | Enumerate systems that use cryptography: IPsec. | N/A | Checklist 11 (nothing of this kind found to check) |
| 1.3 | Enumerate systems that use cryptography: SSH. | Open | Checklist 10, 20 |
| 1.4 | Enumerate systems that use cryptography: PKI and certificates. | N/A | Checklist 16, 15 (nothing of this kind found to check) |
| 1.5 | Enumerate systems that use cryptography: code signing. | Checked | Checklist 21 |
| 1.6 | Enumerate systems that use cryptography: Wi-Fi. | N/A | Checklist 12 (nothing of this kind found to check) |
| 1.7 | Enumerate systems that use cryptography: identity credentials. | Open | Checklist 18 |
| 1.8 | Cover internal systems as well as internet-facing ones, including those outside the code. | Recorded | Context: Systems outside the repository (2 entries) |
| 1.9 | Record the algorithms used for key establishment, signatures and certificates. | Checked | Checklist 3 |
| 1.10 | Check for DSA, curves other than P-384/P-521, EdDSA, deprecated Diffie-Hellman groups and pairing-based cryptography. | Open | Checklist 4 |
| 1.11 | Flag systems with data needing long-term protection that are mission critical, internet-facing or widely depended on. | Recorded | Context: Priority systems (2 entries) |
| 1.12 | Produce a list of products (make, model, patch level), owners, and where the algorithms are used. | Open | Checklist 2, 22, 23, 3 |
| 1.13 | Use the inventory to remediate the flagged systems first. | Built in | Report design |
| 2.1 | Identify all TLS-enabled servers and load balancers. | Open | Checklist 13, 6 |
| 2.2 | Upgrade and configure them to use TLS 1.3 where possible. | Open | Checklist 6, 13 |
| 2.3 | Enable PQC settings where available; otherwise use the strongest approved classical options. | Open | Checklist 7, 13, 14 |
| 2.4 | If a hybrid key exchange is needed, configure it per RFC 10024. | Open | Checklist 7 |
| 2.5 | TLS 1.3 selects algorithms differently: configure the key establishment mechanism separately. | Open | Checklist 7 |
| 2.6 | Remove weaker elliptic-curve and deprecated DH options (for example IKE groups 22 to 24). | Open | Checklist 7, 8, 11 |
| 2.7 | Validate the resulting server configuration and document the change. | Not run | Checklist 13 |
| 2.8 | Where TLS 1.3 is not possible, use TLS 1.2 and follow CNSA 1.0. | Open | Checklist 8, 13 |
| 2.9 | Record servers that cannot move to TLS 1.3 or 1.2 in the mitigation plan. | Recorded | Context: Mitigation plan (1 entry) |
| 3.1 | Have infrastructure in place that can process post-quantum cryptography. | Recorded | Context: Certificate issuers (1 entry) |
| 3.2 | If you do not run your own, engage your provider on updated CAs and roots of trust. | Recorded | Context: Certificate issuers (1 entry) |
| 3.3 | Verify RSA-3072 or P-384 as the base size for roots when updating infrastructure. | N/A | Checklist 15 (nothing of this kind found to check) |
| 4.1 | Review all X.509 certificates, CAs, trust chains, ICAM identities and other credentials. | Open | Checklist 16, 15, 18, 20, 17 |
| 4.2 | Replace or reissue certificates that rely on deprecated algorithms. | N/A | Checklist 16 (nothing of this kind found to check) |
| 4.3 | Re-sign software, firmware and update packages with the new algorithms. | Manual | Checklist 21 lists what exists; the step itself is not verified |
| 4.4 | Install vendor updates so systems recognise future updates signed with new certificates. | Manual | Not recorded |
| 4.5 | Update configurations to remove references to old certificate chains or trust anchors. | Manual | Not recorded |
| 4.6 | Track which teams own each certificate or signing process. | Recorded | Context: Certificate and signing owners (1 entry) |
| 4.7 | Put credentials that cannot be updated into the mitigation plan. | Recorded | Context: Mitigation plan (1 entry) |
| 5.1 | For each product, update software or firmware to enable PQC if available. | Open | Checklist 22, 23, 2 |
| 5.2 | Where no update exists, contact the vendor to assess PQC readiness. | Manual | Not recorded |
| 5.3 | Prioritise widely deployed products, internet-facing systems and shared infrastructure. | Recorded | Context: Priority systems (2 entries) |
| 5.4 | Apply updates in a test environment before production. | Manual | Not recorded |
| 5.5 | After upgrading, use the approved profile exclusively; do not leave non-PQC defaults. | Open | Checklist 7, 13, 14 |
| 5.6 | Record products that cannot be upgraded as a risk and escalate them to the mitigation plan. | Recorded | Context: Mitigation plan (1 entry) |
| 6.1 | Identify the systems that cannot currently be configured or upgraded. | Recorded | Context: Mitigation plan (1 entry) |
| 6.2 | Write a mitigation plan: product, affected algorithm, mission criticality, proposed path forward. | Recorded | Context: Mitigation plan (1 entry) |
| 6.3 | As an interim solution, update to CNSA 1.0 algorithms. | Manual | Not recorded |
| 6.4 | Apply isolation measures: segment the system or restrict the traffic path. | Recorded | Context: Isolation measures |
| 6.5 | Deploy live traffic detection tuned to weak, legacy cryptography. | Recorded | Context: Live detection |
| 6.6 | Use detection results to drive remediation and verify that changes work. | Recorded | Context: Live detection |
| 6.7 | Use the inventory and mitigation plans to prioritise future upgrades. | Built in | Report design |
| App.1 | Appendix: CNSA 2.0 algorithms (ML-KEM-1024, ML-DSA-87, AES-256, SHA-384/512, LMS/XMSS). | Built in | Reference only (commercial profile) |
| App.2 | Appendix: CNSA 1.0 algorithms (P-384, RSA/DH 3072 or larger, AES-256, SHA-384) as the interim. | Built in | Reference only (commercial profile) |

## 7. Context

| Field | Value |
|---|---|
| Organisation | Demo Shop Ltd (sample data) |
| Transition plan owner | Platform team |
| Data must stay confidential for | Customer records and order history: 7 years |
| Scope | Not provided |
| Priority systems | Public API (Internet-facing; carries customer data); SMS gateway link (Carries phone numbers and message text) |
| Certificate issuers | Let's Encrypt: Public website and API; No post-quantum certificates yet; tracking the roadmap |
| Certificate and signing owners | Release signing (ci/release.sh): Platform team |
| Isolation measures | The legacy SMS gateway accepts connections only from the API servers. |
| Live detection | Web server logs record the TLS version and key-exchange group; reviewed monthly. |
| Outside the repository | Wi-Fi: Out of scope (Office network is managed separately.); Identity provider: Unverified (Waiting for the vendor's roadmap.) |

## 8. Set aside after review

| Finding | Location | Reason |
|---|---|---|
| MD5 | src/auth.js:5 | MD5 is used for a cache key here, not for security. |

---

**Legend.** Result: Pass = nothing wrong found. Fail = critical or high finding. Review = medium or low finding. N/A = nothing of this kind in the repository. Not run = live check not performed or not conclusive. Severity: Critical = unsafe today. High = decryptable later, or a protection is off. Medium = signatures, certificates or runtimes to migrate. Low = minor gap. Requirement status: Checked = the listed checks ran and found nothing open. Open = findings exist, or it is recorded as not in place. Recorded = supplied by the owner in the context file, not verified by this tool. Input needed = nothing supplied. N/A = nothing of this kind was found to check. Manual = a step people carry out; no evidence recorded. Built in = part of how the report works. Not run = no result.

**Limits.** Pattern-based scan of the repository only. Deployed settings, secrets and systems outside the repository need the live checks or their owners' input. The probe does not test IPsec/IKE; the outbound check covers Node and Python runtimes and uses default TLS settings. A check that could not complete is shown as Not run or Info, never as Pass. Readiness assessment, not a compliance certification or legal advice. Produced by open-source software provided as is, without warranty; confirm each result before acting on it.

**Reproduce.** At the same check-in run crypto_scan.py . --profile commercial --as-of 2026-12-07 --json pqc-readiness/scan.json, then build_report.py --scan pqc-readiness/scan.json with the same context file and the same live-check files. Same check-in, date, context, live results and tool version give Report ID e07d02735087. A later date can change the findings, because releases reach end of life and certificates expire.
