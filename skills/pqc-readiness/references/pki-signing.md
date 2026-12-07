# Actions 3 and 4: CAs, certificates, keys, signing

## Contents
1. Action 3: issuers and roots of trust
2. Action 4: certificate review and replacement
3. Private keys found in a repo
4. JWT / JOSE / API signatures
5. SSH keys
6. Code, container, mobile and firmware signing
7. Things that are fine as they are

## 1. Action 3: issuers and roots of trust

For every certificate in the inventory, record **who issues it**:

| Issuer type | Typical examples | What to do |
|---|---|---|
| Public WebPKI CA | Let's Encrypt, Google Trust Services, DigiCert, cloud-managed certs | You can't change the algorithm unilaterally. Public PQ certificates are not generally issued yet. Record the provider and watch its roadmap. Put your effort into key exchange (Action 2). |
| Private/internal CA | mTLS between services, VPN, device or client certs, service mesh (Istio, Linkerd), step-ca, Vault PKI, AD CS | This CA is under your control. Plan a PQC root and issuing CA next to the classical ones. |
| Platform signing | Apple/Google app signing, Windows Authenticode, package registries | Provider-controlled. Record and track. |

The advisory says to **verify RSA-3072 or P-384 as the base size for roots when updating
infrastructure** (2048-bit only where legacy support requires it). That applies to classical roots
you renew now.

Standing up a PQC root with OpenSSL ≥ 3.5 (test in a lab first; clients must be able to verify ML-DSA):

```bash
openssl genpkey -algorithm ML-DSA-87 -out pq-root.key          # ML-DSA-65 for non-CNSA
openssl req -x509 -new -key pq-root.key -days 3650 -subj "/CN=Example PQ Root CA" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" -out pq-root.crt
openssl x509 -in pq-root.crt -noout -text | grep -E "Public Key Algorithm|Signature Algorithm"
```

Keep root keys offline or in an HSM. Check that your HSM/KMS supports ML-DSA before committing to a
design. Composite certificates (a classical algorithm and ML-DSA combined into one signature) are specified in
RFC 10073, "Composite ML-DSA for Use in X.509 Public Key Infrastructure" (Standards Track, November 2026). Check
whether your CA, libraries and clients implement it. Use them only if both ends are known to implement it.

## 2. Action 4: certificate review and replacement

Inventory fields per certificate: subject, issuer, key algorithm and size, signature algorithm,
expiry, where it is deployed, owner/team, how it renews (ACME/automation vs manual), and what
depends on it (pinning, trust stores, partner integrations).

Decision table:

| Found | Commercial | CNSA |
|---|---|---|
| RSA < 2048, DSA, SHA-1/MD5-signed (non-root) | Replace now | Replace now |
| RSA-2048, P-256, Ed25519 | Acceptable today; schedule ML-DSA when your issuer and clients support it | Reissue as RSA ≥ 3072 or P-384 now (interim), ML-DSA-87 as hardware/software allows |
| RSA ≥ 3072, P-384 | Same as above | Interim-compliant (CNSA 1.0) |
| ML-DSA | OK | ML-DSA-87 required |
| LMS / XMSS | OK | Allowed for software and firmware signing only (advisory Table I); not for certificates or tokens |

Also:
- **Shorten lifetimes and automate renewal** (ACME). Automation is what makes the eventual algorithm
  switch cheap.
- **Certificate pinning** (mobile apps, IoT, partner APIs) will break when keys or algorithms change.
  Find pins (`TrustKit`, `network_security_config.xml`, `CertificatePinner`, `SecTrustEvaluate`,
  hard-coded SPKI hashes) and plan a pin rotation.
- Remove references to old chains and trust anchors from configs once replaced (advisory).
- Install vendor software/firmware updates so devices recognize packages signed with new certs.
- Track the owning team for every certificate and signing process.

## 3. Private keys found in a repo

The scanner reports only the location and key type, never the contents. Treat any committed
private key as compromised:

1. Find out what it's for (TLS, JWT signing, SSH deploy key, cloud service account, app signing).
2. Rotate or revoke it at the source: issue a new key and revoke the old cert/credential.
3. Remove it from the working tree and from history (`git filter-repo` or BFG), then force-push
   and invalidate caches and forks as needed.
4. Load keys at runtime from a secret manager or environment, and add patterns to `.gitignore`.
5. Keys under `test/` or `fixtures/` that are clearly dummy keys can stay. Say so in the report.

Don't print, copy or move key material while investigating.

## 4. JWT / JOSE / API signatures

- `RS256/RS384/RS512`, `PS*`, `ES256/384/512`, `EdDSA` are quantum-vulnerable **signatures**.
  They aren't exposed to harvest-now-decrypt-later, so this is medium urgency. PQ algorithms for
  JOSE/COSE (ML-DSA) are specified by the IETF; check the current status, and adopt them when your JWT library and all verifiers
  support them. Mind the size: an ML-DSA-65 signature is about 3.3 KB before base64.
- Good interim hygiene: short token lifetimes, key rotation with `kid`, an explicit `algorithms`
  allow-list on verification, never `none`.
- When issuer and verifier are the same party (session tokens), a symmetric MAC (`HS256`/`HS512`
  with a ≥ 256-bit random secret) is not affected by Shor's algorithm and is a reasonable choice.
- **JWE or any "encrypt to a public key"** (`RSA-OAEP`, `ECDH-ES`) *is* key establishment, so
  long-lived confidential payloads are exposed to harvest-now-decrypt-later. Prefer symmetric key
  wrapping (`dir`, `A256KW`) where possible, or move to a hybrid KEM.
- Tokens issued by providers (Google/Firebase, Auth0, Cognito, Apple) use the provider's algorithm.
  Record them as provider-controlled.
- Webhook signatures based on HMAC (Stripe, GitHub, Twilio) are symmetric. HMAC-SHA1 is dated but
  not broken as a MAC.

## 5. SSH keys

- Retire DSA keys, RSA keys under 3072 bits (CNSA) or under 2048 (everyone), and the `ssh-rsa`
  SHA-1 signature algorithm.
- Ed25519/ECDSA user and host keys are quantum-vulnerable signatures, but OpenSSH has no standard
  PQ signature keys yet. Keep them, protect the session with a PQ hybrid KEX (see tls-ssh.md), and
  track OpenSSH releases.

## 6. Code, container, mobile and firmware signing

| Area | Status / action |
|---|---|
| Firmware and boot chains | Longest-lived signatures and hardest to change, so highest signing priority. CNSA 2.0 allows LMS/XMSS (stateful; state must never be reused, so use an HSM) or ML-DSA-87. |
| OS / package / update signing you control (deb/rpm repos, auto-updaters, Sparkle, Electron) | Inventory the key type. Plan dual-signing so old clients keep verifying while new ones check the PQ signature. |
| Container images (cosign/sigstore, Notary) | Classical by default today. Record it and track the project's PQ plans. |
| Mobile apps | App Store / Play signing algorithms are set by Apple/Google. Provider-controlled. |
| Git commit/tag signing | GPG/SSH keys: classical; low urgency. |

The advisory asks to **re-sign software, firmware and update packages using the new algorithms**
once available, and to install vendor updates first so that fielded systems can verify them.

## 7. Things that are fine as they are

- Password hashing (bcrypt, scrypt, Argon2, PBKDF2) is not meaningfully affected by quantum attacks.
- HMAC with SHA-256+ and AES-256-GCM / ChaCha20-Poly1305 (commercial profile).
- TOTP/HOTP codes, random token generation, and UUIDs.
