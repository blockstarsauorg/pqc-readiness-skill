---
name: pqc-readiness
license: Apache-2.0
description: >-
  Assess and drive a post-quantum cryptography (PQC) migration following NSA's Cybersecurity
  Advisory "Immediate Actions to Push Toward Post-Quantum" (Dec 2026) and CNSA 2.0. Inventories
  where cryptography is used across one or many code repos, configs, dependencies, certificates and
  live TLS/SSH endpoints; flags quantum-vulnerable and deprecated algorithms (RSA, ECDH/ECDSA,
  X25519/Ed25519, DSA, weak DH, MD5/SHA-1, 3DES/RC4, TLS 1.0/1.1); checks TLS 1.3 and hybrid ML-KEM
  key exchange (X25519MLKEM768, SecP384r1MLKEM1024); and produces a prioritized report and
  mitigation plan (POA&M) organized by the advisory's six actions. Use this whenever the user
  mentions post-quantum, PQC, quantum-safe or quantum-resistant crypto, CNSA 2.0, ML-KEM/Kyber,
  ML-DSA/Dilithium, harvest-now-decrypt-later, crypto inventory or crypto agility, Executive Order
  14412, or asks to audit TLS, certificates, SSH or crypto libraries "for quantum" in their
  projects or servers — even if they don't name the NSA advisory.
---

# PQC readiness (NSA "Immediate Actions to Push Toward Post-Quantum")

This skill turns the NSA advisory into a repeatable assessment. The advisory lists six actions,
ordered so the quick, broad wins come first. Follow them in the same order:

1. **Inventory** where cryptography is used.
2. **Move TLS to 1.3** with approved crypto profiles, including hybrid PQ key exchange.
3. **Stand up PQC Certificate Authorities** and roots of trust, or engage your provider.
4. **Replace or reconfigure certificates, PKI and code signing.**
5. **Update and upgrade software and firmware** to enable PQC.
6. **Triage what can't be upgraded**: isolate it and add live detection for residual weak crypto.

**Why the order matters.** An adversary can record encrypted traffic today and decrypt it once a
quantum computer exists ("harvest now, decrypt later"). That makes **key establishment** (TLS key
exchange, RSA/ECDH encryption, SSH KEX) the urgent part. Signatures and certificates only need to be
replaced before such a computer exists, so they rank second. Long-lived secrets (health, financial,
identity, IP) raise priority. Explain this reasoning to the user when you rank findings.

The advisory says these actions must be part of the organization's planned, coordinated PQC
transition (Executive Order 14412). Ask who owns that plan, and write the report so it can feed it.

`references/advisory-coverage.md` maps every statement in the advisory to how this skill covers it
(scanner, probe, guidance, or a question for the user). Use it as the completeness checklist.

## Before starting

- **Scope.** Work out what to assess: a repo, a folder of many projects, deployed endpoints
  (domains, SSH hosts), infrastructure configs. If the user wants "all our projects", use
  `--discover` on the parent folder. Ask which repos are their own: third-party clones (e.g. an
  upstream open-source app checked out for reference) belong in the inventory but not in the fix plan.
- **Profile.** `commercial` (default) follows the NIST transition: hybrid X25519MLKEM768 now,
  ML-DSA later. Use `cnsa2` when the work is for National Security Systems, DoD, the Defense
  Industrial Base or government contracts, or when the user asks for CNSA 2.0. It requires
  ML-KEM-1024, ML-DSA-87, AES-256 and SHA-384+, with CNSA 1.0 (P-384, RSA ≥ 3072) only as an
  interim step. Details: `references/algorithms.md`.
- **Read-only by default.** Actions 1–6 produce findings, a report and a plan. Change code or
  config only when the user asks (see "Applying fixes").
- **Endpoints.** Probe only endpoints the user owns or operates. Get the list from the user, or
  derive it from configs (`server_name`, ingress hosts, `vercel.json`, CNAMEs, API base URLs) and
  confirm it with them before probing.
- **Outputs.** Write artifacts to a `pqc-readiness/` folder at the project root. For a portfolio,
  use a folder the user chooses. Don't commit them unless asked.

## Tools in this skill

Run both scripts with `python3 -I <this skill's dir>/scripts/<script>.py`. They need only the
standard library, plus the `openssl` CLI for certificate details.

| Script | Purpose |
|---|---|
| `scripts/crypto_scan.py PATH... [--discover] [--profile cnsa2] --json scan.json --md scan.md` | Static inventory of code, configs (nginx/Apache/HAProxy/Caddy/Traefik/OpenSSL/sshd/k8s, IPsec/IKE and WireGuard, hostapd/wpa_supplicant Wi-Fi, Kerberos), SAML and JWT algorithms, code-signing steps, dependency manifests, runtimes and base images, certificates and key files. `--exclude GLOB` skips projects/paths; `--tracked-only` reads only files that are part of the git check-in (use it when the user asks for committed files only); `--as-of YYYY-MM-DD` fixes the date for end-of-life checks; `--fail-on high` makes it a CI gate. |
| `scripts/probe_endpoint.py host[:port] ssh://host ... [--profile cnsa2] --json probe.json --md probe.md` | Live check of what a server *actually* negotiates: TLS versions, hybrid ML-KEM group support (hand-built ClientHello, independent of local OpenSSL), RSA key transport / 3DES acceptance, certificate chain keys. For SSH: KEX/host-key/cipher/MAC lists. |

| `scripts/outbound_check.cjs` (Node) and `scripts/outbound_check.py` (Python): `TARGET...` where a target is `host[:port]`, a URL, or `env:VAR_NAME` | What the **app's own runtime** negotiates when it calls other services: plaintext vs TLS, and whether hybrid ML-KEM works on each link. Run it where the app runs (container, VM), using the script that matches the app's language. `env:VAR_NAME` reads a service URL from the environment and prints only the variable name, never the host or credentials. `--control` adds a known-hybrid server for comparison. |

| `scripts/build_report.py --scan scan.json [--context context.json] [--probe probe.json] [--outbound outbound.json] --out-dir pqc-readiness` | Builds the report (HTML and Markdown) from the scan results. Deterministic: the same inputs give a byte-identical report. |

The scanner uses regexes and config parsing, so its output is a list of **leads, not verdicts**.
**A clean scan does not mean a clean system.** In a typical SaaS-style app the code does little
cryptography itself, and the real exposure is in the links around it: the front door, the database,
the message gateway, the AI provider. Those are set by deployed configuration and by providers, so
check them with the probe and the outbound check even when the scan finds nothing.
It redacts secrets and never prints private-key contents; keep it that way in everything you write.

## Action 1 — Inventory where cryptography is used

The advisory's inventory spans internet-facing **and internal** systems: TLS, IPsec, SSH,
PKI/certificates, code signing, Wi-Fi and identity credentials. For each, record the algorithms used
for key establishment, signatures and certificates. Look in particular for DSA, elliptic curves
other than P-384/P-521, EdDSA, deprecated Diffie-Hellman groups and pairing-based cryptography.
The scanner covers what lives in repositories. Appliances, VPN gateways, Wi-Fi controllers,
identity providers and HSMs usually don't, so collect those from the user with
`references/infrastructure-inventory.md`.

1. Run the scanner (it creates the output folder), e.g.
   `python3 -I scripts/crypto_scan.py ~/Code --discover --json pqc-readiness/scan.json --md pqc-readiness/scan.md`.
   Read the Markdown first, then use the JSON for detail.
2. **Triage every finding group.** This is the step that makes the report trustworthy. Open the
   referenced lines and decide:
   - *Is it real?* Mentions in comments, docs, test fixtures and dead code don't count. Record
     each one you set aside as a `dismissed` entry in `pqc-readiness/context.json` with the
     reason, so the decision is kept and the next scan gives the same report.
   - *Purpose:* key establishment, signature/certificate, hashing, or symmetric encryption.
   - *Who controls it:* your code; a library default; a platform/provider (Firebase/Google ID
     tokens, Apple/Google app signing, Stripe/GitHub webhook HMACs, a blockchain's curve). For
     provider-controlled items, record the dependency and track it; there is nothing to fix locally.
   - *Common false alarms:* MD5/SHA-1 used for cache keys, ETags or git object IDs (not security
     uses); P-256 in WebAuthn/passkeys (platform-controlled); AES-128 (acceptable outside CNSA).
3. Probe the deployed endpoints (`scripts/probe_endpoint.py`). The probe reports what clients
   actually negotiate, which may differ from what the config files suggest. CDNs, load balancers
   and PaaS front doors often terminate TLS.
4. **Flag priority systems** as the advisory asks: data that needs long-term protection, mission
   critical, internet-facing, or widely depended on by others.
5. The generated report is the inventory list the advisory describes: components and versions,
   owners, and where each algorithm is used. Add what only people know (owners, priority systems)
   to the context file described in `references/report-template.md`.

## Action 2 — Move TLS services to TLS 1.3 with approved crypto profiles

TLS reaches the most systems, and it is usually a configuration change, not a redesign.

- List every TLS termination point from the inventory: web servers, reverse proxies, load
  balancers, ingress controllers, CDNs, and services calling each other with mTLS. Also list
  **outbound** clients (your services calling APIs and databases). A hybrid handshake happens only
  when both ends support it.
- **Check every outbound link from where the app runs.** List the service URLs the app uses
  (database, cache, queues, SMS/email gateways, payment, AI, identity) from its config schema and
  environment variable names, then run the outbound check inside the deployed runtime, e.g.
  `node outbound_check.cjs --control env:DATABASE_URL env:REDIS_URL env:SMS_GATEWAY_URL api.stripe.com`.
  Ask the user before running anything in production; the check is handshake-only and read-only.
  Never print the values of these variables.
- **Look for links with no encryption at all first.** A plain `http://`, `redis://`, `amqp://` or
  `mongodb://` service URL, or `sslmode=disable`, is worse than any classical algorithm and ranks
  above every quantum finding. The scanner flags these in code and config, but the deployed value
  can differ from the code's default, so confirm the scheme in the running environment.
- Target state: TLS 1.3 enabled; a hybrid group available and preferred (`X25519MLKEM768` for
  commercial; ML-KEM-1024 for CNSA 2.0: `MLKEM1024`, or the RFC 10024 hybrid `SecP384r1MLKEM1024` where a hybrid is needed); TLS 1.2
  only as an ECDHE + AES-GCM fallback; no TLS ≤ 1.1, no RSA key transport, no 3DES/RC4; weak curves
  and deprecated DH groups (e.g. IKE groups 22–24) removed.
- The advisory notes that **TLS 1.3 selects algorithms differently from TLS 1.2: the key
  establishment mechanism is configured separately** from the cipher suite (as "groups" or
  "curves"). Changing the cipher list alone does not enable PQC.
- **The most common mistake is an explicit group/curve list.** It silently overrides
  PQ-by-default libraries (OpenSSL ≥ 3.5, Go ≥ 1.24). The scanner flags these lists, and flags weak
  curves left in them.
- Where TLS 1.3 isn't possible, use TLS 1.2 with CNSA 1.0 suites. Record servers that can't
  reach either for the mitigation plan (Action 6).
- After any change, validate with the probe and record before/after.

Per-server and per-platform config snippets, SSH and IPsec settings, and validation commands:
`references/tls-ssh.md`.

## Action 3 — Stand up PQC Certificate Authorities and roots of trust

- Identify every issuer: public WebPKI CA (Let's Encrypt, a cloud CA), internal/private CA (mTLS,
  VPN, device certs), code-signing CA, MDM. Most app teams don't run their own CA. For those
  issuers, record the provider and its PQC roadmap rather than inventing a fix.
- If the user runs a private CA, plan a PQC root (ML-DSA-87 for CNSA) next to the classical one.
  When updating classical roots, use RSA-3072 or P-384 as the base (2048-bit only where legacy
  clients force it), as the advisory says.

Details and OpenSSL ≥ 3.5 commands: `references/pki-signing.md`.

## Action 4 — Replace or reconfigure certificates, PKI and code signing

- Review the scanner's certificate table, the probe's chain output, JWT/JWS signing keys, SSH
  keys, mobile/container/firmware signing, and any certificate pinning. Pinned keys break when
  certificates change, which matters especially in mobile apps.
- Replace anything already deprecated now: RSA < 2048, SHA-1/MD5 signatures, DSA. Move to PQC
  algorithms as the tooling allows. Under CNSA, RSA ≥ 3072 / P-384 is acceptable in the interim.
- **Private keys committed to a repo are critical.** The fix is to rotate or revoke the key,
  purge it from git history, and move it to a secret store. Never print, copy or move the key yourself.
- Re-sign software/firmware with the new algorithms. Install vendor updates so systems will
  recognize future packages signed under new certificates. Remove references to old chains and
  trust anchors. Record an owner for every certificate and signing process.
- Credentials that can't be updated go into the mitigation plan.

JWT/JOSE, SSH keys, code signing and passkeys: `references/pki-signing.md`.

## Action 5 — Update and upgrade software and firmware to enable PQC

- Use the scanner's "Runtimes & base images" and "Dependencies" sections. For each component, is
  there a PQC-capable version? Typical upgrades: OpenSSL ≥ 3.5, Go ≥ 1.24, OpenSSH ≥ 9.9, newer
  base images, current TLS/crypto libraries. Prioritize widely deployed, internet-facing and
  shared infrastructure.
- Upgrade in a test environment first. Afterwards, **configure the product to exclusively use the
  approved cryptography profile**; the advisory warns against leaving non-PQC defaults in place.
  Under `cnsa2` that means only CNSA 2.0 algorithms (or CNSA 1.0 where 2.0 isn't possible yet),
  with no X25519/P-256 fallback. Under `commercial`, a classical fallback after the hybrid is
  acceptable while old clients remain; record it as a deliberate, dated exception.
- Firmware counts too: network gear, VPN gateways, Wi-Fi, HSMs and embedded devices. Record the
  firmware version and whether a PQC-capable release exists.
- No update available: ask the vendor about PQC readiness (questions in
  `references/software-updates.md`), then add the product to the mitigation plan.
- Application code that does its own key exchange or encryption (RSA-OAEP, ECIES, `nacl.box`,
  ECDH) needs a hybrid KEM from a well-reviewed library. Never hand-roll it. PQ keys, ciphertexts
  and signatures are much larger, so check header, cookie, MTU and database column limits.

Version checks per ecosystem and migration notes: `references/software-updates.md`.

## Action 6 — Triage non-upgradable systems and add live detection

- For every system that can't currently be configured or upgraded, starting with the highest-use,
  highest-impact ones, write a mitigation plan entry: product, affected algorithm, mission
  criticality, proposed path forward (POA&M, hardware refresh, or both), interim measure, owner,
  milestone. An interim measure can be CNSA 1.0 algorithms.
- Isolate wherever practical: segment the network, restrict traffic paths, or put a PQ-capable TLS
  terminator or VPN in front of the legacy system.
- Deploy live detection for weak cryptography that is still in use. Examples: TLS version, cipher
  and group in access logs; Zeek/Suricata; load-balancer logs; the scanner as a CI gate
  (`--fail-on high`). Use the results to drive further fixes and to confirm earlier changes took effect.

Templates and logging recipes: `references/mitigation-detection.md`.

## Completeness check

Section 6 of the generated report, "Advisory requirements", lists every statement in the advisory
with a status. Build the report once, read that table, and deal with every row marked
**Input needed**: ask the user those questions in one batch (owners, priority
systems, certificate issuers, isolation, detection, the mitigation plan, systems outside the
repositories), write the answers into `context.json`, and build again. Don't guess an answer; if
the user doesn't know, record that as the answer. `references/advisory-coverage.md` explains how
each statement is covered by the scanner, the probes or guidance.

## Report

**The report is generated by `scripts/build_report.py`. Never write or edit it by hand.** A
generated report is repeatable: the same check-in, the same `context.json` and the same tool
version always give the same report and the same Report ID. A hand-written one changes its wording
and its numbers from run to run, which makes two scans impossible to compare.

1. Put everything the scan cannot know into `pqc-readiness/context.json`: owners, priority
   systems, how long data must stay confidential, systems outside the repository, the mitigation
   plan, and each finding you reviewed and set aside, with the reason. The format is in
   `references/report-template.md`.
2. Build it:
   `python3 -I scripts/build_report.py --scan pqc-readiness/scan.json --context pqc-readiness/context.json --out-dir pqc-readiness`
   Add `--probe pqc-readiness/probe.json` and `--outbound pqc-readiness/outbound.json` when those
   live checks were run.
3. This writes `PQC_READINESS_REPORT.html` (the one to read and share) and `.md` (for reviews and
   diffs). The report is a fixed template: a result line, a checklist of all 27 checks, numbered
   findings with a location and a one-line fix, a "What to do" table with plain steps for each
   kind of problem, the inventory, the mitigation plan, and the advisory's requirements with a
   status each. It has no narrative text; do not add any.
4. If the report is wrong or incomplete, change the context file or re-run the scan, then build
   again. Recommend committing `context.json`.

End your chat reply by quoting the report: the Result line and counts, the Report ID, the first
five findings by ID as the report lists them, any requirement marked Input needed, and the file
paths. Do not paraphrase the findings.

## Applying fixes (only when the user asks)

The report's section 3.1 tells the reader what to do for each kind of problem. When the user asks
you to do it ("fix F-002", "fix the TLS findings"), look up those findings in section 3, follow the
steps in 3.1 for that problem, and use the detailed examples in the reference files.

- Work one action at a time, in small reviewable changes. Validate config changes (`nginx -t`,
  `sshd -t`, `haproxy -c`) and re-probe after deployment. Run the project's tests after library
  upgrades.
- Under `commercial`, keep a classical fallback (e.g. `X25519` after `X25519MLKEM768`) unless every
  client is known to support the hybrid; otherwise you risk breaking clients. Under `cnsa2`, the
  only acceptable classical fallback is CNSA 1.0 (`secp384r1`), and the end state is exclusive use
  of the approved profile. Tell the user which clients would be cut off before removing a fallback.
- Never disable certificate verification to "make it work", and never weaken a control the user
  didn't ask to change.

## Ground rules

- Facts about versions and platform defaults change. Where it matters, confirm on the actual
  system (`openssl version`, `node -p process.versions.openssl`, `go version`, `ssh -V`, the probe)
  and cite what you ran. Don't rely on memory alone.
- This is a readiness assessment, not a compliance certification. Don't claim CNSA 2.0 or FIPS
  compliance; say what was observed and what remains.
- Mark anything you couldn't verify (unreachable hosts, closed-source vendors, provider-managed
  settings) as **unverified**. Don't guess.
