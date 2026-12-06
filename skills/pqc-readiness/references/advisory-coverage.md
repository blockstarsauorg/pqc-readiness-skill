# Coverage matrix: NSA advisory → this skill

Source: NSA Cybersecurity Advisory "Immediate Actions to Push Toward Post-Quantum", PP-26-4956,
Dec 2026, Ver 1.0. Every statement in the advisory is listed with how the skill addresses it.

**How it is covered:** `scan` = crypto_scan.py detects it · `probe` = probe_endpoint.py tests it ·
`guide` = instructions and reference files say what to do · `ask` = needs input from the user (cannot
be observed from code or the network).

Use this as the **completeness checklist** before finalizing a report: each row must end up as
done, not applicable (with a reason), or unverified. Never leave a row silently skipped.

## Introduction

| Advisory statement | Covered by |
|---|---|
| Actions ordered for quick wins with broadest reach first | guide: SKILL.md follows the same order; report sections 2–7 mirror it |
| Must be part of the organization's planned, coordinated PQC effort (Executive Order 14412) | ask: who owns that plan (`transition_plan_owner` and `scope_note` in the context file, shown in the report header) |
| CNSA 2.0 is the PQC suite for National Security Systems | `--profile cnsa2` in both scripts; algorithms.md §1 |

## Action 1: inventory where cryptography is used

| Advisory statement | Covered by |
|---|---|
| Enumerate internet-facing and internal systems using crypto: **TLS** | scan (server/proxy/ingress configs, code), probe |
| … **IPsec** | scan (strongSwan/libreswan proposals, DH group lines, WireGuard peers); ask for appliance configs (infrastructure-inventory.md) |
| … **SSH** | scan (`sshd_config`, keys), probe (`ssh://`) |
| … **PKI / certificates** | scan (cert files, bundles, keystores, cert paths in configs), probe (served chain) |
| … **code signing** | scan (signing commands and build configs); ask for key type and custody |
| … **Wi-Fi** | scan (`hostapd` / `wpa_supplicant`); ask for controller settings |
| … **identity credentials** | scan (JWT algorithms, SAML XML-DSig/XML-Enc, Kerberos enctypes, SSH keys); ask about IdP, smart cards/PIV |
| Record algorithms for **key establishment, signatures, certificates** | scan assigns a purpose to each finding; guide: triage confirms it |
| Check for **DSA** | scan (`dsa` rule, `ssh-dss`, cert key type) |
| Check for **elliptic curves other than P-384 or P-521** | scan (P-256, secp256k1, X25519/X448, Brainpool, P-192/224, sect/binary curves); probe (accepted groups under cnsa2) |
| Check for **EdDSA** | scan (`eddsa` rule, cert/SSH key types) |
| Check for **deprecated Diffie-Hellman groups** | scan (modp/ffdhe sizes, SSH group1/group14-sha1, IKE groups 1/2/5/22/23/24) |
| Check for **pairing-based cryptography** | scan (`pairing` rule: BLS12-381, BN254, BLS signature and IBE libraries) |
| Flag systems with long-term-protection data that are mission critical, internet-facing or widely depended on | ask + guide: SKILL.md Action 1 step 4; inventory table columns |
| Produce a simple list of products (make/model/patch level), owners, where algorithms are used | scan (runtimes, base images, dependency versions, CODEOWNERS, git origin); ask for hardware and owners; report, Step 1 |
| Use the inventory to prioritize remediation of flagged systems first | report section 3: findings are ordered by severity, then priority system (when the context file gives its paths), then the advisory's order |

## Action 2: move TLS services to TLS 1.3 with approved crypto profiles

| Advisory statement | Covered by |
|---|---|
| Identify all TLS-enabled servers and load balancers from the inventory | scan + ask; report, Step 2. Links with no TLS at all are flagged by scan (plaintext URL schemes, `sslmode=disable`) and by the outbound check |
| Upgrade and configure them, where possible, to TLS 1.3 | probe (versions accepted); scan (protocol directives, min/max versions); tls-ssh.md |
| Enable PQC settings where available | probe (tests X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM512/768/1024 one by one); scan (group lists); tls-ssh.md snippets |
| Otherwise configure the strongest approved classical options (CNSA 1.0) | tls-ssh.md "CNSA 1.0 fallback profile"; probe (cnsa2: non-CNSA suites and curves) |
| Hybrid key exchange per **RFC 10024** | tls-ssh.md §1; hybrid group names and codepoints |
| Footnote: TLS 1.3 selects algorithms differently; **key establishment must be configured separately** | tls-ssh.md §1; scan flags explicit group lists |
| Remove weaker elliptic-curve and deprecated DH options (e.g. IKE groups 22–24) from cipher suite and key-exchange preferences | scan (weak groups in lists, DHE/dhparam, IKE groups); probe (cnsa2 curve check) |
| Validate the resulting server configuration and document the change | probe: run it before and after and keep both `probe.json` files; the report shows the latest result only, so the before/after comparison is done by people |
| Where TLS 1.3 is not possible, use TLS 1.2 with CNSA 1.0 | tls-ssh.md; probe (TLS 1.2 suite classes) |
| Record servers that cannot update to TLS 1.3 or 1.2 in the mitigation plan | guide: report, Step 6 |

## Action 3: stand up PQC Certificate Authorities and roots of trust

| Advisory statement | Covered by |
|---|---|
| Have updated infrastructure in place that can process the cryptography | guide: pki-signing.md §1 (PQC root with OpenSSL ≥ 3.5; HSM/KMS support check) |
| If you don't manage your own infrastructure, engage the provider on updated CAs and roots | ask: `certificate_issuers` in the context file (issuer, used for, PQ status), shown in report section 7 |
| Verify **RSA 3K or P-384 as the base size for roots** (2K only for legacy) | scan and probe add a note to any CA certificate below that size; pki-signing.md §1 |

## Action 4: replace or reconfigure certificates, PKI and code signing

| Advisory statement | Covered by |
|---|---|
| Review all X.509 certificates, CAs, trust chains, ICAM identities and other credentials | scan (certs, bundles, keystores, JWT, SAML, Kerberos, SSH keys); probe (chains); ask for the rest |
| Replace or reissue certificates on deprecated algorithms with approved and PQC algorithms as hardware allows | guide: decision table in pki-signing.md §2 |
| Re-sign software, firmware and update packages with the new algorithms | scan inventories signing processes; guide: pki-signing.md §6 |
| Install vendor software/firmware/update packages so systems recognize future updates signed with new certificates | guide: pki-signing.md §2 and §6; software-updates.md |
| Update configurations to remove references to old certificate chains or trust anchors | scan lists certificate references in configs and bundles; guide |
| Track which teams own each certificate or signing process | ask: `asset_owners` in the context file, shown in report section 7. The scan cannot know who renews a certificate |
| Include credentials that cannot be updated in the mitigation plan | guide: report, Step 6 |

## Action 5: update and upgrade software and firmware to enable PQC

| Advisory statement | Covered by |
|---|---|
| For each product, update software or firmware to enable PQC if available | scan (runtimes, base images, crypto libraries); software-updates.md §2–3; ask for appliance firmware |
| No updates available: contact vendors to assess PQC readiness | software-updates.md §4 (vendor questions) |
| Prioritize widely deployed products, internet-facing systems and shared infrastructure | guide |
| Apply the update in a test environment where possible, prior to production | guide: SKILL.md Action 5 and "Applying fixes" |
| After upgrading, configure the product to **exclusively** use the approved profile; no non-PQC defaults | guide: SKILL.md Action 5; scan/probe re-run confirms |
| Record products that cannot be upgraded as a risk; escalate to mitigation plans | guide: report, Step 6 |

## Action 6: triage non-upgradable systems and add live detection

| Advisory statement | Covered by |
|---|---|
| Identify remaining systems that cannot be configured or upgraded | guide: carried over from Actions 2, 4, 5 |
| Mitigation plan: product, affected algorithm, mission criticality, proposed path forward (POA&M, hardware refresh, or both) | ask: `mitigation` in the context file (system, owner, algorithm, criticality, interim, path, milestone, status), shown in report section 5 |
| Interim solution may be CNSA 1.0 algorithms | mitigation-detection.md §2; algorithms.md §2 |
| Apply isolation measures: segment the system or restrict the traffic path | mitigation-detection.md §3 |
| Deploy live traffic detection tuned to weak, legacy cryptography | mitigation-detection.md §4 (server logs, Zeek/Suricata, LB logs, scheduled probes, CI gate) |
| Use detection results to drive follow-on remediation and verify changes work | mitigation-detection.md §5 |
| Use the inventory and mitigation plans to prioritize future upgrades | people do this from report sections 3 to 5; the tool does not re-rank from the plan |

## Appendix tables

| Advisory content | Covered by |
|---|---|
| Table I, CNSA 2.0: AES-256, ML-KEM-1024, ML-DSA-87, SHA-384/512, LMS/XMSS, SHA-3 (hardware-internal only) | algorithms.md §1; `cnsa2` profile severities (incl. SHA-3 and SHA-256 notes) |
| Table II, CNSA 1.0: AES-256, ECDH/ECDSA P-384, SHA-384, DH ≥ 3072, RSA ≥ 3072 | algorithms.md §2; `cnsa2` profile treats these as interim |

## What the tooling cannot do (always say so in the report)

- It cannot see appliances, Wi-Fi controllers, HSMs, IdP consoles or SaaS settings unless their
  configs are in a repo or the user supplies them.
- It cannot determine owners, mission criticality or data lifetime; those come from the user.
- The probe tests servers and does not speak IKE. Outbound links are tested with
  `outbound_check.cjs` / `outbound_check.py`, which exist for Node and Python runtimes only; for
  other runtimes, check the TLS library version and probe the destination instead.
- It cannot read deployed secrets or environment values from a repository. A service URL's real
  scheme (for example plain `http://`) has to be confirmed in the running environment.
- Static findings are leads; triage decides what is real.
- It records evidence people supply (issuers, owners, plan, isolation, detection) but cannot verify it, and
  it cannot show that a change was applied, tested in staging, or confirmed by live traffic monitoring.
- "Open critical and high findings" is selected by severity. Which systems truly cannot be upgraded is a
  decision for people, recorded in the mitigation plan.
