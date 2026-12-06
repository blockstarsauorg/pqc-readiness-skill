# Action 1: inventory of systems the scanner cannot see

The advisory's inventory covers **internet-facing and internal systems that use cryptography,
including TLS, IPsec, SSH, PKI/certificates, code signing, Wi-Fi, and identity credentials**. A code
scan sees only what is in repositories. Much of the rest lives in appliances, consoles and managed
services. Use this worksheet to collect it from the user and record each area under `external_systems` in
`pqc-readiness/context.json` (see `report-template.md`), with status *Covered*, *Not applicable*,
*Out of scope* or *Unverified*. Don't leave an area out.

Ask only about categories that plausibly exist for this organization. A small app team may have no
Wi-Fi controllers or HSMs of its own; record "not applicable" with one line of reason.

## What to record for every system (advisory wording)

- Product: make / model / patch level (software or firmware version)
- Owner (team or person)
- Where the algorithms are operationally used
- Algorithms for **key establishment**, **signatures**, **certificates**, with parameters
- Flags: data needing long-term protection · mission critical · internet-facing · widely depended on

## Worksheet by category

| Category | Typical systems | Questions to ask / where to look | Scanner or probe help |
|---|---|---|---|
| **TLS** | Web servers, reverse proxies, load balancers, CDNs, API gateways, service mesh, mail (SMTP/IMAP STARTTLS), LDAPS, database and broker listeners | Which hostnames and ports terminate TLS? Which platform terminates it? Min TLS version and security policy names? | Probe each `host:port`; scanner parses nginx/Apache/HAProxy/Caddy/Traefik/OpenSSL/ingress configs |
| **IPsec / VPN** | Site-to-site tunnels, remote-access VPN, cloud VPN gateways, SD-WAN, WireGuard | IKE version, encryption/integrity/PRF, **DH groups** (any of 1, 2, 5, 22, 23, 24?), PFS group, vendor and firmware, PQ support (RFC 9370 / ML-KEM) or roadmap | Scanner parses strongSwan/libreswan proposals, `dh-group N` lines and WireGuard peers when the config files are in a repo; otherwise ask for the proposals |
| **SSH** | Servers, bastions, network device management, git hosting, SFTP, automation keys | OpenSSH or vendor version, KEX list, host-key types, user/deploy key types and ages | `probe_endpoint.py ssh://host`; scanner parses `sshd_config` and finds keys |
| **PKI / certificates** | Public CAs, internal CAs (AD CS, Vault, step-ca, mesh CA), trust stores, mTLS, client/device certs, S/MIME | Who issues each cert? Root and issuing CA key sizes (advisory: RSA-3072 or P-384 base for roots)? Validity, renewal automation, pinning? | Scanner reads cert files and flags CA certs below the base size; probe reads served chains |
| **Code signing** | App/OS package signing, firmware and bootloader signing, container image signing, installer/updater signing, CI release keys | What is signed, with which key type, where is the key (HSM, CI secret, laptop), who owns the process, how do devices get new trust anchors? | Scanner inventories signing commands/configs (signtool, codesign, jarsigner, apksigner, cosign, gpg, rpm, Gradle `signingConfigs`) |
| **Wi-Fi** | Access points, controllers, guest and IoT networks | WPA2 or WPA3? PSK, SAE or Enterprise (EAP method)? **WPA3-Enterprise 192-bit mode** (the CNSA 1.0 suite) available? TKIP/WEP anywhere? Firmware version? | Scanner parses `hostapd` / `wpa_supplicant` configs if present. There is no PQ Wi-Fi standard yet, so record the interim posture and rely on PQ TLS/VPN above it |
| **Identity credentials (ICAM)** | SSO/IdP (SAML, OIDC), Active Directory / Kerberos, smart cards / PIV / CAC, FIDO2 / passkeys, MFA tokens, service accounts, API keys, device identities | Token and assertion signing algorithms and key sizes; SAML encryption (RSA key transport?); Kerberos enctypes (RC4/DES off?); PKINIT; smart-card certificate algorithms; IdP vendor roadmap | Scanner finds JWT algorithms, SAML XML-DSig/XML-Enc algorithm URIs, Kerberos enctypes in `krb5.conf` |
| **Data at rest and key management** | KMS/HSM keys, database/disk/backup encryption, envelope encryption, archives | Any asymmetric key wrapping (RSA/ECC) protecting long-lived data? AES-256? HSM/KMS support for ML-KEM/ML-DSA? | Scanner flags RSA key transport and KMS SDK use in code |
| **Network and security appliances** | Firewalls, routers, switches, WAF, proxies, MDM, printers, OT/IoT | Management-plane TLS/SSH versions, firmware version and support end date, PQ roadmap | Probe management interfaces you are authorized to test |
| **Email and DNS** | DKIM keys, S/MIME, DNSSEC, MTA-STS | Key types and sizes (DKIM RSA-1024 still appears), rotation | Manual: `dig +short TXT selector._domainkey.domain`, DNSSEC algorithm numbers |
| **Third parties / SaaS** | Payment, auth, messaging, storage, analytics providers | Which provider terminates crypto for you, and what is its PQ roadmap? | Probe their endpoints only if they are yours to test; otherwise record as provider-controlled |

## Useful one-liners (run only on systems the user owns)

```bash
# TLS: what a listener really negotiates
python3 -I scripts/probe_endpoint.py host:443 mail.example.com:993 ldap.example.com:636
# SSH
python3 -I scripts/probe_endpoint.py ssh://bastion.example.com
ssh -Q kex; sshd -T | grep -Ei 'kex|hostkeyalg|ciphers|macs'
# IPsec (strongSwan)
swanctl --list-conns; swanctl --list-sas        # proposals in use
# Kerberos
klist -e                                        # enctypes of current tickets
# Wi-Fi (Linux AP / client)
grep -E '^(wpa|wpa_key_mgmt|rsn_pairwise|ieee80211w)=' /etc/hostapd/hostapd.conf
# Certificates on disk
openssl x509 -in cert.pem -noout -subject -issuer -enddate -text | grep -E 'Subject:|Issuer:|Not After|Public-Key|Signature Algorithm'
```

## Prioritizing

Per the advisory, use the finished inventory to **remediate flagged systems first**: those with
long-term-sensitive data that are mission critical, internet-facing, or widely depended on. For
automated discovery at scale, the advisory points to the CISA/NSA/NIST "Strategy for Migrating to
Automated Post-Quantum Cryptography Discovery and Inventory Tools".
