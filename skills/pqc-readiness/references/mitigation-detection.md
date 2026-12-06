# Action 6: mitigation plan, isolation and live detection

## Contents
1. Mitigation plan / POA&M
2. Interim measures
3. Isolation patterns
4. Live detection of weak cryptography
5. Closing the loop

## 1. Mitigation plan / POA&M

Every system that can't be configured or upgraded right now gets an entry. Start with the
highest-use, highest-impact systems. The advisory asks for: product, affected algorithm, mission
criticality, and proposed path forward (plan of action and milestones, hardware refresh, or both).

| # | Product / system (version) | Owner | Affected algorithm & use | Mission criticality | Data lifetime / exposure | Why it can't be fixed now | Interim measure | Path forward (POA&M / refresh / both) | Milestone date | Status |
|---|---|---|---|---|---|---|---|---|---|---|
| 1 | Legacy payments gateway appliance (fw 4.2) | Platform team | TLS 1.2 only, RSA key transport | High | Card data, internet-facing | Vendor has no TLS 1.3 firmware | PQ-capable reverse proxy in front; restrict source IPs | Vendor questionnaire sent; hardware refresh | Q3 next year | Open |

Tips:
- Criticality and data lifetime together drive the order. A low-traffic system that carries
  secrets valid for 10+ years outranks a busy one that carries ephemeral data.
- Give every entry a named owner and a date. An entry without both is not a plan.
- Review the list on a schedule (e.g. quarterly) and after each vendor release.

## 2. Interim measures

- **CNSA 1.0 algorithms** where CNSA 2.0 isn't possible: AES-256, ECDH/ECDSA P-384, SHA-384,
  RSA/DH ≥ 3072 (see algorithms.md §2).
- Strongest classical configuration available: TLS 1.2 with ECDHE + AES-256-GCM only; no RSA key
  transport; no CBC/3DES/RC4; no SHA-1.
- Reduce what's worth harvesting: shorter data retention, an application-layer encryption wrapper
  for the most sensitive fields (symmetric keys from a KMS), shorter session and token lifetimes.

## 3. Isolation patterns

- **PQ terminator in front:** place a reverse proxy/load balancer that supports TLS 1.3 + hybrid
  groups in front of the legacy server, and keep the legacy hop on a private segment.
- **Segment and restrict:** separate VLAN/VPC/security group; allow-list the few sources that need
  access; remove public exposure.
- **Tunnel:** carry legacy protocols inside a PQ-protected tunnel (IKEv2 with ML-KEM, SSH with
  `mlkem768x25519-sha256`, WireGuard with a PQ-derived pre-shared key).
- **Decommission paths:** retire unused listeners, old API versions and admin interfaces that only
  exist for legacy clients.

## 4. Live detection of weak cryptography

Static scans show what code *could* do; live detection shows what is actually negotiated, including
by clients you don't control.

**nginx.** Log protocol, cipher and group per request:
```nginx
log_format pqc '$remote_addr [$time_local] "$host" $ssl_protocol $ssl_cipher $ssl_curve';
access_log /var/log/nginx/pqc.log pqc;
```
`$ssl_curve` is the negotiated group. Count how many connections use `X25519MLKEM768` versus classical
groups, and alert on `TLSv1`, `TLSv1.1` or non-AEAD ciphers. `$ssl_curves` lists what each client
offered, which shows client readiness before you tighten anything.

**Apache.** `CustomLog logs/ssl.log "%h %{SSL_PROTOCOL}x %{SSL_CIPHER}x"`.

**HAProxy.** Add `%[ssl_fc_protocol]` and `%[ssl_fc_cipher]` to the log format (newer versions
expose the negotiated curve too).

**Cloud load balancers / CDNs.** Access logs include TLS protocol and cipher fields (e.g. AWS ALB
`ssl_protocol`, `ssl_cipher`; Cloudflare log fields for client SSL protocol/cipher). Query them for
legacy versions.

**Network sensors.**
- Zeek `ssl.log`: `version`, `cipher`, `curve` fields. Aggregate by server to find classical-only
  or legacy endpoints, including ones missing from the inventory.
- Suricata: TLS event logging (`tls.version`, JA3/JA4 fingerprints) with rules alerting on SSLv3/TLS 1.0/1.1.
- Wireshark/tshark spot checks: `tls.handshake.extensions_supported_group == 0x11ec` (client offers
  X25519MLKEM768), and the negotiated version in the ServerHello (`tls.handshake.version`, or the `supported_versions`
  extension for TLS 1.3). Do not use the record-layer version: TLS 1.3 sends 0x0301 or 0x0303 there for
  compatibility.
- SSH: Zeek `ssh.log` (`kex_alg`, `host_key_alg`, `cipher_alg`), or `ssh -v` from clients.

**Scheduled probing.** Run `probe_endpoint.py` against the endpoint list on a schedule (cron/CI) and
diff the JSON. This catches regressions after deployments or provider changes.

**CI gate.** `python3 -I crypto_scan.py . --fail-on high --json scan.json` in the pipeline stops new
weak crypto from being merged. Start with `--fail-on critical` if the baseline is noisy.

## 5. Closing the loop

The advisory asks to **use detection results to drive follow-on remediation and verify that
changes are having the intended effect**:

- After each change in Actions 2–5, check the detection data: did legacy versions disappear, and
  did the hybrid share of connections rise?
- Endpoints or clients that show up in logs but not in the inventory go back into Action 1.
- Feed the inventory and mitigation plan into upgrade and procurement planning.
