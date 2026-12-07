# Action 2: TLS 1.3, hybrid key exchange, SSH and VPN configuration

## Contents
1. Principles
2. Web servers and proxies (nginx, Apache, HAProxy, Caddy, Traefik, Envoy, ingress-nginx)
3. Application runtimes as TLS servers or clients (Go, Node.js, Python, Java, .NET, Rust)
4. Managed platforms (CDN, load balancers, PaaS)
5. SSH
6. IPsec / VPN (6a. Wi-Fi)
7. Validation

Version facts change quickly. Confirm the library version on the actual host, and trust the probe
over documentation.

## 1. Principles

- **TLS 1.3 selects algorithms differently from TLS 1.2** (advisory footnote). A TLS 1.2 cipher suite
  names the key exchange, authentication, cipher and hash together. In TLS 1.3 the suite covers only
  the cipher and hash; **key establishment is configured separately** as "groups"/"curves", and
  signature algorithms separately again. So enabling PQC means changing the group setting
  (`ssl_ecdh_curve`, `Groups`, `curves`, `CurvePreferences`, `ecdhCurve`), not the cipher list.
- Hybrid key agreement for TLS 1.3 is specified in **RFC 10024** (per the advisory). The CNSA 2.0
  profile for TLS 1.3 is the IETF draft `draft-becker-cnsa2-tls-profile`.
- A hybrid group works only with **TLS 1.3** and only if **both** client and server support it. Check
  the server (probe) and also your outbound clients (runtime versions).
- PQ-by-default stacks: OpenSSL ≥ 3.5 (default group list starts with `X25519MLKEM768`), Go ≥ 1.24
  (`crypto/tls`), BoringSSL/Chrome, current Firefox, Apple OS 26 networking. With these, the simplest
  setup is **no explicit group list**. An explicit list that omits the hybrid turns PQ off.
- **CNSA 2.0 and hybrids are two different things.** The CNSA 2.0 suite is ML-KEM-1024, and the CNSA 2.0
  TLS profile selects it on its own (`MLKEM1024`). `SecP384r1MLKEM1024` is the RFC 10024 hybrid the advisory
  points to "if needing a hybrid key exchange". For NSS work, treat pure ML-KEM-1024 as the target and the
  P-384 hybrid as the option for interoperability; record which one is deployed.
- Keep a classical fallback after the hybrid (e.g. `X25519MLKEM768:X25519:…`) unless every client is
  known to support the hybrid. CNSA 2.0 deployments may go hybrid-only or pure ML-KEM-1024 once
  clients allow it.
- TLS 1.2 can never carry a PQ key exchange. Keep it only as a fallback, with ECDHE + AEAD suites.
- Group names: OpenSSL uses `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM1024`.
  Codepoints: 0x11EC, 0x11EB, 0x11ED, 0x0202.

## 2. Web servers and proxies

Check the TLS library first: `nginx -V 2>&1 | grep -i openssl`, `httpd -V`, `haproxy -vv | grep -i ssl`.
Without OpenSSL ≥ 3.5 (or an oqs-provider), the hybrid names below won't load. Upgrade the
package or base image first (Action 5).

**nginx**
```nginx
ssl_protocols TLSv1.2 TLSv1.3;
# Omit ssl_ecdh_curve to inherit OpenSSL 3.5+ defaults, or list the hybrid first:
ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;
ssl_ciphers ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305;
ssl_prefer_server_ciphers off;

# CNSA 2.0 profile
# ssl_protocols TLSv1.3;
# ssl_ecdh_curve SecP384r1MLKEM1024:secp384r1;
# ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384;
```
Validate with `nginx -t` and reload. Log the negotiated group with `$ssl_curve` (see mitigation-detection.md).

**CNSA 1.0 fallback profile** (the advisory's "strongest approved classical options", for servers
that can't do PQC yet, and for TLS 1.2 where TLS 1.3 isn't possible):
```nginx
ssl_protocols TLSv1.2 TLSv1.3;                      # TLSv1.2 only if clients require it
ssl_ecdh_curve secp384r1;                           # P-384 only; no X25519 / P-256
ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384;
ssl_ciphers ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384;
ssl_prefer_server_ciphers on;
# Certificate: ECDSA P-384 or RSA >= 3072, signed with SHA-384.
# No finite-field DHE suites: RFC 10015 forbids them in TLS 1.2, although CNSA 1.0 lists DH for general use.
```
The same choices apply on any server: AES-256-GCM, SHA-384, ECDHE on P-384, a P-384 or RSA ≥ 3072
certificate, and nothing weaker left enabled. Remove weaker elliptic curves and deprecated DH options from both the
cipher-suite and the key-exchange preferences.

**Apache httpd (mod_ssl)**
```apache
SSLProtocol -all +TLSv1.2 +TLSv1.3
SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:secp256r1:secp384r1
SSLCipherSuite ECDHE+AESGCM:ECDHE+CHACHA20
SSLHonorCipherOrder off
```

**HAProxy**
```haproxy
global
    ssl-default-bind-options ssl-min-ver TLSv1.2
    ssl-default-bind-curves X25519MLKEM768:X25519:P-256:P-384
    ssl-default-bind-ciphers ECDHE+AESGCM:ECDHE+CHACHA20
```
Remove `no-tlsv13` / `force-tlsv12`. Validate with `haproxy -c -f haproxy.cfg`.

**Caddy.** Caddy is built on Go's `crypto/tls`. Recent releases built with Go ≥ 1.24 negotiate
`X25519MLKEM768` by default. If a `tls { curves … }` block exists, add `x25519mlkem768` or remove the block.

**Traefik.** Also Go-based. Leave `curvePreferences` unset to get the Go default, or include
`X25519MLKEM768` in it. Set `minVersion: VersionTLS12`.

**Envoy.** Configure `ecdh_curves` in the TLS context. Envoy uses BoringSSL; check your release
notes for `X25519MLKEM768` support.

**Kubernetes ingress-nginx** (ConfigMap)
```yaml
ssl-protocols: "TLSv1.2 TLSv1.3"
ssl-ecdh-curve: "X25519MLKEM768:X25519:prime256v1"
```
This works only if the controller image's OpenSSL is ≥ 3.5. Check with
`kubectl exec <pod> -- openssl version`.

## 3. Application runtimes

| Runtime | Check | Notes |
|---|---|---|
| Go | `go version` / `go.mod` | ≥ 1.24: `crypto/tls` offers `X25519MLKEM768` by default when `Config.CurvePreferences` is nil. If you set `CurvePreferences`, include `tls.X25519MLKEM768`. `GODEBUG=tlsmlkem=0` disables it, so make sure it isn't set. Newer releases may add more hybrids: `go doc crypto/tls.CurveID`. |
| Node.js | `node -p process.versions.openssl` | TLS uses the bundled OpenSSL. With ≥ 3.5, `ecdhCurve: 'auto'` (default) uses OpenSSL defaults. When setting `ecdhCurve`, put `X25519MLKEM768` first. Set `minVersion: 'TLSv1.2'`. |
| Python | `python3 -c "import ssl;print(ssl.OPENSSL_VERSION)"` | `ssl` uses the linked OpenSSL's defaults. Newer Pythons expose `SSLSocket.group()` to see the negotiated group. Python services usually sit behind a proxy, so fix the proxy. |
| Java | `java -version` | JDK 24+ provides ML-KEM/ML-DSA APIs (JEP 496/497). Hybrid TLS groups in JSSE came later; check your JDK's release notes for `X25519MLKEM768` in `jdk.tls.namedGroups`. Bouncy Castle JSSE is an alternative. |
| .NET | `dotnet --info` | `SslStream` uses the OS TLS stack (SChannel / OpenSSL / Apple), so PQ support follows the OS. .NET 10 adds `MLKem`/`MLDsa` types for application crypto. |
| Rust | `cargo tree -i rustls` | rustls with the aws-lc-rs provider offers `X25519MLKEM768` in recent 0.23.x releases. `ring` has no PQ. |
| iOS/macOS | deployment target | Apple OS 26 networking (URLSession/Network.framework) negotiates hybrid PQ TLS by default; CryptoKit adds ML-KEM/ML-DSA. Older OS targets won't. |
| Android | `minSdk` | Uses Conscrypt/BoringSSL. PQ support depends on the OS/Conscrypt version; verify with a packet capture. |
| Flutter/Dart | `flutter --version` | `dart:io` uses the BoringSSL bundled in the Dart SDK. Check the SDK version or use platform HTTP clients (cupertino_http/cronet_http) to inherit OS support. |

## 4. Managed platforms

Many apps terminate TLS at a CDN, load balancer or PaaS, so the fix is a console or API setting
rather than code. Always probe the public hostname afterwards.

- **Cloudflare:** hybrid PQ is offered to visitors by default. Check the zone's minimum TLS version
  (raise it to 1.2) and whether origin connections use PQ.
- **AWS (CloudFront, ALB/NLB, API Gateway):** pick a TLS security policy that includes TLS 1.3 and
  PQ (policy names containing `PQ`) and a minimum of TLS 1.2. Check current policy names in the console/CLI.
- **Google Cloud LB, Azure Front Door/App Gateway, Vercel, Netlify, Fly.io, Render, Heroku:** check
  the provider's docs and probe. If PQ isn't offered yet, record the provider in the mitigation plan
  with its roadmap.
- **Databases / message brokers (managed):** client↔server TLS matters too. Check the provider's TLS
  versions and whether your client library can do TLS 1.3.

## 5. SSH (OpenSSH)

- OpenSSH 9.0 added `sntrup761x25519-sha512` (default), 9.9 added `mlkem768x25519-sha256`, and 10.0
  made `mlkem768x25519-sha256` the default. Recent versions warn when a non-PQ KEX is used.
- `sshd_config` (only needed if you override defaults):
```
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org
HostKey /etc/ssh/ssh_host_ed25519_key
```
- Remove `diffie-hellman-group1-sha1`, `diffie-hellman-group14-sha1`, `ssh-dss` and `ssh-rsa` (SHA-1),
  plus CBC/3DES/arcfour ciphers.
- Validate: `sshd -T | grep -i kex`, `ssh -Q kex`, `ssh -v host 2>&1 | grep 'kex: algorithm'`, and
  `probe_endpoint.py ssh://host`.
- Libraries (paramiko, golang.org/x/crypto/ssh, ssh2, JSch, phpseclib) have their own KEX lists.
  Check that they offer a PQ hybrid when talking to hardened servers.

## 6. IPsec / VPN

- IKEv2 can add ML-KEM through "additional key exchanges" (RFC 9370). strongSwan 6.x supports
  ML-KEM, e.g. a proposal such as `aes256gcm16-prfsha384-ecp384-ke1_mlkem1024` (CNSA-leaning). Check
  your vendor's syntax and support.
- Remove deprecated DH groups, including IKE groups 22–24 (called out by the advisory), groups 1, 2
  and 5, and any MODP group below 3072 for CNSA. The scanner reads strongSwan/libreswan proposals
  (`ike=`, `esp=`, `proposals =`) and `dh-group N` lines when the config is in a repo. For
  appliances, ask for the configured proposals (see infrastructure-inventory.md). The probe does
  not speak IKE.
- WireGuard is Curve25519-only. A pre-shared key layered on top (e.g. established through a PQ
  exchange such as Rosenpass) adds quantum resistance.

## 6a. Wi-Fi

No post-quantum Wi-Fi standard exists yet, so Wi-Fi is an inventory-and-contain item:

- Record each network's mode: WPA2/WPA3, PSK / SAE / Enterprise, EAP method, cipher, firmware.
- Remove WEP, WPA1/TKIP and open networks. Turn on management frame protection (`ieee80211w=2`).
- For CNSA environments use **WPA3-Enterprise 192-bit mode** (`WPA-EAP-SUITE-B-192`, GCMP-256,
  EAP-TLS with P-384 or RSA ≥ 3072 certificates): it is the CNSA 1.0 suite and the interim target.
- Treat Wi-Fi as untrusted transport for long-lived secrets: carry them inside PQ-hybrid TLS or a
  PQ-protected VPN. List the networks in the mitigation plan with the vendor's roadmap.

## 7. Validation

- `probe_endpoint.py host` gives TLS versions, PQ group support (it tests each group individually),
  legacy suites and the certificate chain.
- `outbound_check.cjs` (Node) or `outbound_check.py` (Python), run inside the deployed runtime,
  shows what your app negotiates with each service it calls: `plaintext`, `hybrid` or `pq`,
  `hybrid-available` (the server has a PQ group but this connection was classical),
  `classical-server` (the provider refused every PQ group) or `classical-client` (your runtime's
  OpenSSL is older than 3.5). Each connection is judged from its own protocol, cipher and group.
  `error` with a note about post-quantum groups means the server accepts only groups the runtime
  does not offer by default. Use `env:VAR_NAME` targets so hosts and credentials are never printed.
  To run it in a container without copying files, pipe it in, for example
  `fly ssh console -C "node -" < outbound_check.cjs` or `kubectl exec -i POD -- node - env:DATABASE_URL < outbound_check.cjs`
  (check how your platform passes stdin and arguments).
- `openssl s_client -connect host:443 -groups X25519MLKEM768 </dev/null` (OpenSSL ≥ 3.5): look for
  the negotiated group line.
- Chrome DevTools, Security panel: the connection's key exchange shows `X25519MLKEM768` when PQ is in use.
- Packet capture: Wireshark filter `tls.handshake.extensions_supported_group == 0x11ec` shows clients
  offering the hybrid. Use this to check your own outbound clients.
- Record a before/after table per endpoint in the report.
