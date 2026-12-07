#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The pqc-readiness-skill Authors
"""Probe live TLS and SSH endpoints for post-quantum readiness (Actions 2 and 4 of the NSA advisory).

TLS (default port 443):
  * which TLS versions are accepted (1.0 / 1.1 / 1.2 / 1.3)
  * whether hybrid/PQ key-exchange groups are supported (X25519MLKEM768, SecP256r1MLKEM768,
    SecP384r1MLKEM1024, MLKEM1024 ...) and which group the server picks
  * whether TLS 1.2 still accepts RSA key transport or 3DES/RC4 suites
  * certificate chain key types, sizes and signature algorithms

  Group support is tested with a hand-built ClientHello that offers one group and an empty
  key_share, so the server answers with a HelloRetryRequest naming the group (supported) or an
  alert (not supported). This needs no PQC support in the local OpenSSL.

SSH (port 22 or ssh://host): reads the server's KEXINIT and classifies KEX, host-key, cipher and
MAC algorithms (e.g. mlkem768x25519-sha256, sntrup761x25519-sha512).

Usage:
  probe_endpoint.py example.com api.example.com:8443 ssh://git.example.com [--profile cnsa2]
                    [--json out.json] [--md out.md] [--timeout 8]

Only probe endpoints you own or are authorized to test. Each probe is a handful of ordinary
handshakes; nothing is sent after the handshake.
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import socket
import ssl
import struct
import sys
from urllib.parse import urlparse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pqc_common  # noqa: E402
from pqc_common import (  # noqa: E402
    RANK, TLS_GROUP_IDS, assess_certificate, find_openssl, ssh_alg_severity, worst, x509_info,
)

HRR_RANDOM = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")
TLS13_SUITES = [0x1301, 0x1302, 0x1303]
TLS12_ECDHE = [0xC02C, 0xC030, 0xC02B, 0xC02F, 0xCCA9, 0xCCA8, 0xC024, 0xC028, 0xC023, 0xC027,
               0xC00A, 0xC014, 0xC009, 0xC013, 0x009F, 0x009E]
TLS12_STATIC_RSA = [0x009D, 0x009C, 0x003D, 0x003C, 0x0035, 0x002F]
TLS12_NON_CNSA1 = [0xC02B, 0xC02F, 0xCCA9, 0xCCA8, 0xC023, 0xC027, 0xC009, 0xC013, 0x009E,   # AES-128 / ChaCha / CBC
                   0xC024, 0xC028, 0xC00A, 0xC014]                                             # AES-256 in CBC mode
TLS12_WEAK = [0x000A, 0xC012, 0xC008, 0x0005, 0x0004, 0x0016]
LEGACY_SUITES = [0xC014, 0xC013, 0xC00A, 0xC009, 0x0035, 0x002F, 0x000A]
SUITE_NAMES = {
    0x1301: "TLS_AES_128_GCM_SHA256", 0x1302: "TLS_AES_256_GCM_SHA384", 0x1303: "TLS_CHACHA20_POLY1305_SHA256",
    0xC02C: "ECDHE-ECDSA-AES256-GCM-SHA384", 0xC030: "ECDHE-RSA-AES256-GCM-SHA384",
    0xC02B: "ECDHE-ECDSA-AES128-GCM-SHA256", 0xC02F: "ECDHE-RSA-AES128-GCM-SHA256",
    0xCCA9: "ECDHE-ECDSA-CHACHA20-POLY1305", 0xCCA8: "ECDHE-RSA-CHACHA20-POLY1305",
    0xC024: "ECDHE-ECDSA-AES256-SHA384", 0xC028: "ECDHE-RSA-AES256-SHA384", 0xC023: "ECDHE-ECDSA-AES128-SHA256",
    0xC027: "ECDHE-RSA-AES128-SHA256", 0xC00A: "ECDHE-ECDSA-AES256-SHA", 0xC014: "ECDHE-RSA-AES256-SHA",
    0xC009: "ECDHE-ECDSA-AES128-SHA", 0xC013: "ECDHE-RSA-AES128-SHA", 0x009F: "DHE-RSA-AES256-GCM-SHA384",
    0x009E: "DHE-RSA-AES128-GCM-SHA256", 0x009D: "AES256-GCM-SHA384 (RSA kx)", 0x009C: "AES128-GCM-SHA256 (RSA kx)",
    0x003D: "AES256-SHA256 (RSA kx)", 0x003C: "AES128-SHA256 (RSA kx)", 0x0035: "AES256-SHA (RSA kx)",
    0x002F: "AES128-SHA (RSA kx)", 0x000A: "DES-CBC3-SHA", 0xC012: "ECDHE-RSA-DES-CBC3-SHA",
    0xC008: "ECDHE-ECDSA-DES-CBC3-SHA", 0x0005: "RC4-SHA", 0x0004: "RC4-MD5", 0x0016: "DHE-RSA-DES-CBC3-SHA",
}
SIGALGS = [0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0807, 0x0808,
           0x0904, 0x0905, 0x0906, 0x0203, 0x0201]
PQ_GROUPS = [0x11EC, 0x11EB, 0x11ED, 0x0200, 0x0201, 0x0202]
CLASSIC_GROUPS = [0x001D, 0x0017, 0x0018]
# secp521r1, x448 and every finite-field group: tested one by one. All of them are in the first offer too,
# so a server that has TLS 1.3 with only one of these is not mistaken for a server without TLS 1.3.
EXTRA_GROUPS = [0x0019, 0x001E, 0x0100, 0x0101, 0x0102, 0x0103, 0x0104]
VERSION_NAMES = {0x0300: "SSLv3", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2", 0x0304: "TLS 1.3"}
ALERTS = {40: "handshake_failure", 47: "illegal_parameter", 70: "protocol_version", 71: "insufficient_security",
          80: "internal_error", 112: "unrecognized_name", 109: "missing_extension", 50: "decode_error"}


def _ext(t: int, data: bytes) -> bytes:
    return struct.pack("!HH", t, len(data)) + data


def _u16list(vals, lenbytes=2) -> bytes:
    body = b"".join(struct.pack("!H", v) for v in vals)
    return (struct.pack("!H", len(body)) if lenbytes == 2 else bytes([len(body)])) + body


def build_client_hello(host: str, suites, groups, tls13: bool, legacy_version=0x0303) -> bytes:
    exts = b""
    try:
        socket.inet_pton(socket.AF_INET6 if ":" in host else socket.AF_INET, host)
        is_ip = True
    except OSError:
        is_ip = False
    if not is_ip:
        name = host.encode("idna")
        entry = b"\x00" + struct.pack("!H", len(name)) + name
        exts += _ext(0x0000, struct.pack("!H", len(entry)) + entry)
    exts += _ext(0x000A, _u16list(groups))
    exts += _ext(0x000B, b"\x01\x00")
    exts += _ext(0x000D, _u16list(SIGALGS))
    exts += _ext(0x0017, b"")
    exts += _ext(0xFF01, b"\x00")
    if tls13:
        exts += _ext(0x002B, _u16list([0x0304], lenbytes=1))
        exts += _ext(0x002D, b"\x01\x01")
        exts += _ext(0x0033, b"\x00\x00")  # empty client_shares -> server must HRR with its pick
    body = struct.pack("!H", legacy_version) + os.urandom(32) + b"\x20" + os.urandom(32)
    body += _u16list(suites) + b"\x01\x00" + struct.pack("!H", len(exts)) + exts
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16" + struct.pack("!H", 0x0301) + struct.pack("!H", len(hs)) + hs


def _recv_exact(s: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed")
        buf += chunk
    return buf


def raw_hello(host, port, timeout, suites, groups, tls13, legacy_version=0x0303) -> dict:
    """Send one ClientHello; return the server's first response, parsed."""
    try:
        s = socket.create_connection((host, port), timeout=timeout)
    except OSError as e:
        return {"result": "error", "error": str(e)}
    try:
        with s:
            s.sendall(build_client_hello(host, suites, groups, tls13, legacy_version))
            hdr = _recv_exact(s, 5)
            ctype, _ver, length = hdr[0], struct.unpack("!H", hdr[1:3])[0], struct.unpack("!H", hdr[3:5])[0]
            payload = _recv_exact(s, length)
    except (OSError, ConnectionError) as e:
        return {"result": "no_response", "error": str(e)}   # connected, but server dropped/ignored the hello
    if ctype == 21 and len(payload) >= 2:
        return {"result": "alert", "alert": ALERTS.get(payload[1], str(payload[1]))}
    if ctype != 22 or not payload or payload[0] != 2:
        return {"result": "unexpected", "content_type": ctype}
    p = payload[4:]
    out = {"result": "server_hello", "version": struct.unpack("!H", p[0:2])[0]}
    is_hrr = p[2:34] == HRR_RANDOM
    sid_len = p[34]
    off = 35 + sid_len
    out["cipher"] = struct.unpack("!H", p[off:off + 2])[0]
    off += 3
    if off + 2 <= len(p):
        ext_len = struct.unpack("!H", p[off:off + 2])[0]
        off += 2
        end = min(off + ext_len, len(p))
        while off + 4 <= end:
            et, el = struct.unpack("!HH", p[off:off + 4])
            ed = p[off + 4: off + 4 + el]
            if et == 0x002B and len(ed) >= 2:
                out["version"] = struct.unpack("!H", ed[:2])[0]
            if et == 0x0033 and len(ed) >= 2:
                out["group"] = struct.unpack("!H", ed[:2])[0]
            off += 4 + el
    out["hrr"] = is_hrr
    return out


def group_name(gid: int) -> str:
    return TLS_GROUP_IDS.get(gid, f"0x{gid:04x}")


def probe_tls(host: str, port: int, timeout: float, profile: str, openssl: str | None, legacy: bool) -> dict:
    res = {"target": f"{host}:{port}", "type": "tls", "profile": profile, "findings": [], "groups": {}, "versions": {}, "chain": []}
    F = res["findings"]

    def add(sev, what, note, action=2):
        F.append({"severity": sev, "what": what, "note": note, "action": action})

    # --- TLS 1.3 + group support
    pref = raw_hello(host, port, timeout, TLS13_SUITES, PQ_GROUPS + CLASSIC_GROUPS + EXTRA_GROUPS, True)
    if pref.get("result") == "error":
        res["error"] = pref["error"]
        res["inconclusive"] = True
        add("info", "unreachable", f"Could not connect: {pref['error']}. Nothing was tested on this endpoint.")
        return res
    tls13 = pref.get("result") == "server_hello" and pref.get("version") == 0x0304
    tls13_unknown = pref.get("result") in ("no_response", "unexpected")     # no clear answer either way
    res["versions"]["TLS 1.3"] = None if tls13_unknown else tls13
    if tls13:
        picked = group_name(pref["group"]) if "group" in pref else "?"
        res["preferred_group_when_pq_offered_first"] = picked
        rev = raw_hello(host, port, timeout, TLS13_SUITES, CLASSIC_GROUPS + EXTRA_GROUPS + PQ_GROUPS, True)
        if rev.get("group") is not None:
            res["preferred_group_when_classical_offered_first"] = group_name(rev["group"])
        untested = []
        for gid in PQ_GROUPS + CLASSIC_GROUPS + EXTRA_GROUPS:
            r = raw_hello(host, port, timeout, TLS13_SUITES, [gid], True)
            if r.get("result") in ("error", "no_response", "unexpected"):
                res["groups"][group_name(gid)] = None                      # could not be determined
                untested.append(group_name(gid))
            else:
                res["groups"][group_name(gid)] = bool(r.get("result") == "server_hello" and r.get("group") == gid)
        if untested:
            add("info", "Some groups could not be tested", "No clear answer for: " + ", ".join(untested) + ".")
        pq = [g for g, ok in res["groups"].items() if ok and ("MLKEM" in g)]
        if not pq and any(res["groups"].get(group_name(g)) is None for g in PQ_GROUPS):
            add("info", "PQ group support not determined", "The server did not answer every PQ group test; run the probe again.")
        elif not pq:
            fix = "SecP384r1MLKEM1024" if profile == "cnsa2" else "X25519MLKEM768"
            add("high", "No hybrid/PQ TLS group", f"Key exchange is classical only (harvest-now-decrypt-later). Enable {fix}.")
        elif profile == "cnsa2" and not any("1024" in g for g in pq):
            add("low", f"PQ groups: {', '.join(pq)}", "Hybrid supported, but CNSA 2.0 requires ML-KEM-1024 (SecP384r1MLKEM1024).")
        elif profile == "cnsa2" and "MLKEM1024" not in pq:
            # the same answer the static scan gives for this configuration
            add("low", f"PQ groups: {', '.join(pq)}",
                "Hybrid per RFC 10024; the CNSA 2.0 TLS profile itself selects pure ML-KEM-1024 (MLKEM1024).")
        else:
            add("ok", f"PQ groups: {', '.join(pq)}", f"Server picks {picked} when a PQ group is offered first.")
        if profile == "cnsa2":
            # CNSA: only P-384 as classical fallback, and only TLS_AES_256_GCM_SHA384.
            non = [g for g in ("x25519", "x448", "secp256r1", "secp521r1", "ffdhe2048") if res["groups"].get(g)]
            if non:
                add("medium", f"Non-CNSA groups accepted: {', '.join(non)}",
                    "CNSA 1.0 allows only P-384 (secp384r1) as the classical fallback; remove weaker curves.")
            other = raw_hello(host, port, timeout, [0x1301, 0x1303], PQ_GROUPS + CLASSIC_GROUPS, True)
            if other.get("result") == "server_hello":
                add("medium", "Non-CNSA TLS 1.3 suite accepted",
                    f"{SUITE_NAMES.get(other.get('cipher'), '')}: CNSA requires TLS_AES_256_GCM_SHA384 only.")
    elif tls13_unknown:
        res["inconclusive"] = True
        add("info", "TLS 1.3 support not determined", "The server gave no clear answer to the TLS 1.3 test handshake "
            f"({pref.get('error') or pref.get('result')}); this is not evidence that TLS 1.3 is unsupported.")
    else:
        add("high", "TLS 1.3 not supported", "PQ hybrid key exchange requires TLS 1.3.")

    # --- TLS 1.2 and below. Each probe offers one class of suites; a ServerHello means "accepted".
    def accepted(r, ver):
        return r.get("result") == "server_hello" and r.get("version") == ver

    r12 = raw_hello(host, port, timeout, TLS12_ECDHE, CLASSIC_GROUPS, False)
    rr = raw_hello(host, port, timeout, TLS12_STATIC_RSA, CLASSIC_GROUPS, False)
    rw = raw_hello(host, port, timeout, TLS12_WEAK, CLASSIC_GROUPS, False)
    def silent(r):
        return r.get("result") in ("error", "no_response", "unexpected")

    if all(silent(r) for r in (r12, rr, rw)):
        res["versions"]["TLS 1.2"] = None            # no answer: not tested, which is different from "not accepted"
        add("info", "TLS 1.2 support not determined", "The server gave no clear answer to the TLS 1.2 test handshakes.")
    elif any(accepted(r, 0x0303) for r in (r12, rr, rw)):
        res["versions"]["TLS 1.2"] = True
    elif any(silent(r) for r in (r12, rr, rw)):
        res["versions"]["TLS 1.2"] = None            # some tests refused, some never answered: not a clear "no"
        add("info", "TLS 1.2 support not determined", "Some TLS 1.2 test handshakes got no answer; run the probe again.")
    else:
        res["versions"]["TLS 1.2"] = False
    if accepted(r12, 0x0303):
        res["tls12_cipher"] = SUITE_NAMES.get(r12.get("cipher"), f"0x{r12.get('cipher', 0):04x}")
        if res["tls12_cipher"].startswith("DHE-"):
            add("medium", "TLS 1.2 picks a finite-field DHE suite",
                f"{res['tls12_cipher']}: RFC 10015 forbids finite-field DHE in TLS 1.2. Prefer ECDHE suites.")
        else:
            add("info", "TLS 1.2 enabled", f"Picks {res['tls12_cipher']}. Acceptable as a fallback; TLS 1.2 can never use PQ hybrids.")
    if accepted(rr, 0x0303):
        add("high", "TLS 1.2 RSA key transport accepted",
            f"{SUITE_NAMES.get(rr.get('cipher'), '')}: no forward secrecy; recorded traffic decryptable with the key.")
    if accepted(rw, 0x0303):
        add("critical", "Broken TLS 1.2 cipher accepted", SUITE_NAMES.get(rw.get("cipher"), "3DES/RC4"))
    if profile == "cnsa2" and res["versions"]["TLS 1.2"]:
        rn = raw_hello(host, port, timeout, TLS12_NON_CNSA1, CLASSIC_GROUPS, False)
        if accepted(rn, 0x0303):
            add("medium", "TLS 1.2 accepts non-CNSA 1.0 suites",
                f"{SUITE_NAMES.get(rn.get('cipher'), '')}: where TLS 1.2 must stay, allow only ECDHE with AES-256-GCM-SHA384 (RFC 10015 rules out finite-field DHE).")
    if legacy:
        seen, answered, unanswered = set(), False, False
        for ver in (0x0302, 0x0301):
            r = raw_hello(host, port, timeout, LEGACY_SUITES + TLS12_WEAK, CLASSIC_GROUPS, False, legacy_version=ver)
            answered = answered or not silent(r)
            unanswered = unanswered or silent(r)
            got = r.get("version") if r.get("result") == "server_hello" else None
            if got and got <= 0x0302:   # server may answer a 1.1 hello with 1.0; record what it actually chose
                seen.add(got)
        for ver, name in ((0x0302, "TLS 1.1"), (0x0301, "TLS 1.0"), (0x0300, "SSLv3")):
            # "not accepted" is only claimed when every legacy test got a clear answer
            res["versions"][name] = True if ver in seen else (None if unanswered or not answered else False)
            if ver in seen:
                add("critical", f"{name} accepted", "Disable everything below TLS 1.2.")

    # --- certificate chain (full handshake via the local TLS stack)
    # First attempt verifies normally. Only if verification fails do we retry without it, purely to
    # read the presented chain for the inventory (like `openssl s_client`); no data is exchanged and
    # the verification failure itself is reported as a finding.
    chain, verify_error, handshake_error, leaf_only = [], None, None, False
    for verify in (True, False):
        ctx = ssl.create_default_context()
        if not verify:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        try:
            with socket.create_connection((host, port), timeout=timeout) as raw:
                with ctx.wrap_socket(raw, server_hostname=host) as s:
                    res["negotiated"] = {"version": s.version(), "cipher": s.cipher()[0] if s.cipher() else None}
                    if hasattr(s, "group"):
                        try:
                            res["negotiated"]["group"] = s.group()
                        except Exception:  # noqa: BLE001
                            pass
                    certs = []
                    if hasattr(s, "get_unverified_chain"):
                        try:
                            certs = [c if isinstance(c, (bytes, bytearray)) else c.public_bytes(ssl.Encoding.DER)
                                     for c in (s.get_unverified_chain() or [])]
                        except Exception:  # noqa: BLE001
                            certs = []
                    if not certs:
                        leaf = s.getpeercert(binary_form=True)
                        certs = [leaf] if leaf else []
                        leaf_only = True
                    chain = certs
            break
        except ssl.SSLCertVerificationError as e:
            verify_error = e.verify_message or str(e)
            continue
        except (OSError, ssl.SSLError) as e:
            handshake_error = str(e)
            break
    # Cross-check: the test handshake offers a fixed list of groups. If the local TLS library still reached
    # TLS 1.3, the refusal was about the offer, not the protocol, so "not supported" would be wrong.
    if res["versions"].get("TLS 1.3") is False and (res.get("negotiated") or {}).get("version") == "TLSv1.3":
        res["versions"]["TLS 1.3"] = True
        F[:] = [f for f in F if f["what"] != "TLS 1.3 not supported"]
        add("info", "TLS 1.3 supported; key-exchange groups not determined",
            "The server refused the group test but completed TLS 1.3 with the local TLS library"
            + (f" using {res['negotiated']['group']}" if res["negotiated"].get("group") else "")
            + ". Its groups are outside the tested list; check them on the server.")
    if verify_error:
        add("high", "Certificate verification failed", verify_error, action=4)
    if not chain and handshake_error:
        add("info", "Chain not read", "The local TLS stack refused this server's protocols/ciphers "
            f"({handshake_error}); certificate details unavailable. Use `openssl s_client -showcerts` with legacy options.",
            action=4)
    if leaf_only and chain:
        add("info", "Only the leaf certificate was read",
            "This Python version cannot read the served chain (needs 3.13+); intermediates and the root were not assessed.", action=3)
    for i, der in enumerate(chain):
        info = x509_info(der, openssl, der=True)
        if not info:
            continue
        sev, note = assess_certificate(info, profile)
        if i == len(chain) - 1 and info.get("self_signed") and len(chain) > 1:
            note += " (root: its signature hash is not security-relevant)"
        key = info["key_algorithm"].upper() if info["key_algorithm"] in ("rsa", "ec") else info["key_algorithm"]
        if info.get("key_bits"):
            key += f"-{info['key_bits']}"
        if info.get("curve"):
            key += f" ({info['curve']})"
        role = "leaf" if i == 0 else ("root" if info.get("self_signed") else "intermediate")
        res["chain"].append({"role": role, "subject": info["subject_cn"], "issuer": info["issuer_cn"], "key": key,
                             "signature": info["signature_algorithm"], "not_after": info["not_after"], "severity": sev,
                             "note": note})
        add(sev, f"{role} cert {info['subject_cn']}: {key}, {info['signature_algorithm']}, issued by {info['issuer_cn']}",
            note, action=4 if i == 0 else 3)
    return res


# ----------------------------------------------------------------------------- SSH
def probe_ssh(host: str, port: int, timeout: float, profile: str) -> dict:
    res = {"target": f"ssh://{host}:{port}", "type": "ssh", "profile": profile, "findings": []}
    F = res["findings"]
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            f = s.makefile("rb")
            banner = b""
            for _ in range(20):
                line = f.readline(512)
                if not line:
                    break
                if line.startswith(b"SSH-"):
                    banner = line.strip()
                    break
            s.sendall(b"SSH-2.0-pqc_readiness_probe\r\n")
            hdr = f.read(5)
            plen, padlen = struct.unpack("!IB", hdr)
            payload = f.read(plen - 1)[: plen - 1 - padlen]
    except (OSError, struct.error) as e:
        res["error"] = str(e)
        F.append({"severity": "info", "what": "unreachable", "note": str(e), "action": 2})
        return res
    res["banner"] = banner.decode("ascii", "replace")
    if not payload or payload[0] != 20:
        F.append({"severity": "info", "what": "no KEXINIT", "note": "Unexpected SSH response", "action": 2})
        return res
    off = 17
    lists = []
    for _ in range(10):
        (n,) = struct.unpack("!I", payload[off:off + 4])
        lists.append(payload[off + 4: off + 4 + n].decode("ascii", "replace").split(","))
        off += 4 + n
    def both(a, b):
        return a + [x for x in b if x not in a]

    kex, hostkey = lists[0], lists[1]
    enc, mac = both(lists[2], lists[3]), both(lists[4], lists[5])       # client-to-server and server-to-client
    res.update({"kex": kex, "hostkey": hostkey, "ciphers": enc, "macs": mac})
    pq = [a for a in kex if ssh_alg_severity("kex", a, profile)[0] in ("ok", "low")]
    broken = [a for a in kex if ssh_alg_severity("kex", a, profile)[0] == "critical"]
    if pq:
        sev = "ok"
        if profile == "cnsa2" and "mlkem1024nistp384-sha384" not in pq:
            sev = "low"
        F.append({"severity": sev, "what": f"PQ hybrid KEX: {', '.join(pq)}",
                  "note": "Clients that support it will use it (OpenSSH >= 9.0 / 9.9).", "action": 2})
    else:
        F.append({"severity": "high", "what": "No PQ hybrid KEX",
                  "note": "Upgrade to OpenSSH >= 9.9 (mlkem768x25519-sha256 default in 10.0).", "action": 2})
    if broken:
        F.append({"severity": "critical", "what": f"Broken KEX offered: {', '.join(broken)}", "note": "Remove.", "action": 2})
    for kind, algs, act in (("hostkey", hostkey, 4), ("cipher", enc, 5), ("mac", mac, 5)):
        worst_sev, bad = "ok", []
        for a in algs:
            sev, note = ssh_alg_severity(kind, a, profile)
            worst_sev = worst(worst_sev, sev)
            if RANK[sev] <= RANK["medium"]:
                bad.append((RANK[sev], a, sev))
        bad.sort()
        F.append({"severity": worst_sev, "what": f"{kind}: {', '.join(algs)}",
                  "note": ("weakest: " + ", ".join(f"{a} ({s})" for _, a, s in bad[:4])) if bad else "OK",
                  "action": act})
    return res


# ----------------------------------------------------------------------------- main
def parse_target(t: str) -> tuple[str, str, int]:
    if "://" in t:
        u = urlparse(t)
        kind = "ssh" if u.scheme == "ssh" else "tls"
        return kind, u.hostname, u.port or (22 if kind == "ssh" else 443)
    if t.count(":") == 1:
        h, p = t.split(":")
        return ("ssh" if p == "22" else "tls"), h, int(p)
    return "tls", t, 443


def render_md(results: list[dict], profile: str) -> str:
    L = [f"# Endpoint probe — post-quantum readiness\n", f"Profile **{profile}**\n"]
    L.append("| Target | Worst | TLS 1.3 | PQ groups | Legacy TLS | Leaf key |")
    L.append("|---|---|---|---|---|---|")
    for r in results:
        sev = worst(*[f["severity"] for f in r["findings"]]) if r["findings"] else "info"
        if r["type"] == "tls":
            pq = ", ".join(g for g, ok in r.get("groups", {}).items() if ok and "MLKEM" in g) or "none"
            if r.get("error"):
                L.append(f"| {r['target']} | unreachable | not tested | not tested | not tested | not tested |")
                continue
            tested = [r["versions"].get(v) for v in ("TLS 1.0", "TLS 1.1")]
            legacy = ", ".join(v for v in ("TLS 1.0", "TLS 1.1") if r["versions"].get(v)) or ("not tested" if None in tested else "no")
            leaf = r["chain"][0]["key"] if r.get("chain") else "?"
            t13 = r["versions"].get("TLS 1.3")
            L.append(f"| {r['target']} | {sev} | {'yes' if t13 else ('not determined' if t13 is None else 'NO')} | {pq} | {legacy} | {leaf} |")
        else:
            pq = ", ".join(a for a in r.get("kex", []) if "mlkem" in a or "sntrup" in a) or "none"
            L.append(f"| {r['target']} | {sev} | (ssh) | {pq} | - | {', '.join(r.get('hostkey', [])[:2])} |")
    L.append("")
    for r in results:
        L.append(f"## {r['target']}\n")
        if r.get("banner"):
            L.append(f"Banner: `{r['banner']}`\n")
        if r.get("negotiated"):
            L.append(f"Local client negotiated: `{r['negotiated']}`\n")
        for f in sorted(r["findings"], key=lambda f: RANK[f["severity"]]):
            L.append(f"- **{f['severity']}** (action {f['action']}) {f['what']}: {f['note']}")
        L.append("")
    return "\n".join(L)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("targets", nargs="+")
    ap.add_argument("--profile", choices=["commercial", "cnsa2"], default="commercial")
    ap.add_argument("--timeout", type=float, default=8.0)
    ap.add_argument("--no-legacy", action="store_true", help="skip TLS 1.0/1.1 probes")
    ap.add_argument("--json")
    ap.add_argument("--md")
    ap.add_argument("--openssl")
    ap.add_argument("--as-of", metavar="YYYY-MM-DD",
                    help="judge certificate dates as of this day (default: today); use the scan's date to match it")
    args = ap.parse_args(argv)
    if args.as_of:
        try:
            if datetime.date.fromisoformat(args.as_of).isoformat() != args.as_of:
                raise ValueError
        except ValueError:
            ap.error(f"--as-of must be a real date written as YYYY-MM-DD, not {args.as_of!r}")
        pqc_common.AS_OF = args.as_of
    checked_on = args.as_of or datetime.date.today().isoformat()
    openssl = find_openssl(args.openssl)
    results = []
    for t in args.targets:
        kind, host, port = parse_target(t)
        print(f"probing {kind} {host}:{port}", file=sys.stderr)
        if kind == "ssh":
            results.append(probe_ssh(host, port, args.timeout, args.profile))
        else:
            results.append(probe_tls(host, port, args.timeout, args.profile, openssl, not args.no_legacy))
    for r in results:
        r["checked_on"] = checked_on                  # the day certificate dates were judged against
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(results, fh, indent=1)
    md = render_md(results, args.profile)
    if args.md:
        with open(args.md, "w", encoding="utf-8") as fh:
            fh.write(md)
    print(md)
    return 0


if __name__ == "__main__":
    sys.exit(main())
