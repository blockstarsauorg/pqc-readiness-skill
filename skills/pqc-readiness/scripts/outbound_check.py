#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The pqc-readiness-skill Authors
"""Outbound TLS check for Python runtimes (Action 2 of the NSA advisory: clients matter too).

Answers: when THIS runtime calls a service, is the link encrypted, and can it use hybrid
post-quantum key exchange (X25519MLKEM768)? Run it where the app runs (container, VM, CI image):
the result depends on the OpenSSL that this Python is linked against.

Usage:
  outbound_check.py [--show-hosts] [--control] [--timeout SEC] TARGET [TARGET ...]

  TARGET   host            (TLS on port 443)
           host:port
           a URL           https://api.example.com, rediss://cache:6380
           env:VAR_NAME    read the URL from an environment variable; the host is NOT printed unless
                           --show-hosts is given (the label is the variable name)
  --control  also test www.google.com, a server known to support the hybrid group

Handshake only: it connects, completes TLS and closes. It never sends application data and never
prints credentials. Output is JSON on stdout.

How it decides: the server's support for the hybrid group is tested with a hand-built ClientHello
(same technique as probe_endpoint.py). The client side is this Python's OpenSSL version (>= 3.5 has
ML-KEM). Where the Python version exposes it, the group actually negotiated is reported too.

It opens its own TLS connection with this runtime's default settings. If the app configures its own
SSL context, driver options or proxy, those can differ: check that code as well.

Verdicts: hybrid / pq (negotiated) | hybrid-available (server accepts a PQ group, default handshake was classical) |
classical-server (refused every PQ group) | classical-client | inconclusive | plaintext | not-tested | error
"""
from __future__ import annotations

import argparse
import json
import os
import re
import socket
import ssl
import sys
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from probe_endpoint import PQ_GROUPS, TLS13_SUITES, group_name, raw_hello  # noqa: E402

TLS_SCHEMES = {"https": 443, "wss": 443, "rediss": 6379, "amqps": 5671, "mqtts": 8883, "ldaps": 636, "tls": 443}
PLAIN_SCHEMES = {"http": "https", "ws": "wss", "redis": "rediss", "amqp": "amqps", "mqtt": "mqtts",
                 "ftp": "sftp/ftps", "ldap": "ldaps"}
INBAND_SCHEMES = {"postgres", "postgresql", "mysql", "mariadb", "smtp", "sqlserver", "mssql"}


def client_capable() -> bool:
    return ssl.OPENSSL_VERSION_INFO[:2] >= (3, 5) and "LibreSSL" not in ssl.OPENSSL_VERSION


def resolve_target(raw: str, show_hosts: bool) -> dict:
    label, text, hidden = raw, raw, False
    if raw.startswith("env:"):
        name = raw[4:]
        label, text, hidden = name, os.environ.get(name, ""), not show_hosts
        if not text:
            return {"label": label, "verdict": "not-tested", "note": "environment variable is not set"}
    scheme, query = "tls", {}
    safe_label = label if raw.startswith("env:") else "(invalid target)"     # never echo a value we could not parse
    if "://" in text:
        try:
            u = urlparse(text)
            scheme, host, port, query = u.scheme.lower(), u.hostname, u.port, parse_qs(u.query)
        except ValueError:
            return {"label": safe_label, "verdict": "not-tested", "note": "value is not a valid URL"}
        if not host:
            return {"label": safe_label, "verdict": "not-tested", "note": "value is not a valid URL"}
        if not raw.startswith("env:"):
            label = f"{scheme}://{host}" + (f":{port}" if port else "")
    else:
        host, _, p = text.partition(":")
        if not re.fullmatch(r"[A-Za-z0-9.-]+", host or "") or (p and not p.isdigit()):
            return {"label": safe_label, "verdict": "not-tested", "note": "expected host, host:port or a URL"}
        port = int(p) if p else 443
    shown = "(hidden)" if hidden else host
    base = {"label": label, "scheme": scheme, "host": shown}
    if scheme in PLAIN_SCHEMES:
        return {**base, "verdict": "plaintext",
                "note": f"No TLS at all: anyone on the path can read and change this traffic. Use {PLAIN_SCHEMES[scheme]}."}
    if scheme == "mongodb":
        tls_on = (query.get("tls") or query.get("ssl") or [""])[0].lower() in ("true", "1")
        if not tls_on:
            return {**base, "verdict": "plaintext",
                    "note": "mongodb:// without tls=true is unencrypted unless the driver options enable TLS."}
        port = port or 27017
    elif scheme == "mongodb+srv":
        return {**base, "verdict": "not-tested",
                "note": "mongodb+srv needs an SRV lookup; pass one replica member as host:27017, or use outbound_check.cjs."}
    elif scheme in INBAND_SCHEMES:
        return {**base, "verdict": "not-tested",
                "note": "This protocol starts TLS inside its own handshake; check the driver setting "
                        "(e.g. sslmode=verify-full) and the server."}
    elif scheme not in TLS_SCHEMES:
        return {**base, "verdict": "not-tested", "note": "unknown scheme"}
    return {**base, "connect_host": host, "port": port or TLS_SCHEMES.get(scheme, 443)}


def check(raw: str, show_hosts: bool, timeout: float, capable: bool) -> dict:
    t = resolve_target(raw, show_hosts)
    if "verdict" in t:
        return t
    host, port = t.pop("connect_host"), t["port"]
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as rawsock:
            with ctx.wrap_socket(rawsock, server_hostname=host) as s:
                t["protocol"] = s.version()
                t["cipher"] = s.cipher()[0] if s.cipher() else None
                t["group"] = s.group() if hasattr(s, "group") else "not reported by this Python version"
                t["certificateValid"] = True
    except ssl.SSLCertVerificationError as e:
        return {**t, "verdict": "error", "note": f"certificate verification failed: {e.verify_message}"}
    except (OSError, ssl.SSLError) as e:
        note = str(e)
        if isinstance(e, ssl.SSLError):
            # Say why when the server takes only PQ groups this runtime does not offer by default.
            r = raw_hello(host, port, timeout, TLS13_SUITES, PQ_GROUPS, True)
            if r.get("result") == "server_hello" and r.get("group") in PQ_GROUPS:
                note = (f"The default handshake failed ({e.reason or 'handshake failure'}), but the server answered a "
                        f"hello offering only post-quantum groups ({group_name(r['group'])}). It accepts groups this "
                        f"runtime does not offer by default: set the group list explicitly.")
        return {**t, "verdict": "error", "note": note}
    negotiated = str(t.get("group", ""))
    if "MLKEM" in negotiated.upper() and t.get("protocol") == "TLSv1.3":
        verdict = "pq" if negotiated.upper().startswith("MLKEM") else "hybrid"
        return {**t, "verdict": verdict, "note": f"{negotiated} was negotiated by the default handshake."}
    # Offer ONLY post-quantum groups, all of them: a server may have just the larger ones.
    r = raw_hello(host, port, timeout, TLS13_SUITES, PQ_GROUPS, True)
    server_ok = r.get("result") == "server_hello" and r.get("group") in PQ_GROUPS
    used = f"{t.get('protocol')}, {negotiated}"
    if not server_ok and r.get("result") != "alert":
        return {**t, "verdict": "inconclusive",
                "note": f"The post-quantum test did not complete ({r.get('error') or r.get('result')}); no conclusion. Run it again."}
    if not server_ok:
        return {**t, "verdict": "classical-server",
                "note": f"Server refused every post-quantum group; the link uses classical key exchange ({used}). "
                        f"Ask the provider for its roadmap."}
    if not capable:
        return {**t, "verdict": "classical-client",
                "note": f"Server supports a post-quantum group, but this runtime's TLS library ({ssl.OPENSSL_VERSION}) has no "
                        f"ML-KEM; it needs OpenSSL >= 3.5."}
    if "not reported" in negotiated:
        return {**t, "verdict": "hybrid-available",
                "note": "Server and client both support a post-quantum group, but this Python version cannot report which "
                        "group was negotiated (needs a newer Python). Not confirmed as hybrid."}
    return {**t, "verdict": "hybrid-available",
            "note": f"The server accepts a post-quantum group, but the default handshake used {used}. The link is classical "
                    f"today; check for an explicit TLS version, cipher or group setting."}


def safe_check(raw: str, show_hosts: bool, timeout: float, capable: bool) -> dict:
    """One bad target must not lose the results of the others."""
    try:
        return check(raw, show_hosts, timeout, capable)
    except Exception as e:  # noqa: BLE001
        label = raw[4:] if raw.startswith("env:") else "(invalid target)"
        return {"label": label, "verdict": "error", "note": f"could not be checked ({type(e).__name__})"}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("targets", nargs="*")
    ap.add_argument("--show-hosts", action="store_true")
    ap.add_argument("--control", action="store_true")
    ap.add_argument("--timeout", type=float, default=8.0)
    args = ap.parse_args(argv)
    targets = (["www.google.com"] if args.control else []) + args.targets
    if not targets:
        ap.error("give at least one target (host, host:port, URL or env:VAR_NAME)")
    capable = client_capable()
    out = {
        "tool": "pqc-readiness/outbound_check.py",
        "runtime": {"python": sys.version.split()[0], "openssl": ssl.OPENSSL_VERSION, "hybridCapable": capable},
        "results": [safe_check(t, args.show_hosts, args.timeout, capable) for t in targets],
    }
    print(json.dumps(out, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
