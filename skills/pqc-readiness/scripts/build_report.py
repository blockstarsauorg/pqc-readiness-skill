#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The pqc-readiness-skill Authors
"""Build the PQC readiness report (HTML and Markdown) from scan results.

The report is generated, not hand-written, so the same inputs always give the same report:

  same commit + same context file + same tool version  ->  byte-identical report

It lists every check that was run, in plain language, including the checks that found nothing.

Usage:
  build_report.py --scan scan.json [--probe probe.json] [--outbound outbound.json ...]
                  [--context context.json] [--out-dir pqc-readiness] [--format html,md]

  --scan       output of crypto_scan.py --json           (required)
  --probe      output of probe_endpoint.py --json        (optional, live servers)
  --outbound   output of outbound_check.cjs / .py        (optional, repeatable)
  --context    facts only people know: owners, priority systems, dismissed findings with reasons,
               systems outside the repository, mitigation plan. See references/report-template.md.

Nothing in the report depends on when or where it was built: no timestamps, no absolute paths.
Live results (--probe, --outbound) describe servers at the moment they were captured; they are
shown in their own section and are part of the report ID.
"""
from __future__ import annotations

import argparse
from collections import Counter
import fnmatch
import hashlib
import html
import json
import os
import re
import sys

TOOL_VERSION = "1.8.0"
SEVERITIES = ["critical", "high", "medium", "low", "info", "ok"]
RANK = {s: i for i, s in enumerate(SEVERITIES)}
SEV_LABEL = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Info", "ok": "Good"}
SEV_MEANING = {
    "critical": "Unsafe today, with or without quantum computers. Fix first.",
    "high": "Encrypted data that is recorded now could be decrypted later, or a protection is switched off.",
    "medium": "Signatures and certificates that must change before quantum computers arrive. Plan it.",
    "low": "Small gaps, or post-quantum crypto present but below the chosen profile.",
    "info": "Facts recorded for the inventory. No action by themselves.",
    "ok": "Post-quantum or approved settings already in place.",
}
STATUS_LABEL = {"action": "Action needed", "plan": "Plan a change", "note": "Note", "good": "In place",
                "clear": "Nothing found", "notrun": "Not run", "input": "Needs your input", "recorded": "Recorded",
                "builtin": "Built into the report", "guide": "Follow the guidance"}

ACTIONS = {
    1: ("Inventory",
        "The advisory's first step is an inventory. You cannot fix what you have not found, and every later step "
        "works from this list."),
    2: ("TLS 1.3 and key exchange",
        "Traffic recorded today can be decrypted once a large quantum computer exists. The fix is TLS 1.3 with a "
        "hybrid post-quantum key exchange, and it is usually a configuration change."),
    3: ("Certificate authorities and roots",
        "Post-quantum certificates need issuers that can produce them. Roots renewed today should be at least "
        "RSA-3072 or P-384."),
    4: ("Certificates, keys and signing",
        "Signatures prove who you are talking to and that software is genuine. They must move to post-quantum "
        "algorithms before a quantum computer exists, and weak or exposed keys need fixing now."),
    5: ("Software and firmware updates",
        "Post-quantum support arrives through updates. Old runtimes and libraries cannot do it, and code that "
        "does its own public-key encryption has to change."),
    6: ("Non-upgradable systems and detection",
        "Anything that cannot be upgraded now needs an owner, an interim protection and a date, plus monitoring "
        "to see weak cryptography that is still in use."),
}

# The fixed list of checks. Every report shows every check, in this order, whether or not it found anything.
CHECKS = [
    dict(key="coverage", action=1, title="What was scanned",
         what="Counts the files and languages read, and records the exact commit.",
         why="Shows how much of the project this report covers."),
    dict(key="dependencies", action=1, title="Cryptography libraries",
         what="Reads package manifests (npm, PyPI, Go, Cargo, Maven, and others) for libraries that do encryption, signing, tokens or SSH.",
         why="These libraries decide which algorithms the application can use.",
         none="No known cryptography libraries are declared in the manifests."),
    dict(key="inventory", action=1, title="Algorithms in use, by purpose",
         what="Lists every algorithm and cryptographic setting found, grouped the way the advisory asks: key establishment, signatures, certificates, and the rest.",
         why="The advisory asks to record which algorithms each system uses for key establishment, signatures and certificates. This table is that record.",
         none="No cryptographic algorithms or settings were found in the code or configuration."),
    dict(key="named", action=1, title="Algorithms the advisory names",
         what="Looks for DSA, elliptic curves other than P-384/P-521, EdDSA, deprecated Diffie-Hellman groups and pairing-based cryptography.",
         why="The advisory asks for these to be recorded specifically, because they are outside the approved suites.",
         none="None of the algorithms named by the advisory were found."),
    dict(key="plaintext", action=2, title="Connections with no encryption",
         what="Looks for service addresses that use http://, redis://, amqp://, mqtt://, ws://, ftp:// or mongodb:// to a non-local host, and for database settings that switch TLS off.",
         why="An unencrypted link is worse than any weak algorithm: anyone on the path can read and change the traffic today.",
         none="No unencrypted service addresses were found in code or configuration."),
    dict(key="tls_version", action=2, title="Old TLS and SSL versions",
         what="Looks for SSL, TLS 1.0 and TLS 1.1 being allowed, and for TLS 1.3 being switched off, in code and server configuration.",
         why="Old versions are broken, and post-quantum key exchange only exists in TLS 1.3.",
         none="No setting allows old TLS versions or disables TLS 1.3."),
    dict(key="tls_groups", action=2, title="Post-quantum key exchange settings",
         what="Reads explicit key-exchange lists (curves or groups) in code and server configuration and checks for a hybrid ML-KEM group.",
         why="An explicit list without a hybrid group silently turns post-quantum key exchange off, even on software that supports it.",
         none="No explicit key-exchange list was found, so library defaults apply."),
    dict(key="tls_ciphers", action=2, title="Weak TLS cipher settings",
         what="Reads TLS 1.2 cipher lists for 3DES, RC4, NULL or export ciphers and for RSA key transport.",
         why="These allow decryption or downgrade today.",
         none="No weak cipher settings were found."),
    dict(key="tls_verify", action=2, title="Certificate checking switched off",
         what="Looks for code and settings that skip TLS certificate verification.",
         why="Without verification anyone can impersonate the server, which defeats every other protection.",
         none="No disabled certificate checks were found."),
    dict(key="ssh", action=2, title="SSH key exchange",
         what="Reads SSH server and client configuration for the key-exchange, cipher and MAC lists.",
         why="SSH sessions can be recorded and decrypted later, like TLS. OpenSSH offers hybrid key exchange.",
         none="No SSH configuration with issues was found in the repository."),
    dict(key="vpn", action=2, title="VPN: IPsec, IKE and WireGuard",
         what="Reads IPsec/IKE proposals and Diffie-Hellman groups (including the deprecated groups 22 to 24) and WireGuard peers.",
         why="VPN tunnels carry everything behind them. The advisory calls out deprecated IKE groups by number.",
         none="No VPN configuration with issues was found in the repository."),
    dict(key="wifi", action=2, title="Wi-Fi",
         what="Reads access-point and client Wi-Fi configuration for WEP, WPA1/TKIP, key management and frame protection.",
         why="The advisory lists Wi-Fi in the inventory. No post-quantum Wi-Fi standard exists yet, so the aim is the strongest available mode.",
         none="No Wi-Fi configuration with issues was found in the repository."),
    dict(key="live_servers", action=2, title="Live servers (probe)", live=True,
         what="Connects to the deployed servers and records which TLS versions and key-exchange groups they really accept, and their certificates.",
         why="What a server accepts in practice can differ from what the configuration files suggest."),
    dict(key="live_outbound", action=2, title="Outbound links (from the running app)", live=True,
         what="From inside the app's runtime, tests each service the app calls: unencrypted, classical, or hybrid post-quantum.",
         why="A hybrid handshake needs both ends. The app's own TLS library and each provider both matter."),
    dict(key="ca_certs", action=3, title="CA certificates",
         what="Checks certificate-authority certificates found in the repository against the advisory's minimum of RSA-3072 or P-384.",
         why="Roots and intermediates live for years, so their strength matters most.",
         none="No CA certificates were found in the repository."),
    dict(key="certs", action=4, title="Certificates",
         what="Reads certificate files for key type, key size, signature algorithm and expiry.",
         why="Weak or expiring certificates need replacing; all classical certificates need a post-quantum plan.",
         none="No certificate files were found in the repository."),
    dict(key="key_material", action=4, title="Private keys in the repository",
         what="Looks for private keys and keystore files committed with the code. Their contents are never read into the report.",
         why="A private key in source control should be treated as leaked.",
         none="No private keys or keystores were found."),
    dict(key="identity", action=4, title="Login tokens and identity",
         what="Looks at JWT signing algorithms, SAML signature and encryption settings, and Kerberos encryption types.",
         why="These prove who a user or service is. Weak ones can be forged today; classical ones need a post-quantum plan.",
         none="No token or identity signing settings were found in the code."),
    dict(key="signatures", action=4, title="Digital signatures in code",
         what="Looks for RSA, ECDSA, EdDSA and DSA signing and key generation in application code.",
         why="Signatures must move to post-quantum algorithms (ML-DSA) before a quantum computer exists.",
         none="The code does no public-key signing of its own."),
    dict(key="ssh_keys", action=4, title="SSH keys",
         what="Looks for SSH host and user public keys and host-key settings.",
         why="Old key types (DSA, short RSA, SHA-1 signatures) should be retired now.",
         none="No SSH keys or host-key settings were found."),
    dict(key="code_signing", action=4, title="Code and package signing",
         what="Lists the places where software, packages, containers or apps are signed during build and release.",
         why="The advisory asks for signing processes to be inventoried with an owner, then re-signed with post-quantum algorithms.",
         none="No signing steps were found in build or release scripts."),
    dict(key="runtimes", action=5, title="Language runtimes",
         what="Reads the Node, Python and Go versions the project declares and checks them for end of life and post-quantum TLS support.",
         why="The runtime's TLS library decides whether outbound connections can use post-quantum key exchange.",
         none="No runtime version is declared in the repository."),
    dict(key="images", action=5, title="Container base images",
         what="Reads Dockerfiles and compose files for base images and what they imply for the operating system and TLS library.",
         why="An old base image means an old TLS library that cannot do post-quantum key exchange.",
         none="No container images are declared in the repository."),
    dict(key="app_kex", action=5, title="Public-key encryption in application code",
         what="Looks for RSA encryption, ECDH, X25519 and Diffie-Hellman used directly in the code.",
         why="Data protected this way can be recorded now and decrypted later. It needs a hybrid post-quantum scheme.",
         none="The code does no public-key encryption or key exchange of its own."),
    dict(key="legacy", action=5, title="Broken or outdated algorithms",
         what="Looks for DES, 3DES, RC4, ECB mode, MD5, SHA-1 and similar legacy algorithms.",
         why="Some are broken outright; others are only safe for non-security uses such as cache keys.",
         none="No broken or outdated algorithms were found."),
    dict(key="pqc", action=5, title="Post-quantum cryptography already in use",
         what="Looks for ML-KEM, ML-DSA, SLH-DSA, LMS/XMSS, hybrid groups and post-quantum libraries.",
         why="Shows what is already done.",
         none="No post-quantum cryptography was found in the code or configuration."),
    dict(key="open_items", action=6, title="Open critical and high findings",
         what="Collects every critical and high item in this report into one list.",
         why="Each needs an owner, an interim protection, a way forward and a date."),
]
CHECK_BY_KEY = {c["key"]: c for c in CHECKS}


# ----------------------------------------------------------------------------- model
def classify(f: dict) -> str:
    rule, fam, purpose = f.get("rule", ""), f.get("family", ""), f.get("purpose", "")
    alg = f.get("algorithm", "")
    if rule in ("plaintext-url", "db-tls-off"):
        return "plaintext"
    if rule in ("tls-legacy", "tls13-off", "cfg-protocols", "cfg-minproto", "cfg-maxproto", "cfg-force"):
        return "tls_version"
    if rule in ("tls-groups-code", "cfg-groups", "cfg-groups-block"):
        return "tls_groups"
    if rule in ("cfg-ciphers", "cfg-dhparam"):
        return "tls_ciphers"
    if rule in ("tls-no-verify", "db-tls-noverify"):
        return "tls_verify"
    if rule in ("cfg-ssh-kex", "cfg-ssh-cipher", "cfg-ssh-mac"):
        return "ssh"
    if rule in ("cfg-ssh-hostkey", "cfg-ssh-hostkeyfile", "ssh-pubkey"):
        return "ssh_keys"
    if rule.startswith(("cfg-ike", "cfg-wg")) or rule == "ike-dh-22-24":
        return "vpn"
    if rule.startswith("cfg-wifi"):
        return "wifi"
    if rule in ("private-key", "keystore"):
        return "key_material"
    if rule in ("saml-sig", "jwt-none") or rule.startswith("cfg-krb") or "(JWT)" in alg:
        return "identity"
    if rule == "code-signing":
        return "code_signing"
    if fam.startswith("pqc"):
        return "pqc"
    if rule == "certificate":
        return "certs"
    if rule == "ca-certificate":
        return "ca_certs"
    if rule == "cfg-certref":
        return "certs"
    if rule == "dependency":
        return "dependencies"
    if rule == "runtime":
        return "runtimes"
    if rule == "image":
        return "images"
    if purpose == "key-establishment":
        return "app_kex"
    if fam in ("rsa", "ecc", "eddsa", "dsa", "pairing"):
        return "signatures"
    return "legacy"


def _alg(f: dict) -> str:
    return f.get("algorithm", "").lower()


NAMED = [
    ("DSA", lambda f: f.get("family") == "dsa" or bool(re.search(r"ssh-dss|(?<![-\w])dsa(?![\w-])", _alg(f)))),
    ("Elliptic curves other than P-384 / P-521",
     lambda f: f.get("rule") in ("ecc-p256", "ecc-secp256k1", "ecc-nonapproved", "x25519")
     or bool(re.search(r"secp256r1|prime256v1|p-?256\b|nistp256|ecp256|secp256k1|secp224|p-?224\b|p-?192\b|ecp(?:192|224)|"
                       r"brainpool|curve25519|x448|(?<!mlkem768)x25519(?!mlkem|kyber)", _alg(f)))),
    ("EdDSA (Ed25519 / Ed448)", lambda f: f.get("family") == "eddsa" or bool(re.search(r"ed25519|ed448|eddsa", _alg(f)))),
    ("Deprecated Diffie-Hellman groups",
     lambda f: f.get("rule") == "ike-dh-22-24" or (f.get("family") == "dh" and f.get("severity") == "critical")
     or bool(re.search(r"group1-sha1|group14-sha1|group-exchange-sha1|modp(?:768|1024|1536)\b|modp\d+s\d+|"
                       r"ike dh group (?:1|2|5|22|23|24)\b|\bdh-(?:512|768|1024)\b", _alg(f)))),
    ("Pairing-based cryptography", lambda f: f.get("family") == "pairing" or bool(re.search(r"pairing|bls12|bn254", _alg(f)))),
]


PURPOSE_ORDER = ["Key establishment", "Signatures and identity", "Certificates and stored keys",
                 "Transport settings", "Hashing and symmetric encryption", "Post-quantum (already in use)"]
_PURPOSE_BY_CHECK = {
    "app_kex": 0, "tls_groups": 0, "ssh": 0, "vpn": 0,
    "signatures": 1, "identity": 1, "ssh_keys": 1, "code_signing": 1,
    "certs": 2, "ca_certs": 2, "key_material": 2,
    "plaintext": 3, "tls_version": 3, "tls_ciphers": 3, "tls_verify": 3, "wifi": 3,
    "legacy": 4, "pqc": 5,
}


def inventory_rows(kept: list[dict]) -> list[dict]:
    """Every algorithm or setting found, by purpose: the advisory's 'record which algorithms each system uses'."""
    rows: dict = {}
    for f in kept:
        key = classify(f)
        if key not in _PURPOSE_BY_CHECK:
            continue                                    # libraries, runtimes and images are components, not algorithms
        idx = 0 if f.get("purpose") == "key-establishment" and key != "pqc" else _PURPOSE_BY_CHECK[key]
        row = rows.setdefault((idx, f["algorithm"]), dict(purpose=PURPOSE_ORDER[idx], algorithm=f["algorithm"],
                                                          places=0, files=set()))
        row["places"] += 1
        if f.get("file"):
            row["files"].add(f["file"])
    out = []
    for k in sorted(rows):
        r = rows[k]
        out.append(dict(purpose=r["purpose"], algorithm=r["algorithm"], places=r["places"], files=sorted(r["files"])[:3]))
    return out


# Every statement in the advisory, and where this report answers it.
#   checks  -> answered by the named checks        context -> answered by a key in context.json
#   builtin -> a property of the report itself     guide   -> a step for people; the skill explains how
ADVISORY = [
    (0, "Do the actions in order: quick wins with the broadest reach first.", ("builtin", "The report follows the advisory's order, and so does \"What to do first\".")),
    (0, "Make this part of the organisation's planned, coordinated transition (Executive Order 14412).", ("context", "transition_plan_owner", "Transition plan owner")),
    (1, "Enumerate systems that use cryptography: TLS.", ("checks", ["tls_version", "tls_groups", "tls_ciphers", "live_servers"])),
    (1, "Enumerate systems that use cryptography: IPsec.", ("checks", ["vpn"])),
    (1, "Enumerate systems that use cryptography: SSH.", ("checks", ["ssh", "ssh_keys"])),
    (1, "Enumerate systems that use cryptography: PKI and certificates.", ("checks", ["certs", "ca_certs"])),
    (1, "Enumerate systems that use cryptography: code signing.", ("checks", ["code_signing"])),
    (1, "Enumerate systems that use cryptography: Wi-Fi.", ("checks", ["wifi"])),
    (1, "Enumerate systems that use cryptography: identity credentials.", ("checks", ["identity"])),
    (1, "Cover internal systems as well as internet-facing ones, including those outside the code.", ("context", "external_systems", "Systems outside the repository")),
    (1, "Record the algorithms used for key establishment, signatures and certificates.", ("checks", ["inventory"])),
    (1, "Check for DSA, curves other than P-384/P-521, EdDSA, deprecated Diffie-Hellman groups and pairing-based cryptography.", ("checks", ["named"])),
    (1, "Flag systems with data needing long-term protection that are mission critical, internet-facing or widely depended on.", ("context", "priority_systems", "Priority systems")),
    (1, "Produce a list of products (make, model, patch level), owners, and where the algorithms are used.", ("checks", ["dependencies", "runtimes", "images", "inventory"])),
    (1, "Use the inventory to remediate the flagged systems first.", ("builtin", "Findings are ordered by severity, then priority system, then the advisory's order.")),
    (2, "Identify all TLS-enabled servers and load balancers.", ("checks", ["live_servers", "tls_version"])),
    (2, "Upgrade and configure them to use TLS 1.3 where possible.", ("checks", ["tls_version", "live_servers"])),
    (2, "Enable PQC settings where available; otherwise use the strongest approved classical options.", ("checks", ["tls_groups", "live_servers", "live_outbound"])),
    (2, "If a hybrid key exchange is needed, configure it per RFC 10024.", ("checks", ["tls_groups"])),
    (2, "TLS 1.3 selects algorithms differently: configure the key establishment mechanism separately.", ("checks", ["tls_groups"])),
    (2, "Remove weaker elliptic-curve and deprecated DH options (for example IKE groups 22 to 24).", ("checks", ["tls_groups", "tls_ciphers", "vpn"])),
    (2, "Validate the resulting server configuration and document the change.", ("checks", ["live_servers"])),
    (2, "Where TLS 1.3 is not possible, use TLS 1.2 and follow CNSA 1.0.", ("checks", ["tls_ciphers", "live_servers"])),
    (2, "Record servers that cannot move to TLS 1.3 or 1.2 in the mitigation plan.", ("context", "mitigation", "Mitigation plan")),
    (3, "Have infrastructure in place that can process post-quantum cryptography.", ("context", "certificate_issuers", "Certificate issuers")),
    (3, "If you do not run your own, engage your provider on updated CAs and roots of trust.", ("context", "certificate_issuers", "Certificate issuers")),
    (3, "Verify RSA-3072 or P-384 as the base size for roots when updating infrastructure.", ("checks", ["ca_certs"])),
    (4, "Review all X.509 certificates, CAs, trust chains, ICAM identities and other credentials.", ("checks", ["certs", "ca_certs", "identity", "ssh_keys", "key_material"])),
    (4, "Replace or reissue certificates that rely on deprecated algorithms.", ("checks", ["certs"])),
    (4, "Re-sign software, firmware and update packages with the new algorithms.", ("checks", ["code_signing"], "act")),
    (4, "Install vendor updates so systems recognise future updates signed with new certificates.", ("guide", "People do this; see the skill's signing guidance.")),
    (4, "Update configurations to remove references to old certificate chains or trust anchors.", ("guide", "People do this; the Certificates check lists certificate references found in configuration.")),
    (4, "Track which teams own each certificate or signing process.", ("context", "asset_owners", "Certificate and signing owners")),
    (4, "Put credentials that cannot be updated into the mitigation plan.", ("context", "mitigation", "Mitigation plan")),
    (5, "For each product, update software or firmware to enable PQC if available.", ("checks", ["runtimes", "images", "dependencies"])),
    (5, "Where no update exists, contact the vendor to assess PQC readiness.", ("guide", "People do this; the skill provides the vendor questions.")),
    (5, "Prioritise widely deployed products, internet-facing systems and shared infrastructure.", ("context", "priority_systems", "Priority systems")),
    (5, "Apply updates in a test environment before production.", ("guide", "People do this.")),
    (5, "After upgrading, use the approved profile exclusively; do not leave non-PQC defaults.", ("checks", ["tls_groups", "live_servers", "live_outbound"], "live")),
    (5, "Record products that cannot be upgraded as a risk and escalate them to the mitigation plan.", ("context", "mitigation", "Mitigation plan")),
    (6, "Identify the systems that cannot currently be configured or upgraded.", ("context", "mitigation", "Mitigation plan")),
    (6, "Write a mitigation plan: product, affected algorithm, mission criticality, proposed path forward.", ("context", "mitigation", "Mitigation plan")),
    (6, "As an interim solution, update to CNSA 1.0 algorithms.", ("guide", "People do this; the skill lists the CNSA 1.0 algorithms and a matching TLS profile.")),
    (6, "Apply isolation measures: segment the system or restrict the traffic path.", ("context", "isolation", "Isolation measures")),
    (6, "Deploy live traffic detection tuned to weak, legacy cryptography.", ("context", "detection", "Live detection")),
    (6, "Use detection results to drive remediation and verify that changes work.", ("context", "detection", "Live detection")),
    (6, "Use the inventory and mitigation plans to prioritise future upgrades.", ("builtin", "The report keeps open items and the plan together in step 6.")),
    (7, "Appendix: CNSA 2.0 algorithms (ML-KEM-1024, ML-DSA-87, AES-256, SHA-384/512, LMS/XMSS).", ("profile", "cnsa2")),
    (7, "Appendix: CNSA 1.0 algorithms (P-384, RSA/DH 3072 or larger, AES-256, SHA-384) as the interim.", ("profile", "cnsa2")),
]
_STATUS_ORDER = ["action", "plan", "note", "good", "clear", "notrun"]
_NEGATIVE = re.compile(r"(?i)^\s*(?:none|no\b|not\b|n/?a\b|tbd|unknown|todo|pending|missing|-+\s*$)")


def context_state(context: dict, key: str, pname: str):
    """('recorded' | 'open' | 'missing', text) for one context key. A value that says "not deployed" is not done."""
    for entry in context.get("confirmed_none") or []:
        if entry == key or (isinstance(entry, dict) and entry.get("key") == key
                            and (not entry.get("project") or entry["project"] == pname)):
            return "recorded", "none; confirmed by the owner"
    value = scoped(context.get(key), pname)
    if isinstance(value, list):
        entries = [e for e in for_project(value, pname) if isinstance(e, dict)
                   and any(str(v).strip() for k, v in e.items() if k != "project")]
        return ("recorded", f"{len(entries)} entr{'y' if len(entries) == 1 else 'ies'}") if entries else ("missing", "")
    if isinstance(value, str) and value.strip():
        return ("open", "recorded as not in place") if _NEGATIVE.match(value) else ("recorded", "")
    return "missing", ""


def advisory_rows(checks: list[dict], context: dict, profile: str, pname: str, no_files: bool = False) -> list[dict]:
    """One row per advisory statement: a reference, a status word and where the evidence is."""
    by_key = {c["key"]: c for c in checks}
    number = {c["key"]: i for i, c in enumerate(checks, 1)}
    evidence = context.get("evidence") or {}
    rows, counter = [], {}
    for step, ask, how in ADVISORY:
        counter[step] = counter.get(step, 0) + 1
        ref = f"{ {0: 'Intro', 7: 'App'}.get(step, str(step)) }.{counter[step]}"
        kind = how[0]
        if kind == "checks":
            mapped = [by_key[k] for k in how[1]]
            ran = [c for c in mapped if c["status"] != "notrun"]
            nums = ", ".join(str(number[c["key"]]) for c in mapped)
            where = f"Checklist {nums}"
            need = how[2] if len(how) > 2 else ""
            live_ran = [c for c in ran if c["key"] in ("live_servers", "live_outbound")]
            empty = [c for c in ran if c["status"] == "clear" and (EMPTY.get(c["key"]) == "N/A" or no_files)]
            worst_status = min((c["status"] for c in ran), key=_STATUS_ORDER.index) if ran else "notrun"
            if worst_status in ("action", "plan"):
                word = "Open"
            elif not ran or (need == "live" and not live_ran):
                # this statement is about deployed behaviour: the repository alone cannot answer it
                word = "Not run"
                where += " (live check not run)" if ran else ""
            elif len(empty) == len(ran):
                word, where = "N/A", where + " (nothing of this kind found to check)"
            elif need == "act":
                # the check lists what exists; it cannot see whether people carried the step out
                word, where = "Manual", where + " lists what exists; the step itself is not verified"
            else:
                word = "Checked"
                if len(ran) < len(mapped):
                    where += " (live check not run)"
        elif kind == "context":
            state, text = context_state(context, how[1], pname)
            word = {"recorded": "Recorded", "open": "Open", "missing": "Input needed"}[state]
            where = f"Context: {how[2]}" + (f" ({text})" if text else "") if state != "missing" else f"Context key `{how[1]}`"
        elif kind == "builtin":
            word, where = "Built in", "Report design"
        elif kind == "profile":
            word = "Built in"
            where = "Applied as the rules" if profile == "cnsa2" else "Reference only (commercial profile)"
        else:
            word, where = "Manual", "Not recorded"
        supplied = scoped(evidence.get(ref), pname)
        if supplied:                                    # the owner supplied evidence for this statement
            where = str(supplied)
            if word in ("Manual", "Input needed"):
                word = "Open" if _NEGATIVE.match(where) else "Recorded"   # "not tested" is not evidence of completion
        rows.append(dict(step=step, ref=ref, ask=ask, word=word, where=where))
    return rows


def unify(project: dict) -> list[dict]:
    """Findings, certificates, dependencies and runtimes as one list of finding-shaped items."""
    items = [dict(f) for f in project.get("findings", [])]
    for c in project.get("certificates", []):
        what = c.get("subject_cn") or "certificate"
        detail = ", ".join(x for x in (c.get("key"), c.get("signature")) if x)
        if c.get("bundle"):
            # name what is wrong inside the bundle: the reader cannot act on "(bundle)" alone
            what = f"Certificate bundle ({c.get('count', '?')} certificates)"
            detail = c.get("attention", "")
        elif detail and c.get("issuer_cn") and not c.get("self_signed"):
            detail += f", issued by {c['issuer_cn']}"
        expires = f" Expires {c['not_after']}." if c.get("not_after") else ""
        is_ca_item = (c.get("is_ca") and not c.get("bundle")) or bool(c.get("weak_cas"))
        items.append(dict(rule="ca-certificate" if is_ca_item else "certificate",
                          family="certificate", purpose="certificate", severity=c.get("severity", "info"),
                          algorithm=f"{what}: {detail}" if detail else what, hint=(c.get("note") or "") + expires,
                          file=c.get("file", ""), line=None))
    for d in project.get("dependencies", []):
        ver = f" {d['version']}" if d.get("version") else ""
        items.append(dict(rule="dependency", family="dependency", purpose="library", severity=d.get("severity", "info"),
                          algorithm=f"{d['package']}{ver}", hint=d.get("note", ""), file=d.get("file", ""), line=None))
    for r in project.get("runtimes", []):
        if not r.get("note"):
            continue
        kind = "image" if r["kind"] == "image" else "runtime"
        label = r["value"] if kind == "image" else f"{r['kind']} {r['value']}"
        items.append(dict(rule=kind, family=kind, purpose="runtime", severity=r.get("severity", "info"),
                          algorithm=label, hint=r.get("note", ""), file=r.get("file", ""), line=None))
    return items


def matches(entry: dict, f: dict) -> bool:
    if entry.get("file") and not fnmatch.fnmatch(f.get("file", ""), entry["file"]):
        return False
    if entry.get("rule") and entry["rule"] != f.get("rule"):
        return False
    if entry.get("line") and entry["line"] != f.get("line"):
        return False
    if entry.get("contains") and entry["contains"].lower() not in f.get("algorithm", "").lower():
        return False
    return any(entry.get(k) for k in ("file", "rule", "line", "contains"))


def group(items: list[dict]) -> list[dict]:
    groups: dict = {}
    for f in items:
        key = (f["severity"], f["algorithm"], f.get("hint", ""))
        g = groups.setdefault(key, dict(severity=f["severity"], title=f["algorithm"], hint=f.get("hint", ""),
                                        locations=[], step=f.get("step"), fixkey=f.get("fixkey")))
        loc = f.get("file", "")
        if f.get("line"):
            loc += f":{f['line']}"
        if loc and loc not in g["locations"]:
            g["locations"].append(loc)
    out = list(groups.values())
    for g in out:
        g["locations"].sort()
        g["count"] = max(len(g["locations"]), 1)
    out.sort(key=lambda g: (RANK[g["severity"]], g["title"], g["hint"]))
    return out


def status_of(groups: list[dict]) -> str:
    if not groups:
        return "clear"
    best = min(RANK[g["severity"]] for g in groups)
    if best <= RANK["high"]:
        return "action"
    if best <= RANK["low"]:
        return "plan"
    if all(g["severity"] == "ok" for g in groups):
        return "good"
    return "note"


def live_fixkey(r: dict, f: dict):
    """Which guidance fits one live finding: chosen by what failed, not by where it was seen."""
    if r.get("type") == "ssh":
        return "ssh"
    w = f.get("what", "").lower()
    if w.startswith(("leaf cert", "certificate verification")):
        return "certs"
    if w.startswith(("root cert", "intermediate cert")):
        return "ca_certs"
    if any(x in w for x in ("tls 1.0", "tls 1.1", "sslv3", "tls 1.3 not supported")):
        return "tls_version"
    if "cipher" in w or "suite" in w or "key transport" in w:
        return "tls_ciphers"
    if "group" in w:
        return "tls_groups"
    return None


def live_items(probe: list | None, outbound: list | None, profile: str = "commercial"):
    """Live results as finding-shaped items.

    Every observation is kept. A check counts as not run only when it produced nothing but
    "could not determine" notes: an empty input, or targets that never answered.
    """
    servers, why = None, {}
    if probe is not None:
        items = []
        for r in sorted(probe, key=lambda r: r.get("target", "")):
            for f in r.get("findings", []):
                items.append(dict(rule="probe", family="probe", purpose="live", severity=f["severity"], step=f.get("action"),
                                  fixkey=live_fixkey(r, f), algorithm=f"{r['target']}: {f['what']}", hint=f.get("note", ""),
                                  file="", line=None))
        if any(i["severity"] != "info" for i in items):
            servers = items
        else:
            why["live_servers"] = "not conclusive: no target gave a result" if items else "no targets supplied"
    links = None
    if outbound is not None:
        sev = {"plaintext": "critical", "classical-server": "high", "classical-client": "high",
               "hybrid-available": "medium", "hybrid": "ok", "pq": "ok"}
        items = []
        for doc in outbound:
            rt = doc.get("runtime", {})
            where = ", ".join(f"{k} {v}" for k, v in sorted(rt.items()) if k in ("node", "python", "openssl"))
            for r in sorted(doc.get("results", []), key=lambda r: r.get("label", "")):
                verdict = r.get("verdict", "error")
                severity = sev.get(verdict, "info")
                note = r.get("note") or ""
                grp, cipher = str(r.get("group", "")), str(r.get("cipher") or "")
                if severity == "ok" and r.get("protocol") and r["protocol"] != "TLSv1.3":
                    # a PQ group needs TLS 1.3: a result that says otherwise is not trusted
                    severity = "high"
                    note = f"Reported as {verdict}, but the connection used {r['protocol']}, which cannot carry a PQ group. " \
                           "Run the outbound check again with the current version of this tool."
                if profile == "cnsa2" and severity == "ok":
                    if "1024" not in grp:
                        severity = "low"             # a PQ link, but not at the strict profile's parameter set
                        note += " Not ML-KEM-1024, which the CNSA 2.0 profile requires."
                    elif not grp.upper().startswith("MLKEM"):
                        severity = "low"             # the same answer the static scan gives for this group
                        note += " Hybrid per RFC 10024; the CNSA 2.0 TLS profile itself selects pure ML-KEM-1024."
                    if cipher and "AES_256_GCM" not in cipher.upper().replace("-", "_"):
                        severity = "low"
                        note += f" Cipher {cipher} is not TLS_AES_256_GCM_SHA384, the only suite the CNSA profile allows."
                detail = ", ".join(str(r[k]) for k in ("protocol", "group") if r.get(k))
                items.append(dict(rule="outbound", family="outbound", purpose="live", severity=severity,
                                  algorithm=f"{r.get('label', '?')}: {verdict}" + (f" ({detail})" if detail else ""),
                                  hint=note + (f" Runtime: {where}." if where else ""), file="", line=None))
        if any(i["severity"] != "info" for i in items):
            links = items
        else:
            why["live_outbound"] = "not conclusive: no link could be tested" if items else "no targets supplied"
    return servers, links, why


def verdict_text(counts: dict, has_live: bool) -> str:
    if counts["critical"]:
        n = counts["critical"]
        return (f"Needs attention now. {n} item{'s are' if n != 1 else ' is'} unsafe today, with or without "
                f"quantum computers.")
    if counts["high"]:
        n = counts["high"]
        return (f"Not quantum-ready yet. {n} place{'s' if n != 1 else ''} where data recorded today could be "
                f"decrypted later, or where a protection is switched off.")
    if counts["medium"]:
        return "No urgent exposure found. Signatures, certificates or runtimes need a planned change."
    tail = "" if has_live else " Live servers and outbound links were not checked, so this covers the code only."
    return "No issues found by the checks that were run." + tail


def project_name(project: dict, context: dict, portfolio: bool) -> str:
    """A name that does not depend on the checkout folder: context, then the repository, then the folder."""
    if portfolio:
        return project.get("rel") or project.get("name", "project")
    if context.get("project_name"):
        return context["project_name"]
    origin = (project.get("origin") or "").rstrip("/")
    if origin:
        return re.sub(r"\.git$", "", re.split(r"[/:]", origin)[-1]) or project.get("name", "project")
    return project.get("name", "project")


def for_project(entries, name: str) -> list:
    """Context entries apply to every project unless they carry a "project" key."""
    return [e for e in (entries or []) if not isinstance(e, dict) or not e.get("project") or e["project"] == name]


def scoped(value, name: str):
    """A context value may be one text for every project, or {"project name": text, "*": text for the rest}."""
    if isinstance(value, dict):
        return value.get(name) or value.get("*") or ""
    return value


def build_project(project: dict, profile: str, context: dict, probe, outbound, portfolio: bool = False) -> dict:
    items = unify(project)
    pname = project_name(project, context, portfolio)
    dismissed_rules = for_project(context.get("dismissed"), pname)
    kept, dismissed = [], []
    for f in items:
        hit = next((e for e in dismissed_rules if matches(e, f)), None)
        if hit:
            loc = f.get("file", "") + (f":{f['line']}" if f.get("line") else "")
            dismissed.append(dict(title=f["algorithm"], location=loc, severity=f["severity"],
                                  reason=hit.get("reason", "no reason recorded")))
        else:
            kept.append(f)
    servers, links, live_why = live_items(probe, outbound, profile)
    buckets: dict = {c["key"]: [] for c in CHECKS}
    for f in kept:
        if f.get("rule", "").startswith("cfg-krb"):
            f["fixkey"] = "kerberos"                  # shown under identity, but fixed in the Kerberos settings
        buckets[classify(f)].append(f)
    if servers is not None:
        buckets["live_servers"] = servers
    if links is not None:
        buckets["live_outbound"] = links
    all_counted = kept + (servers or []) + (links or [])
    counts = {s: sum(1 for f in all_counted if f["severity"] == s) for s in SEVERITIES}

    named = []
    for label, test in NAMED:
        hits = [f for f in kept + (servers or []) if not f.get("family", "").startswith("pqc") and test(f)]
        named.append(dict(label=label, count=len(hits),
                          files=sorted({f["file"] for f in hits if f.get("file")})[:5]))

    git = project.get("git") or {}
    checks = []
    for c in CHECKS:
        key = c["key"]
        entry = dict(key=key, action=c["action"], title=c["title"], what=c["what"], why=c["why"], groups=[], extra=None)
        if key == "coverage":
            langs = ", ".join(f"{k} ({v})" for k, v in sorted(project.get("languages", {}).items(),
                                                              key=lambda kv: (-kv[1], kv[0]))) or "none recognised"
            entry["status"] = "note"
            entry["summary"] = f"{project.get('files_scanned', 0)} files read. Languages: {langs}."
        elif key == "inventory":
            rows = inventory_rows(kept)
            entry["inventory"] = rows
            entry["status"] = "note" if rows else "clear"
            entry["summary"] = (f"{len(rows)} algorithms or settings recorded, in {sum(r['places'] for r in rows)} places."
                                if rows else c["none"])
        elif key == "named":
            found = [n for n in named if n["count"]]
            entry["status"] = "plan" if found else "clear"
            entry["summary"] = (f"{len(found)} of {len(NAMED)} named categories are present." if found else c["none"])
            entry["extra"] = named
        elif key == "open_items":
            open_items = [f for f in all_counted if f["severity"] in ("critical", "high")]
            entry["groups"] = group(open_items)
            entry["status"] = "action" if open_items else "clear"
            entry["summary"] = (f"{len(entry['groups'])} item{'s' if len(entry['groups']) != 1 else ''} to plan."
                                if open_items else "Nothing critical or high is open.")
        elif c.get("live") and ((key == "live_servers" and servers is None) or (key == "live_outbound" and links is None)):
            if (key == "live_servers" and probe is not None) or (key == "live_outbound" and outbound is not None):
                live_why.setdefault(key, "not conclusive")
            entry["status"] = "notrun"
            entry["notrun_detail"] = live_why.get(key, "live check not run")
            entry["summary"] = "This live check was not run for this report."
        else:
            entry["groups"] = group(buckets[key])
            entry["status"] = status_of(entry["groups"])
            if not entry["groups"]:
                entry["summary"] = c.get("none", "Nothing found.")
            else:
                issues = sum(1 for g in entry["groups"] if RANK[g["severity"]] <= RANK["medium"])
                good = sum(1 for g in entry["groups"] if g["severity"] == "ok")
                parts = []
                if issues:
                    parts.append(f"{issues} issue{'s' if issues != 1 else ''}")
                if good:
                    parts.append(f"{good} good")
                notes = len(entry["groups"]) - issues - good
                if notes:
                    parts.append(f"{notes} note{'s' if notes != 1 else ''}")
                entry["summary"] = ", ".join(parts) + "."
        checks.append(entry)

    # "What to do first": worst severity first, then the advisory's order of steps and checks.
    ranked = []
    for idx, entry in enumerate(checks):
        if entry["key"] in ("open_items", "named", "coverage", "inventory"):
            continue
        for g in entry["groups"]:
            if RANK[g["severity"]] <= RANK["medium"]:
                ranked.append((RANK[g["severity"]], idx, g["title"], dict(g, check=entry["title"])))
    ranked.sort(key=lambda t: t[:3])
    top = [t[3] for t in ranked[:5]]
    components = []
    for f in kept:
        if f["rule"] in ("dependency", "runtime", "image"):
            kind = {"dependency": "Library", "runtime": "Runtime", "image": "Base image"}[f["rule"]]
            components.append(dict(kind=kind, name=f["algorithm"], file=f.get("file", ""), severity=f["severity"]))
    components.sort(key=lambda c: (["Runtime", "Base image", "Library"].index(c["kind"]), c["name"], c["file"]))
    result = ("ACTION REQUIRED" if counts["critical"] or counts["high"] else
              ("PLAN REQUIRED" if counts["medium"] or counts["low"] else "NO ISSUES FOUND IN CHECKS RUN"))
    return finalize(dict(
        result=result, components=components,
        name=pname, mitigation=for_project(context.get("mitigation"), pname),
        _priority=for_project(context.get("priority_systems"), pname),
        commit=git.get("commit", ""), commit_short=git.get("commit_short", ""), commit_date=git.get("commit_date", ""),
        uncommitted=git.get("uncommitted_changes", 0), not_in_commit=git.get("files_not_in_commit", 0),
        findings_not_in_commit=git.get("findings_from_files_not_in_commit", 0), owners=project.get("owners", ""),
        files_scanned=project.get("files_scanned", 0), profile=profile, counts=counts,
        verdict=verdict_text(counts, servers is not None or links is not None),
        checks=checks, top=top, dismissed=sorted(dismissed, key=lambda d: (d["location"], d["title"])),
        advisory=advisory_rows(checks, context, profile, pname, no_files=not project.get("files_scanned", 0)),
    ))


def build_model(scan: dict, probe, outbound, context: dict) -> dict:
    profile = scan.get("profile", "commercial")
    projects = sorted(scan.get("projects", []), key=lambda p: p.get("rel") or p.get("name", ""))
    single = len(projects) == 1
    built = [build_project(p, profile, context, probe if single else None, outbound if single else None,
                           portfolio=not single) for p in projects]
    model = dict(tool_version=TOOL_VERSION, scanner_version=scan.get("version", ""), profile=profile,
                 as_of=scan.get("as_of"), context={k: context[k] for k in sorted(context)}, projects=built)
    canon = json.dumps(model, sort_keys=True, ensure_ascii=True, separators=(",", ":"))
    model["report_id"] = hashlib.sha256(canon.encode()).hexdigest()[:12]
    # The day the scan ran is shown, but it is not part of the Report ID: the ID identifies the content
    # (findings, context, tool version), so the same check-in keeps the same ID from one day to the next.
    model["scan_date"] = scan.get("scan_date") or str(scan.get("generated") or "")[:10]     # older scans: "generated"
    days = sorted({str(r.get("checked_on")) for r in (probe or []) if isinstance(r, dict) and r.get("checked_on")})
    model["probe_dates"] = days
    return model



# ----------------------------------------------------------------------------- fixed template wording
# One short line per check: what it looks at. Shown in the checklist.
SHORT = {
    "coverage": "Files and languages read",
    "dependencies": "Libraries declared in package manifests",
    "inventory": "Key establishment, signatures, certificates, other",
    "named": "DSA, non-P-384/521 curves, EdDSA, old DH groups, pairing",
    "plaintext": "Service URLs without TLS; database TLS switched off",
    "tls_version": "SSL, TLS 1.0/1.1 allowed, or TLS 1.3 disabled",
    "tls_groups": "Key-exchange lists without a hybrid ML-KEM group",
    "tls_ciphers": "3DES, RC4, NULL, export, RSA key transport",
    "tls_verify": "TLS certificate verification disabled in code or settings",
    "ssh": "Key-exchange, cipher and MAC lists",
    "vpn": "IPsec/IKE proposals and DH groups; WireGuard peers",
    "wifi": "WEP, WPA1/TKIP, key management, frame protection",
    "live_servers": "TLS versions, key-exchange groups, certificates",
    "live_outbound": "Each service the app calls: plaintext, classical or hybrid",
    "ca_certs": "Key size against the RSA-3072 / P-384 minimum",
    "certs": "Certificate key type, size, signature, expiry",
    "key_material": "Key and keystore files committed with the code",
    "identity": "JWT, SAML and Kerberos algorithms",
    "signatures": "RSA, ECDSA, EdDSA, DSA signing in code",
    "ssh_keys": "Host and user key types",
    "code_signing": "Signing steps in build and release scripts",
    "runtimes": "Node, Python, Go versions: end of life, PQ support",
    "images": "Operating system and TLS library version",
    "app_kex": "RSA encryption, ECDH, X25519, DH in application code",
    "legacy": "DES, 3DES, RC4, ECB, MD5, SHA-1",
    "pqc": "ML-KEM, ML-DSA, SLH-DSA, LMS/XMSS, hybrid groups",
    "open_items": "Each needs a fix, or a mitigation-plan entry with owner and date",
}
# Result when a check finds nothing: "Pass" for problem checks, "N/A" when there was nothing to inspect.
EMPTY = {k: "Pass" for k in ("named", "plaintext", "tls_version", "tls_groups", "tls_ciphers", "tls_verify",
                             "key_material", "signatures", "app_kex", "legacy", "open_items")}
EMPTY.update({k: "N/A" for k in ("dependencies", "ssh", "vpn", "wifi", "ca_certs", "certs", "identity", "ssh_keys",
                                 "code_signing", "runtimes", "images", "pqc")})
RESULT_WORD = {"action": "Fail", "plan": "Review", "note": "Info", "good": "Pass", "notrun": "Not run"}
# One fixed remediation line per check.
FIX = {
    "plaintext": "Use the encrypted scheme (https, rediss, amqps, tls=true).",
    "tls_version": "Disable SSL and TLS 1.0/1.1. Allow TLS 1.3.",
    "tls_groups": "List a hybrid group first (X25519MLKEM768; CNSA: SecP384r1MLKEM1024). Remove weak curves.",
    "tls_ciphers": "Remove the weak suites; keep ECDHE with AES-GCM.",
    "tls_verify": "Re-enable certificate verification.",
    "ssh": "Enable a hybrid key exchange (mlkem768x25519-sha256). Remove any algorithm marked broken.",
    "vpn": "Remove DH groups 1, 2, 5, 22-24. Add ML-KEM (RFC 9370). WireGuard: add a pre-shared key.",
    "wifi": "Use WPA3 (192-bit mode for CNSA). Remove WEP/TKIP. Enable frame protection.",
    "live_servers": "Enable TLS 1.3 with a hybrid group on the server or through its provider.",
    "live_outbound": "Use an encrypted scheme. Upgrade the runtime. Ask the provider for hybrid support.",
    "ca_certs": "Renew at RSA-3072 or P-384 minimum. Plan an ML-DSA CA.",
    "certs": "Replace weak certificates now. Plan ML-DSA with the issuer.",
    "key_material": "Rotate the key. Remove it from the repository and its history.",
    "identity": "Keep tokens short-lived and rotate keys. Plan ML-DSA with the provider.",
    "signatures": "Plan migration to ML-DSA. Retire DSA and non-approved curves.",
    "ssh_keys": "Retire DSA, ssh-rsa (SHA-1) and RSA below 3072 bits.",
    "code_signing": "Record owner and key type. Plan LMS/XMSS or ML-DSA signing.",
    "runtimes": "Upgrade to a supported release whose TLS library has ML-KEM (OpenSSL 3.5+, Go 1.24+).",
    "images": "Move to a supported base image with OpenSSL 3.5+.",
    "dependencies": "Replace abandoned libraries. Confirm the algorithms the others use.",
    "app_kex": "Replace with a hybrid ML-KEM scheme from a maintained library.",
    "legacy": "Use AES-256-GCM and SHA-384. Keep MD5/SHA-1 for non-security uses only.",
    "pqc": "Move to the profile's parameter set (ML-KEM-1024, ML-DSA-87), or to the final standard.",
    "kerberos": "Set allow_weak_crypto = false. Allow only AES-256 encryption types.",
}
# What to do when a check finds something: a few plain steps, then how to confirm it worked.
# Fixed text, so the same problem always gets the same guidance.
GUIDE = {
    "plaintext": (["Change the address to its secure form: http to https, redis to rediss, amqp to amqps, ldap to ldaps. For MongoDB add tls=true.",
                   "Databases (PostgreSQL, MySQL, SQL Server): switch TLS on in the driver setting, for example sslmode=verify-full or Encrypt=true.",
                   "Make the same change wherever the address is set: .env files and the hosting provider's settings.",
                   "Change any password or key that was sent over the unencrypted link."],
                  "Scan again. For web, cache and queue addresses, run the outbound check on the server. For a database, confirm the driver's TLS setting; the outbound check does not test databases."),
    "tls_version": (["In the file shown, allow only TLS 1.2 and TLS 1.3. In nginx: ssl_protocols TLSv1.2 TLSv1.3;",
                     "In code, set the minimum version to TLS 1.2 and do not cap the maximum below TLS 1.3.",
                     "Reload or redeploy the server."],
                    "Run the probe on the server address. TLS 1.0 and 1.1 must not be accepted."),
    "tls_groups": (["Simplest: delete the line that lists curves or groups, so the library's own default applies.",
                    "If the list must stay, put X25519MLKEM768 first (strict profile: MLKEM1024) and remove weak curves.",
                    "Reload or redeploy the server."],
                   "Run the probe. X25519MLKEM768 should appear under PQ groups."),
    "tls_ciphers": (["Remove the suites named in the finding: 3DES, RC4, NULL, export, and any suite without ECDHE.",
                     "Keep ECDHE suites with AES-GCM or ChaCha20 only.",
                     "Reload or redeploy the server."],
                    "Run the probe. No broken cipher or RSA key transport should be accepted."),
    "tls_verify": (["Remove the setting that switches certificate checking off.",
                    "If it was added for a self-signed certificate, install a proper certificate or trust your own CA instead."],
                   "Scan again, and confirm the connection still works."),
    "ssh": (["Update OpenSSH to 9.9 or newer.",
             "In sshd_config, remove the KexAlgorithms line or put mlkem768x25519-sha256 first. Remove anything marked broken.",
             "Test with sshd -t, then restart the SSH service."],
            "Run the probe on ssh://host. It should list a PQ hybrid key exchange, and none of the ciphers, MACs or key exchanges named in the finding."),
    "vpn": (["Remove Diffie-Hellman groups 1, 2, 5, 22, 23 and 24 from the proposals.",
             "If the VPN software supports it, add an ML-KEM exchange. For WireGuard, add a PresharedKey to every peer.",
             "If it cannot be upgraded, add it to the mitigation plan and ask the vendor."],
            "Scan again."),
    "wifi": (["Switch off WEP and WPA1/TKIP.",
              "Use WPA3, and require management frame protection.",
              "Update the access point firmware. Send sensitive data over TLS or a VPN, because Wi-Fi has no post-quantum mode yet."],
             "Scan the configuration again."),
    "live_servers": (["Find out who runs the server address: your team, or a hosting or CDN provider.",
                      "If your team runs it, apply the TLS steps in this table (versions, groups, ciphers).",
                      "If a provider runs it, switch on its TLS 1.3 or post-quantum option, or ask when it will be available and add it to the mitigation plan."],
                     "Run the probe again."),
    "live_outbound": (["plaintext: change the address to its secure form.",
                       "classical-client: update the runtime (Node, Python) to a release with OpenSSL 3.5 or newer.",
                       "classical-server: the other side does not support it yet. Ask the provider and add it to the mitigation plan.",
                       "hybrid-available: remove any explicit curve or group setting in your code."],
                      "Run the outbound check again."),
    "ca_certs": (["When this CA is next renewed, create it with RSA-3072 or larger, or P-384.",
                  "If a provider runs the CA, ask for its post-quantum roadmap and record it in the context file."],
                 "Scan again. The certificate should show the new key size."),
    "certs": (["Expired or weak certificate: replace it now through your certificate provider.",
               "Otherwise no change today. Record the issuer in the context file and switch when it offers post-quantum certificates.",
               "Turn on automatic renewal."],
              "Scan or probe again."),
    "key_material": (["First find out what the key is used for. A test or example key that protects nothing: list it under dismissed in the context file with the reason, and stop here.",
                      "A real key: treat it as leaked. Create a new one, replace it everywhere it is used, and revoke the old key or its certificate.",
                      "Only then delete the file from the repository and from its history.",
                      "Keep keys in a secret manager or the hosting provider's secret settings."],
                     "Scan again."),
    "identity": (["SHA-1 or 'none': change the algorithm now.",
                  "Otherwise no code change today. Keep tokens short-lived and rotate the signing keys.",
                  "Ask the identity provider when post-quantum signatures will be supported, and add it to the mitigation plan."],
                 "Scan again."),
    "signatures": (["RSA below 2048 bits or DSA: create a new key (RSA-3072 or P-384) and replace it now.",
                    "Otherwise no urgent change. List every place that verifies these signatures, so all sides can switch together.",
                    "Move to ML-DSA when your library supports it."],
                   "Scan again."),
    "ssh_keys": (["Replace DSA keys and RSA keys below 3072 bits with new keys: ssh-keygen -t ed25519",
                  "Remove the old public keys from the servers."],
                 "Scan again."),
    "code_signing": (["Record who owns each signing step and where its key is kept (asset_owners in the context file).",
                      "No algorithm change today. Plan post-quantum signing when your signing tool supports it."],
                     "The owner appears in section 7 of the next report."),
    "runtimes": (["In the file shown, change the version to a supported release.",
                  "Build and run the tests.",
                  "Deploy to a test environment first, then to production."],
                 "Scan again. On the server, check the version. Node: node -p process.versions.openssl (needs 3.5 or newer). Python: python3 -c \"import ssl; print(ssl.OPENSSL_VERSION)\" (needs 3.5 or newer). Go: go version (needs 1.24 or newer)."),
    "images": (["Change the FROM line to a supported base image.",
                "Rebuild and run the tests.",
                "Deploy to a test environment first, then to production."],
               "Run: docker run --rm IMAGE openssl version. It should show 3.5 or newer."),
    "dependencies": (["Replace libraries marked abandoned or discontinued.",
                      "Update the others to their current versions.",
                      "Run the tests."],
                     "Scan again."),
    "app_kex": (["First find out what the encryption protects. Data that is stored, or that must stay secret from the servers in between, needs application encryption: keep it.",
                 "Where it must stay, move it to a maintained hybrid ML-KEM library. Do not write your own.",
                 "Only where it protects data in transit between two of your own services and nothing else: remove it and rely on TLS.",
                 "Re-encrypt long-lived stored data once the new scheme is in place."],
                "Scan again."),
    "legacy": (["Encryption (DES, 3DES, RC4, ECB mode): switch to AES-256-GCM.",
                "Passwords: use a password hash built for the job (Argon2id, scrypt, bcrypt or PBKDF2). A plain hash such as SHA-256 is not enough.",
                "Signatures and integrity checks: replace MD5 and SHA-1 with SHA-256 or stronger.",
                "MD5 or SHA-1 used only for a cache key or checksum is not a risk: list it under dismissed in the context file with the reason."],
               "Scan again."),
    "pqc": (["Pre-standard Kyber or Dilithium: update the library and switch to ML-KEM or ML-DSA.",
             "Strict profile: use ML-KEM-1024 and ML-DSA-87."],
            "Scan again."),
    "kerberos": (["In krb5.conf and the KDC settings, set allow_weak_crypto = false.",
                  "Allow only AES-256 encryption types (aes256-cts-hmac-sha384-192, aes256-cts-hmac-sha1-96). Remove DES, 3DES and RC4.",
                  "Reset the passwords or keys of accounts that still hold only old-type keys, then restart the KDC."],
                 "Scan again. On a client, run klist -e: every ticket should show an AES-256 type."),
}


# The strict profile needs different instructions where the general ones would break its rules.
FIX_CNSA2 = {
    "tls_groups": "Allow only MLKEM1024 (or SecP384r1MLKEM1024 where a hybrid is needed) with secp384r1 as the fallback.",
    "tls_ciphers": "Allow only ECDHE with AES-256-GCM-SHA384 (TLS 1.3: TLS_AES_256_GCM_SHA384).",
    "live_servers": "Enable TLS 1.3 with MLKEM1024 on the server or through its provider.",
}
GUIDE_CNSA2 = {
    "tls_groups": (["List the groups explicitly. Do not rely on the library's default: it includes groups this profile does not allow.",
                    "Put MLKEM1024 first. Where a hybrid is needed (RFC 10024), use SecP384r1MLKEM1024. Keep secp384r1 as the only classical fallback.",
                    "Reload or redeploy the server."],
                   "Run the probe with --profile cnsa2. MLKEM1024 or SecP384r1MLKEM1024 should appear, and no non-CNSA group."),
    "tls_ciphers": (["Remove every suite named in the finding.",
                     "Allow only ECDHE with AES-256-GCM-SHA384. For TLS 1.3, allow only TLS_AES_256_GCM_SHA384.",
                     "Reload or redeploy the server."],
                    "Run the probe with --profile cnsa2. No non-CNSA suite should be accepted."),
}
GUIDE_TITLE = {"kerberos": "Kerberos encryption types"}

URGENT_FIX = "Replace now: broken or below minimum strength today."
URGENT_CHECKS = ("signatures", "app_kex", "certs", "ca_certs", "identity", "ssh_keys", "ssh", "vpn")


def fix_for(check: str, severity: str, title: str = "", fixkey: str | None = None, hint: str = "",
            profile: str = "commercial") -> str:
    low = title.lower()
    if "rsa key-transport" in low or "rsa key transport accepted" in low:
        return "Remove RSA key-transport suites; keep ECDHE suites only."
    if re.search(r"\bexpired on \d", hint):             # the assessment's own words, never a name in the certificate
        return "Renew or remove the expired certificate."
    key = fixkey or check
    if key == "kerberos":
        return FIX["kerberos"]
    if severity == "critical" and key in URGENT_CHECKS:
        return URGENT_FIX
    if profile == "cnsa2" and key in FIX_CNSA2:
        return FIX_CNSA2[key]
    return FIX.get(key, "")


def _count_phrase(groups: list[dict]) -> str:
    c = Counter(g["severity"] for g in groups)
    parts = [f"{c[s]} {s}" for s in ("critical", "high", "medium", "low") if c[s]]
    if parts:
        return ", ".join(parts)
    if c["ok"]:
        return f"{c['ok']} in place"
    return f"{len(groups)} recorded" if groups else ""


def finalize(p: dict) -> dict:
    """Add the checklist words, the numbered findings list and the advisory references."""
    order = {c["key"]: i for i, c in enumerate(CHECKS)}
    findings = []
    for c in p["checks"]:
        key = c["key"]
        c["short"] = SHORT[key]
        c["result"] = EMPTY.get(key, "Pass") if c["status"] == "clear" else RESULT_WORD[c["status"]]
        if c["status"] == "clear" and not p["files_scanned"] and not CHECK_BY_KEY[key].get("live"):
            c["result"] = "N/A"                       # no file was read: "none found" would claim a check that did not happen
        if key == "coverage":
            c["result"], c["detail"] = "Info", f"{p['files_scanned']} file{'' if p['files_scanned'] == 1 else 's'}"
        elif key == "inventory":
            n = len(c.get("inventory") or [])
            c["result"], c["detail"] = "Info", f"{n} recorded"
        elif key == "named":
            n = sum(1 for x in c["extra"] if x["count"])
            c["detail"] = f"{n} of {len(c['extra'])} present"
        elif key == "open_items":
            c["detail"] = f"{len(c['groups'])} open" if c["groups"] else "none"
        elif c["status"] == "notrun":
            c["detail"] = c.pop("notrun_detail", "live check not run")
        elif not c["groups"]:
            c["detail"] = "none found" if c["result"] == "Pass" else ("no files read" if not p["files_scanned"] else "not present")
        else:
            c["detail"] = _count_phrase(c["groups"])
        if key in ("coverage", "inventory", "named", "open_items"):
            continue
        for g in c["groups"]:
            if RANK[g["severity"]] <= RANK["low"]:
                findings.append(dict(severity=g["severity"], step=g.get("step") or c["action"], check=key, title=g["title"],
                                     locations=g["locations"], fix=fix_for(key, g["severity"], g["title"], g.get("fixkey"), g.get("hint", ""), p["profile"]),
                                     guide_key=g.get("fixkey") or key))
    priority_systems = p.pop("_priority", None) or []
    for f in findings:
        f["priority"] = next((ps.get("name", "") for ps in priority_systems
                              if any(fnmatch.fnmatch(loc.rsplit(":", 1)[0] if loc.rsplit(":", 1)[-1].isdigit() else loc, g)
                                     for loc in f["locations"] for g in ps.get("paths") or [])), "")
    findings.sort(key=lambda f: (RANK[f["severity"]], 0 if f["priority"] else 1, f["step"], order[f["check"]], f["title"]))
    for i, f in enumerate(findings, 1):
        f["id"] = f"F-{i:03d}"
    p["findings_list"] = findings
    guide, seen = [], {}
    for f in findings:
        key = f.pop("guide_key")
        if key not in GUIDE:
            continue
        if key not in seen:
            steps, verify = (GUIDE_CNSA2.get(key) if p["profile"] == "cnsa2" else None) or GUIDE[key]
            title = GUIDE_TITLE.get(key) or CHECK_BY_KEY[key]["title"]
            seen[key] = dict(problem=title, ids=[], steps=steps, verify=verify)
            guide.append(seen[key])
        seen[key]["ids"].append(f["id"])
    p["guide"] = guide
    scored = [c for c in p["checks"] if c["result"] in ("Pass", "Fail", "Review")]
    p["checks_passed"] = sum(1 for c in scored if c["result"] == "Pass")
    p["checks_scored"] = len(scored)
    if not p["files_scanned"] and p["result"].startswith("NO ISSUES"):
        p["result"] = "NOTHING CHECKED"
        p["verdict"] = "No files were read, so the code checks did not run. Check the folder and the exclusions, then scan again."
    return p


# ----------------------------------------------------------------------------- HTML
CSS = """
*{box-sizing:border-box}
body{margin:0;background:#fff;color:#111;font:14px/1.45 "Helvetica Neue",Helvetica,Arial,sans-serif}
main{max-width:920px;margin:0 auto;padding:28px 18px 48px}
h1{font-size:20px;letter-spacing:.04em;text-transform:uppercase;margin:0 0 2px}
h2{font-size:15px;margin:26px 0 8px;padding-bottom:4px;border-bottom:1.5px solid #111}
h3{font-size:13.5px;margin:16px 0 6px}
.ref{color:#444;margin:0 0 14px;font-size:13px}
table{width:100%;border-collapse:collapse;font-size:13px;margin:0 0 6px}
th,td{border:1px solid #9a9a9a;padding:5px 8px;text-align:left;vertical-align:top}
th{background:#efefef;font-weight:600}
td.n,th.n{text-align:right;white-space:nowrap}
td.k{width:30%;background:#f7f7f7;font-weight:600}
td.c{white-space:nowrap}
tr.step td{background:#e3e3e3;font-weight:700}
code{font:12px Menlo,Consolas,"Courier New",monospace;overflow-wrap:anywhere}
td.loc{min-width:150px}
.result{font-size:17px;font-weight:700;margin:6px 0 8px}
ol{margin:0;padding-left:18px}li{margin:0 0 3px}
.bad{color:#9b1c1c;font-weight:700}
.good{color:#1a7f37;font-weight:700}
.warn{font-weight:700}
.muted{color:#555}
.scroll{overflow-x:auto}
.proj{margin-top:34px;border-top:3px double #111;padding-top:6px}
footer{margin-top:26px;font-size:12px;color:#444;border-top:1px solid #9a9a9a;padding-top:8px}
@media print{main{max-width:none;padding:0}h2{break-after:avoid}tr{break-inside:avoid}}
"""
NONE_ROW = "None"


def esc(s) -> str:
    return html.escape(str(s), quote=True)


def word_html(word: str) -> str:
    if word in ("Fail", "Critical", "High", "Open", "ACTION REQUIRED"):
        return f'<span class="bad">{esc(word)}</span>'
    if word in ("Review", "Input needed", "Medium", "PLAN REQUIRED"):
        return f'<span class="warn">{esc(word)}</span>'
    if word in ("Pass", "Checked", "NO ISSUES FOUND IN CHECKS RUN"):
        return f'<span class="good">{esc(word)}</span>'
    return esc(word)


def locs_text(locations: list[str], limit: int = 3) -> str:
    if not locations:
        return ""
    shown = locations[:limit]
    more = len(locations) - len(shown)
    return ", ".join(shown) + (f" (+{more} more)" if more else "")


def locs_html(locations: list[str], limit: int = 3) -> str:
    shown = locations[:limit]
    more = len(locations) - len(shown)
    out = "<br>".join(f"<code>{esc(x)}</code>" for x in shown)
    return out + (f"<br>+{more} more" if more else "")


GUIDE_NOTE = ("Fix Critical first, then High. To have your AI assistant make a change, name the finding, "
              "for example: fix F-001. It changes nothing unless asked.")


def ids_text(ids: list[str]) -> str:
    """Every finding ID, with runs written as a range, so no finding is left without its guidance."""
    runs: list[list[int]] = []
    for n in sorted(int(i.split("-")[1]) for i in ids):
        if runs and n == runs[-1][1] + 1:
            runs[-1][1] = n
        else:
            runs.append([n, n])
    return ", ".join(f"F-{a:03d}" if a == b else f"F-{a:03d}{', ' if b == a + 1 else ' to '}F-{b:03d}" for a, b in runs)


def reproduce_text(model: dict) -> str:
    """How to get this exact report again, with every input that decides it."""
    day = model.get("as_of") or model.get("scan_date") or ""
    cmd = f"crypto_scan.py . --profile {model['profile']}" + (f" --as-of {day}" if day else "") + " --json pqc-readiness/scan.json"
    return (f"At the same check-in run {cmd}, then build_report.py --scan pqc-readiness/scan.json with the same context "
            f"file and the same live-check files. Same check-in, date, context, live results and tool version give "
            f"Report ID {model['report_id']}. A later date can change the findings, because releases reach end of life "
            f"and certificates expire.")


def guide_note(p: dict) -> str:
    return GUIDE_NOTE if p["findings_list"] else "No findings, so there is nothing to fix."


def table(headers: list, rows: list) -> str:
    out = ['<div class="scroll"><table><tr>']
    for h in headers:
        cls = ' class="n"' if isinstance(h, tuple) else ""
        out.append(f"<th{cls}>{esc(h[0] if isinstance(h, tuple) else h)}</th>")
    out.append("</tr>")
    if not rows:
        out.append(f'<tr><td colspan="{len(headers)}" class="muted">{NONE_ROW}</td></tr>')
    out.extend(rows)
    out.append("</table></div>")
    return "".join(out)


def ctx_rows(ctx: dict, pname: str = "") -> list[tuple[str, str]]:
    """The context block: always the same rows, in the same order. Only this project's entries are shown."""
    ctx = {k: scoped(v, pname) if k != "evidence" else v for k, v in ctx.items()}

    def joined(key, fmt):
        items = [i for i in for_project(ctx.get(key) or [], pname) if isinstance(i, dict)]
        return "; ".join(fmt(i) for i in items) if items else ""
    return [
        ("Organisation", ctx.get("organization", "")),
        ("Transition plan owner", ctx.get("transition_plan_owner", "")),
        ("Data must stay confidential for", ctx.get("data_lifetime", "")),
        ("Scope", ctx.get("scope_note", "")),
        ("Priority systems", joined("priority_systems", lambda i: f"{i.get('name', '')} ({i.get('reason', '')})")),
        ("Certificate issuers", joined("certificate_issuers", lambda i: f"{i.get('issuer', '')}: {i.get('used_for', '')}; {i.get('pqc_status', '')}")),
        ("Certificate and signing owners", joined("asset_owners", lambda i: f"{i.get('asset', '')}: {i.get('owner', '')}")),
        ("Isolation measures", ctx.get("isolation", "")),
        ("Live detection", ctx.get("detection", "")),
        ("Outside the repository", joined("external_systems", lambda i: f"{i.get('area', '')}: {i.get('status', '')}" + (f" ({i['note']})" if i.get("note") else ""))),
    ]


def checkin_text(p: dict) -> str:
    if not p["commit"]:
        return "not a git repository"
    text = f"{p['commit_short']} ({p['commit_date'][:10]})"
    if p["uncommitted"]:
        text += f"; {p['uncommitted']} uncommitted change(s) on disk"
    if p["not_in_commit"]:
        text += (f"; {p['not_in_commit']} scanned file(s) are not part of the commit "
                 f"({p['findings_not_in_commit']} with findings)")
    return text


MITIGATION_COLS = ["System", "Owner", "Affected algorithm", "Criticality", "Interim measure", "Way forward", "Milestone", "Status"]


def mitigation_cells(m: dict) -> list:
    return [m.get("system", ""), m.get("owner", ""), m.get("algorithm") or m.get("problem", ""), m.get("criticality", ""),
            m.get("interim", ""), m.get("path", ""), m.get("milestone", ""), m.get("status", "")]


def html_project(p: dict, ctx: dict) -> str:
    c = p["counts"]
    commit = checkin_text(p)
    out = ['<div class="scroll"><table>',
           f'<tr><td class="k">Project</td><td>{esc(p["name"])}</td></tr>',
           f'<tr><td class="k">Check-in</td><td>{esc(commit)}</td></tr>',
           f'<tr><td class="k">Owner</td><td>{esc(p["owners"] or ctx.get("owner") or "Not provided")}</td></tr>',
           f'<tr><td class="k">Files read</td><td>{p["files_scanned"]}</td></tr></table></div>']
    out.append("<h2>1. Result</h2>")
    out.append(f'<p class="result">{word_html(p["result"])}</p>')
    out.append(table([("Critical",), ("High",), ("Medium",), ("Low",), ("Checks passed",)],
                     [f'<tr><td class="n">{c["critical"]}</td><td class="n">{c["high"]}</td><td class="n">{c["medium"]}</td>'
                      f'<td class="n">{c["low"]}</td><td class="n">{p["checks_passed"]} of {p["checks_scored"]}</td></tr>']))

    out.append("<h2>2. Checklist</h2>")
    rows, num = [], 0
    for a in sorted(ACTIONS):
        rows.append(f'<tr class="step"><td colspan="5">Step {a}. {esc(ACTIONS[a][0])}</td></tr>')
        for ch in p["checks"]:
            if ch["action"] != a:
                continue
            num += 1
            rows.append(f'<tr><td class="n">{num}</td><td>{esc(ch["title"])}</td><td class="muted">{esc(ch["short"])}</td>'
                        f'<td class="c">{word_html(ch["result"])}</td><td class="c">{esc(ch["detail"])}</td></tr>')
    out.append(table([("No.",), "Check", "What is checked", "Result", "Detail"], rows))

    out.append("<h2>3. Findings</h2>")
    rows = []
    for f in p["findings_list"]:
        rows.append(f'<tr><td class="c">{f["id"]}</td><td class="c">{word_html(SEV_LABEL[f["severity"]])}</td><td class="n">{f["step"]}</td>'
                    f'<td>{esc(f["priority"] or "-")}</td><td>{esc(f["title"])}</td><td class="loc">{locs_html(f["locations"])}</td><td>{esc(f["fix"])}</td></tr>')
    out.append(table(["ID", "Severity", ("Step",), "Priority system", "Finding", "Location", "Fix"], rows))
    out.append("<h3>3.1 What to do</h3>")
    rows = []
    for g in p["guide"]:
        steps = "<ol>" + "".join(f"<li>{esc(x)}</li>" for x in g["steps"]) + "</ol>"
        rows.append(f'<tr><td>{esc(g["problem"])}</td><td>{esc(ids_text(g["ids"]))}</td><td>{steps}</td><td>{esc(g["verify"])}</td></tr>')
    out.append(table(["Problem", "Findings", "What to do", "Then check"], rows))
    out.append(f'<p class="muted">{esc(guide_note(p))}</p>')

    out.append("<h2>4. Inventory</h2><h3>4.1 Algorithms by purpose</h3>")
    inv = next(ch for ch in p["checks"] if ch["key"] == "inventory").get("inventory") or []
    rows = [f'<tr><td>{esc(r["purpose"])}</td><td>{esc(r["algorithm"])}</td><td class="n">{r["places"]}</td>'
            f'<td><code>{esc(", ".join(r["files"]))}</code></td></tr>' for r in inv]
    out.append(table(["Purpose", "Algorithm or setting", ("Places",), "Files"], rows))
    out.append("<h3>4.2 Algorithms named by the advisory</h3>")
    named = next(ch for ch in p["checks"] if ch["key"] == "named")["extra"]
    rows = [f'<tr><td>{esc(n["label"])}</td><td class="c">{word_html("Review") if n["count"] else "None"}</td><td class="n">{n["count"]}</td>'
            f'<td><code>{esc(", ".join(n["files"]))}</code></td></tr>' for n in named]
    out.append(table(["Algorithm", "Found", ("Places",), "Files"], rows))
    out.append("<h3>4.3 Components</h3>")
    rows = [f'<tr><td class="c">{esc(x["kind"])}</td><td>{esc(x["name"])}</td><td><code>{esc(x["file"])}</code></td>'
            f'<td class="c">{word_html(SEV_LABEL[x["severity"]]) if RANK[x["severity"]] <= RANK["low"] else ("PQ-capable" if x["severity"] == "ok" else "Recorded")}</td></tr>'
            for x in p["components"]]
    out.append(table(["Type", "Component and version", "Declared in", "Status"], rows))

    out.append("<h2>5. Mitigation plan</h2>")
    rows = ["<tr>" + "".join(f"<td>{esc(x)}</td>" for x in mitigation_cells(m)) + "</tr>" for m in p["mitigation"]]
    out.append(table(MITIGATION_COLS, rows))

    out.append("<h2>6. Advisory requirements</h2>")
    rows, last = [], None
    for r in p["advisory"]:
        if r["step"] != last:
            last = r["step"]
            label = {0: "Introduction", 7: "Appendix"}.get(last) or f"Step {last}. {ACTIONS[last][0]}"
            rows.append(f'<tr class="step"><td colspan="4">{esc(label)}</td></tr>')
        rows.append(f'<tr><td class="c">{esc(r["ref"])}</td><td>{esc(r["ask"])}</td><td class="c">{word_html(r["word"])}</td>'
                    f'<td>{esc(r["where"])}</td></tr>')
    out.append(table(["Ref", "Requirement", "Status", "Evidence"], rows))

    out.append("<h2>7. Context</h2>")
    out.append('<div class="scroll"><table>' + "".join(
        f'<tr><td class="k">{esc(k)}</td><td>{esc(v) if v else "<span class=muted>Not provided</span>"}</td></tr>'
        for k, v in ctx_rows(ctx, p["name"])) + "</table></div>")

    out.append("<h2>8. Set aside after review</h2>")
    rows = [f'<tr><td>{esc(d["title"])}</td><td><code>{esc(d["location"])}</code></td><td>{esc(d["reason"])}</td></tr>'
            for d in p["dismissed"]]
    out.append(table(["Finding", "Location", "Reason"], rows))
    return "".join(out)


def as_of_text(model: dict) -> str:
    """The date used for end-of-life and certificate-expiry checks, always shown as a real date when known."""
    if model.get("as_of"):
        text = f"{model['as_of']} (fixed with --as-of)"
    elif model.get("scan_date"):
        text = f"{model['scan_date']} (date of scan)"
    else:
        text = "date of scan (not recorded by this scan)"
    used = model.get("as_of") or model.get("scan_date")
    other = [d for d in model.get("probe_dates") or [] if d != used]
    if other:                                             # two clocks: say so, or the same certificate can look different
        text += f". Live certificates were judged on {', '.join(other)}"
    return text


def report_title(model: dict) -> str:
    return model["context"].get("report_title") or "Post-Quantum Readiness Report"


def profile_name(model: dict) -> str:
    return "CNSA 2.0" if model["profile"] == "cnsa2" else "Commercial (NIST)"


LEGEND = ("Result: Pass = nothing wrong found. Fail = critical or high finding. Review = medium or low finding. "
          "N/A = nothing of this kind in the repository. Not run = live check not performed or not conclusive. "
          "Severity: Critical = unsafe today. High = decryptable later, or a protection is off. "
          "Medium = signatures, certificates or runtimes to migrate. Low = minor gap. "
          "Requirement status: Checked = the listed checks ran and found nothing open. Open = findings exist, or it is recorded as not in place. "
          "Recorded = supplied by the owner in the context file, not verified by this tool. Input needed = nothing supplied. "
          "N/A = nothing of this kind was found to check. "
          "Manual = a step people carry out; no evidence recorded. Built in = part of how the report works. Not run = no result.")
LIMITS = ("Pattern-based scan of the repository only. Deployed settings, secrets and systems outside the repository need the "
          "live checks or their owners' input. The probe does not test IPsec/IKE; the outbound check covers Node and Python "
          "runtimes and uses default TLS settings. A check that could not complete is shown as Not run or Info, never as Pass. "
          "Readiness assessment, not a compliance certification or legal advice. Produced by open-source software "
          "provided as is, without warranty; confirm each result before acting on it.")


def render_html(model: dict) -> str:
    ctx, projects = model["context"], model["projects"]
    out = [f'<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" '
           f'content="width=device-width,initial-scale=1"><title>{esc(report_title(model))}</title><style>{CSS}</style></head><body><main>',
           f"<h1>{esc(report_title(model))}</h1>",
           '<p class="ref">Reference: NSA Cybersecurity Advisory PP-26-4956, “Immediate Actions to Push Toward Post-Quantum”, December 2026</p>',
           '<div class="scroll"><table>',
           f'<tr><td class="k">Report ID</td><td>{model["report_id"]}</td></tr>',
           f'<tr><td class="k">Profile</td><td>{esc(profile_name(model))}</td></tr>',
           f'<tr><td class="k">Tool version</td><td>{esc(model["tool_version"])}</td></tr>',
           f'<tr><td class="k">End-of-life judged as of</td><td>{esc(as_of_text(model))}</td></tr></table></div>']
    if len(projects) > 1:
        out.append("<h2>Projects</h2>")
        rows = []
        for p in sorted(projects, key=lambda p: (-p["counts"]["critical"], -p["counts"]["high"], -p["counts"]["medium"], p["name"])):
            c = p["counts"]
            rows.append(f'<tr><td>{esc(p["name"])}</td><td><code>{esc(p["commit_short"] or "-")}</code></td><td class="c">{word_html(p["result"])}</td>'
                        f'<td class="n">{c["critical"]}</td><td class="n">{c["high"]}</td><td class="n">{c["medium"]}</td>'
                        f'<td class="n">{p["checks_passed"]} of {p["checks_scored"]}</td></tr>')
        out.append(table(["Project", "Check-in", "Result", ("Critical",), ("High",), ("Medium",), ("Checks passed",)], rows))
        for p in projects:
            out.append(f'<div class="proj"><h1>{esc(p["name"])}</h1>{html_project(p, ctx)}</div>')
    else:
        out.append(html_project(projects[0], ctx))
    out.append(f"<footer><p><b>Legend.</b> {esc(LEGEND)}</p><p><b>Limits.</b> {esc(LIMITS)}</p>"
               f"<p><b>Reproduce.</b> {esc(reproduce_text(model))}</p></footer></main></body></html>")
    return "".join(out) + "\n"


# ----------------------------------------------------------------------------- Markdown
def md_cell(s) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")


def md_table(headers: list[str], rows: list[list]) -> list[str]:
    L = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    if not rows:
        rows = [[NONE_ROW] + [""] * (len(headers) - 1)]
    L += ["| " + " | ".join(md_cell(c) for c in r) + " |" for r in rows]
    return L + [""]


def md_project(p: dict, ctx: dict, h: str) -> list[str]:
    c = p["counts"]
    commit = checkin_text(p)
    L = md_table(["Field", "Value"], [["Project", p["name"]], ["Check-in", commit],
                                     ["Owner", p["owners"] or ctx.get("owner") or "Not provided"],
                                     ["Files read", p["files_scanned"]]])
    L += [f"{h} 1. Result", "", f"**{p['result']}**", ""]
    L += md_table(["Critical", "High", "Medium", "Low", "Checks passed"],
                  [[c["critical"], c["high"], c["medium"], c["low"], f"{p['checks_passed']} of {p['checks_scored']}"]])
    L += [f"{h} 2. Checklist", ""]
    rows, num = [], 0
    for a in sorted(ACTIONS):
        rows.append([f"**Step {a}**", f"**{ACTIONS[a][0]}**", "", "", ""])
        for ch in p["checks"]:
            if ch["action"] == a:
                num += 1
                rows.append([num, ch["title"], ch["short"], ch["result"], ch["detail"]])
    L += md_table(["No.", "Check", "What is checked", "Result", "Detail"], rows)
    L += [f"{h} 3. Findings", ""]
    L += md_table(["ID", "Severity", "Step", "Priority system", "Finding", "Location", "Fix"],
                  [[f["id"], SEV_LABEL[f["severity"]], f["step"], f["priority"] or "-", f["title"], locs_text(f["locations"]), f["fix"]]
                   for f in p["findings_list"]])
    L += [f"{h}# 3.1 What to do", ""]
    L += md_table(["Problem", "Findings", "What to do", "Then check"],
                  [[g["problem"], ids_text(g["ids"]), " ".join(f"{i}. {x}" for i, x in enumerate(g["steps"], 1)), g["verify"]]
                   for g in p["guide"]])
    L += [guide_note(p), ""]
    L += [f"{h} 4. Inventory", "", f"{h}# 4.1 Algorithms by purpose", ""]
    inv = next(ch for ch in p["checks"] if ch["key"] == "inventory").get("inventory") or []
    L += md_table(["Purpose", "Algorithm or setting", "Places", "Files"],
                  [[r["purpose"], r["algorithm"], r["places"], ", ".join(r["files"])] for r in inv])
    L += [f"{h}# 4.2 Algorithms named by the advisory", ""]
    named = next(ch for ch in p["checks"] if ch["key"] == "named")["extra"]
    L += md_table(["Algorithm", "Found", "Places", "Files"],
                  [[n["label"], "Review" if n["count"] else "None", n["count"], ", ".join(n["files"])] for n in named])
    L += [f"{h}# 4.3 Components", ""]
    L += md_table(["Type", "Component and version", "Declared in", "Status"],
                  [[x["kind"], x["name"], x["file"],
                    SEV_LABEL[x["severity"]] if RANK[x["severity"]] <= RANK["low"] else ("PQ-capable" if x["severity"] == "ok" else "Recorded")]
                   for x in p["components"]])
    L += [f"{h} 5. Mitigation plan", ""]
    L += md_table(MITIGATION_COLS, [mitigation_cells(m) for m in p["mitigation"]])
    L += [f"{h} 6. Advisory requirements", ""]
    L += md_table(["Ref", "Requirement", "Status", "Evidence"], [[r["ref"], r["ask"], r["word"], r["where"]] for r in p["advisory"]])
    L += [f"{h} 7. Context", ""]
    L += md_table(["Field", "Value"], [[k, v or "Not provided"] for k, v in ctx_rows(ctx, p["name"])])
    L += [f"{h} 8. Set aside after review", ""]
    L += md_table(["Finding", "Location", "Reason"], [[d["title"], d["location"], d["reason"]] for d in p["dismissed"]])
    return L


def render_md(model: dict) -> str:
    ctx, projects = model["context"], model["projects"]
    L = [f"# {report_title(model)}", "",
         "Reference: NSA Cybersecurity Advisory PP-26-4956, \"Immediate Actions to Push Toward Post-Quantum\", December 2026", ""]
    L += md_table(["Field", "Value"], [["Report ID", model["report_id"]], ["Profile", profile_name(model)],
                                     ["Tool version", model["tool_version"]],
                                     ["End-of-life judged as of", as_of_text(model)]])
    if len(projects) > 1:
        L += ["## Projects", ""]
        L += md_table(["Project", "Check-in", "Result", "Critical", "High", "Medium", "Checks passed"],
                      [[p["name"], p["commit_short"] or "-", p["result"], p["counts"]["critical"], p["counts"]["high"],
                        p["counts"]["medium"], f"{p['checks_passed']} of {p['checks_scored']}"]
                       for p in sorted(projects, key=lambda p: (-p["counts"]["critical"], -p["counts"]["high"], -p["counts"]["medium"], p["name"]))])
        for p in projects:
            L += [f"## {p['name']}", ""] + md_project(p, ctx, "###")
    else:
        L += md_project(projects[0], ctx, "##")
    L += ["---", "", f"**Legend.** {LEGEND}", "", f"**Limits.** {LIMITS}", "", f"**Reproduce.** {reproduce_text(model)}", ""]
    return "\n".join(L).rstrip() + "\n"


# ----------------------------------------------------------------------------- main
def load(path: str):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--scan", required=True)
    ap.add_argument("--probe")
    ap.add_argument("--outbound", action="append", default=[])
    ap.add_argument("--context")
    ap.add_argument("--out-dir", default="pqc-readiness")
    ap.add_argument("--format", default="html,md", help="html, md or both (default: html,md)")
    ap.add_argument("--name", default="PQC_READINESS_REPORT", help="output file name without extension")
    args = ap.parse_args(argv)
    scan = load(args.scan)
    if not scan.get("projects"):
        print("error: the scan contains no projects", file=sys.stderr)
        return 2
    if len(scan["projects"]) > 1 and (args.probe or args.outbound):
        print("error: --probe and --outbound describe one deployment, but this scan has several projects. "
              "Build a separate report for the project they belong to.", file=sys.stderr)
        return 2
    probe = load(args.probe) if args.probe else None
    if probe and scan.get("profile") == "cnsa2" and any(r.get("profile", "commercial") != "cnsa2" for r in probe):
        print("error: the scan uses the CNSA 2.0 profile but the probe results were collected under the commercial "
              "profile. Run probe_endpoint.py again with --profile cnsa2.", file=sys.stderr)
        return 2
    outbound = [load(p) for p in args.outbound] if args.outbound else None
    context = load(args.context) if args.context else {}
    model = build_model(scan, probe, outbound, context)
    os.makedirs(args.out_dir, exist_ok=True)
    written = []
    formats = [f.strip() for f in args.format.split(",") if f.strip()]
    for fmt, render in (("html", render_html), ("md", render_md)):
        if fmt in formats:
            path = os.path.join(args.out_dir, f"{args.name}.{fmt}")
            with open(path, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(render(model))
            written.append(path)
    print(f"Report ID {model['report_id']}: " + ", ".join(written))
    return 0


if __name__ == "__main__":
    sys.exit(main())
