#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The pqc-readiness-skill Authors
"""Static cryptography inventory for one or many projects (Action 1 of the NSA advisory
"Immediate Actions to Push Toward Post-Quantum").

Finds where code, configs, dependencies, certificates and key files use cryptography, and
classifies each hit for post-quantum readiness. It is regex/heuristic based: treat findings as
leads to triage, not verdicts.

Usage:
  crypto_scan.py PATH [PATH ...] [--discover] [--profile commercial|cnsa2]
                 [--json out.json] [--md out.md] [--max-depth 3] [--exclude GLOB ...]

  PATH          a project directory, or with --discover a folder containing many projects
  --discover    treat each PATH as a root; every git repo / manifest folder under it is a project
  --profile     commercial (default; NIST PQC transition) or cnsa2 (NSA CNSA 2.0 for NSS)

Stdlib only. Uses the `openssl` CLI (if present) to read certificates. Never prints private key
material or secret values; snippets are redacted.
"""
from __future__ import annotations

import argparse
import base64
import datetime as _dt
import fnmatch
import json
import os
import re
import struct
import subprocess
import sys
from collections import Counter, defaultdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pqc_common  # noqa: E402  (after the path line, so `python3 -I` finds it)
from pqc_common import (  # noqa: E402
    clean_version,
    RANK, SEVERITIES, assess_certificate, assess_public_key, assess_cipher_string, assess_group_list,
    assess_protocol_tokens, assess_ssh_kex_list, downgrade, find_openssl, normalize_protocol,
    clean_url, redact, ssh_alg_severity, worst, x509_info,
)

VERSION = "1.8.0"

ACTIONS = {
    1: "Inventory",
    2: "TLS/SSH config: TLS 1.3 + hybrid KEX",
    3: "PQC CAs / roots of trust",
    4: "Certificates, keys, signing",
    5: "Update software, code & libraries",
    6: "Contain / mitigate",
}
DEP_ONLY_MANIFESTS = {"package.json", "composer.json", "pubspec.yaml", "go.mod", "Cargo.toml", "Gemfile", "Podfile",
                      "Package.swift", "Pipfile", "pyproject.toml"}

# ----------------------------------------------------------------------------- file selection
SKIP_DIRS = {
    "node_modules", "bower_components", "jspm_packages", "vendor", "Pods", "Carthage", "DerivedData",
    "build", "dist", "out", "target", "coverage", "__pycache__", "venv", "site-packages",
    "storybook-static", "obj", "bin", "Debug", "Release", "generated", "__generated__",
}
KEEP_DOT_DIRS = {".github", ".circleci", ".devcontainer", ".gitlab", ".buildkite", ".husky", ".docker",
                 ".ssh", ".config", ".well-known", ".platform"}
LOCKFILES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "Pipfile.lock", "Cargo.lock",
             "go.sum", "composer.lock", "Podfile.lock", "pubspec.lock", "Gemfile.lock", "bun.lockb",
             "uv.lock", "Package.resolved", "packages.lock.json", "gradle.lockfile", "npm-shrinkwrap.json"}
CODE_EXT = {
    ".py": "python", ".pyi": "python", ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".jsx": "javascript", ".ts": "typescript", ".tsx": "typescript", ".mts": "typescript", ".cts": "typescript",
    ".go": "go", ".java": "java", ".kt": "kotlin", ".kts": "kotlin", ".scala": "scala", ".groovy": "groovy",
    ".c": "c", ".h": "c", ".cc": "cpp", ".cpp": "cpp", ".cxx": "cpp", ".hpp": "cpp", ".hh": "cpp",
    ".rs": "rust", ".cs": "csharp", ".fs": "fsharp", ".vb": "vb", ".rb": "ruby", ".php": "php",
    ".swift": "swift", ".m": "objc", ".mm": "objc", ".dart": "dart", ".ex": "elixir", ".exs": "elixir",
    ".erl": "erlang", ".lua": "lua", ".sh": "shell", ".bash": "shell", ".zsh": "shell", ".ps1": "powershell",
    ".pl": "perl", ".r": "r", ".sql": "sql", ".vue": "vue", ".svelte": "svelte", ".astro": "astro",
}
CONFIG_EXT = {".conf", ".cfg", ".cnf", ".ini", ".yaml", ".yml", ".toml", ".json", ".properties", ".xml",
              ".plist", ".tf", ".hcl", ".env", ".pub", ".tpl", ".j2", ".template", ".config", ".gradle"}
CONFIG_NAMES = {"dockerfile", "caddyfile", "sshd_config", "ssh_config", "makefile", "procfile", "jenkinsfile",
                "nginx.conf", "haproxy.cfg", "openssl.cnf", ".htaccess", "authorized_keys", "known_hosts",
                "vagrantfile", "fly.toml", "app.yaml", "vercel.json", "netlify.toml"}
DOC_EXT = {".md", ".mdx", ".txt", ".rst", ".adoc", ".html", ".htm"}
CERT_TEXT_EXT = {".pem", ".crt", ".cer", ".key", ".csr", ".p7b", ".p7c"}
KEYSTORE_EXT = {".p12", ".pfx", ".jks", ".keystore", ".bks"}
MANIFEST_NAMES = {"package.json", "requirements.txt", "pyproject.toml", "Pipfile", "setup.py", "setup.cfg",
                  "go.mod", "Cargo.toml", "pubspec.yaml", "Gemfile", "composer.json", "Package.swift",
                  "Podfile", "pom.xml", "build.gradle", "build.gradle.kts", "mix.exs"}
TEST_CTX = re.compile(r"(?:^|/)(?:tests?|__tests__|spec|specs|fixtures?|testdata|test-data|examples?|samples?|"
                      r"mocks?|__mocks__|docs?|demo|e2e|cypress|playwright|benchmarks?)(?:/|$)", re.I)
VENDOR_CTX = re.compile(r"(?:^|/)(?:third[_-]?party|external|deps|vendored|extern|lib/vendor)(?:/|$)", re.I)


def file_kind(name: str) -> str | None:
    low = name.lower()
    base, ext = os.path.splitext(low)
    if name in LOCKFILES or low.endswith((".min.js", ".min.css", ".map", ".bundle.js", ".chunk.js")):
        return None
    if ext in CERT_TEXT_EXT:
        return "certtext"
    if low.endswith(".dockerfile") or low.startswith("containerfile"):
        return "config"
    if low in ("id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "id_ed448", "identity"):
        return "config"                               # SSH private keys have no extension
    if ext in (".der",):
        return "certder"
    if ext in KEYSTORE_EXT:
        return "keystore"
    if ext in CODE_EXT:
        return "code"
    if low in CONFIG_NAMES or low.startswith(("dockerfile", ".env", "docker-compose", "nginx", "sshd_config",
                                               "ssh_config", "caddyfile", "haproxy")):
        return "config"
    if low.endswith(".env") or ".env." in low:
        return "config"
    if ext in CONFIG_EXT:
        return "config"
    if ext in DOC_EXT:
        return "doc"
    return None


# ----------------------------------------------------------------------------- rules
class Rule:
    def __init__(self, rid, family, prio, category, algorithm, sev, action, pattern, hint="", handler=None,
                 suppress=(), curve=None):
        self.id, self.family, self.prio, self.category = rid, family, prio, category
        self.algorithm, self.sev, self.action, self.hint = algorithm, sev, action, hint
        self.pattern = pattern
        self.rx = re.compile(pattern)
        self.handler, self.suppress, self.curve = handler, set(suppress), curve


RULES: list[Rule] = []


def rule(*a, **kw):
    RULES.append(Rule(*a, **kw))


KEX_HINT = re.compile(r"(?i)ecdh|keyagreement|key_agreement|\bkex|derive|exchange|shared_?secret|curvepref|ecdhcurve|"
                      r"named_?groups|\bgroups\b|createECDH|DiffieHellman")
SIG_HINT = re.compile(r"(?i)sign|verif|ecdsa|\bjws|jwt|\b(?:RS|PS|ES)\d{3}K?\b|with(?:rsa|ecdsa)|\bpss\b|x509|"
                      r"certificate|\bcsr\b|token")
RSA_KEX_HINT = re.compile(r"(?i)oaep|publicEncrypt|privateDecrypt|Encrypt(?:OAEP|PKCS1v15)|Decrypt(?:OAEP|PKCS1v15)|"
                          r"PKCS1_OAEP|\bencrypt|\bdecrypt|wrap|keyTransport|kRSA|TLS_RSA_WITH")
SIZE_RX = re.compile(r"(?<!\d)(512|768|1024|1536|2048|3072|4096|7680|8192|15360)(?!\d)")


_SIZES = r"(512|768|1024|1536|2048|3072|4096|7680|8192|15360)"
RSA_BITS_RX = re.compile(
    r"(?i)(?:\brsa[:_\-( ]?|modulus(?:Length|_?bits)?\W{0,6}|key_?size\W{0,4}|keyLength\W{0,4}|GenerateKey\([^,()]*,\s*|"
    r"newkeys\(\s*|RSA\.(?:Create|generate)\(\s*|genrsa(?:\s+-\w+(?:\s+[^\s-]\S*)?)*\s+|-b\s+|initialize\(\s*)" + _SIZES + r"\b|\b"
    + _SIZES + r"[- ]?bits?\b")


def rsa_bits(line: str):
    """Key size from an RSA-specific field. Digest names such as SHA512 must not be read as a size."""
    cleaned = re.sub(r"(?i)sha-?\d{3}|md5|aes[-_]?\d{3}|\b[rpeh]s\d{3}\b", " ", line)
    m = RSA_BITS_RX.search(cleaned)
    return int(m.group(1) or m.group(2)) if m else None


def h_rsa(r, m, line, profile):
    if re.search(r"\bssh-rsa\b", line):
        return ("high" if profile == "commercial" else "critical"), "RSA (ssh-rsa, SHA-1 signatures)", "signature", \
            "ssh-rsa uses SHA-1; prefer rsa-sha2-512 now and plan PQ keys."
    bits = rsa_bits(line)
    if RSA_KEX_HINT.search(line):
        purpose = "key-establishment"
    elif SIG_HINT.search(line):
        purpose = "signature"
    else:
        purpose = "unknown"
    label = f"RSA-{bits}" if bits else "RSA"
    if bits and bits < 2048:
        return "critical", label, purpose, "RSA below 2048 bits is breakable today."
    if purpose == "key-establishment":
        return "high", label + " key transport", purpose, \
            "RSA encryption/key transport is exposed to harvest-now-decrypt-later; move to ML-KEM (hybrid)."
    jwt = re.search(r"\b(RS|PS)(256|384|512)\b", m.group(0))
    if profile == "cnsa2":
        if jwt and jwt.group(2) == "256":
            return "high", f"RSA {jwt.group(0)} (JWT)", "signature", "SHA-256 and likely RSA-2048: below CNSA 1.0."
        if bits is None or bits < 3072:
            return "high", label, purpose, "Below/unknown vs CNSA 1.0 minimum (3072); plan ML-DSA-87."
        return "medium", label, purpose, "CNSA 1.0 interim; plan ML-DSA-87."
    if jwt:
        return "medium", f"RSA {jwt.group(0)} (JWT)", "signature", "Quantum-vulnerable JWT signature; low urgency (no HNDL), plan ML-DSA when JOSE support lands."
    return "medium", label, purpose, "Quantum-vulnerable; signatures can migrate after key exchange."


def h_ecc(r, m, line, profile):
    curve = r.curve
    purpose = "key-establishment" if KEX_HINT.search(line) else ("signature" if SIG_HINT.search(line) else "unknown")
    tok = m.group(0)
    if re.match(r"(?i)ecdh|createECDH|ECDiffieHellman|ecdh-sha2", tok):
        purpose = "key-establishment"
    if re.match(r"(?i)ecdsa|ES\d{3}|ecdsa-sha2", tok):
        purpose = "signature"
    label = f"ECC {curve}" if curve else ("ECDH" if purpose == "key-establishment" else "ECDSA/ECC")
    if curve == "non-approved":
        small = re.search(r"112|128|160|163|192", tok)
        sev = "high" if (small or purpose == "key-establishment" or profile == "cnsa2") else "medium"
        return sev, f"ECC {tok} (non-approved curve)", purpose, \
            "The advisory flags elliptic curves other than P-384/P-521; this one is outside CNSA 1.0 and 2.0" + \
            (" and below 112-bit strength." if small else ".")
    if curve == "secp256k1":
        return ("medium" if profile == "commercial" else "high"), "ECC secp256k1 (blockchain)", "signature", \
            "Chain/custodian controls the signature scheme; track their PQ roadmap."
    if purpose == "key-establishment":
        return "high", label + " key exchange", purpose, \
            "Classical ECDH: harvest-now-decrypt-later exposure. Use a hybrid ML-KEM group."
    if profile == "cnsa2":
        if curve in ("P-384", "P-521"):
            return "medium", label, purpose, "CNSA 1.0 interim; plan ML-DSA-87."
        if curve is None:
            return "medium", label, purpose, "Confirm curve is P-384 (CNSA 1.0); plan ML-DSA-87."
        return "high", label, purpose, "Not CNSA 1.0 (requires P-384); plan ML-DSA-87."
    return "medium", label, purpose, "Quantum-vulnerable signature; plan ML-DSA."


def h_dh(r, m, line, profile):
    tok = m.group(0)
    bits = None
    sm = re.search(r"(?:modp|ffdhe)(\d+)", tok)
    if sm:
        bits = int(sm.group(1))
    if re.search(r"group1-|group-exchange-sha1|group14-sha1", tok):
        return "critical", "DH (SHA-1 / 1024-bit SSH KEX)", "key-establishment", "Remove; use mlkem768x25519-sha256."
    if bits and bits < 2048:
        return "critical", f"DH-{bits}", "key-establishment", "Breakable today."
    return "high", f"Finite-field DH{'-' + str(bits) if bits else ''}", "key-establishment", \
        "Classical DH: harvest-now-decrypt-later exposure; prefer hybrid ML-KEM."


def h_hash(r, m, line, profile):
    alg = "MD5" if r.id == "md5" else "SHA-1"
    if re.search(r"(?i)with(?:rsa|ecdsa|dsa)|sha1withrsa|\bRS1\b|signature", line):
        return "critical", f"{alg} signature", "signature", f"{alg}-based signatures are forgeable; use SHA-384+."
    if re.search(r"(?i)hmac", line):
        return ("low" if alg == "SHA-1" else "medium"), f"HMAC-{alg}", "mac", "Not broken as HMAC, but replace with HMAC-SHA-256/384."
    return "medium", alg, "hash", f"Fine for non-security checksums/cache keys; replace if used for integrity, passwords or signatures."


GROUP_TOKEN = re.compile(r"(?i)\b(?:tls\.)?(X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|MLKEM(?:512|768|1024)|"
                         r"X25519Kyber768Draft00|X25519|X448|CurveP256|CurveP384|CurveP521|P-?256|P-?384|P-?521|"
                         r"secp\d+r1|prime256v1|ffdhe\d+)\b")


def norm_group(t: str) -> str:
    low = t.lower().replace("-", "")
    return {"curvep256": "secp256r1", "p256": "secp256r1", "prime256v1": "secp256r1", "curvep384": "secp384r1",
            "p384": "secp384r1", "curvep521": "secp521r1", "p521": "secp521r1"}.get(low, t)


def h_groups(r, m, line, profile):
    toks = [norm_group(t) for t in GROUP_TOKEN.findall(line)]
    if not toks:
        return "info", "Explicit TLS group list", "key-establishment", \
            "An explicit group list overrides library PQ defaults; confirm it includes X25519MLKEM768 (or SecP384r1MLKEM1024)."
    sev, note = assess_group_list(toks, profile)
    return sev, "TLS groups: " + ", ".join(toks), "key-establishment", note


def h_saml(r, m, line, profile):
    tok = m.group(0).lower()
    if "xmlenc#rsa" in tok:
        return "high", "XML-Enc RSA key transport (SAML)", "key-establishment", \
            "Encrypted assertions use RSA key transport: harvest-now-decrypt-later exposure."
    if "sha1" in tok or "dsa-sha1" in tok:
        return "critical", "XML-DSig with SHA-1 (SAML)", "signature", "SHA-1 XML signatures are forgeable; use RSA/ECDSA-SHA384 now."
    return "medium", "XML-DSig RSA/ECDSA (SAML identity federation)", "signature", \
        "Identity credential signature: quantum-vulnerable; depends on IdP/SP support for PQ signatures."


_LOOPBACK = re.compile(
    r"(?i)^(?:localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|::1|host\.docker\.internal|.*\.(?:localhost|test|example|invalid)|"
    r"(?:[\w-]+\.)*example\.(?:com|org|net))$")
_INTERNAL_SUFFIX = re.compile(r"(?i)\.(?:local|internal|flycast|svc|lan|home|intranet|corp|cluster\.local)$")
# Hosts that appear in code as XML namespaces, schema ids and licence links, not as connections.
_NAMESPACE_HOST = re.compile(
    r"(?i)(?:^|\.)(?:w3\.org|xmlsoap\.org|json-schema\.org|purl\.org|apache\.org|opensource\.org|creativecommons\.org|"
    r"gnu\.org|mozilla\.org|xml\.org|openxmlformats\.org|sitemaps\.org|ogp\.me|schema\.org|gravatar\.com|"
    r"schemas\.[\w-]+\.\w+|microsoft\.com|android\.com|apple\.com|adobe\.com|oasis-open\.org|ietf\.org|jquery\.com)$")
_PRIVATE_IP = re.compile(r"^(?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|169\.254\.|f[cd][0-9a-f]{2}:)", re.I)
_SECURE_SCHEME = {"http": "https", "ws": "wss", "ftp": "sftp or ftps", "redis": "rediss", "amqp": "amqps",
                  "mqtt": "mqtts", "ldap": "ldaps", "mongodb": "mongodb+srv, or mongodb:// with tls=true"}


def classify_plain_url(url: str, line: str = ""):
    """(severity, label, hint) for one unencrypted URL, or None when it is not a real connection."""
    scheme, rest = url.split("://", 1)
    scheme = scheme.lower()
    authority = rest.split("/", 1)[0]
    if "@" in authority:
        rest = rest.split("@", 1)[1]                       # drop user:password@
    if rest.startswith("["):
        host = rest[1:].split("]", 1)[0]                   # IPv6 literal
    else:
        host = re.split(r"[:/?#]", rest, maxsplit=1)[0]
    if not host:
        return None
    secure = _SECURE_SCHEME.get(scheme, "an encrypted scheme")
    if re.search(r"[${}<>%]", host):
        return "low", f"Plaintext {scheme}:// (templated host)", \
            f"URL built with an unencrypted scheme; make sure deployed values use {secure}."
    if _LOOPBACK.match(host) or _NAMESPACE_HOST.search(host):
        return None
    if scheme == "mongodb":
        # Only this URL's own options count: another address on the same line may be the one with TLS.
        # A multi-host URI continues after the comma, so read on to the end of the token.
        at = line.find(url)
        whole = re.match(r"[^\s\"'`<>]+", line[at:]).group(0) if at >= 0 else url
        if re.search(r"(?i)[?&](?:tls|ssl)=true", whole):
            return None
    is_ip = bool(re.fullmatch(r"\d+\.\d+\.\d+\.\d+", host)) or ":" in host
    internal = (is_ip and bool(_PRIVATE_IP.match(host))) or (not is_ip and ("." not in host or bool(_INTERNAL_SUFFIX.search(host))))
    if internal:
        return "low", f"Plaintext {scheme}:// to internal host {host}", \
            (f"Unencrypted inside the private network. The advisory's inventory covers internal systems too; "
             f"use {secure} for anything sensitive.")
    return "high", f"Plaintext {scheme}:// to {host}", \
        (f"No encryption at all, which is worse than classical crypto: anyone on the path can read and change it. "
         f"If this carries credentials or personal data, treat it as critical. Use {secure}. "
         f"Also check the deployed value: environment settings often override what is in the code.")


def h_plaintext(r, m, line, profile):
    stripped = line.lstrip()
    if stripped.startswith(("//", "*", "/*", "#", "<!--", "--")):
        return None                                   # comment
    if re.search(r"(?i)xmlns|doctype|\bhref\s*=|\bsrc\s*=|@see|@link|licen[sc]e|schemaLocation|\$schema", line):
        return None                                   # namespaces, links, licence headers
    results = [c for c in (classify_plain_url(u.group(0), line) for u in r.rx.finditer(line)) if c]
    if not results:
        return None
    sev, label, hint = min(results, key=lambda c: RANK[c[0]])      # the worst URL on the line
    if len(results) > 1:
        others = sorted({c[1].rsplit(" to ", 1)[-1] for c in results if c[1] != label})
        label += " (also: " + ", ".join(others) + ")" if others else ""
    return sev, label, "transport", hint


def h_privkey(r, m, line, profile):
    kt = m.group("kt") or "PKCS#8"
    return "critical", f"Private key ({kt})", "key-material", \
        "Private keys must not live in source control: rotate it, remove from history, use a secret store."


def ssh_rsa_bits(blob_b64: str):
    try:
        blob = base64.b64decode(blob_b64 + "=" * (-len(blob_b64) % 4))
        off, parts = 0, []
        for _ in range(3):                                  # "ssh-rsa", exponent, modulus
            (n,) = struct.unpack(">I", blob[off:off + 4])
            parts.append(blob[off + 4: off + 4 + n])
            off += 4 + n
        bits = int.from_bytes(parts[2], "big").bit_length()
        return bits or None
    except (ValueError, struct.error, IndexError):
        return None


def h_sshpub(r, m, line, profile):
    alg = m.group(1)
    if alg == "ssh-rsa":
        bits = ssh_rsa_bits(m.group(2))
        sev, note = assess_public_key("rsa", bits, None, profile)
        return sev, f"SSH public key (RSA-{bits or '?'})", "signature", \
            note + ". The ssh-rsa key format also works with SHA-2 signatures (rsa-sha2-256/512)."
    sev, note = ssh_alg_severity("hostkey", alg, profile)
    return sev, f"SSH public key ({alg})", "signature", note + "; SSH has no standardized PQ user/host keys yet: track OpenSSH."


SUP_CLASSIC = ("pqc-kem", "tls-group", "ssh-key")
# --- PQC (good news)
rule("pqc-kem-1024", "pqc-kem", 3, "pqc", "ML-KEM-1024 / SecP384r1MLKEM1024", ("ok", "ok"), 2,
     r"(?i:ML-?KEM-?1024|MLKEM1024|ml_kem_1024|SecP384r1MLKEM1024|secp384r1_?mlkem1024|mlkem1024nistp384)")
rule("pqc-kem-hybrid", "pqc-kem", 2, "pqc", "Hybrid PQ key exchange (ML-KEM-768 / NTRU Prime)", ("ok", "low"), 2,
     r"(?i:X25519MLKEM768|SecP256r1MLKEM768|x25519_?mlkem768|mlkem768x25519|mlkem768nistp256|sntrup761x25519|\bX-?Wing(?:KEM)?\b)",
     hint="PQ hybrid in place. CNSA 2.0 needs ML-KEM-1024 (SecP384r1MLKEM1024).")
rule("pqc-kem", "pqc-kem", 1, "pqc", "ML-KEM", ("ok", "low"), 2,
     r"(?i:\bML-?KEM(?:-?(?:512|768))?\b|\bMLKEM(?:512|768)?\b|\bml_kem\w*|crypto/mlkem)|MlKem\w*|ML_KEM\w*",
     hint="PQC KEM present; for CNSA 2.0 use ML-KEM-1024.")
rule("pqc-kyber-draft", "pqc-kem", 1, "pqc", "Pre-standard Kyber", ("low", "medium"), 5,
     r"(?i:\bKyber(?:512|768|1024)?\b|X25519Kyber768(?:Draft00)?|CRYSTALS-Kyber)",
     hint="Pre-standard Kyber drafts are obsolete; migrate to ML-KEM (FIPS 203).")
rule("pqc-sig-cnsa", "pqc-sig", 3, "pqc", "ML-DSA-87 / LMS / XMSS", ("ok", "ok"), 4,
     r"(?i:ML-?DSA-?87|MLDSA87|ml_dsa_87)|(?i:\bHSS/LMS\b|\bLMS[-_ ](?:signature|OTS|public key|private key)\b)|\bLMS_SHA256\w*|\blms-sha256\w*|\bHSS_\w+|\bXMSS(?:MT)?\b|SP 800-208",
     hint="ML-DSA-87 is the general-purpose signature. LMS and XMSS are approved for software and firmware signing only; "
          "do not use them for tokens, documents or TLS.")
rule("pqc-sig", "pqc-sig", 2, "pqc", "ML-DSA / SLH-DSA / FN-DSA", ("ok", "low"), 4,
     r"(?i:\bML-?DSA(?:-?(?:44|65))?\b|\bMLDSA(?:44|65)?\b|\bml_dsa\w*|SLH-?DSA|SLHDSA|slh_dsa|SPHINCS\+?|FN-DSA|Falcon-?(?:512|1024))|MlDsa\w*",
     hint="PQ signature present; CNSA 2.0 requires ML-DSA-87 (or LMS/XMSS for firmware).")
rule("pqc-dilithium-draft", "pqc-sig", 1, "pqc", "Pre-standard Dilithium", ("low", "medium"), 5,
     r"(?i:\bDilithium[235]?\b|CRYSTALS-Dilithium)", hint="Pre-standard Dilithium is not ML-DSA; migrate to ML-DSA (FIPS 204).")
rule("pqc-lib", "pqc-lib", 1, "pqc", "PQC library/provider", ("ok", "ok"), 5,
     r"(?i:liboqs|open-quantum-safe|oqsprovider|\boqs[-_.]\w+|circl/(?:kem|sign)|pqcrypto|pqclean|@noble/post-quantum|bouncycastle\.pqc)")
# --- classical key establishment
rule("x25519", "x25519", 1, "key-establishment", "X25519/X448 (ECDH)", ("high", "high"), 2,
     r"(?<![A-Za-z0-9_])[Xx](?:25519|448)(?![0-9A-Za-z_]*(?:MLKEM|mlkem|Kyber|kyber))|Curve25519\.KeyAgreement|\bnacl\.box\b|"
     r"crypto_box_\w+|crypto_kx_\w+|curve25519\.X25519|ecdh\.X25519\(|\bcurve25519-sha256\b|x25519-dalek|X25519KeyPair\w*|"
     r"getInstance\(\s*\"X(?:25519|DH)\"",
     hint="Classical ECDH: harvest-now-decrypt-later exposure. Pair with ML-KEM (X25519MLKEM768).",
     suppress=SUP_CLASSIC)
rule("dh", "dh", 1, "key-establishment", "Finite-field DH", None, 2,
     r"DiffieHellman\w*|createDiffieHellman\w*|getDiffieHellman\(|\bdh\.(?:generate_parameters|DHParameterNumbers)|EVP_PKEY_DH\b|"
     r"DH_generate\w*|getInstance\(\s*\"(?:DH|DiffieHellman)\"|\bmodp(?:768|1024|1536|2048|3072|4096|6144|8192)\b|"
     r"\bffdhe(?:2048|3072|4096|6144|8192)\b|\bdhparam\b|diffie-hellman-group[\w-]+|\bDHE-(?:RSA|DSS|PSK)-[\w-]+|\bTLS_DHE_\w+",
     handler=h_dh, suppress=SUP_CLASSIC)
# --- ECC (curve-specific beats generic)
rule("ecc-p256", "ecc", 2, "ecc", "ECC P-256", None, 4,
     r"\bP-?256\b|prime256v1|secp256r1|SECP256R1|nistp256|\bES256\b|\bCurveP256\b|elliptic\.P256\(|ecdh\.P256\(|"
     r"\bNIST_?P256\b|P256\.(?:Signing|KeyAgreement)", handler=h_ecc, suppress=SUP_CLASSIC, curve="P-256")
rule("ecc-p384", "ecc", 2, "ecc", "ECC P-384", None, 4,
     r"\bP-?384\b|secp384r1|SECP384R1|nistp384|\bES384\b|\bCurveP384\b|elliptic\.P384\(|ecdh\.P384\(|\bNIST_?P384\b|"
     r"P384\.(?:Signing|KeyAgreement)", handler=h_ecc, suppress=SUP_CLASSIC, curve="P-384")
rule("ecc-p521", "ecc", 2, "ecc", "ECC P-521", None, 4,
     r"\bP-?521\b|secp521r1|SECP521R1|nistp521|\bES512\b|\bCurveP521\b|elliptic\.P521\(|ecdh\.P521\(|"
     r"P521\.(?:Signing|KeyAgreement)", handler=h_ecc, suppress=SUP_CLASSIC, curve="P-521")
rule("ecc-secp256k1", "ecc", 2, "ecc", "ECC secp256k1", None, 4, r"(?i:secp256k1)|\bES256K\b", handler=h_ecc,
     suppress=SUP_CLASSIC, curve="secp256k1")
rule("ecc-generic", "ecc", 1, "ecc", "ECDSA/ECDH", None, 4,
     r"\bECDSA\b|\bECDHE?\b|ecdsa\.(?:Sign\w*|GenerateKey|Verify\w*)|\bec\.(?:ECDSA|ECDH|generate_private_key|derive_private_key)\b|"
     r"SHA\d+withECDSA|ECDSASigner|ECKeyGenerator|ECDHBasicAgreement|EVP_PKEY_EC\b|kSecAttrKeyTypeEC\w*|OpenSSL::PKey::EC\b|"
     r"getInstance\(\s*\"EC(?:DH|DSA)?\"|createECDH\(|ECDiffieHellman\w*|\bECDsa\w*|ecdsa-sha2-nistp\d+|ecdh-sha2-nistp\d+",
     handler=h_ecc, suppress=SUP_CLASSIC)
rule("ecc-nonapproved", "ecc", 2, "ecc", "ECC non-approved curve", None, 4,
     r"(?i:brainpoolP\d+[rt]1|\bsecp(?:112|128|160|192|224)[rk]\d|\bsect\d+[rk]\d|\bprime(?:192|239)v\d|\bP-?(?:192|224)\b|"
     r"\bnistp(?:192|224)\b|\b[BK]-(?:163|233|283|409|571)\b)", handler=h_ecc, suppress=SUP_CLASSIC, curve="non-approved")
rule("pairing", "pairing", 1, "signature", "Pairing-based cryptography", ("medium", "high"), 4,
     r"(?i:\bBLS12[-_]?\d{3}\b|\bBN(?:254|256)\b|\balt_bn128\b|\bbls[-_]?signatures?\b|\bpairing[-_ ](?:based|check|friendly)\b|"
     r"@noble/bls12-381|\bblst\b|\bpy_ecc\b|\bmcl[-_]wasm\b|identity[- ]based encryption)",
     hint="Pairing-based schemes (BLS, IBE) are quantum-vulnerable and outside CNSA 1.0/2.0; the advisory names them to flag.")
rule("ike-dh-22-24", "ike", 1, "key-establishment", "IKE DH groups 22-24 (RFC 5114)", ("critical", "critical"), 2,
     r"\bmodp(?:1024s160|2048s224|2048s256)\b|(?i:\bdh[-_ ]?group[-_ ]?(?:22|23|24)\b)|\bDH(?:22|23|24)\b",
     hint="The advisory says to remove deprecated DH options such as IKE groups 22-24.")
rule("saml-sig", "saml", 1, "signature", "SAML / XML signature algorithm", None, 4,
     r"xmldsig#(?:rsa-sha1|dsa-sha1|sha1)\b|xmldsig-more#(?:rsa-sha(?:256|384|512)|ecdsa-sha(?:1|256|384|512))|"
     r"xmlenc#rsa-(?:1_5|oaep-mgf1p)|\bRSA_SHA1\b", handler=h_saml)
rule("code-signing", "codesign", 1, "signing-process", "Code / package signing process", ("info", "info"), 4,
     r"\bsigntool(?:\.exe)?\s+sign\b|\bcodesign\s[^\n|;]*?(?:-s|--sign)\b|\bjarsigner\b|\bapksigner\b|\bcosign\s+sign\b|"
     r"\bgpg2?\s[^\n|;]*(?:--detach-sign|--clearsign|--sign)\b|\brpm(?:sign)?\s+--addsign\b|\bdebsign\b|\bosslsigncode\b|"
     r"\bnotarytool\b|\bsigningConfigs?\b|\bCODE_SIGN_IDENTITY\b|\bCSC_LINK\b|\bSUPublicEDKey\b|\bnotation\s+sign\b|\bminisign\b",
     hint="Signing process: record owner, key type and key location; plan re-signing with PQ algorithms (LMS/XMSS or ML-DSA) as tooling allows.")
rule("eddsa", "eddsa", 1, "signature", "Ed25519/Ed448 (EdDSA)", ("medium", "high"), 4,
     r"\bEd(?:25519|448)\w*|\bed(?:25519|448)\w*|\bEdDSA\b|(?i:-algorithm\s+ed(?:25519|448)\b)|\bnacl\.sign\b|crypto_sign_\w+|Curve25519\.Signing|ed25519-dalek",
     hint="Quantum-vulnerable signature (not CNSA). Plan ML-DSA.", suppress=("ssh-key",))
rule("rsa", "rsa", 1, "rsa", "RSA", None, 4,
     r"(?<![A-Za-z])RSA(?![A-Za-z])|(?<![A-Za-z])RSA(?:PublicKey|PrivateKey|KeyGenerator|KeyPair|Signer|Engine|"
     r"CryptoServiceProvider|Cng|OpenSsl|Parameters|SSA|ES)\w*|\brsa\.(?:GenerateKey|EncryptOAEP|EncryptPKCS1v15|DecryptOAEP|DecryptPKCS1v15|SignPKCS1v15|"
     r"SignPSS|VerifyPKCS1v15|VerifyPSS|newkeys|generate_private_key|PublicKey|PrivateKey)|\bgenerateKeyPair(?:Sync)?\(\s*['\"]rsa|"
     r"\bgenrsa\b|\brsa:\d{3,5}\b|-t\s+rsa\b|\bssh-rsa\b|\brsa-sha2-(?:256|512)\b|\b(?:RS|PS)(?:256|384|512)\b|\bpublicEncrypt\(|"
     r"\bprivateDecrypt\(|\bPKCS1_(?:OAEP|v1_5)\b|\bpadding\.(?:OAEP|PKCS1v15|PSS)\b|with(?:RSA|Rsa)(?:Encryption)?\b|"
     r"kSecAttrKeyTypeRSA|NodeRSA|pki\.rsa|\brsaEncryption\b|\bOAEPEncoding\b|\b_RSA\.\w+|-algorithm\s+RSA\b|"
     r"\bRsa(?:Encryption|SignaturePadding|KeyParser|Signer)\w*", handler=h_rsa, suppress=("ssh-key", "saml"))
rule("dsa", "dsa", 1, "signature", "DSA", ("high", "high"), 4,
     r"(?<![-\w])DSA(?![\w-])|\bdsa\.(?:generate_private_key|GenerateKey|Sign\w*)|SHA\d+withDSA|EVP_PKEY_DSA|DSA_generate\w*|"
     r"OpenSSL::PKey::DSA|\bssh-dss\b|getInstance\(\s*\"DSA\"|-t\s+dsa\b|\bdsaparam\b|\bgendsa\b|(?i:-algorithm\s+dsa\b)", hint="DSA is deprecated (FIPS 186-5).", suppress=("ssh-key",))
# --- hashes / symmetric
rule("md5", "md5", 1, "hash", "MD5", None, 5,
     r"(?i:\bmd5\b)|createHash\(\s*['\"]md5|hashlib\.md5|MessageDigest\.getInstance\(\s*\"MD5|Insecure\.MD5|CC_MD5\w*|"
     r"\bmd5\.(?:New|Sum)\b|Digest::MD5|HmacMD5|(?i:hmac-md5)", handler=h_hash)
rule("sha1", "sha1", 1, "hash", "SHA-1", None, 5,
     r"(?i:\bsha-?1\b)|\bsha1\w*|SHA1\w*|hashlib\.sha1|createHash\(\s*['\"]sha1|Insecure\.SHA1|CC_SHA1\w*|Digest::SHA1|"
     r"HmacSHA1|(?i:hmac-sha1)|\bRS1\b", handler=h_hash, suppress=("saml",))
rule("sha256", "sha2", 1, "hash", "SHA-256 (CNSA requires SHA-384/512)", ("none", "low"), 5,
     r"(?i:\bsha-?256\b)|createHash\(\s*['\"]sha256", suppress=("saml",),
     hint="Not broken, but CNSA 1.0/2.0 require SHA-384 or SHA-512.")
rule("sha3", "sha3", 1, "hash", "SHA-3 (CNSA 2.0: internal hardware use only)", ("none", "low"), 5,
     r"(?i:\bsha3[-_]?(?:224|256|384|512)\b|\bkeccak[-_]?(?:256|384|512)?\b)",
     hint="CNSA 2.0 allows SHA-3 only for internal hardware functions (e.g. boot integrity); use SHA-384/512 elsewhere.")
rule("des", "des", 1, "symmetric", "DES/3DES", ("critical", "critical"), 5,
     r"(?<![A-Za-z])(?:3DES|DESede|TripleDES|DES3)(?![A-Za-z])|(?<![A-Za-z])DES(?=[/._(\-])|['\"]DES['\"]|"
     r"(?i:\bdes-ede3?(?:-cbc)?\b|\bdes-cbc\b|\b3des-cbc\b|\bdes3-cbc\b)|DES_ede3\w*|CALG_3?DES",
     hint="Broken (64-bit block). Use AES-256-GCM.")
rule("rc4", "rc4", 1, "symmetric", "RC4", ("critical", "critical"), 5,
     r"(?<![A-Za-z0-9])A?RC4(?![A-Za-z0-9])|(?i:\barcfour\w*)", hint="Broken stream cipher. Use AES-256-GCM.")
rule("legacy64", "legacy64", 1, "symmetric", "Blowfish/CAST/IDEA/RC2", ("high", "high"), 5,
     r"\bBlowfish\b|\bbf-cbc\b|\bBF_cbc_encrypt\b|\bCAST5\b|(?i:\bcast5-cbc\b|\bidea-cbc\b|\brc2-cbc\b)|\bRC2\b",
     hint="Legacy 64-bit block cipher. Use AES-256-GCM.")
rule("ecb", "ecb", 1, "symmetric", "ECB mode", ("high", "high"), 5,
     r"MODE_ECB|(?<!RSA)/ECB/|(?i:\baes-\d{3}-ecb\b)|\bECBMode\b|CipherMode\.ECB|mode\.ECB\b|kCCOptionECBMode|AESMode\.ecb|"
     r"\bAES_ecb_encrypt\b|\bECB\(", hint="ECB leaks plaintext patterns. Use AES-GCM.")
rule("aes128", "aes128", 1, "symmetric", "AES-128", ("info", "medium"), 5,
     r"(?i:\baes-?128\w*|\baes_128\w*|kCCKeySizeAES128|\bA128(?:GCM|CBC-HS256|KW)\b)",
     hint="Acceptable under NIST; CNSA requires AES-256. Prefer AES-256 for long-lived data.")
rule("chacha", "chacha", 1, "symmetric", "ChaCha20-Poly1305", ("none", "low"), 5, r"(?i:\bchacha20\w*)",
     hint="Not CNSA-approved; use AES-256-GCM for NSS.")
rule("cryptojs-pass", "cryptojs", 1, "hygiene", "CryptoJS passphrase encryption", ("medium", "medium"), 5,
     r"CryptoJS\.(?:AES|DES|TripleDES|RC4|Rabbit)\.encrypt\(",
     hint="Passphrase mode derives keys with MD5 (EVP_BytesToKey). Use WebCrypto/libsodium with a real KDF.")
# --- TLS / hygiene
rule("tls-legacy", "tls-version", 1, "tls-config", "Legacy TLS/SSL version", ("critical", "critical"), 2,
     r"PROTOCOL_(?:SSLv2|SSLv3|SSLv23|TLSv1(?:_1)?)\b|\b(?:SSLv2|SSLv3|SSLv23|TLSv1|TLSv1_1)_(?:client_|server_)?method\b|"
     r"\bVersionTLS1[01]\b|\bVersionSSL30\b|['\"](?:TLSv1(?:\.[01])?|SSLv3|TLS1\.[01]|tls1\.[01])['\"]|"
     r"SslProtocols\.(?:Ssl2|Ssl3|Tls|Tls11)\b|\bTLS1_(?:0|1)_VERSION\b|TLSVersion\.(?:TLSv1|TLSv1_1|SSLv3)\b|\bTLSv1\.[01]\b",
     hint="Disable SSL/TLS 1.0/1.1; require TLS 1.2+ and enable TLS 1.3.")
rule("tls13-off", "tls-version", 1, "tls-config", "TLS 1.3 switched off in code", ("high", "high"), 2,
     r"MaxVersion\s*:\s*tls\.VersionTLS1[0-2]\b|\bmaxVersion['\"]?\s*[:=]\s*['\"]TLSv1(?:\.[0-2])?['\"]|"
     r"maximum_version\s*=\s*ssl\.TLSVersion\.TLSv1(?:_[12])?\b|\b(?:SSL_)?OP_NO_TLSv1_3\b|\bno_tls1_3\b|"
     r"SslProtocols\s*=\s*SslProtocols\.Tls12\s*;",
     hint="The maximum TLS version is capped below 1.3, so post-quantum key exchange can never be used. Allow TLS 1.3.")
rule("tls-no-verify", "tls-verify", 1, "hygiene", "Certificate verification disabled", ("high", "high"), 2,
     r"verify\s*=\s*False\b|InsecureSkipVerify\s*:\s*true|rejectUnauthorized['\"]?\s*:\s*false|"
     r"NODE_TLS_REJECT_UNAUTHORIZED['\"]?\s*[:=]\s*['\"]?0|\bCERT_NONE\b|check_hostname\s*=\s*False|_create_unverified_context|"
     r"ServerCertificate(?:Custom)?ValidationCallback\s*=|ALLOW_ALL_HOSTNAME_VERIFIER|NoopHostnameVerifier|[Tt]rustAll(?:Certs|Manager)\b|"
     r"badCertificateCallback\s*=|\bSSL_VERIFY_NONE\b|strictSSL['\"]?\s*:\s*false|sslVerify['\"]?\s*:\s*false|"
     r"NSAllowsArbitraryLoads|\bcurl\b[^\n|;]*\s(?:-k|--insecure)\b|verify_ssl\s*=\s*False|ssl_verify\s*=\s*False",
     hint="Anyone on the path can impersonate the server; this negates any PQC benefit.")
rule("tls-groups-code", "tls-group", 1, "tls-config", "Explicit TLS group list", None, 2,
     r"CurvePreferences\s*[:=]|\becdhCurve\b|set_ecdh_curve\(|SSL_CTX_set1_(?:groups|curves)(?:_list)?\(|\bset_groups\(|"
     r"jdk\.tls\.namedGroups", handler=h_groups)
rule("jwt-none", "jwt-none", 1, "hygiene", "JWT 'none' algorithm allowed", ("critical", "critical"), 4,
     r"(?i:algorithms?['\"]?\s*[:=]\s*\[?\s*['\"]none['\"]|['\"]alg['\"]\s*:\s*['\"]none['\"])")
# --- no encryption at all (found on the first real run: the worst link had no TLS, which crypto rules can't see)
rule("plaintext-url", "plaintext", 1, "transport", "Plaintext connection", None, 2,
     r"\b(?i:http|ws|ftp|redis|amqp|mqtt|ldap|mongodb)://[^\s\"'`<>)\]},;\\]+", handler=h_plaintext, suppress=("saml",))
rule("db-tls-off", "db-tls", 1, "transport", "Database/TLS explicitly disabled in connection settings", ("high", "high"), 2,
     r"(?i:\bsslmode\s*=\s*(?:disable|allow)\b|[?&;](?:ssl|tls|useSSL|encrypt)\s*=\s*false\b)",
     hint="The connection is unencrypted. Require TLS (sslmode=verify-full, tls=true, encrypt=true).")
rule("db-tls-noverify", "db-tls-verify", 1, "hygiene", "Database certificate not verified (TrustServerCertificate=true)", ("high", "high"), 2,
     r"(?i:\bTrustServerCertificate\s*=\s*(?:true|yes)\b)",
     hint="The link may be encrypted, but the server's certificate is not checked, so an attacker on the path can pose as "
          "the database. Set TrustServerCertificate=false and trust the server's CA.")
# --- key material (content based)
rule("private-key", "key-material", 1, "key-material", "Private key", None, 4,
     r"-----BEGIN (?:(?P<kt>RSA|EC|DSA|OPENSSH|ENCRYPTED|ML-DSA|ML-KEM) )?PRIVATE KEY-----", handler=h_privkey)
rule("ssh-pubkey", "ssh-key", 1, "signature", "SSH public key", None, 4,
     r"\b(ssh-rsa|ssh-dss|ecdsa-sha2-nistp(?:256|384|521)|ssh-ed25519|sk-ssh-ed25519@openssh\.com|"
     r"sk-ecdsa-sha2-nistp256@openssh\.com)\s+(AAAA[0-9A-Za-z+/]{20,}={0,2})", handler=h_sshpub)

PEM_END = re.compile(r"-----END [A-Z0-9 -]+-----")
COMBINED = re.compile("|".join(f"(?:{re.sub(r'[(][?]P<[a-z]+>', '(?:', r.pattern)})" for r in RULES))


# ----------------------------------------------------------------------------- config directives
D = []


def directive(kind, label, pattern, gate=None, flags=0):
    D.append((kind, label, re.compile(pattern, flags), gate))


directive("protocols", "nginx ssl_protocols", r"^\s*ssl_protocols\s+([^;#]+)")
directive("protocols", "Apache SSLProtocol", r"^\s*SSLProtocol\s+([^#]+)$", flags=re.I)
directive("protocols", "ingress-nginx ssl-protocols", r"ssl-protocols\"?\s*:\s*\"?([^\"\n]+)")
directive("minproto", "Caddy protocols", r"^\s*protocols\s+(tls1\.[0-3])", gate="caddy", flags=re.I)
directive("minproto", "OpenSSL MinProtocol", r"^\s*MinProtocol\s*=\s*(\S+)", flags=re.I)
directive("minproto", "HAProxy ssl-min-ver", r"ssl-min-ver\s+(\S+)", flags=re.I)
directive("minproto", "minVersion", r"\bminVersion\s*[:=]\s*[\"']?(VersionTLS1[0-3]|TLSv1(?:\.[0-3])?)", flags=re.I)
directive("maxproto", "maxVersion", r"\bmaxVersion\s*[:=]\s*[\"']?(VersionTLS1[0-2]|TLSv1(?:\.[0-2])?)\b", flags=re.I)
directive("force", "HAProxy protocol forcing", r"\b(no-tlsv13|force-tlsv1[0-2]|force-sslv3)\b")
directive("groups", "nginx ssl_ecdh_curve", r"^\s*ssl_ecdh_curve\s+([^;#]+)")
directive("groups", "nginx ssl_conf_command Groups", r"^\s*ssl_conf_command\s+(?:Groups|Curves)\s+([^;#]+)", flags=re.I)
directive("groups", "Apache SSLOpenSSLConfCmd Groups", r"SSLOpenSSLConfCmd\s+(?:Groups|Curves)\s+(\S+)", flags=re.I)
directive("groups", "OpenSSL Groups", r"^\s*(?:Groups|Curves)\s*=\s*(\S+)", gate="openssl")
directive("groups", "HAProxy curves", r"(?:ssl-default-bind-curves|ssl-default-server-curves|\sbind\s.*\bcurves)\s+(\S+)")
directive("groups", "Caddy curves", r"^\s*curves\s+(.+)$", gate="caddy")
directive("groups", "ingress-nginx ssl-ecdh-curve", r"ssl-ecdh-curve\"?\s*:\s*\"?([^\"\n]+)")
directive("groups", "curvePreferences", r"curvePreferences\"?\s*[:=]\s*\[([^\]]*)\]")
directive("groups-block", "curvePreferences", r"curvePreferences\s*:\s*$")
directive("ciphers", "nginx ssl_ciphers", r"^\s*ssl_ciphers\s+([^;#]+)")
directive("ciphers", "Apache SSLCipherSuite", r"^\s*SSLCipherSuite\s+(?!TLSv1\.3)([^#]+)$", flags=re.I)
directive("ciphers", "HAProxy ciphers", r"(?:ssl-default-bind-ciphers|ssl-default-server-ciphers)\s+(\S+)")
directive("ciphers", "OpenSSL CipherString", r"^\s*CipherString\s*=\s*(\S+)", flags=re.I)
directive("ciphers", "ingress-nginx ssl-ciphers", r"ssl-ciphers\"?\s*:\s*\"?([^\"\n]+)")
directive("ssh-kex", "SSH KexAlgorithms", r"^\s*KexAlgorithms\s+(\S+)", gate="ssh", flags=re.I)
directive("ssh-hostkey", "SSH key algorithms",
          r"^\s*(?:HostKeyAlgorithms|PubkeyAcceptedAlgorithms|PubkeyAcceptedKeyTypes|CASignatureAlgorithms)\s+(\S+)",
          gate="ssh", flags=re.I)
directive("ssh-cipher", "SSH Ciphers", r"^\s*Ciphers\s+(\S+)", gate="ssh", flags=re.I)
directive("ssh-mac", "SSH MACs", r"^\s*MACs\s+(\S+)", gate="ssh", flags=re.I)
directive("ssh-hostkeyfile", "SSH HostKey", r"^\s*HostKey\s+(\S+)", gate="ssh", flags=re.I)
directive("dhparam", "nginx ssl_dhparam", r"^\s*ssl_dhparam\s+([^;#]+)")
directive("certref", "TLS certificate reference", r"^\s*(?:ssl_certificate|ssl_trusted_certificate|ssl_client_certificate|SSLCertificateFile|SSLCACertificateFile|SSLCertificateChainFile)\s+([^;#\s]+)", flags=re.I)
# IPsec / IKE (strongSwan, libreswan, generic), WireGuard
directive("ike-proposal", "IPsec/IKE proposal",
          r"^\s*(?:ike|esp|ah|phase2alg|proposals|esp_proposals)\s*=\s*([^#\n]+)", gate="ipsec")
directive("ike-group", "IKE DH group", r"^\s*(?:dh-group|dhgroup|group|pfs(?:\s+group)?)\s+(?:group)?\s*(\d{1,2})\b",
          gate="ipsec", flags=re.I)
directive("wg-peer", "WireGuard peer", r"^\s*\[Peer\]\s*$", gate="wireguard", flags=re.I)
# Wi-Fi (hostapd / wpa_supplicant)
directive("wifi-wpa", "Wi-Fi WPA version", r"^\s*wpa\s*=\s*(\d)", gate="wifi")
directive("wifi-keymgmt", "Wi-Fi key management", r"^\s*(?:wpa_)?key_mgmt\s*=\s*\"?([^\"#\n]+)", gate="wifi")
directive("wifi-cipher", "Wi-Fi cipher", r"^\s*(?:wpa_pairwise|rsn_pairwise|pairwise|group_cipher)\s*=\s*\"?([^\"#\n]+)", gate="wifi")
directive("wifi-wep", "Wi-Fi WEP", r"^\s*(wep_(?:default_)?key\d?)\s*=", gate="wifi")
directive("wifi-pmf", "Wi-Fi management frame protection", r"^\s*ieee80211w\s*=\s*(\d)", gate="wifi")
# Kerberos (identity)
directive("krb-enctypes", "Kerberos enctypes",
          r"^\s*(?:default_tkt_enctypes|default_tgs_enctypes|permitted_enctypes|supported_enctypes)\s*=\s*([^#\n]+)", gate="krb")
directive("krb-weak", "Kerberos allow_weak_crypto", r"^\s*allow_weak_crypto\s*=\s*(true|yes|1)\b", gate="krb", flags=re.I)


def gate_ok(gate, relpath):
    low = relpath.lower()
    if gate is None:
        return True
    if gate == "ipsec":
        return bool(re.search(r"ipsec|swan|ike|vpn|racoon", low))
    if gate == "wireguard":
        return bool(re.search(r"wireguard|(?:^|/)wg[\w-]*\.conf$", low))
    if gate == "wifi":
        return bool(re.search(r"hostapd|wpa_supplicant|wifi|wlan", low))
    if gate == "krb":
        return bool(re.search(r"krb5|kdc|kerberos", low))
    if gate == "ssh":
        return "ssh" in low
    if gate == "caddy":
        return "caddy" in low
    if gate == "openssl":
        return low.endswith(".cnf") or "openssl" in low
    return True


def assess_directive(kind, label, value, lines, idx, profile):
    """Returns list of (severity, algorithm, purpose, note, action)."""
    v = value.strip().strip("\"'")
    out = []
    if kind == "protocols":
        sev, note, _ = assess_protocol_tokens(v.split())
        out.append((sev, f"{label}: {v}", "tls-config", note, 2))
    elif kind == "minproto":
        p = normalize_protocol(v)
        if p in ("sslv3", "tlsv1", "tlsv1.1"):
            out.append(("critical", f"{label}: {v}", "tls-config", "Minimum version allows legacy TLS; set TLS 1.2+.", 2))
        elif p == "tlsv1.2":
            out.append(("info", f"{label}: {v}", "tls-config", "Minimum TLS 1.2; make sure TLS 1.3 is enabled too.", 2))
        else:
            out.append(("ok", f"{label}: {v}", "tls-config", "TLS 1.3 minimum.", 2))
    elif kind == "maxproto":
        out.append(("high", f"{label}: {v}", "tls-config", "TLS 1.3 disabled by max version; PQ hybrids need TLS 1.3.", 2))
    elif kind == "force":
        sev = "high" if v in ("no-tlsv13", "force-tlsv12") else "critical"
        out.append((sev, f"{label}: {v}", "tls-config", "Restricts TLS versions; allow TLS 1.3.", 2))
    elif kind in ("groups", "groups-block"):
        if kind == "groups-block":
            toks = []
            for nxt in lines[idx + 1: idx + 12]:
                mm = re.match(r"^\s*-\s*[\"']?([\w.-]+)", nxt)
                if not mm:
                    break
                toks.append(mm.group(1))
        else:
            toks = [t for t in re.split(r"[:\s,\"'\[\]]+", v) if t]
        toks = [norm_group(t.replace("tls.", "")) for t in toks]
        sev, note = assess_group_list(toks, profile)
        out.append((sev, f"{label}: {', '.join(toks) or '?'}", "key-establishment", note, 2))
    elif kind == "ciphers":
        for sev, note in assess_cipher_string(v, profile) or [("info", "TLS 1.2 cipher list has no broken tokens (TLS 1.3 suites are separate).")]:
            title = label if sev == "info" else f"{label}: {note}"          # the title names the suites to remove
            out.append((sev, title, "tls-config", note, 2))
    elif kind == "ssh-kex":
        algs = v.lstrip("+-^").split(",")
        if v.startswith(("+", "^")):
            for a in algs:
                sev, note = ssh_alg_severity("kex", a, profile)
                if RANK[sev] <= RANK["high"]:
                    out.append((sev, f"{label}: adds {a}", "key-establishment", note, 2))
            if not out:
                out.append(("info", f"{label}: {v}", "key-establishment", "Modifies OpenSSH defaults (OpenSSH >= 10 defaults to mlkem768x25519-sha256).", 2))
        elif v.startswith("-"):
            removed_pq = [a for a in algs if ssh_alg_severity("kex", a, profile)[0] in ("ok", "low")]
            sev = "high" if removed_pq else "info"
            out.append((sev, f"{label}: removes {v[1:]}", "key-establishment",
                        "Removes PQ hybrid KEX." if removed_pq else "Removes algorithms from defaults.", 2))
        else:
            sev, note = assess_ssh_kex_list(algs, profile)
            out.append((sev, f"{label}: {', '.join(algs)}", "key-establishment", note, 2))
    elif kind in ("ssh-hostkey", "ssh-cipher", "ssh-mac"):
        k = {"ssh-hostkey": "hostkey", "ssh-cipher": "cipher", "ssh-mac": "mac"}[kind]
        algs = v.lstrip("+-^").split(",")
        worst_sev, notes = "ok", []
        for a in algs:
            sev, note = ssh_alg_severity(k, a, profile)
            if RANK[sev] < RANK[worst_sev]:
                worst_sev = sev
            if RANK[sev] <= RANK["medium"]:
                notes.append(f"{a} ({note})")
        if v.startswith("-"):
            worst_sev, notes = "info", ["removes algorithms"]
        out.append((worst_sev, f"{label}: {', '.join(algs)}", "ssh-config", "; ".join(notes) or "OK", 4))
    elif kind == "ssh-hostkeyfile":
        m = re.search(r"ssh_host_(\w+?)_key", v)
        alg = m.group(1) if m else "?"
        sev = {"dsa": "critical", "rsa": "medium", "ecdsa": "medium", "ed25519": "medium"}.get(alg, "info")
        out.append((sev, f"SSH host key: {alg}", "signature", "Classical host key; no standardized PQ host keys yet.", 4))
    elif kind == "dhparam":
        out.append(("low", f"{label}: {v}", "key-establishment", "DHE suites are classical; rely on ECDHE + hybrid ML-KEM groups.", 2))
    elif kind == "certref":
        out.append(("info", f"TLS certificate at {v}", "certificate", "Inspect this certificate's key type/size (Action 4).", 4))
    elif kind == "ike-proposal":
        sev, notes, has_pq = "ok", [], False
        for prop in [t for t in re.split(r"[,\s!]+", v) if t]:
            low = prop.lower()
            toks = set(low.split("-"))
            if re.search(r"modp(?:1024s160|2048s224|2048s256)", low):
                sev = worst(sev, "critical")
                notes.append(f"{prop}: IKE DH group 22-24 (deprecated; advisory says remove)")
            weak = sorted(toks & {"3des", "des", "md5", "sha1", "prfsha1", "prfmd5", "modp768", "modp1024", "modp1536",
                                  "blowfish", "cast128", "null"})
            if weak:
                sev = worst(sev, "critical")
                notes.append(f"{prop}: weak {', '.join(weak)}")
            if not re.search(r"mlkem|kyber|frodo|bike\d|hqc|ntru", low):
                if re.search(r"modp|ecp|curve25519|x25519|x448", low):
                    sev = worst(sev, "high")
                    notes.append(f"{prop}: classical key exchange only (add ML-KEM via RFC 9370 additional key exchange)")
            else:
                has_pq = True
                if profile == "cnsa2" and "mlkem1024" not in low:
                    sev = worst(sev, "low")
                    notes.append(f"{prop}: PQ present but CNSA 2.0 needs ML-KEM-1024")
            if profile == "cnsa2":
                non = sorted(t for t in toks if re.fullmatch(r"aes128\w*|sha256|sha2_256|prfsha256|ecp256|curve25519|x25519|modp2048", t))
                if non:
                    sev = worst(sev, "medium")
                    notes.append(f"{prop}: not CNSA 1.0 ({', '.join(non)})")
        if not notes and not has_pq:
            sev, notes = "info", ["No key-exchange group on this line (ESP without PFS inherits the IKE exchange); check the IKE proposal."]
        out.append((sev, f"{label}: {v}", "key-establishment", "; ".join(notes) or "PQ key exchange configured.", 2))
    elif kind == "ike-group":
        g = int(v)
        if g in (22, 23, 24):
            out.append(("critical", f"IKE DH group {g}", "key-establishment", "Deprecated RFC 5114 group; the advisory says remove groups 22-24.", 2))
        elif g in (1, 2, 5):
            out.append(("critical", f"IKE DH group {g}", "key-establishment", "DH below 2048 bits: breakable today.", 2))
        elif g in (14, 15, 16, 17, 18, 19, 20, 21, 31):
            interim = " (CNSA 1.0 interim)" if g in (15, 16, 17, 18, 20, 21) else " (not CNSA 1.0)"
            out.append(("high", f"IKE DH group {g}", "key-establishment",
                        "Classical key exchange" + interim + "; add ML-KEM via IKEv2 additional key exchange (RFC 9370).", 2))
    elif kind == "wg-peer":
        psk = False
        for nxt in lines[idx + 1: idx + 15]:
            if re.match(r"^\s*\[", nxt):          # next section: this peer's block is over
                break
            if re.match(r"^\s*PresharedKey\s*=", nxt, re.I):
                psk = True
                break
        if psk:
            out.append(("low", "WireGuard peer with PresharedKey", "key-establishment",
                        "Curve25519 handshake plus PSK: quantum-resistant only if the PSK was distributed securely and is rotated.", 2))
        else:
            out.append(("high", "WireGuard peer without PresharedKey", "key-establishment",
                        "Curve25519-only handshake: harvest-now-decrypt-later exposure. Add a PresharedKey (e.g. via a PQ exchange).", 2))
    elif kind == "wifi-wpa":
        if v == "0":
            out.append(("critical", "Wi-Fi wpa=0 (WPA disabled)", "wifi", "Open or WEP network; use WPA3.", 5))
        elif v == "1" or v == "3":
            out.append(("critical", f"Wi-Fi wpa={v} (WPA1 enabled)", "wifi", "WPA1/TKIP is broken; use WPA3 (or WPA2 minimum).", 5))
        else:
            out.append(("info", f"Wi-Fi wpa={v}", "wifi", "RSN (WPA2/WPA3); see key management.", 5))
    elif kind == "wifi-keymgmt":
        toks = v.upper().split()
        if "NONE" in toks:
            out.append(("critical", f"Wi-Fi key_mgmt: {v}", "wifi", "Open or WEP network.", 5))
        elif any("SUITE-B-192" in t for t in toks):
            out.append(("low", f"Wi-Fi key_mgmt: {v}", "wifi",
                        "WPA3-Enterprise 192-bit mode (CNSA 1.0 suite): the interim target; no PQ Wi-Fi standard exists yet.", 5))
        else:
            sev = "medium" if profile == "commercial" else "high"
            out.append((sev, f"Wi-Fi key_mgmt: {v}", "wifi",
                        "Classical key establishment (PSK/SAE/EAP). No PQ Wi-Fi standard yet: use WPA3 (192-bit mode for "
                        "CNSA) and carry sensitive traffic inside PQ TLS/VPN.", 5))
    elif kind == "wifi-cipher":
        up = v.upper()
        if "TKIP" in up or "WEP" in up:
            out.append(("critical", f"Wi-Fi cipher: {v}", "wifi", "TKIP/WEP are broken; use CCMP/GCMP-256.", 5))
        elif "GCMP-256" in up or "CCMP-256" in up:
            out.append(("ok", f"Wi-Fi cipher: {v}", "wifi", "256-bit AEAD.", 5))
        else:
            out.append((("info" if profile == "commercial" else "medium"), f"Wi-Fi cipher: {v}", "wifi",
                        "AES-128 CCMP; CNSA requires GCMP-256.", 5))
    elif kind == "wifi-wep":
        out.append(("critical", "Wi-Fi WEP key configured", "wifi", "WEP is broken.", 5))
    elif kind == "wifi-pmf":
        if v == "0":
            out.append(("medium", "Wi-Fi management frame protection off", "wifi", "Set ieee80211w=2 (required for WPA3).", 5))
    elif kind == "krb-enctypes":
        toks = v.lower().split()
        weak = [t for t in toks if re.match(r"des|des3|rc4|arcfour", t)]
        if weak:
            out.append(("critical", f"{label}: {v}", "identity", f"Weak Kerberos enctypes: {', '.join(weak)}", 4))
        elif any(t.startswith("aes128") for t in toks):
            out.append((("info" if profile == "commercial" else "medium"), f"{label}: {v}", "identity",
                        "AES-128 enctypes; prefer aes256-cts-hmac-sha384-192. Kerberos is symmetric (PKINIT aside), so AES-256 holds up.", 4))
        elif toks and all(t.startswith("aes256") for t in toks):
            out.append(("ok", f"{label}: {v}", "identity", "AES-256 enctypes.", 4))
        else:
            other = [t for t in toks if not t.startswith("aes256")]
            out.append(("info", f"{label}: {v}", "identity",
                        f"Not AES-256: {', '.join(other)}. Prefer aes256-cts-hmac-sha384-192.", 4))
    elif kind == "krb-weak":
        out.append(("critical", "Kerberos allow_weak_crypto enabled", "identity", "Permits DES/RC4 tickets; disable.", 4))
    return out


# ----------------------------------------------------------------------------- dependencies
DEPS = {
    "npm": {
        "jsonwebtoken": ("info", "JWT library: check `algorithm` (RS*/ES*/EdDSA are quantum-vulnerable signatures)."),
        "jose": ("info", "JOSE/JWT library: check algorithms in use."),
        "jwks-rsa": ("info", "RSA JWKS verification (quantum-vulnerable signatures)."),
        "node-forge": ("low", "Pure-JS RSA/TLS/PKI, no PQC; prefer platform crypto."),
        "crypto-js": ("medium", "Discontinued (2023); passphrase mode uses MD5 KDF. Migrate to WebCrypto/node:crypto."),
        "elliptic": ("low", "Pure-JS ECC with a CVE history; quantum-vulnerable."),
        "node-rsa": ("low", "RSA library (quantum-vulnerable)."),
        "tweetnacl": ("info", "X25519/Ed25519 (quantum-vulnerable public-key ops)."),
        "libsodium-wrappers": ("info", "X25519/Ed25519 (quantum-vulnerable public-key ops)."),
        "sodium-native": ("info", "X25519/Ed25519 (quantum-vulnerable public-key ops)."),
        "@noble/curves": ("info", "Classical ECC."),
        "@noble/ed25519": ("info", "Ed25519 (quantum-vulnerable)."),
        "@noble/secp256k1": ("info", "secp256k1 (blockchain)."),
        "@noble/post-quantum": ("ok", "PQC library (ML-KEM/ML-DSA/SLH-DSA)."),
        "openpgp": ("info", "OpenPGP: check key types (PQC in OpenPGP is still being standardized)."),
        "ssh2": ("info", "SSH in JS: check whether a PQ hybrid KEX is offered."),
        "selfsigned": ("info", "Generates certificates (RSA by default)."),
        "pem": ("info", "Generates certificates/keys via OpenSSL."),
        "@peculiar/x509": ("info", "X.509 tooling: check generated key types."),
        "pkijs": ("info", "X.509/CMS tooling: check key types."),
        "ethers": ("info", "Blockchain (secp256k1): PQ migration is controlled by the chain."),
        "web3": ("info", "Blockchain (secp256k1): PQ migration is controlled by the chain."),
        "viem": ("info", "Blockchain (secp256k1): PQ migration is controlled by the chain."),
        "@solana/web3.js": ("info", "Blockchain (Ed25519): PQ migration is controlled by the chain."),
        "bitcoinjs-lib": ("info", "Blockchain (secp256k1)."),
        "fireblocks-sdk": ("info", "Custodian API (request signing with RSA/ECDSA keys)."),
        "@fireblocks/ts-sdk": ("info", "Custodian API (request signing with RSA/ECDSA keys)."),
        "firebase-admin": ("info", "Google-issued RS256 tokens: provider controls the algorithm."),
        "google-auth-library": ("info", "Google RS256 tokens: provider controls the algorithm."),
        "passport-jwt": ("info", "JWT verification: check algorithms."),
        "express-jwt": ("info", "JWT verification: check algorithms."),
        "next-auth": ("info", "Session JWT is symmetric (JWE dir/A256GCM); check provider ID-token algorithms."),
        "@auth/core": ("info", "Session JWT is symmetric; check provider ID-token algorithms."),
        "twilio": ("info", "Webhook signatures use HMAC-SHA1 (provider-controlled)."),
        "@aws-sdk/client-kms": ("info", "KMS: check asymmetric key specs (RSA/ECC vs ML-DSA)."),
        "@google-cloud/kms": ("info", "KMS: check asymmetric key specs."),
        "@azure/keyvault-keys": ("info", "Key Vault: check key types."),
    },
    "pypi": {
        "cryptography": ("info", "Check RSA/EC/Ed25519 use; PQC availability depends on version and OpenSSL backend."),
        "pycryptodome": ("info", "Classical primitives only (RSA/ECC/DSA)."),
        "pycryptodomex": ("info", "Classical primitives only (RSA/ECC/DSA)."),
        "pycrypto": ("high", "Abandoned since 2013 with known CVEs; replace."),
        "pyjwt": ("info", "JWT library: check algorithms."),
        "python-jose": ("low", "JWT library with slow maintenance; check algorithms."),
        "jwcrypto": ("info", "JOSE library: check algorithms."),
        "authlib": ("info", "OAuth/JOSE: check algorithms."),
        "paramiko": ("info", "SSH: check whether your version offers a PQ hybrid KEX."),
        "asyncssh": ("info", "SSH: check whether a PQ hybrid KEX is enabled."),
        "pyopenssl": ("info", "TLS/X.509 via OpenSSL."),
        "ecdsa": ("low", "Pure-Python ECDSA (side-channel caveats; quantum-vulnerable)."),
        "rsa": ("low", "Pure-Python RSA (quantum-vulnerable)."),
        "pynacl": ("info", "X25519/Ed25519."),
        "liboqs-python": ("ok", "PQC (Open Quantum Safe)."),
        "oqs": ("ok", "PQC (Open Quantum Safe)."),
        "pqcrypto": ("ok", "PQC library."),
        "kyber-py": ("low", "Educational Kyber/ML-KEM implementation: not for production."),
        "dilithium-py": ("low", "Educational Dilithium/ML-DSA implementation: not for production."),
        "web3": ("info", "Blockchain (secp256k1)."),
        "eth-account": ("info", "Blockchain (secp256k1)."),
        "twilio": ("info", "Webhook signatures use HMAC-SHA1 (provider-controlled)."),
        "google-auth": ("info", "Google RS256 tokens: provider-controlled."),
    },
    "go": {
        "golang.org/x/crypto": ("info", "Extended crypto (ssh, nacl, …): check which primitives are used."),
        "github.com/cloudflare/circl": ("ok", "PQC/hybrid library (ML-KEM, ML-DSA, X-Wing…)."),
        "github.com/golang-jwt/jwt": ("info", "JWT: check signing method."),
        "github.com/golang-jwt/jwt/v4": ("info", "JWT: check signing method."),
        "github.com/golang-jwt/jwt/v5": ("info", "JWT: check signing method."),
        "github.com/lestrrat-go/jwx": ("info", "JOSE: check algorithms."),
        "github.com/lestrrat-go/jwx/v2": ("info", "JOSE: check algorithms."),
        "github.com/go-jose/go-jose/v4": ("info", "JOSE: check algorithms."),
        "github.com/open-quantum-safe/liboqs-go": ("ok", "PQC (Open Quantum Safe)."),
    },
    "cargo": {
        "rustls": ("info", "Recent rustls 0.23.x with aws-lc-rs offers X25519MLKEM768; verify your version/provider."),
        "ring": ("info", "No PQC primitives."),
        "aws-lc-rs": ("ok", "Provides ML-KEM."),
        "openssl": ("info", "Uses system OpenSSL; PQ needs OpenSSL >= 3.5."),
        "native-tls": ("info", "Uses platform TLS."),
        "ml-kem": ("ok", "ML-KEM (FIPS 203)."),
        "ml-dsa": ("ok", "ML-DSA (FIPS 204)."),
        "pqcrypto": ("ok", "PQC library."),
        "oqs": ("ok", "PQC (Open Quantum Safe)."),
        "jsonwebtoken": ("info", "JWT: check algorithms."),
        "ed25519-dalek": ("info", "Ed25519."),
        "x25519-dalek": ("info", "X25519 (classical key exchange)."),
        "rsa": ("info", "RSA."),
        "p256": ("info", "ECC P-256."),
        "p384": ("info", "ECC P-384."),
        "k256": ("info", "secp256k1."),
    },
    "pub": {
        "pointycastle": ("info", "Pure-Dart RSA/ECC (classical)."),
        "cryptography": ("info", "Check algorithms in use."),
        "encrypt": ("info", "Check for RSA and AES-ECB modes."),
        "dart_jsonwebtoken": ("info", "JWT: check algorithms."),
        "jose": ("info", "JOSE: check algorithms."),
        "basic_utils": ("info", "X.509/CSR helpers: check key types."),
        "web3dart": ("info", "Blockchain (secp256k1)."),
        "steel_crypt": ("low", "Unmaintained crypto wrapper."),
    },
    "gem": {"jwt": ("info", "JWT: check algorithms."), "rbnacl": ("info", "X25519/Ed25519."),
            "net-ssh": ("info", "SSH: check KEX list.")},
    "composer": {"firebase/php-jwt": ("info", "JWT: check algorithms."),
                 "phpseclib/phpseclib": ("info", "RSA/SSH in PHP: check key types/KEX."),
                 "lcobucci/jwt": ("info", "JWT: check algorithms."),
                 "web-token/jwt-framework": ("info", "JOSE: check algorithms.")},
    "maven": {"bcprov-jdk18on": ("info", "Bouncy Castle: current releases include ML-KEM/ML-DSA/SLH-DSA."),
              "bcprov-jdk15on": ("medium", "Old Bouncy Castle line (jdk15on, frozen): move to jdk18on."),
              "bcpkix-jdk18on": ("info", "Bouncy Castle PKIX."), "jjwt": ("info", "JWT: check algorithms."),
              "jjwt-api": ("info", "JWT: check algorithms."), "nimbus-jose-jwt": ("info", "JOSE: check algorithms."),
              "java-jwt": ("info", "JWT: check algorithms."), "jsch": ("info", "SSH: check KEX list."),
              "conscrypt-android": ("info", "Conscrypt TLS provider.")},
    "nuget": {"System.IdentityModel.Tokens.Jwt": ("info", "JWT: check algorithms."),
              "BouncyCastle.Cryptography": ("info", "Bouncy Castle .NET."),
              "Portable.BouncyCastle": ("medium", "Unmaintained fork; move to BouncyCastle.Cryptography.")},
    "swift": {"swift-crypto": ("info", "Check algorithms; PQ in CryptoKit needs iOS/macOS 26+."),
              "CryptoSwift": ("info", "Classical primitives."), "jwt-kit": ("info", "JWT: check algorithms."),
              "swift-sodium": ("info", "X25519/Ed25519.")},
}


def parse_manifest(path: str, name: str) -> tuple[str, dict, dict]:
    """Returns (ecosystem, {pkg: version}, runtime facts)."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read(400_000)
    except OSError:
        return "", {}, {}
    deps: dict = {}
    rt: dict = {}
    if name == "package.json":
        try:
            j = json.loads(text)
        except ValueError:
            return "npm", {}, {}
        for k in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
            if isinstance(j.get(k), dict):
                deps.update({p: str(v) for p, v in j[k].items()})
        if isinstance(j.get("engines"), dict) and j["engines"].get("node"):
            rt["node"] = str(j["engines"]["node"])
        return "npm", deps, rt
    if name.startswith("requirements") or name == "Pipfile":
        for ln in text.splitlines():
            m = re.match(r"^\s*([A-Za-z0-9_.\-]+)(?:\[[^\]]*\])?\s*(?:([=<>!~]=?)\s*([\w.*]+))?", ln)
            if m and not ln.strip().startswith(("#", "-")):
                deps[m.group(1).lower()] = m.group(3) or ""
        return "pypi", deps, rt
    if name in ("pyproject.toml", "setup.py", "setup.cfg"):
        for m in re.finditer(r"[\"']([A-Za-z0-9_.\-]+)(?:\[[^\]]*\])?\s*(?:([<>=!~]=?)\s*([\w.*]+))?[^\"']*[\"']", text):
            deps.setdefault(m.group(1).lower(), m.group(3) or "")
        for m in re.finditer(r"^([A-Za-z0-9_.\-]+)\s*=\s*[\"'{]", text, re.M):
            deps.setdefault(m.group(1).lower(), "")
        m = re.search(r"requires-python\s*=\s*[\"']([^\"']+)", text) or re.search(r"python_requires\s*=\s*[\"']([^\"']+)", text)
        if m:
            rt["python"] = m.group(1)
        return "pypi", deps, rt
    if name == "go.mod":
        m = re.search(r"^go\s+(\d+\.\d+(?:\.\d+)?)", text, re.M)
        if m:
            rt["go"] = m.group(1)
        m = re.search(r"^toolchain\s+go(\S+)", text, re.M)
        if m:
            rt["go_toolchain"] = m.group(1)
        for m in re.finditer(r"^\s*(?:require\s+)?([\w.\-]+\.[\w.\-]+/[\w.\-/]+)\s+(v[\w.\-+]+)", text, re.M):
            deps[m.group(1)] = m.group(2)
        return "go", deps, rt
    if name == "Cargo.toml":
        for m in re.finditer(r"^([A-Za-z0-9_\-]+)\s*=\s*(?:\"([^\"]+)\"|\{[^}]*version\s*=\s*\"([^\"]+)\")", text, re.M):
            deps[m.group(1)] = m.group(2) or m.group(3) or ""
        for m in re.finditer(r"^\[(?:dev-)?dependencies\.([A-Za-z0-9_\-]+)\]", text, re.M):
            deps.setdefault(m.group(1), "")
        m = re.search(r"rust-version\s*=\s*\"([^\"]+)\"", text)
        if m:
            rt["rust"] = m.group(1)
        return "cargo", deps, rt
    if name == "pubspec.yaml":
        for m in re.finditer(r"^\s{2}([a-z0-9_]+):\s*([^\n#]*)$", text, re.M):
            deps[m.group(1)] = m.group(2).strip()
        m = re.search(r"^\s+sdk:\s*['\"]?([^'\"\n]+)", text, re.M)
        if m:
            rt["dart"] = m.group(1).strip()
        return "pub", deps, rt
    if name == "Gemfile":
        for m in re.finditer(r"^\s*gem\s+['\"]([^'\"]+)['\"](?:\s*,\s*['\"]([^'\"]+))?", text, re.M):
            deps[m.group(1)] = m.group(2) or ""
        return "gem", deps, rt
    if name == "composer.json":
        try:
            j = json.loads(text)
            for k in ("require", "require-dev"):
                if isinstance(j.get(k), dict):
                    deps.update({p: str(v) for p, v in j[k].items()})
        except ValueError:
            pass
        return "composer", deps, rt
    if name in ("pom.xml", "build.gradle", "build.gradle.kts"):
        for m in re.finditer(r"<artifactId>([^<]+)</artifactId>\s*(?:<version>([^<]+)</version>)?", text):
            deps[m.group(1)] = m.group(2) or ""
        for m in re.finditer(r"['\"]([\w.\-]+):([\w.\-]+):([\w.\-+]+)['\"]", text):
            deps[m.group(2)] = m.group(3)
        return "maven", deps, rt
    if name.endswith(".csproj"):
        for m in re.finditer(r"<PackageReference\s+Include=\"([^\"]+)\"\s+Version=\"([^\"]+)\"", text):
            deps[m.group(1)] = m.group(2)
        m = re.search(r"<TargetFrameworks?>([^<]+)<", text)
        if m:
            rt["dotnet"] = m.group(1)
        return "nuget", deps, rt
    if name in ("Package.swift", "Podfile"):
        for m in re.finditer(r"github\.com/[\w.\-]+/([\w.\-]+?)(?:\.git)?[\"']", text):
            deps[m.group(1)] = ""
        for m in re.finditer(r"^\s*pod\s+['\"]([^'\"]+)['\"](?:\s*,\s*['\"]([^'\"]+))?", text, re.M):
            deps[m.group(1)] = m.group(2) or ""
        m = re.search(r"swift-tools-version:\s*([\d.]+)", text)
        if m:
            rt["swift_tools"] = m.group(1)
        return "swift", deps, rt
    return "", {}, rt


def version_tuple(s: str) -> tuple:
    m = re.search(r"(\d+)(?:\.(\d+))?", s or "")
    return (int(m.group(1)), int(m.group(2) or 0)) if m else ()


def assess_runtime(kind: str, value: str, where: str) -> tuple[str, str] | None:
    v = version_tuple(value)
    if kind == "go" and v:
        if v < (1, 24):
            return "medium", (f"Go {value} ({where}): crypto/tls lacks standard X25519MLKEM768 before Go 1.24. "
                              f"Upgrade to get hybrid PQ TLS by default.")
        return "ok", f"Go {value} ({where}): crypto/tls offers X25519MLKEM768 by default unless CurvePreferences overrides it."
    is_range = bool(re.match(r"\s*(?:>=?|\^|~|\*|x\b)", value) or "||" in value)
    today = AS_OF or _dt.date.today().isoformat()
    if kind == "node" and v:
        major = v[0]
        eol = NODE_EOL.get(major)
        if eol is None and major < min(NODE_EOL):
            eol = "2000-01-01"
        if eol and eol <= today:
            if is_range:
                return "low", f"Node {value} ({where}): this range still allows end-of-life Node {major}; raise the minimum."
            since = f" since {eol}" if eol != "2000-01-01" else ""
            return "medium", (f"Node {major} ({where}): end of life{since}, no security fixes. Move to a supported "
                              f"LTS release and keep bundled OpenSSL >= 3.5 (`node -p process.versions.openssl`).")
        if major % 2 == 1 and not is_range:
            return "low", (f"Node {major} ({where}): not in this tool's release table; odd-numbered Node releases have had a "
                           f"short support window. Confirm it is still supported.")
        return "info", (f"Node {value} ({where}): TLS uses the bundled OpenSSL; hybrid ML-KEM needs OpenSSL >= 3.5 "
                        f"(check `node -p process.versions.openssl`).")
    if kind == "python" and v and not re.search(r"\d+\.\d+", value):
        # "python:3" follows the newest 3.x: it is not Python 3.0, and its support cannot be judged from the tag
        return "info", (f"Python {value} ({where}): no minor version is fixed, so this follows the newest release. "
                        f"Pin a minor version (for example 3.13) so builds are repeatable.")
    if kind == "python" and v:
        eol = PYTHON_EOL.get(v[:2])
        if eol is None and v[:2] < min(PYTHON_EOL):
            eol = "2000-01-01"
        if eol and eol <= today:
            if is_range:
                return "low", f"Python {value} ({where}): this range still allows end-of-life Python {v[0]}.{v[1]}."
            since = f" since {eol}" if eol != "2000-01-01" else ""
            return "medium", f"Python {v[0]}.{v[1]} ({where}): end of life{since}, no security fixes; upgrade."
        return "info", f"Python {value} ({where}): ssl uses the linked OpenSSL; check `python -c 'import ssl;print(ssl.OPENSSL_VERSION)'`."
    return None


AS_OF = None   # set by --as-of to pin end-of-life checks to a date (YYYY-MM-DD)

# End-of-life dates (upstream release schedules). Versions newer than the table are treated as supported.
NODE_EOL = {4: "2018-04-30", 5: "2016-06-30", 6: "2019-04-30", 7: "2017-06-30", 8: "2019-12-31", 9: "2018-06-30",
            11: "2019-06-01", 13: "2020-06-01", 15: "2021-06-01",
            10: "2021-04-30", 12: "2022-04-30", 14: "2023-04-30", 16: "2023-09-11", 17: "2022-06-01", 18: "2025-04-30", 19: "2023-06-01", 20: "2026-04-30", 21: "2024-06-01",
            22: "2027-04-30", 23: "2025-06-01", 24: "2028-04-30", 25: "2026-06-01", 26: "2029-04-30"}
PYTHON_EOL = {(3, 8): "2024-10-07", (3, 9): "2025-10-31", (3, 10): "2026-10-31", (3, 11): "2027-10-31",
              (3, 12): "2028-10-31", (3, 13): "2029-10-31", (3, 14): "2030-10-31"}


OLD_OS = re.compile(r"(?i)(stretch|buster|bullseye|ubuntu:(?:1[0-9]|20)\.\d+|centos|amazonlinux:2\b|alpine:3\.(?:[0-9]|1[0-7])\b)")
MID_OS = re.compile(r"(?i)(bookworm|jammy|noble|ubuntu:2[24]\.04|debian:12|alpine:3\.(?:1[89]|2[01])\b)")
NEW_OS = re.compile(r"(?i)(trixie|debian:13|alpine:3\.(?:2[2-9]|[3-9]\d)\b)")


def image_runtime(image: str) -> tuple[str, str] | None:
    """Language runtime named by an image tag, e.g. node:20, org/node-caged:25-alpine, python:3.12-slim."""
    m = re.match(r"(?i)(?:[\w.\-]+(?::\d+)?/)*(node|python|golang|go)([\w-]*)[:@]v?(\d+(?:\.\d+)?)", image)
    if not m:
        return None
    lang, suffix, ver = m.group(1).lower(), m.group(2), m.group(3)
    kind = {"golang": "go"}.get(lang, lang)
    if suffix:
        # Derived images (node-caged, node-slim ...) are accepted for Node only, and only with a plausible
        # Node major, so tools such as prom/node-exporter:v1.8 are not mistaken for a runtime.
        if kind != "node" or int(ver.split(".")[0]) < 10:
            return None
    return kind, ver


def assess_image(image: str) -> tuple[str, str]:
    results = []
    if OLD_OS.search(image):
        results.append(("medium", f"Base image {image}: OpenSSL 1.1.x or older / EOL OS; no PQC path. Upgrade the base image."))
    elif MID_OS.search(image):
        results.append(("low", f"Base image {image}: OpenSSL 3.0.x (no ML-KEM). TLS from this container can't do PQ hybrids."))
    elif NEW_OS.search(image):
        results.append(("ok", f"Base image {image}: ships OpenSSL 3.5+ (ML-KEM capable); verify with `openssl version`."))
    rt = image_runtime(image)
    if rt:
        r = assess_runtime(rt[0], rt[1], f"image {image}")
        if r:
            results.append(r)
    if not results:
        return "info", f"Base image {image}: check `docker run --rm {image} openssl version` (need >= 3.5 for ML-KEM)."
    problems = [r for r in results if RANK[r[0]] <= RANK["low"]]
    chosen = problems or results
    return worst(*[s for s, _ in chosen]), " ".join(n for _, n in chosen)


# ----------------------------------------------------------------------------- project scan
def is_report_dir(path: str) -> bool:
    """Our own output folder (pqc-readiness/ with scan.json or a report): never scan it."""
    if os.path.basename(path) != "pqc-readiness":
        return False
    return any(os.path.exists(os.path.join(path, n)) for n in ("scan.json", "PQC_READINESS_REPORT.md",
                                                                "PQC_READINESS_REPORT.html", "context.json"))


def git_info(root: str) -> dict:
    """Identity of the check-in being scanned, so a report can be tied to an exact commit."""
    def run(*args):
        try:
            r = subprocess.run(["git", "-C", root, *args], capture_output=True, text=True, timeout=15)
        except (OSError, subprocess.TimeoutExpired):
            return None
        return r.stdout.strip() if r.returncode == 0 else None

    commit = run("rev-parse", "HEAD")
    if not commit:
        return {}
    status = run("status", "--porcelain") or ""
    changed = [ln for ln in status.splitlines() if ln[3:].strip().strip('"').split("/")[0] != "pqc-readiness"]
    return {"commit": commit, "commit_short": commit[:10], "branch": run("rev-parse", "--abbrev-ref", "HEAD") or "",
            "commit_date": run("log", "-1", "--format=%cI") or "", "uncommitted_changes": len(changed)}


def git_tracked(root: str):
    """Paths (relative to root) that are part of the check-in, or None when git is unavailable."""
    try:
        r = subprocess.run(["git", "-C", root, "ls-files", "-z"], capture_output=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if r.returncode != 0:
        return None
    return {os.path.normpath(x) for x in r.stdout.decode("utf-8", "replace").split("\0") if x}


def git_origin(root: str) -> str:
    try:
        r = subprocess.run(["git", "-C", root, "config", "--get", "remote.origin.url"], capture_output=True,
                           text=True, timeout=15)
        url = r.stdout.strip() if r.returncode == 0 else ""
    except (OSError, subprocess.TimeoutExpired):
        url = ""
    return clean_url(url) if url else ""


def path_context(rel: str) -> str:
    if TEST_CTX.search(rel):
        return "test/example"
    if VENDOR_CTX.search(rel):
        return "vendored"
    return ""


def scan_text_lines(lines, rel, kind, profile, findings, envlike):
    """Run directive parsers (config) and regex rules (code/config) over lines."""
    handled = set()
    if kind == "config":
        for i, line in enumerate(lines):
            if len(line) > 2000:
                continue
            for dkind, label, rx, gate in D:
                if not gate_ok(gate, rel):
                    continue
                m = rx.search(line)
                if not m:
                    continue
                val = m.group(1) if m.groups() else m.group(0)
                for sev, alg, purpose, note, action in assess_directive(dkind, label, val, lines, i, profile):
                    findings.append(dict(file=rel, line=i + 1, rule=f"cfg-{dkind}", family="directive",
                                         category="config", algorithm=alg, purpose=purpose, severity=sev,
                                         action=action, snippet=redact(line, envlike), hint=note))
                handled.add(i)
    for i, line in enumerate(lines):
        if len(line) > 1500 or i in handled and "PRIVATE KEY" not in line:
            continue
        if not COMBINED.search(line):
            continue
        if PEM_END.search(line):
            continue                       # "-----END RSA PRIVATE KEY-----" is not a separate finding
        hits = []
        for r in RULES:
            m = r.rx.search(line)
            if m:
                hits.append((r, m))
        fams = {r.family for r, _ in hits}
        best = {}
        for r, _ in hits:
            best[r.family] = max(best.get(r.family, 0), r.prio)
        for r, m in hits:
            if r.prio < best[r.family] or (r.suppress & fams):
                continue
            if "key-material" in fams and r.family != "key-material":
                continue                   # a key-file header is one finding, not also "RSA" or "EC"
            if r.handler:
                res = r.handler(r, m, line, profile)
                if res is None:
                    continue
                sev, alg, purpose, hint = res
            else:
                sev = r.sev[0] if profile == "commercial" else r.sev[1]
                if sev == "none":
                    continue
                alg, purpose, hint = r.algorithm, r.category, r.hint
                if r.family in ("pqc-kem", "pqc-sig") and profile == "cnsa2" and sev == "low" and not hint:
                    hint = "PQC present but not the CNSA 2.0 parameter set."
            action = r.action
            if r.family not in ("tls-group", "tls-version", "tls-verify", "ike"):
                if purpose == "key-establishment":
                    action = 5   # app-level key exchange/encryption: change the code/library
                elif purpose in ("signature", "certificate", "key-material"):
                    action = 4
            snippet = "[private key block: not shown]" if r.id == "private-key" else redact(line, envlike)
            findings.append(dict(file=rel, line=i + 1, rule=r.id, family=r.family, category=r.category,
                                 algorithm=alg, purpose=purpose, severity=sev, action=action,
                                 snippet=snippet, hint=hint))


MAX_BUNDLE = 400        # certificates read from one file; a larger file is reported as partly inspected


def scan_cert_blocks(text, rel, profile, openssl, certs):
    blocks = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", text, re.S)
    if not blocks:
        return
    infos = []
    for b in blocks[:MAX_BUNDLE]:
        info = x509_info(b.encode(), openssl)
        infos.append(info)
    if len(blocks) > 8:
        hist = Counter()
        for info in infos:
            if info:
                hist[f"{info['key_algorithm']}{'-' + str(info['key_bits']) if info['key_bits'] else ''}"] += 1
        assessed = [(i, assess_certificate(i, profile)) for i in infos if i]
        weak = [i for i, a in assessed if i.get("is_ca") and "base size" in a[1]]
        broken = [i for i, a in assessed if a[0] in ("critical", "high") and i not in weak]
        sev = worst(*[a[0] for i, a in assessed if i in weak or i in broken]) if (weak or broken) else "info"
        attention = []
        if weak:
            attention.append(f"{len(weak)} of {len(blocks)} CA certificates are below RSA-3072 / P-384")
        if broken:
            names = sorted(i["subject_cn"] for i in broken)
            attention.append(f"{len(broken)} member{'s' if len(broken) != 1 else ''} need attention (expired, not yet valid, "
                             "weak key or SHA-1/MD5 signature): " + ", ".join(names[:5])
                             + (f" and {len(names) - 5} more" if len(names) > 5 else ""))
        if len(blocks) > MAX_BUNDLE:
            attention.append(f"only the first {MAX_BUNDLE} of {len(blocks)} certificates were inspected")
            sev = worst(sev, "low")                 # an uninspected part is never reported as clean
        extra = "".join(". " + a for a in attention)
        certs.append(dict(file=rel, count=len(blocks), bundle=True, severity=sev,
                          note="Trust-store/CA bundle: " + ", ".join(f"{k} x{v}" for k, v in sorted(hist.items(), key=lambda kv: (-kv[1], kv[0]))[:6]) + extra,
                          subject_cn="(bundle)", key="", signature="", not_after="", is_ca=True, weak_cas=len(weak),
                          attention="; ".join(attention)))
        return
    for idx, info in enumerate(infos):
        if not info:
            certs.append(dict(file=rel, index=idx, severity="info", note="Certificate present (openssl unavailable or parse failed)",
                              subject_cn="?", key="?", signature="?", not_after="", is_ca=False))
            continue
        sev, note = assess_certificate(info, profile)
        key = info["key_algorithm"].upper() if info["key_algorithm"] in ("rsa", "ec", "dsa") else info["key_algorithm"]
        if info.get("key_bits"):
            key += f"-{info['key_bits']}"
        if info.get("curve"):
            key += f" ({info['curve']})"
        certs.append(dict(file=rel, index=idx, severity=sev, note=note, subject_cn=info["subject_cn"],
                          issuer_cn=info["issuer_cn"], key=key, signature=info["signature_algorithm"],
                          not_after=info["not_after"], is_ca=info["is_ca"], self_signed=info["self_signed"]))


def is_own_output(full: str, fn: str, own: set) -> bool:
    """A file this tool wrote: the paths given to --json/--md, or any saved scan result."""
    if os.path.abspath(full) in own:
        return True
    if fn.endswith(".json"):
        try:
            with open(full, "rb") as fh:
                return b'"tool": "pqc-readiness/' in fh.read(200)
        except OSError:
            return False
    return False


def scan_project(root: str, profile: str, args, openssl, skip_dirs=()) -> dict:
    proj = dict(name=os.path.basename(os.path.normpath(root)), path=root, origin=git_origin(root),
                git=git_info(root), languages=Counter(), files_scanned=0, findings=[], dependencies=[], certificates=[], runtimes=[])
    findings, certs = proj["findings"], proj["certificates"]
    proj["owners"] = ""
    for cand in ("CODEOWNERS", ".github/CODEOWNERS", "docs/CODEOWNERS"):   # advisory: record owners
        cpath = os.path.join(root, cand)
        if not os.path.realpath(cpath).startswith(os.path.realpath(root) + os.sep):
            continue                                       # never follow a link (file or folder) out of the project
        try:
            with open(cpath, encoding="utf-8", errors="replace") as fh:
                owners = sorted({o for ln in fh if not ln.lstrip().startswith("#") for o in re.findall(r"@[\w./-]+", ln)})
            proj["owners"] = ", ".join(owners[:6])
            break
        except OSError:
            continue
    max_bytes = args.max_file_kb * 1024
    real_root = os.path.realpath(root)
    tracked = git_tracked(root) if proj["git"] else None
    not_in_commit: set = set()
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames
                             if (d not in SKIP_DIRS and not d.startswith(".")) or d in KEEP_DOT_DIRS
                             if not os.path.exists(os.path.join(dirpath, d, "pyvenv.cfg"))
                             if not is_report_dir(os.path.join(dirpath, d))
                             if os.path.join(dirpath, d) not in skip_dirs)       # another project's folder
        reldir = os.path.relpath(dirpath, root)
        if args.exclude and any(fnmatch.fnmatch(os.path.join(reldir, ""), pat) or fnmatch.fnmatch(reldir, pat)
                                for pat in args.exclude):
            dirnames[:] = []
            continue
        for fn in sorted(filenames):
            full = os.path.join(dirpath, fn)
            rel = os.path.normpath(os.path.join(reldir, fn))
            if args.exclude and any(fnmatch.fnmatch(rel, pat) for pat in args.exclude):
                continue
            if os.path.islink(full) and not os.path.realpath(full).startswith(real_root + os.sep):
                continue                                  # never follow a link out of the project
            if is_own_output(full, fn, getattr(args, "own_outputs", set())):
                continue                                  # scanning our own results would change the next result
            if tracked is not None and rel not in tracked:
                if getattr(args, "tracked_only", False):
                    continue
                not_in_commit.add(rel)
            kind = file_kind(fn)
            ext = os.path.splitext(fn)[1].lower()
            if fn in MANIFEST_NAMES or fn.startswith("requirements") and fn.endswith(".txt") or fn.endswith(".csproj"):
                eco, deps, rt = parse_manifest(full, fn)
                if fn == "package.json":
                    try:
                        with open(full, encoding="utf-8", errors="replace") as fh:
                            scripts = json.load(fh).get("scripts") or {}
                        script_lines = [f"{k}: {v}" for k, v in sorted(scripts.items()) if isinstance(v, str)]
                        before = len(findings)
                        scan_text_lines(script_lines, rel, "code", profile, findings, False)
                        for f in findings[before:]:
                            f["line"] = None                 # a script entry, not a line number
                    except (OSError, ValueError, AttributeError):
                        pass
                known = DEPS.get(eco, {})
                for pkg, ver in deps.items():
                    key = pkg if pkg in known else pkg.lower() if pkg.lower() in known else None
                    if key:
                        sev, note = known[key]
                        proj["dependencies"].append(dict(ecosystem=eco, package=pkg, version=clean_version(ver), file=rel,
                                                         severity=sev, note=note))
                for k, v in rt.items():
                    proj["runtimes"].append(dict(kind=k, value=v, file=rel))
            if fn in (".nvmrc", ".node-version", ".python-version", "runtime.txt"):
                try:
                    with open(full, encoding="utf-8", errors="replace") as fh:
                        val = fh.read(64).strip()
                    proj["runtimes"].append(dict(kind="python" if "python" in fn or fn == "runtime.txt" else "node",
                                                 value=val.replace("python-", ""), file=rel))
                except OSError:
                    pass
            if kind is None or (kind == "doc" and not args.include_docs) or fn in DEP_ONLY_MANIFESTS \
                    or (fn.startswith("requirements") and fn.endswith(".txt")):
                continue
            try:
                size = os.path.getsize(full)
            except OSError:
                continue
            if kind == "keystore":
                findings.append(dict(file=rel, line=None, rule="keystore", family="key-material", category="key-material",
                                     algorithm=f"Keystore ({os.path.splitext(fn)[1]})", purpose="key-material",
                                     severity="high", action=4, snippet="[binary keystore: not inspected]",
                                     hint="Likely holds private keys: keep out of source control; inventory its key types."))
                proj["files_scanned"] += 1
                continue
            if kind == "certder":
                try:
                    with open(full, "rb") as fh:
                        data = fh.read(200_000)
                except OSError:
                    continue
                info = x509_info(data, openssl, der=True)
                if info:
                    sev, note = assess_certificate(info, profile)
                    certs.append(dict(file=rel, index=0, severity=sev, note=note, subject_cn=info["subject_cn"],
                                      issuer_cn=info["issuer_cn"], key=f"{info['key_algorithm']}-{info['key_bits']}",
                                      signature=info["signature_algorithm"], not_after=info["not_after"],
                                      is_ca=info["is_ca"]))
                proj["files_scanned"] += 1
                continue
            if size > max_bytes:
                continue
            try:
                with open(full, "rb") as fh:
                    raw = fh.read()
            except OSError:
                continue
            if b"\x00" in raw[:4096] or (kind == "certtext" and b"-----BEGIN" not in raw):
                if kind == "certtext" and ext in (".cer", ".crt", ".pem"):
                    info = x509_info(raw[:200_000], openssl, der=True)       # DER despite the text extension
                    if not info:
                        certs.append(dict(file=rel, index=0, severity="info", subject_cn="?", key="?", signature="?",
                                          not_after="", is_ca=False,
                                          note="Certificate file could not be decoded (not PEM or DER X.509, or openssl missing)"))
                    if info:
                        sev, note = assess_certificate(info, profile)
                        certs.append(dict(file=rel, index=0, severity=sev, note=note, subject_cn=info["subject_cn"],
                                          issuer_cn=info["issuer_cn"], key=f"{info['key_algorithm']}-{info['key_bits']}",
                                          signature=info["signature_algorithm"], not_after=info["not_after"],
                                          is_ca=info["is_ca"]))
                        proj["files_scanned"] += 1
                if b"\x00" in raw[:4096]:
                    continue
            text = raw.decode("utf-8", "replace")
            proj["files_scanned"] += 1
            ext = os.path.splitext(fn)[1].lower()
            if kind == "code":
                proj["languages"][CODE_EXT.get(ext, ext)] += 1
            envlike = fn.startswith(".env") or ext in (".env", ".properties", ".ini")
            lines = text.splitlines()
            scan_kind = "config" if kind in ("config", "certtext") else kind
            scan_text_lines(lines, rel, scan_kind, profile, findings, envlike)
            if "-----BEGIN CERTIFICATE-----" in text:
                scan_cert_blocks(text, rel, profile, openssl, certs)
            if fn.lower().startswith(("dockerfile", "containerfile")) or fn.lower().endswith((".dockerfile", ".containerfile")):
                stages = set()   # names from "FROM image AS name": later "FROM name" lines are not images
                for ln in lines:
                    m = re.match(r"^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?", ln, re.I)
                    if not m:
                        continue
                    image, alias = m.group(1), m.group(2)
                    is_stage = image.lower() in stages
                    if alias:
                        stages.add(alias.lower())
                    if is_stage or image.startswith("$") or image.lower() == "scratch":
                        continue
                    proj["runtimes"].append(dict(kind="image", value=image, file=rel))
            elif "docker-compose" in fn.lower() or fn.lower() in ("compose.yml", "compose.yaml"):
                for ln in lines:
                    m = re.match(r"^\s*image:\s*[\"']?([^\s\"']+)", ln)
                    if m:
                        proj["runtimes"].append(dict(kind="image", value=m.group(1), file=rel))
    # runtime assessments
    seen = set()
    for rt in proj["runtimes"]:
        key = (rt["kind"], rt["value"])
        if key in seen:
            continue
        seen.add(key)
        res = assess_image(rt["value"]) if rt["kind"] == "image" else assess_runtime(rt["kind"], rt["value"], rt["file"])
        if res:
            rt["severity"], rt["note"] = res
    # context downgrade (tests/examples/vendored)
    for f in findings + certs + proj["dependencies"]:
        ctx = path_context(f.get("file", ""))
        f["context"] = ctx
        if ctx and f.get("severity"):
            f["severity"] = downgrade(f["severity"])
    if proj["git"]:
        used = {f["file"] for f in findings} | {c["file"] for c in certs} | {d["file"] for d in proj["dependencies"]} \
            | {r["file"] for r in proj["runtimes"]}
        proj["git"]["files_not_in_commit"] = len(not_in_commit)
        proj["git"]["findings_from_files_not_in_commit"] = len(used & not_in_commit)
    findings.sort(key=lambda f: (f["file"], f["line"] or 0, f["rule"], f["algorithm"]))
    certs.sort(key=lambda c: (c["file"], c.get("index", 0)))
    proj["dependencies"].sort(key=lambda d: (d["file"], d["package"]))
    uniq = {}
    for rt in proj["runtimes"]:
        uniq.setdefault((rt["file"], rt["kind"], rt["value"]), rt)
    proj["runtimes"] = [uniq[k] for k in sorted(uniq)]
    proj["languages"] = dict(sorted(proj["languages"].items(), key=lambda kv: (-kv[1], kv[0])))
    proj["summary"] = summarize(proj)
    return proj


def summarize(proj: dict) -> dict:
    c = Counter()
    for f in proj["findings"]:
        c[f["severity"]] += 1
    for x in proj["certificates"]:
        c[x["severity"]] += 1
    for d in proj["dependencies"]:
        if RANK[d["severity"]] <= RANK["medium"] or d["severity"] == "ok":
            c[d["severity"]] += 1
    for r in proj["runtimes"]:
        if r.get("severity") and (RANK[r["severity"]] <= RANK["medium"] or r["severity"] == "ok"):
            c[r["severity"]] += 1
    out = {s: c.get(s, 0) for s in SEVERITIES}
    out["key_files"] = sum(1 for f in proj["findings"] if f["category"] == "key-material")
    out["risk_score"] = out["critical"] * 100 + out["high"] * 10 + out["medium"]
    return out


# ----------------------------------------------------------------------------- discovery
def discover(root: str, max_depth: int) -> list[str]:
    found = []

    def walk(d, depth):
        try:
            entries = os.listdir(d)
        except OSError:
            return
        names = set(entries)
        if ".git" in names or names & MANIFEST_NAMES or any(n.endswith((".xcodeproj", ".csproj", ".sln")) for n in names):
            found.append(d)
            return
        if depth >= max_depth:
            return
        for n in sorted(entries):
            p = os.path.join(d, n)
            if n in SKIP_DIRS or n.startswith(".") or os.path.islink(p) or not os.path.isdir(p) or is_report_dir(p):
                continue
            walk(p, depth + 1)

    root = os.path.abspath(root)
    walk(root, 0)
    if found == [root]:
        return found
    # Don't silently skip folders that have no .git/manifest (e.g. a directory of infra configs):
    # any top-level child with scannable files and no discovered project inside becomes a project.
    try:
        children = sorted(os.listdir(root))
    except OSError:
        children = []
    for n in children:
        p = os.path.join(root, n)
        if n in SKIP_DIRS or n.startswith(".") or os.path.islink(p) or not os.path.isdir(p) or is_report_dir(p):
            continue
        if any(f == p or f.startswith(p + os.sep) for f in found):
            continue
        for dirpath, dirnames, filenames in os.walk(p):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
            if any(file_kind(fn) not in (None, "doc") for fn in filenames):
                found.append(p)
                break
    # Files that sit outside every discovered project (loose files in the root, or in a folder between the root
    # and a project) must not vanish from the scan: the root becomes one more project that covers the remainder.
    inside = set(found)
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")
                       and os.path.join(dirpath, d) not in inside and not is_report_dir(os.path.join(dirpath, d))
                       and not os.path.islink(os.path.join(dirpath, d))]
        if any(file_kind(fn) not in (None, "doc") for fn in filenames):
            found.append(root)
            break
    return sorted(found)


# ----------------------------------------------------------------------------- reporting
def group_findings(findings):
    groups = defaultdict(lambda: dict(count=0, files=set(), hits=[]))
    for f in findings:
        k = (f["severity"], f["algorithm"], f["purpose"], f["action"], f["hint"])
        g = groups[k]
        g["count"] += 1
        g["files"].add(f["file"])
        if len(g["hits"]) < 3:
            g["hits"].append(f"{f['file']}:{f['line']}" if f["line"] else f["file"])
    rows = []
    for (sev, alg, purpose, action, hint), g in groups.items():
        rows.append(dict(severity=sev, algorithm=alg, purpose=purpose, action=action, hint=hint,
                         count=g["count"], files=len(g["files"]), hits=g["hits"]))
    rows.sort(key=lambda r: (RANK[r["severity"]], -r["count"]))
    return rows


def md_escape(s: str) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")


def render_md(report: dict, max_groups: int) -> str:
    L = []
    projs = report["projects"]
    L.append("# Crypto inventory — post-quantum readiness scan\n")
    L.append(f"Profile **{report['profile']}** · generated {report['generated']} · {len(projs)} project(s) · "
             f"{sum(p['files_scanned'] for p in projs)} files scanned\n")
    L.append("> Heuristic static scan (regex + config parsing). Findings are leads to triage, not verdicts. "
             "Paths under tests/examples/docs/vendored are downgraded one level.\n")
    if len(projs) > 1:
        L.append("## Portfolio summary\n")
        L.append("| Project | Crit | High | Med | Low | PQC ✓ | Key files | Main languages | Origin |")
        L.append("|---|---:|---:|---:|---:|---:|---:|---|---|")
        for p in sorted(projs, key=lambda p: -p["summary"]["risk_score"]):
            s = p["summary"]
            langs = ", ".join(list(p["languages"])[:3])
            L.append(f"| {md_escape(p['rel'])} | {s['critical']} | {s['high']} | {s['medium']} | {s['low']} | {s['ok']} | "
                     f"{s['key_files']} | {langs} | {md_escape(p['origin'] or '-')} |")
        L.append("")
    for p in sorted(projs, key=lambda p: -p["summary"]["risk_score"]):
        s = p["summary"]
        L.append(f"## {md_escape(p['rel'])}\n")
        L.append(f"`{p['path']}` · origin: {p['origin'] or 'none'} · owners: {p.get('owners') or 'not recorded (no CODEOWNERS)'} · "
                 f"files scanned: {p['files_scanned']} · "
                 f"languages: {', '.join(f'{k} {v}' for k, v in list(p['languages'].items())[:5]) or '-'}\n")
        L.append(f"**{s['critical']} critical · {s['high']} high · {s['medium']} medium · {s['low']} low · {s['ok']} PQC/ok**\n")
        rts = [r for r in p["runtimes"] if r.get("note")]
        if rts:
            L.append("**Runtimes & base images**\n")
            seen = set()
            for r in sorted(rts, key=lambda r: RANK[r["severity"]]):
                if r["note"] in seen:
                    continue
                seen.add(r["note"])
                L.append(f"- `{r['severity']}` {md_escape(r['note'])} — `{r['file']}`")
            L.append("")
        rows = group_findings(p["findings"])
        if rows:
            L.append("| Sev | Action | Finding | Purpose | Hits | First locations | Guidance |")
            L.append("|---|---|---|---|---:|---|---|")
            for r in rows[:max_groups]:
                L.append(f"| {r['severity']} | {r['action']}. {ACTIONS[r['action']]} | {md_escape(r['algorithm'])} | "
                         f"{r['purpose']} | {r['count']} in {r['files']} file(s) | "
                         f"{md_escape(', '.join(r['hits']))} | {md_escape(r['hint'])} |")
            if len(rows) > max_groups:
                L.append(f"\n_{len(rows) - max_groups} more finding groups in the JSON output._")
            L.append("")
        if p["certificates"]:
            L.append("**Certificates**\n")
            L.append("| Sev | File | Subject | Key | Signature | Expires | Note |")
            L.append("|---|---|---|---|---|---|---|")
            for c in sorted(p["certificates"], key=lambda c: RANK[c["severity"]])[:20]:
                L.append(f"| {c['severity']} | {md_escape(c['file'])} | {md_escape(c.get('subject_cn', ''))} | "
                         f"{md_escape(c.get('key', ''))} | {md_escape(c.get('signature', ''))} | "
                         f"{md_escape(c.get('not_after', ''))} | {md_escape(c.get('note', ''))} |")
            L.append("")
        deps = [d for d in p["dependencies"]]
        if deps:
            L.append("**Crypto-relevant dependencies**\n")
            L.append("| Sev | Package | Version | Manifest | Note |")
            L.append("|---|---|---|---|---|")
            seen = set()
            for d in sorted(deps, key=lambda d: RANK[d["severity"]]):
                k = (d["package"], d["version"])
                if k in seen:
                    continue
                seen.add(k)
                L.append(f"| {d['severity']} | {md_escape(d['package'])} | {md_escape(d['version'])} | "
                         f"{md_escape(d['file'])} | {md_escape(d['note'])} |")
            L.append("")
        if not rows and not p["certificates"] and not deps and not rts:
            L.append("_No cryptography detected by static scan._\n")
    return "\n".join(L)


def unique_rels(roots: list) -> list:
    """Give projects distinct names (add parent folders until they differ) and a stable order."""
    out, depth = list(roots), 1
    while depth < 64:
        names = [rel for _, rel in out]
        dup = {n for n in names if names.count(n) > 1}
        if not dup:
            break
        depth += 1
        out = [(d, "/".join(d.rstrip(os.sep).split(os.sep)[-depth:]) if rel in dup else rel) for d, rel in out]
    return sorted(set(out), key=lambda t: (t[1], t[0]))


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("paths", nargs="+")
    ap.add_argument("--discover", action="store_true", help="find projects under each path")
    ap.add_argument("--max-depth", type=int, default=3, help="discovery depth (default 3)")
    ap.add_argument("--profile", choices=["commercial", "cnsa2"], default="commercial")
    ap.add_argument("--json", help="write full JSON results here")
    ap.add_argument("--md", help="write Markdown summary here")
    ap.add_argument("--exclude", action="append", default=[], help="glob of project paths or relative file paths to skip")
    ap.add_argument("--include-docs", action="store_true", help="also scan .md/.txt/.html")
    ap.add_argument("--max-file-kb", type=int, default=1500)
    ap.add_argument("--max-groups", type=int, default=25, help="finding groups per project in Markdown")
    ap.add_argument("--openssl", help="path to openssl CLI (default: auto)")
    ap.add_argument("--tracked-only", action="store_true",
                    help="scan only files that are part of the git check-in (ignores untracked and git-ignored files such as "
                         ".env). Contents are read from the working copy: commit or stash changes first for an exact check-in result")
    ap.add_argument("--as-of", metavar="YYYY-MM-DD",
                    help="judge runtime end-of-life as of this date (default: today); pin it for a byte-identical re-run later")
    ap.add_argument("--fail-on", choices=["critical", "high", "medium"],
                    help="exit 1 if any finding is at or above this severity (for CI)")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args(argv)

    global AS_OF
    if args.as_of:
        try:
            if _dt.date.fromisoformat(args.as_of).isoformat() != args.as_of:
                raise ValueError
        except ValueError:
            print(f"error: --as-of must be a real date written as YYYY-MM-DD, not {args.as_of!r}", file=sys.stderr)
            return 2
    args.own_outputs = {os.path.abspath(os.path.expanduser(x)) for x in (args.json, args.md) if x}
    AS_OF = args.as_of or None
    pqc_common.AS_OF = AS_OF
    openssl = find_openssl(args.openssl)
    roots = []
    for p in args.paths:
        p = os.path.abspath(os.path.expanduser(p))
        if not os.path.isdir(p):
            print(f"skip (not a directory): {p}", file=sys.stderr)
            continue
        if args.discover:
            for d in discover(p, args.max_depth):
                roots.append((d, os.path.relpath(d, p) if d != p else os.path.basename(p)))
        else:
            roots.append((p, os.path.basename(p)))
    roots = unique_rels(roots)
    roots = [(d, rel) for d, rel in roots if not any(fnmatch.fnmatch(d, pat) or fnmatch.fnmatch(rel, pat)
                                                     for pat in args.exclude)]
    if not roots:
        print("error: nothing to scan (no project found under the given paths)", file=sys.stderr)
        return 2
    projects = []
    for i, (d, rel) in enumerate(roots, 1):
        if not args.quiet:
            print(f"[{i}/{len(roots)}] {rel}", file=sys.stderr)
        nested = {x for x, _ in roots if x != d and x.startswith(d + os.sep)}   # scanned as projects of their own
        proj = scan_project(d, args.profile, args, openssl, skip_dirs=nested)
        proj["rel"] = rel
        projects.append(proj)
    report = dict(tool="pqc-readiness/crypto_scan", version=VERSION, profile=args.profile,
                  generated=_dt.datetime.now().strftime("%Y-%m-%d %H:%M"), as_of=AS_OF,
                  scan_date=_dt.date.today().isoformat(), openssl=openssl, projects=projects)
    for out_path in (args.json, args.md):
        if out_path:
            os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=1, default=list)
    md = render_md(report, args.max_groups)
    if args.md:
        with open(args.md, "w", encoding="utf-8") as fh:
            fh.write(md)
    if not args.json and not args.md:
        print(md)
    elif not args.quiet:
        tot = Counter()
        for p in projects:
            for s in SEVERITIES:
                tot[s] += p["summary"][s]
        print(f"Scanned {len(projects)} project(s): " + ", ".join(f"{tot[s]} {s}" for s in SEVERITIES),
              file=sys.stderr)
    if args.fail_on and not sum(p["files_scanned"] for p in projects):
        print("error: no files were read, so the check cannot pass or fail (wrong folder, or everything excluded?)", file=sys.stderr)
        return 2
    if args.fail_on:
        limit = RANK[args.fail_on]
        bad = sum(p["summary"][s] for p in projects for s in SEVERITIES if RANK[s] <= limit)
        if bad:
            print(f"FAIL: {bad} finding(s) at or above '{args.fail_on}'", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
