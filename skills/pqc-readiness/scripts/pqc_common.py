# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The pqc-readiness-skill Authors
"""Shared policy tables and helpers for the pqc-readiness scripts.

Severity is assigned per profile:

  commercial  NIST PQC transition (FIPS 203/204/205, NIST IR 8547). Hybrid key
              exchange such as X25519MLKEM768 is the near-term goal; classical
              signatures (RSA-2048, P-256, Ed25519) are tolerated for now but must
              be migrated before ~2030-2035.
  cnsa2       NSA CNSA 2.0 for National Security Systems. Target: ML-KEM-1024,
              ML-DSA-87, LMS/XMSS, AES-256, SHA-384/512. CNSA 1.0 (P-384,
              RSA/DH >= 3072) is acceptable only as an interim step.

Severity scale (worst first): critical, high, medium, low, info, ok.
  critical  broken or deprecated today, regardless of quantum (MD5/SHA-1 signatures,
            RC4/DES, TLS <= 1.1, RSA < 2048, committed private keys)
  high      quantum-vulnerable *key establishment* (harvest-now-decrypt-later risk),
            or anything that silently disables security (cert verification off)
  medium    quantum-vulnerable signatures / certificates, weak-but-not-broken hashes
  low       PQC present but not at the profile's parameter set, or minor gaps
  info      inventory facts worth recording
  ok        PQC or approved configuration detected
"""
from __future__ import annotations

import re
import shutil
import subprocess

SEVERITIES = ["critical", "high", "medium", "low", "info", "ok"]
RANK = {s: i for i, s in enumerate(SEVERITIES)}
PROFILES = ("commercial", "cnsa2")


def _today() -> str:
    import datetime
    return datetime.date.today().isoformat()


def worst(*sevs: str) -> str:
    sevs = [s for s in sevs if s]
    return min(sevs, key=lambda s: RANK[s]) if sevs else "info"


def downgrade(sev: str, steps: int = 1) -> str:
    """Lower severity (used for test/example/docs paths). Never below info; ok stays ok."""
    if sev == "ok":
        return sev
    return SEVERITIES[min(RANK[sev] + steps, RANK["info"])]


# --------------------------------------------------------------------------- redaction
# Scan output may be pasted into reports or chat; never leak secrets or key material.
_QUOTED_SECRET = re.compile(
    r"(?i)([A-Za-z0-9_.-]*(?:secret|passw(?:or)?d|token|api[_-]?key|private[_-]?key|access[_-]?key|credential)"
    r"[A-Za-z0-9_.-]*['\"]?\s*[:=]\s*)(['\"])([^'\"]{4,})\2"
)
_ENV_SECRET = re.compile(
    r"(?i)^(\s*(?:export\s+)?[A-Za-z0-9_.-]*(?:secret|passw(?:or)?d|token|api[_-]?key|private[_-]?key|access[_-]?key|credential|auth)"
    r"[A-Za-z0-9_.-]*\s*[:=]\s*)(.+)$"
)
_TOKEN = re.compile(r"[A-Za-z0-9+/=_-]{32,}")
_HEX = re.compile(r"\b[0-9a-fA-F]{32,}\b")
_JWT = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]*)?")
_BEARER = re.compile(r"(?i)(\bBearer\s+)[A-Za-z0-9._~+/=-]{16,}")
_URL_QUERY_SECRET = re.compile(
    r"(?i)([?&;])([A-Za-z0-9_.-]*(?:token|key|secret|passw(?:or)?d|passwd|sig(?:nature)?|auth|credential)[A-Za-z0-9_.-]*)=[^&\s'\"]+")
# Any other value in a URL's query string is hidden too, because services invent their own names for
# credentials (?code=..., ?sv=...). Only settings that describe the connection itself stay readable.
_URL_QUERY_ANY = re.compile(r"([?&])([A-Za-z0-9_.\[\]-]{1,40})=([^&\s'\"#<>)]+)")
_URL_QUERY_KEEP = {
    "tls", "ssl", "sslmode", "ssl-mode", "ssl_mode", "usessl", "use_ssl", "requiressl", "encrypt", "secure",
    "trustservercertificate", "tlsinsecure", "tlsallowinvalidcertificates", "tlsallowinvalidhostnames",
    "ssl_cert_reqs", "verify", "verify_ssl", "sslverify", "directconnection", "replicaset", "retrywrites",
    "authsource", "authmechanism", "w", "charset", "version", "api-version", "v", "timeout", "connect_timeout",
}
_CLI_SECRET = re.compile(
    r"(?i)(?<![\w-])(--?(?:pass(?:word|phrase|in|out)?|storepass|keypass|key-?password|pin|token|secret|api-?key)"
    r"(?:[= ]\s*))(\"[^\"]*\"|'[^']*'|\S+)")
_SIGN_TOOL = re.compile(r"(?i)\b(signtool|osslsigncode|jarsigner|apksigner|codesign|nuget|azuresigntool|rcodesign|gpg2?|cosign|electron-builder)\b")
_SIGN_ARG = re.compile(r"(?i)(?<![\w/-])((?:/|-)(?:p|kp|csp|kc|ks-pass|key-pass)\s+)(\"[^\"]*\"|'[^']*'|\S+)")
_KEY_LINE = re.compile(
    r"(?i)\b(wep_key\d*|wep_default_key|wpa_passphrase|wpa_psk|psk|sae_password|presharedkey|privatekey|passphrase|password)"
    r"(\s*[=:]\s*)(\"[^\"]*\"|\S+)")
_VERSIONISH = re.compile(r"^[\^~<>=v*\s]*\d+(?:\.[\dxX*]+)*(?:[-+][\w.]+)?$")


def _looks_secret(tok: str) -> bool:
    return len(tok) >= 32 and bool(re.search(r"[a-z]", tok) and re.search(r"[A-Z]", tok) and re.search(r"\d", tok))


def _redact_quoted(m: re.Match) -> str:
    if _VERSIONISH.match(m.group(3)):
        return m.group(0)
    return f"{m.group(1)}{m.group(2)}[redacted]{m.group(2)}"


def _redact_query(m: re.Match) -> str:
    if m.group(2).lower() in _URL_QUERY_KEEP or m.group(3) == "[redacted]":
        return m.group(0)
    return f"{m.group(1)}{m.group(2)}=[redacted]"


def clean_version(ver: str) -> str:
    """A dependency version safe to print. A version may be a URL (git, tarball, private feed): keep no query."""
    v = str(ver).strip()
    if "://" in v or v.startswith("git@") or "?" in v:
        v = clean_url(v)
    return redact(v, maxlen=80)


def clean_url(url: str) -> str:
    """A URL safe to store and print: no user information, no query string, no fragment."""
    u = re.sub(r"(://)[^/\s@]+@", r"\1", url.strip())
    u = re.sub(r"^([\w.-]+)@", "", u) if "://" not in u and ":" in u and "@" in u.split(":")[0] and not u.startswith("git@") else u
    return re.split(r"[?#]", u, maxsplit=1)[0]


def redact(line: str, envlike: bool = False, maxlen: int = 180) -> str:
    s = line.strip()
    if envlike:
        m = _ENV_SECRET.match(s)
        if m:
            s = m.group(1) + "[redacted]"
    s = re.sub(r"(://)[^/\s@'\"]+@", r"\1[redacted]@", s)                   # user, user:password or token before @
    s = _URL_QUERY_SECRET.sub(r"\1\2=[redacted]", s)                          # ?token=..., &api_key=...
    s = _URL_QUERY_ANY.sub(_redact_query, s)                                  # ?code=..., and any other value
    s = _CLI_SECRET.sub(r"\1[redacted]", s)                                   # --password x, -storepass x
    if _SIGN_TOOL.search(s):
        s = _SIGN_ARG.sub(r"\1[redacted]", s)                                 # signtool /p x
    s = _KEY_LINE.sub(r"\1\2[redacted]", s)                                   # wep_key0=..., PresharedKey = ...
    s = _JWT.sub("[redacted-jwt]", s)
    s = _BEARER.sub(lambda m: m.group(1) + "[redacted]", s)
    s = _QUOTED_SECRET.sub(_redact_quoted, s)
    s = _HEX.sub("[redacted-hex]", s)
    s = _TOKEN.sub(lambda m: "[redacted]" if _looks_secret(m.group(0)) else m.group(0), s)
    if len(s) > maxlen:
        s = s[: maxlen - 1] + "…"
    return s


# --------------------------------------------------------------------------- TLS groups
TLS_GROUP_IDS = {
    0x11EC: "X25519MLKEM768",
    0x11EB: "SecP256r1MLKEM768",
    0x11ED: "SecP384r1MLKEM1024",
    0x0200: "MLKEM512",
    0x0201: "MLKEM768",
    0x0202: "MLKEM1024",
    0x6399: "X25519Kyber768Draft00",
    0x001D: "x25519",
    0x001E: "x448",
    0x0017: "secp256r1",
    0x0018: "secp384r1",
    0x0019: "secp521r1",
    0x0100: "ffdhe2048",
    0x0101: "ffdhe3072",
    0x0102: "ffdhe4096",
    0x0103: "ffdhe6144",
    0x0104: "ffdhe8192",
}
TLS_GROUP_BY_NAME = {v.lower(): k for k, v in TLS_GROUP_IDS.items()}


def is_pq_group(name: str) -> bool:
    n = name.lower().replace("-", "").replace("_", "")
    return "mlkem" in n or "kyber" in n or "xwing" in n


def _assess_pq_presence(names: list[str], profile: str) -> tuple[str, str]:
    """Assess a configured/offered TLS group list as a whole.

    Classical groups next to a hybrid are fine as fallbacks for old clients; what matters is
    whether a PQ group is available at all.
    """
    names = [n for n in names if n]
    if not names:
        return "info", "TLS group list not parsed"
    pq = [n for n in names if is_pq_group(n)]
    obsolete = [n for n in pq if "kyber" in n.lower()]
    if not pq:
        fix = "SecP384r1MLKEM1024" if profile == "cnsa2" else "X25519MLKEM768"
        return "high", (f"Classical groups only ({', '.join(names)}): key exchange is exposed to "
                        f"harvest-now-decrypt-later. Add {fix} (needs OpenSSL >= 3.5 or equivalent).")
    if obsolete and len(obsolete) == len(pq):
        return "medium", f"Only pre-standard Kyber draft groups ({', '.join(obsolete)}); switch to X25519MLKEM768 / SecP384r1MLKEM1024."
    if profile == "cnsa2" and not any("1024" in n for n in pq):
        return "low", f"PQ hybrid present ({', '.join(pq)}) but CNSA 2.0 requires ML-KEM-1024 (SecP384r1MLKEM1024 or MLKEM1024)."
    return "ok", f"PQ group(s) available: {', '.join(pq)}"


# --------------------------------------------------------------------------- TLS protocol lists
_WEAK_GROUP = re.compile(r"(?i)^(?:secp(?:112|128|160|192|224)[rk]\d|prime(?:192|239)v\d|sect\w+|brainpool\w+|"
                         r"P-?(?:192|224)|[BK]-\d{3}|ffdhe2048|modp\w+)$")
_CNSA1_GROUPS = {"secp384r1", "ffdhe3072", "ffdhe4096", "ffdhe6144", "ffdhe8192"}


def assess_group_list(names: list[str], profile: str) -> tuple[str, str]:
    """PQ presence, plus the advisory's "remove weaker elliptic-curve and deprecated DH options"."""
    names = [n for n in names if n]
    sev, note = _assess_pq_presence(names, profile)
    classical = [n for n in names if not is_pq_group(n)]
    weak = [n for n in classical
            if _WEAK_GROUP.match(n) and not (profile == "commercial" and n.lower() == "ffdhe2048")]
    if weak:
        sev = worst(sev, "medium")
        note += f" Remove weak/non-approved groups: {', '.join(weak)}."
    if profile == "cnsa2":
        p521 = [n for n in classical if n.lower() == "secp521r1"]
        non = [n for n in classical if n.lower() not in _CNSA1_GROUPS and n not in weak and n not in p521]
        if non:
            sev = worst(sev, "medium")
            note += f" Classical fallback not CNSA 1.0-approved (use secp384r1): {', '.join(non)}."
        if p521:
            sev = worst(sev, "low")
            note += " secp521r1 is not in the CNSA 1.0 table, which lists P-384."
        pq = [n for n in names if is_pq_group(n)]
        if pq and not any(n.upper().replace("-", "") == "MLKEM1024" for n in pq) and any("1024" in n for n in pq):
            sev = worst(sev, "low")
            note += " Hybrid per RFC 10024; the CNSA 2.0 TLS profile itself selects pure ML-KEM-1024 (MLKEM1024)."
    return sev, note


LEGACY_PROTOCOLS = {"sslv2", "sslv3", "tlsv1", "tlsv1.0", "tlsv1.1"}


def normalize_protocol(tok: str) -> str:
    t = tok.strip().strip("\"'").lower()
    aliases = {"tls1.0": "tlsv1", "tlsv1.0": "tlsv1", "tls1": "tlsv1", "tls1.1": "tlsv1.1", "tls1.2": "tlsv1.2",
               "tls1.3": "tlsv1.3", "versiontls10": "tlsv1", "versiontls11": "tlsv1.1", "versiontls12": "tlsv1.2",
               "versiontls13": "tlsv1.3", "ssl3": "sslv3"}
    return aliases.get(t, t)


def assess_protocol_tokens(tokens: list[str]) -> tuple[str, str, set]:
    """Handles nginx style (TLSv1.2 TLSv1.3) and Apache style (all -SSLv3 +TLSv1.3)."""
    enabled: set[str] = set()
    for raw in tokens:
        raw = raw.strip().rstrip(";")
        if not raw:
            continue
        sign = ""
        if raw[0] in "+-":
            sign, raw = raw[0], raw[1:]
        t = normalize_protocol(raw)
        if t == "all":
            if sign == "-":
                enabled.clear()
            else:
                enabled |= {"tlsv1", "tlsv1.1", "tlsv1.2", "tlsv1.3"}
        elif sign == "-":
            enabled.discard(t)
        else:
            enabled.add(t)
    legacy = sorted(enabled & LEGACY_PROTOCOLS)
    if legacy:
        return "critical", f"Legacy protocol(s) enabled: {', '.join(legacy)}. Disable everything below TLS 1.2.", enabled
    if "tlsv1.3" not in enabled:
        return "high", "TLS 1.3 not enabled; hybrid ML-KEM key exchange requires TLS 1.3.", enabled
    return "ok", "TLS 1.3 enabled, no legacy protocols.", enabled


# --------------------------------------------------------------------------- TLS 1.2 cipher strings
_WEAK_CIPHER_TOKENS = ("RC4", "DES", "3DES", "CBC3", "MD5", "NULL", "EXPORT", "EXP-", "ANULL", "ENULL", "ADH",
                       "AECDH", "SEED", "IDEA", "RC2")


_CNSA1_TLS12 = {"ECDHE-ECDSA-AES256-GCM-SHA384", "ECDHE-RSA-AES256-GCM-SHA384",
                "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
                "TLS_AES_256_GCM_SHA384"}


def assess_cipher_string(s: str, profile: str = "commercial") -> list[tuple[str, str]]:
    out = []
    toks = [t for t in re.split(r"[:\s,]+", s.strip().strip("\"';")) if t]
    active = [t for t in toks if not t.startswith(("!", "-"))]
    weak = sorted({t for t in active for w in _WEAK_CIPHER_TOKENS if w in t.upper()})
    if weak:
        out.append(("critical", f"Weak/broken TLS 1.2 cipher tokens enabled: {', '.join(weak)}"))
    static_rsa = [t for t in active if re.match(r"^(?:AES|CAMELLIA|ARIA|TLS_RSA_WITH|RSA[-+]AES|kRSA|RSA$)", t, re.I)
                  and not re.search(r"DHE|ECDHE", t, re.I)]
    if static_rsa:
        out.append(("high", f"RSA key-transport suites (no forward secrecy): {', '.join(static_rsa[:4])}"))
    if profile == "cnsa2":
        explicit = [t for t in active if re.search(r"AES|CHACHA|CAMELLIA|ARIA", t, re.I) and t not in weak and t not in static_rsa]
        outside = [t for t in explicit if t.upper() not in _CNSA1_TLS12]
        if outside:
            out.append(("medium", f"Suites outside CNSA 1.0 (allow only ECDHE with AES-256-GCM-SHA384): {', '.join(outside[:4])}"))
    return out


# --------------------------------------------------------------------------- SSH algorithms
# (commercial, cnsa2, note)
SSH_KEX = {
    "mlkem768x25519-sha256": ("ok", "low", "PQ hybrid (ML-KEM-768)"),
    "sntrup761x25519-sha512": ("ok", "low", "PQ hybrid (NTRU Prime; not NIST-standardized)"),
    "sntrup761x25519-sha512@openssh.com": ("ok", "low", "PQ hybrid (NTRU Prime; not NIST-standardized)"),
    "mlkem768nistp256-sha256": ("ok", "low", "PQ hybrid (ML-KEM-768)"),
    "mlkem1024nistp384-sha384": ("ok", "ok", "PQ hybrid (ML-KEM-1024, CNSA 2.0 aligned)"),
    "curve25519-sha256": ("high", "high", "classical ECDH"),
    "curve25519-sha256@libssh.org": ("high", "high", "classical ECDH"),
    "curve448-sha512": ("high", "high", "classical ECDH"),
    "ecdh-sha2-nistp256": ("high", "high", "classical ECDH"),
    "ecdh-sha2-nistp384": ("high", "high", "classical ECDH (CNSA 1.0 interim)"),
    "ecdh-sha2-nistp521": ("high", "high", "classical ECDH"),
    "diffie-hellman-group-exchange-sha256": ("high", "high", "classical DH"),
    "diffie-hellman-group14-sha256": ("high", "high", "classical DH-2048"),
    "diffie-hellman-group16-sha512": ("high", "high", "classical DH-4096"),
    "diffie-hellman-group18-sha512": ("high", "high", "classical DH-8192"),
    "diffie-hellman-group14-sha1": ("critical", "critical", "SHA-1 based DH"),
    "diffie-hellman-group1-sha1": ("critical", "critical", "1024-bit DH with SHA-1"),
    "diffie-hellman-group-exchange-sha1": ("critical", "critical", "SHA-1 based DH-GEX"),
}
SSH_HOSTKEY = {
    "ssh-ed25519": ("medium", "high", "Ed25519 signature (quantum-vulnerable; not CNSA)"),
    "ecdsa-sha2-nistp256": ("medium", "high", "ECDSA P-256 (quantum-vulnerable; not CNSA)"),
    "ecdsa-sha2-nistp384": ("medium", "medium", "ECDSA P-384 (CNSA 1.0 interim)"),
    "ecdsa-sha2-nistp521": ("medium", "medium", "ECDSA P-521"),
    "rsa-sha2-512": ("medium", "medium", "RSA signature (verify key >= 3072 bits for CNSA 1.0)"),
    "rsa-sha2-256": ("medium", "high", "RSA/SHA-256 signature"),
    "ssh-rsa": ("high", "critical", "RSA with SHA-1 signatures"),
    "ssh-dss": ("critical", "critical", "DSA (deprecated)"),
}
SSH_CIPHER_BAD = ("3des", "arcfour", "blowfish", "cast128", "des-cbc", "rijndael")


def ssh_alg_severity(kind: str, alg: str, profile: str) -> tuple[str, str]:
    idx = 0 if profile == "commercial" else 1
    a = alg.strip()
    if kind == "kex":
        if a in SSH_KEX:
            v = SSH_KEX[a]
            return v[idx], v[2]
        if "mlkem" in a or "sntrup" in a or "kyber" in a:
            return ("ok" if profile == "commercial" else "low"), "PQ hybrid"
        if a.startswith(("kex-strict", "ext-info")):
            return "info", "protocol extension marker"
        return "high", "classical key exchange"
    if kind == "hostkey":
        base = re.sub(r"-cert-v0\d@openssh\.com$", "", a)
        base = re.sub(r"^sk-", "", base).replace("@openssh.com", "")
        if base in SSH_HOSTKEY:
            v = SSH_HOSTKEY[base]
            return v[idx], v[2]
        if "mldsa" in base or "ml-dsa" in base:
            return "ok", "PQ signature"
        return "medium", "signature algorithm"
    if kind == "cipher":
        if any(b in a for b in SSH_CIPHER_BAD):
            return "critical", "broken/legacy cipher"
        if a.endswith("-cbc"):
            return "medium", "CBC mode cipher"
        if "aes256" in a:
            return "ok", "AES-256"
        if "chacha20" in a:
            return ("ok" if profile == "commercial" else "low"), "ChaCha20-Poly1305 (not CNSA-approved)"
        if "aes128" in a or "aes192" in a:
            return ("info" if profile == "commercial" else "medium"), "AES-128/192 (CNSA requires AES-256)"
        return "info", "cipher"
    if kind == "mac":
        if "md5" in a:
            return "high", "HMAC-MD5"
        if "sha1" in a or "umac-64" in a or "ripemd" in a:
            return "medium", "weak MAC"
        if "sha2-256" in a:
            return ("ok" if profile == "commercial" else "low"), "HMAC-SHA-256"
        return "ok", "MAC"
    return "info", ""


def assess_ssh_kex_list(algs: list[str], profile: str) -> tuple[str, str]:
    real = [a for a in algs if not a.startswith(("kex-strict", "ext-info"))]
    pq = [a for a in real if ssh_alg_severity("kex", a, profile)[0] in ("ok", "low")]
    bad = [a for a in real if ssh_alg_severity("kex", a, profile)[0] == "critical"]
    if bad:
        return "critical", f"Broken KEX offered: {', '.join(bad)}"
    if not pq:
        return "high", ("No PQ hybrid KEX offered; add mlkem768x25519-sha256 (OpenSSH >= 9.9) "
                        "or sntrup761x25519-sha512 (OpenSSH >= 9.0).")
    if profile == "cnsa2" and "mlkem1024nistp384-sha384" not in pq:
        return "low", f"PQ hybrid KEX offered ({', '.join(pq)}) but not ML-KEM-1024."
    return "ok", f"PQ hybrid KEX offered: {', '.join(pq)}"


# --------------------------------------------------------------------------- key / certificate assessment
def nist_curve(curve: str | None) -> str | None:
    """P-256 / P-384 / P-521 for the NIST prime curves under their usual names; None for anything else."""
    c = (curve or "").strip().lower().replace("_", "-")
    for bits, names in (("256", ("p-256", "p256", "prime256v1", "secp256r1", "nistp256", "nist p-256")),
                        ("384", ("p-384", "p384", "secp384r1", "nistp384", "nist p-384")),
                        ("521", ("p-521", "p521", "secp521r1", "nistp521", "nist p-521"))):
        if c in names:
            return "P-" + bits
    return None


def assess_public_key(alg: str, bits: int | None, curve: str | None, profile: str) -> tuple[str, str]:
    """alg: rsa | ec | ed25519 | ed448 | dsa | ml-dsa-44/65/87 | slh-dsa | lms | unknown."""
    a = (alg or "").lower()
    c = (curve or "").lower()
    if a.startswith("ml-dsa") or a.startswith("mldsa"):
        if profile == "cnsa2" and "87" not in a:
            return "low", f"{alg}: PQC, but CNSA 2.0 requires ML-DSA-87"
        return "ok", f"{alg}: post-quantum signature"
    if a.startswith(("slh-dsa", "slhdsa", "sphincs")):
        return ("ok" if profile == "commercial" else "low"), f"{alg}: PQC (not in CNSA 2.0)"
    if a in ("lms", "xmss", "hss"):
        if profile == "cnsa2":
            return "low", f"{alg}: CNSA 2.0 allows LMS/XMSS for software and firmware signing only"
        return "ok", f"{alg}: stateful hash-based signature"
    if a == "rsa":
        if bits and bits < 2048:
            return "critical", f"RSA-{bits}: below today's minimum (2048)"
        if profile == "cnsa2":
            if bits and bits < 3072:
                return "high", f"RSA-{bits}: below CNSA 1.0 minimum (3072); plan ML-DSA-87"
            if not bits:
                return "medium", "RSA, size unknown: confirm at least 3072 bits (CNSA 1.0 interim); plan ML-DSA-87"
            return "medium", f"RSA-{bits}: CNSA 1.0 interim only; plan ML-DSA-87"
        return "medium", f"RSA-{bits or '?'}: quantum-vulnerable signature/key; plan ML-DSA"
    if a == "ec":
        name = curve or "unknown curve"
        std = nist_curve(curve)
        if profile == "cnsa2":
            if std == "P-384":
                return "medium", f"ECC {name}: CNSA 1.0 interim only; plan ML-DSA-87"
            if std == "P-521":
                return "medium", f"ECC {name}: not in the CNSA 1.0 table (P-384); plan ML-DSA-87"
            return "high", f"ECC {name}: not CNSA 1.0 (requires P-384); plan ML-DSA-87"
        if std is None and curve:
            return "medium", f"ECC {name}: non-approved curve, quantum-vulnerable; plan ML-DSA"
        return "medium", f"ECC {name}: quantum-vulnerable; plan ML-DSA"
    if a in ("ed25519", "ed448"):
        return ("medium" if profile == "commercial" else "high"), f"{alg}: quantum-vulnerable (not CNSA)"
    if a == "dsa":
        return "critical", "DSA: deprecated (FIPS 186-5)"
    return "info", f"{alg or 'unknown'} key"


def find_openssl(explicit: str | None = None) -> str | None:
    if explicit:
        return explicit
    for cand in ("/opt/homebrew/bin/openssl", "/usr/local/bin/openssl"):
        if shutil.which(cand):
            return cand
    return shutil.which("openssl")


def parse_x509_text(text: str) -> dict:
    info: dict = {}
    m = re.search(r"Subject:\s*(.*)", text)
    info["subject"] = m.group(1).strip() if m else ""
    m = re.search(r"Issuer:\s*(.*)", text)
    info["issuer"] = m.group(1).strip() if m else ""
    m = re.search(r"Not After\s*:\s*(.*)", text)
    info["not_after"] = m.group(1).strip() if m else ""
    m = re.search(r"Not Before\s*:\s*(.*)", text)
    info["not_before"] = m.group(1).strip() if m else ""
    m = re.search(r"Signature Algorithm:\s*(\S+)", text)
    info["signature_algorithm"] = m.group(1) if m else ""
    m = re.search(r"Public Key Algorithm:\s*(\S+)", text)
    pka = (m.group(1) if m else "").strip()
    m = re.search(r"Public-Key:\s*\((\d+) bit\)", text)
    bits = int(m.group(1)) if m else None
    m = re.search(r"NIST CURVE:\s*(\S+)", text) or re.search(r"ASN1 OID:\s*(\S+)", text)
    curve = m.group(1) if m else None
    low = pka.lower()
    if "rsa" in low:
        alg = "rsa"
    elif "ec" in low and "ed" not in low:
        alg = "ec"
    elif "ed25519" in low:
        alg = "ed25519"
    elif "ed448" in low:
        alg = "ed448"
    elif "dsa" == low or low.startswith("dsaencryption"):
        alg = "dsa"
    elif "ml-dsa" in low or "mldsa" in low:
        alg = pka.upper()
    elif "slh" in low or "sphincs" in low:
        alg = pka
    else:
        alg = pka or "unknown"
    info.update({"key_algorithm": alg, "key_bits": bits, "curve": curve,
                 "is_ca": bool(re.search(r"CA:TRUE", text))})
    cn = re.search(r"CN\s*=\s*([^,/\n]+)", info["subject"])
    info["subject_cn"] = cn.group(1).strip() if cn else info["subject"][:60]
    icn = re.search(r"CN\s*=\s*([^,/\n]+)", info["issuer"])
    info["issuer_cn"] = icn.group(1).strip() if icn else info["issuer"][:60]
    # Same name is not enough: a rollover certificate carries the CA's own name but is signed by its previous key.
    # When both key identifiers are present and differ, another key signed it.
    ski = re.search(r"Subject Key Identifier:\s*\n\s*([0-9A-Fa-f:]{8,})", text)
    aki = re.search(r"Authority Key Identifier:\s*\n\s*(?:keyid:)?([0-9A-Fa-f:]{8,})", text)
    other_key = bool(ski and aki and ski.group(1).upper() != aki.group(1).upper())
    info["self_signed"] = bool(info["subject"]) and info["subject"] == info["issuer"] and not other_key
    return info


def x509_info(data: bytes, openssl: str | None, der: bool = False) -> dict | None:
    if not openssl:
        return None
    args = [openssl, "x509", "-noout", "-text"]
    if der:
        args[2:2] = ["-inform", "DER"]
    try:
        p = subprocess.run(args, input=data, capture_output=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if p.returncode != 0:
        return None
    return parse_x509_text(p.stdout.decode("utf-8", "replace"))


AS_OF = None      # YYYY-MM-DD; set by the scanner's --as-of so date checks can be pinned


def expiry_date(not_after: str):
    """openssl's 'Jan  2 06:52:22 2027 GMT' as YYYY-MM-DD, or None."""
    m = re.match(r"\s*(\w{3})\s+(\d{1,2})\s+[\d:]+\s+(\d{4})", not_after or "")
    months = {m_: i for i, m_ in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}
    if not m or m.group(1) not in months:
        return None
    return f"{m.group(3)}-{months[m.group(1)]:02d}-{int(m.group(2)):02d}"


def assess_certificate(info: dict, profile: str) -> tuple[str, str]:
    sev, note = assess_public_key(info.get("key_algorithm"), info.get("key_bits"), info.get("curve"), profile)
    expires = expiry_date(info.get("not_after", ""))
    if expires and expires < (AS_OF or _today()):
        sev = worst(sev, "high")
        note = f"expired on {expires}; " + note
    starts = expiry_date(info.get("not_before", ""))
    if starts and starts > (AS_OF or _today()):
        sev = worst(sev, "high")
        note = f"not valid until {starts}; " + note
    sig = (info.get("signature_algorithm") or "").lower()
    notes = [note]
    if ("md5" in sig or "sha1" in sig) and not info.get("self_signed"):
        sev = worst(sev, "critical")
        notes.append(f"signed with {info.get('signature_algorithm')}")
    elif profile == "cnsa2" and "sha256" in sig:
        sev = worst(sev, "low")
        notes.append("SHA-256 signature hash (CNSA requires SHA-384+)")
    if RANK[sev] >= RANK["low"] and not info.get("self_signed") and re.search(r"rsa|ecdsa|ed25519|ed448|dsa", sig) \
            and not re.search(r"ml-?dsa|slh|lms|xmss", sig):
        sev = worst(sev, "medium")
        notes.append(f"issued under a classical signature ({info.get('signature_algorithm')}) by "
                     f"{info.get('issuer_cn') or 'its issuer'}: the chain is only as strong as that signature")
    if info.get("self_signed"):
        notes.append("self-signed")
    elif info.get("is_ca"):
        notes.append("CA certificate (root/intermediate: plan a PQC CA, advisory action 3)")
    if info.get("is_ca"):
        # Advisory action 3: "Verify the use of RSA 3K or P-384 as the base size for roots".
        alg, bits, curve = info.get("key_algorithm"), info.get("key_bits") or 0, (info.get("curve") or "")
        if (alg == "rsa" and bits < 3072) or (alg == "ec" and nist_curve(curve) not in ("P-384", "P-521")):
            notes.append("below the advisory's base size for roots/CAs (RSA-3072 or P-384)")
    return sev, "; ".join(notes)
