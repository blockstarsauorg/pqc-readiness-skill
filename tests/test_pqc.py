# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The pqc-readiness-skill Authors
"""Tests for the pqc-readiness skill. Standard library only; no network access.

Run:  python3 -m unittest discover -s tests -v

Fixtures are generated in a temporary directory at run time. Strings that look like secrets or
key material are assembled from fragments so that nothing resembling a real credential is
committed to the repository.
"""
from __future__ import annotations

import html
from html import parser as html_parser
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKILL = os.path.join(ROOT, "skills", "pqc-readiness")
sys.path.insert(0, os.path.join(SKILL, "scripts"))

import crypto_scan  # noqa: E402
import pqc_common as common  # noqa: E402
import probe_endpoint as probe  # noqa: E402

PEM_BEGIN = "-----BEGIN " + "RSA PRIVATE KEY-----"
PEM_END = "-----END " + "RSA PRIVATE KEY-----"
FAKE_KEY_BODY = "Zm9v" * 16                       # base64 of "foo" repeated; not a key
FAKE_API_KEY = "sk" + "_test_" + "Ab3" * 12       # shaped like a secret, never valid
FAKE_PASSWORD = "hunter2" + "-not-a-real-password"
WG_KEY = "aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5zA7bC9d="

FILES = {
    # ---- application repo with planted problems
    "app/src/auth.js": f"""
const {{ publicKey, privateKey }} = crypto.generateKeyPairSync('rsa', {{ modulusLength: 2048 }});
const token = jwt.sign(payload, privateKey, {{ algorithm: 'RS256' }});
const ecdh = crypto.createECDH('prime256v1');
const h = crypto.createHash('md5').update(body).digest('hex');
const enc = crypto.publicEncrypt(publicKey, Buffer.from(secret));
const agent = new https.Agent({{ rejectUnauthorized: false }});
const api_key = "{FAKE_API_KEY}";
const tlsOpts = {{ minVersion: 'TLSv1', ecdhCurve: 'X25519MLKEM768:X25519:P-256' }};
// ORDER BY created DESC is not DES
""",
    "app/src/util.py": """
key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
ct = pub.encrypt(data, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
digest = hashlib.sha1(data).hexdigest()
requests.get(url, verify=False)
cipher = AES.new(k, AES.MODE_ECB)
curve = ec.BrainpoolP256R1()
from py_ecc.bls import G2ProofOfPossession  # BLS12-381 pairing
h3 = hashlib.sha3_256(data)
""",
    "app/svc/main.go": """package main
var bad = &tls.Config{MinVersion: tls.VersionTLS10, CurvePreferences: []tls.CurveID{tls.CurveP256, tls.X25519}}
var good = &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}}
""",
    "app/svc/go.mod": "module example.com/svc\ngo 1.22\nrequire github.com/cloudflare/circl v1.5.0\n",
    "app/package.json": json.dumps({"name": "demo", "engines": {"node": ">=16"},
                                    "dependencies": {"jsonwebtoken": "^9.0.0", "crypto-js": "^4.1.1",
                                                     "@noble/post-quantum": "^0.2.0"}}),
    "app/requirements.txt": "flask==2.0\npycrypto==2.6.1\n",
    "app/.env": f"DB_PASSWORD={FAKE_PASSWORD}\nJWT_ALG=RS256\n",
    "app/.github/CODEOWNERS": "* @platform-team @alice\n",
    "app/certs/server.key": f"{PEM_BEGIN}\n{FAKE_KEY_BODY}\n{PEM_END}\n",
    "app/test/fixtures/test.key": f"{PEM_BEGIN}\n{FAKE_KEY_BODY}\n{PEM_END}\n",
    "app/node_modules/x/index.js": "const RSA = require('node-rsa'); crypto.createHash('md5');\n",
    "app/deploy/nginx.conf": """server {
  ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
  ssl_ciphers HIGH:!aNULL:!MD5:AES128-SHA:DES-CBC3-SHA;
  ssl_ecdh_curve X25519:prime256v1;
}
""",
    "app/deploy/nginx-good.conf": "server {\n  ssl_protocols TLSv1.2 TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768:X25519:secp384r1;\n}\n",
    "app/deploy/nginx-weakcurve.conf": "server {\n  ssl_ecdh_curve X25519MLKEM768:secp224r1:X25519;\n}\n",
    "app/deploy/sshd_config": "KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha256\nHostKey /etc/ssh/ssh_host_rsa_key\n",
    "app/deploy/Dockerfile": "FROM node:16-bullseye AS build\nFROM build AS test\nFROM debian:trixie-slim\n",
    "app/deploy/Dockerfile.api": "FROM platformatic/node-caged:25-alpine AS base\nFROM base AS builder\nFROM base AS runner\n",
    "app/deploy/docker-compose.yml": "services:\n  mon:\n    image: prom/node-exporter:v1.8.2\n",
    "app/src/config.ts": f"""
export const SMS_GATEWAY = process.env.SMS_URL || 'http://sms-gw.vendor-demo.io:8080';
const local = 'http://localhost:3000';
const svc = 'http://api:3000';
const cache = 'redis://user:{FAKE_PASSWORD}@cache.vendor-demo.io:6379';
const db = 'postgres://app@db.vendor-demo.io/app?sslmode=disable';
const internal = 'http://10.0.4.12:9200';
// see http://docs.vendor-demo.io for details
const icon = '<svg xmlns="http://www.w3.org/2000/svg"></svg>';
const ok = 'https://api.vendor-demo.io';
""",
    "app/ci/release.sh": "#!/bin/sh\ncodesign --sign 'Developer ID' MyApp.app\ncosign sign registry/app:1.0\n",
    # ---- infrastructure configs, no git repo and no manifest
    "infra/vpn/ipsec.conf": """conn legacy
    ike=aes256-sha1-modp2048s256,3des-md5-modp1024
conn pq
    ike=aes256gcm16-prfsha384-ecp384-ke1_mlkem1024
""",
    "infra/vpn/ike-router.conf": "crypto ikev2 proposal P1\n dh-group 24\n group 14\n",
    "infra/vpn/wg0.conf": f"[Interface]\nPrivateKey = {WG_KEY}\n[Peer]\nPublicKey = xyz\n[Peer]\nPublicKey = abc\nPresharedKey = {WG_KEY}\n",
    "infra/wifi/hostapd.conf": "ssid=corp\nwpa=3\nwpa_key_mgmt=WPA-PSK\nwpa_pairwise=TKIP CCMP\nieee80211w=0\n",
    "infra/wifi/hostapd-secure.conf": "wpa=2\nwpa_key_mgmt=WPA-EAP-SUITE-B-192\nrsn_pairwise=GCMP-256\n",
    "infra/identity/krb5.conf": "[libdefaults]\n permitted_enctypes = aes256-cts-hmac-sha1-96 rc4-hmac\n allow_weak_crypto = true\n",
    "infra/identity/saml.xml": """<ds:SignatureMethod Algorithm="http://www.w3.org/2000/09/xmldsig#rsa-sha1"/>
<xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"/>
""",
    # ---- a clean, PQ-ready service
    "clean/go.mod": "module example.com/clean\ngo 1.25\n",
    "clean/main.go": "package main\nvar cfg = &tls.Config{MinVersion: tls.VersionTLS13}\n",
}


def write_tree(base: str) -> None:
    for rel, content in FILES.items():
        path = os.path.join(base, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(content)


def run_scan(*argv: str) -> tuple[int, dict]:
    out = tempfile.NamedTemporaryFile(suffix=".json", delete=False)
    out.close()
    try:
        code = crypto_scan.main(list(argv) + ["--json", out.name, "--quiet"])
        with open(out.name, encoding="utf-8") as fh:
            return code, json.load(fh)
    finally:
        os.unlink(out.name)


class ScannerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="pqc-test-")
        write_tree(cls.tmp)
        _, cls.report = run_scan(cls.tmp, "--discover")
        cls.projects = {p["name"]: p for p in cls.report["projects"]}
        _, cnsa = run_scan(cls.tmp, "--discover", "--profile", "cnsa2")
        cls.cnsa = {p["name"]: p for p in cnsa["projects"]}

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def find(self, project, file_part, text, source=None):
        src = (source or self.projects)[project]["findings"]
        return [f for f in src if file_part in f["file"] and text.lower() in f["algorithm"].lower()]

    def assertFinding(self, project, file_part, text, severity, source=None):
        hits = self.find(project, file_part, text, source)
        self.assertTrue(hits, f"no finding matching {text!r} in {file_part}")
        self.assertIn(severity, [h["severity"] for h in hits],
                      f"{text!r} in {file_part}: got {[h['severity'] for h in hits]}, wanted {severity}")

    # --- discovery
    def test_discovers_repos_and_plain_folders(self):
        self.assertEqual(sorted(self.projects), ["app", "clean", "infra"])

    def test_dependency_dirs_are_skipped(self):
        self.assertFalse([f for f in self.projects["app"]["findings"] if "node_modules" in f["file"]])

    def test_owners_from_codeowners(self):
        self.assertIn("@platform-team", self.projects["app"]["owners"])

    # --- application code
    def test_legacy_tls_in_code(self):
        self.assertFinding("app", "auth.js", "Legacy TLS", "critical")
        self.assertFinding("app", "main.go", "Legacy TLS", "critical")

    def test_rsa_sizes_and_purposes(self):
        self.assertFinding("app", "util.py", "RSA-1024", "critical")
        self.assertFinding("app", "util.py", "key transport", "high")
        self.assertFinding("app", "auth.js", "RS256", "medium")

    def test_classical_key_exchange(self):
        self.assertFinding("app", "auth.js", "P-256 key exchange", "high")

    def test_explicit_group_lists(self):
        self.assertFinding("app", "main.go", "TLS groups: secp256r1, X25519", "high")
        self.assertFinding("app", "main.go", "TLS groups: X25519MLKEM768", "ok")

    def test_hygiene(self):
        self.assertFinding("app", "auth.js", "verification disabled", "high")
        self.assertFinding("app", "util.py", "ECB", "high")

    def test_review_regressions(self):
        rules = {r.id: r.rx for r in crypto_scan.RULES}
        self.assertFalse(rules["rsa"].search("// see the RSAC conference talk"))
        self.assertTrue(rules["rsa"].search("new RSACryptoServiceProvider(2048)"))
        self.assertTrue(rules["dsa"].search("ssh-keygen -t dsa -f id"))
        self.assertTrue(rules["dsa"].search("openssl dsaparam -out p.pem 2048"))
        self.assertFalse(rules["dsa"].search("ML-DSA-65"))
        self.assertTrue(rules["tls13-off"].search("cfg := &tls.Config{MaxVersion: tls.VersionTLS12}"))
        self.assertFalse(rules["tls13-off"].search("cfg := &tls.Config{MaxVersion: tls.VersionTLS13}"))

    def test_advisory_named_algorithms(self):
        self.assertFinding("app", "util.py", "BrainpoolP256R1", "medium")
        self.assertFinding("app", "util.py", "Pairing-based", "medium")

    def test_no_des_false_positive(self):
        self.assertFalse(self.find("app", "auth.js", "DES/3DES"))

    def test_test_paths_are_downgraded(self):
        self.assertFinding("app", "certs/server.key", "Private key", "critical")
        self.assertFinding("app", "test/fixtures/test.key", "Private key", "high")
        key_file = [f for f in self.projects["app"]["findings"] if f["file"] == "certs/server.key"]
        self.assertEqual([f["rule"] for f in key_file], ["private-key"])       # header lines are not also "RSA"

    def test_code_signing_inventory(self):
        self.assertEqual(len(self.find("app", "release.sh", "signing process")), 2)

    # --- configs
    def test_nginx(self):
        self.assertFinding("app", "nginx.conf", "ssl_protocols", "critical")
        self.assertFinding("app", "nginx.conf", "ssl_ciphers", "critical")
        self.assertFinding("app", "nginx.conf", "ssl_ecdh_curve", "high")
        self.assertFinding("app", "nginx-good.conf", "ssl_ecdh_curve", "ok")
        self.assertFinding("app", "nginx-weakcurve.conf", "ssl_ecdh_curve", "medium")

    def test_ssh(self):
        self.assertFinding("app", "sshd_config", "KexAlgorithms", "high")

    def test_ipsec_and_ike(self):
        self.assertFinding("infra", "ipsec.conf", "modp2048s256", "critical")
        self.assertFinding("infra", "ipsec.conf", "mlkem1024", "ok")
        self.assertFinding("infra", "ike-router.conf", "group 24", "critical")
        self.assertFinding("infra", "ike-router.conf", "group 14", "high")

    def test_wireguard_psk_per_peer(self):
        self.assertFinding("infra", "wg0.conf", "without PresharedKey", "high")
        self.assertFinding("infra", "wg0.conf", "with PresharedKey", "low")

    def test_wifi(self):
        self.assertFinding("infra", "hostapd.conf", "WPA1", "critical")
        self.assertFinding("infra", "hostapd.conf", "TKIP", "critical")
        self.assertFinding("infra", "hostapd-secure.conf", "SUITE-B-192", "low")

    def test_identity(self):
        self.assertFinding("infra", "krb5.conf", "enctypes", "critical")
        self.assertFinding("infra", "krb5.conf", "allow_weak_crypto", "critical")
        self.assertFinding("infra", "saml.xml", "SHA-1", "critical")
        self.assertFinding("infra", "saml.xml", "key transport", "high")

    # --- dependencies and runtimes
    def test_dependencies(self):
        deps = {d["package"]: d["severity"] for d in self.projects["app"]["dependencies"]}
        self.assertEqual(deps.get("pycrypto"), "high")
        self.assertEqual(deps.get("crypto-js"), "medium")
        self.assertEqual(deps.get("@noble/post-quantum"), "ok")

    def test_runtimes(self):
        rts = {r["value"]: r.get("severity") for r in self.projects["app"]["runtimes"]}
        self.assertEqual(rts.get("1.22"), "medium")
        self.assertEqual(rts.get("node:16-bullseye"), "medium")
        self.assertEqual(rts.get("debian:trixie-slim"), "ok")
        clean = {r["value"]: r.get("severity") for r in self.projects["clean"]["runtimes"]}
        self.assertEqual(clean.get("1.25"), "ok")

    def test_docker_stage_names_are_not_images(self):
        images = {r["value"] for r in self.projects["app"]["runtimes"] if r["kind"] == "image"}
        self.assertNotIn("build", images)
        self.assertNotIn("base", images)
        self.assertIn("platformatic/node-caged:25-alpine", images)

    def test_derived_node_image_and_end_of_life(self):
        rts = {r["value"]: r for r in self.projects["app"]["runtimes"]}
        caged = rts["platformatic/node-caged:25-alpine"]
        self.assertEqual(caged["severity"], "medium")
        self.assertIn("end of life", caged["note"])
        self.assertEqual(rts["prom/node-exporter:v1.8.2"]["severity"], "info")   # a tool, not a Node runtime
        self.assertEqual(crypto_scan.image_runtime("ghcr.io/org/team/node:22"), ("node", "22"))
        self.assertIsNone(crypto_scan.image_runtime("nodered/node-red:4"))
        self.assertEqual(crypto_scan.assess_runtime("node", ">=16", "package.json")[0], "low")

    def test_plaintext_connections(self):
        hits = self.find("app", "config.ts", "Plaintext")
        by_label = {h["algorithm"]: h["severity"] for h in hits}
        self.assertEqual(by_label.get("Plaintext http:// to sms-gw.vendor-demo.io"), "high")
        self.assertEqual(by_label.get("Plaintext redis:// to cache.vendor-demo.io"), "high")
        # internal systems are part of the advisory's inventory: reported, at low severity
        self.assertEqual(by_label.get("Plaintext http:// to internal host 10.0.4.12"), "low")
        self.assertEqual(by_label.get("Plaintext http:// to internal host api"), "low")
        # localhost, comments, XML namespaces and https are not findings
        self.assertEqual(len(hits), 4, by_label)
        self.assertFinding("app", "config.ts", "explicitly disabled", "high")

    def test_clean_project_has_no_problems(self):
        s = self.projects["clean"]["summary"]
        self.assertEqual((s["critical"], s["high"], s["medium"]), (0, 0, 0))

    # --- safety
    def test_no_secrets_or_key_material_in_output(self):
        blob = json.dumps(self.report)
        for secret in (FAKE_API_KEY, FAKE_PASSWORD, FAKE_KEY_BODY, WG_KEY):
            self.assertNotIn(secret, blob)

    # --- profiles and CLI
    def test_cnsa2_profile_is_stricter(self):
        self.assertFinding("app", "util.py", "SHA-3", "low", self.cnsa)
        self.assertFinding("app", "util.py", "BrainpoolP256R1", "high", self.cnsa)
        self.assertFinding("app", "nginx-good.conf", "ssl_ecdh_curve", "medium", self.cnsa)
        self.assertGreater(self.cnsa["app"]["summary"]["high"], self.projects["app"]["summary"]["high"])

    def test_fail_on_exit_code(self):
        code, _ = run_scan(os.path.join(self.tmp, "app"), "--fail-on", "high")
        self.assertEqual(code, 1)
        code, _ = run_scan(os.path.join(self.tmp, "clean"), "--fail-on", "high")
        self.assertEqual(code, 0)

    def test_exclude(self):
        _, rep = run_scan(self.tmp, "--discover", "--exclude", "app")
        self.assertNotIn("app", [p["name"] for p in rep["projects"]])

    def test_markdown_renders(self):
        md = crypto_scan.render_md(self.report, 25)
        self.assertIn("## Portfolio summary", md)
        self.assertNotIn(FAKE_API_KEY, md)


@unittest.skipUnless(shutil.which("openssl"), "openssl CLI not available")
class CertificateTest(unittest.TestCase):
    def test_ca_below_advisory_base_size(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "pki"))
            crt = os.path.join(tmp, "pki", "ca.crt")
            r = subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", os.devnull,
                                "-out", crt, "-days", "2", "-subj", "/CN=Test CA",
                                "-addext", "basicConstraints=critical,CA:TRUE"], capture_output=True)
            if r.returncode != 0:
                self.skipTest("openssl could not create a test certificate")
            _, rep = run_scan(tmp)
            certs = rep["projects"][0]["certificates"]
            self.assertEqual(len(certs), 1)
            self.assertIn("RSA-2048", certs[0]["key"])
            self.assertIn("base size", certs[0]["note"])


class ReviewRegressionTest(unittest.TestCase):
    """One test per defect found by the independent review, so each stays fixed."""

    def scan_files(self, files, *argv):
        tmp = tempfile.mkdtemp(prefix="pqc-reg-")
        try:
            for rel, content in files.items():
                path = os.path.join(tmp, rel)
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(content)
            code, rep = run_scan(tmp, *argv)
            return code, rep, tmp
        finally:
            self.addCleanup(shutil.rmtree, tmp, True)

    def titles(self, rep):
        return {f["algorithm"]: f["severity"] for f in rep["projects"][0]["findings"]}

    def test_credentials_never_reach_scan_output_or_report(self):
        import build_report
        secret = "s3cr3t" + "Value99"
        _, rep, _ = self.scan_files({
            "package.json": json.dumps({"dependencies": {"jsonwebtoken": f"git+https://bot:{secret}@git.vendor-demo.io/x.git"}}),
            "wifi/hostapd.conf": f"wpa=2\nwep_key0={secret}\nwpa_passphrase={secret}\n",
            "src/cfg.ts": f"const u = 'http://api.vendor-demo.io/v1?token={secret}&x=1';\n",
            "vpn/wg0.conf": f"[Peer]\nPresharedKey = {secret}\n",
        })
        model = build_report.build_model(rep, None, None, {})
        for blob in (json.dumps(rep), build_report.render_html(model), build_report.render_md(model)):
            self.assertNotIn(secret, blob)

    def test_digest_size_is_not_an_rsa_key_size(self):
        self.assertIsNone(crypto_scan.rsa_bits('Signature.getInstance("SHA512withRSA")'))
        self.assertEqual(crypto_scan.rsa_bits("openssl req -newkey rsa:2048 -sha512"), 2048)
        self.assertEqual(crypto_scan.rsa_bits("rsa.GenerateKey(rand.Reader, 4096)"), 4096)
        _, rep, _ = self.scan_files({"A.java": 'Signature s = Signature.getInstance("SHA512withRSA");\n'})
        self.assertNotIn("critical", self.titles(rep).values())

    def test_ssh_rsa_key_is_judged_by_its_size(self):
        import base64
        def blob(bits):
            n = (1 << (bits - 1)) | 1
            nb = n.to_bytes(bits // 8 + 1, "big")
            parts = [b"ssh-rsa", b"\x01\x00\x01", nb]
            return base64.b64encode(b"".join(struct.pack(">I", len(x)) + x for x in parts)).decode()
        self.assertEqual(crypto_scan.ssh_rsa_bits(blob(3072)), 3072)
        _, rep, _ = self.scan_files({"keys/authorized_keys": f"ssh-rsa {blob(3072)} deploy@host\nssh-rsa {blob(1024)} old@host\n"})
        t = self.titles(rep)
        self.assertEqual(t.get("SSH public key (RSA-3072)"), "medium")
        self.assertEqual(t.get("SSH public key (RSA-1024)"), "critical")

    def test_config_parsing_semantics(self):
        self.assertEqual(common.assess_protocol_tokens("-all +TLSv1.2 +TLSv1.3".split())[0], "ok")
        _, rep, _ = self.scan_files({
            "wifi/hostapd.conf": "wpa=0\n",
            "id/krb5.conf": " permitted_enctypes = camellia128-cts-cmac\n",
            "vpn/ipsec.conf": "conn a\n    esp=aes256gcm16\n",
        })
        t = self.titles(rep)
        self.assertEqual(t.get("Wi-Fi wpa=0 (WPA disabled)"), "critical")
        self.assertEqual(t.get("Kerberos enctypes: camellia128-cts-cmac"), "info")
        self.assertEqual(t.get("IPsec/IKE proposal: aes256gcm16"), "info")
        _, strict, _ = self.scan_files({"web/nginx.conf": "server {\n ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256;\n}\n"},
                                       "--profile", "cnsa2")
        self.assertIn("medium", self.titles(strict).values())

    def test_strict_profile_uses_exact_curves_and_uses(self):
        self.assertEqual(common.assess_group_list(["SecP384r1MLKEM1024", "secp521r1"], "cnsa2")[0], "low")
        self.assertEqual(common.assess_public_key("ec", 384, "brainpoolP384r1", "cnsa2")[0], "high")
        self.assertEqual(common.assess_public_key("ec", 384, "secp384r1", "cnsa2")[0], "medium")
        self.assertEqual(common.assess_public_key("LMS", None, None, "cnsa2")[0], "low")
        mixed = {"key_algorithm": "ML-DSA-87", "signature_algorithm": "sha384WithRSAEncryption",
                 "issuer_cn": "Classical CA", "self_signed": False}
        sev, note = common.assess_certificate(mixed, "commercial")
        self.assertEqual(sev, "medium")
        self.assertIn("Classical CA", note)

    def test_more_spellings_are_detected(self):
        rules = {r.id: r.rx for r in crypto_scan.RULES}
        self.assertTrue(rules["dsa"].search("openssl genpkey -algorithm dsa"))
        self.assertTrue(rules["eddsa"].search("openssl genpkey -algorithm ed448"))
        self.assertTrue(rules["pairing"].search("use ark_bls12_377; // BLS12-377"))
        self.assertTrue(rules["code-signing"].search('codesign --force --sign "Developer ID" App.app'))
        self.assertFalse(rules["pqc-sig-cnsa"].search("Dilithium5"))          # pre-standard, not ML-DSA-87
        self.assertEqual(crypto_scan.file_kind("service.Dockerfile"), "config")
        self.assertEqual(crypto_scan.file_kind("id_ed25519"), "config")

    def test_plaintext_internal_and_multiple_urls(self):
        c = crypto_scan.classify_plain_url
        self.assertEqual(c("redis://cache:6379")[0], "low")
        self.assertEqual(c("http://payroll.internal:8080")[0], "low")
        self.assertEqual(c("ldap://dir.vendor-demo.io")[0], "high")
        self.assertEqual(c("http://[2001:db8::1]:8080/x")[0], "high")
        self.assertIsNone(c("http://localhost:3000"))
        _, rep, _ = self.scan_files({"src/a.ts": "const a = ['http://localhost:1', 'http://ext.vendor-demo.io/x'];\n"})
        self.assertEqual(self.titles(rep).get("Plaintext http:// to ext.vendor-demo.io"), "high")

    def test_named_table_counts_configuration_findings(self):
        import build_report
        _, rep, _ = self.scan_files({
            "ssh/sshd_config": "KexAlgorithms diffie-hellman-group1-sha1\nHostKeyAlgorithms ssh-ed25519\n",
            "vpn/ipsec.conf": "conn a\n    ike=aes256-sha256-modp1024s160\n",
            "web/nginx.conf": "server {\n ssl_ecdh_curve secp256r1;\n}\n",
        })
        m = build_report.build_model(rep, None, None, {})
        named = {n["label"]: n["count"] for n in next(c for c in m["projects"][0]["checks"] if c["key"] == "named")["extra"]}
        self.assertGreater(named["Deprecated Diffie-Hellman groups"], 0)
        self.assertGreater(named["EdDSA (Ed25519 / Ed448)"], 0)
        self.assertGreater(named["Elliptic curves other than P-384 / P-521"], 0)

    def test_discovery_edge_cases(self):
        code, rep, tmp = self.scan_files({"north/api/go.mod": "module a\ngo 1.25\n", "south/api/go.mod": "module b\ngo 1.25\n",
                                          "pqc-readiness/scan.json": "{}", "pqc-readiness/x.py": "hashlib.md5(b'')\n"}, "--discover")
        self.assertEqual(sorted(p["rel"] for p in rep["projects"]), ["north/api", "south/api"])     # own output is not a project
        code, rep, _ = self.scan_files({"app.py": "requests.get(u, verify=False)\n"}, "--discover", "--fail-on", "high")
        self.assertEqual(code, 1)                                                                  # loose files are scanned
        empty = tempfile.mkdtemp(prefix="pqc-empty-")
        self.addCleanup(shutil.rmtree, empty, True)
        self.assertEqual(crypto_scan.main([empty, "--discover", "--quiet"]), 2)                    # nothing to scan is an error

    def test_portfolio_keeps_projects_apart(self):
        import build_report
        _, rep, tmp = self.scan_files({"north/api/go.mod": "module a\ngo 1.25\n", "north/api/a.py": "hashlib.md5(b'')\n",
                                       "south/api/go.mod": "module b\ngo 1.25\n", "south/api/a.py": "hashlib.md5(b'')\n"}, "--discover")
        ctx = {"dismissed": [{"project": "north/api", "rule": "md5", "reason": "cache key"}],
               "mitigation": [{"project": "north/api", "system": "North API", "status": "Open"}]}
        m = build_report.build_model(rep, None, None, ctx)
        by = {p["name"]: p for p in m["projects"]}
        self.assertEqual(sorted(by), ["north/api", "south/api"])
        self.assertEqual((len(by["north/api"]["dismissed"]), len(by["south/api"]["dismissed"])), (1, 0))
        self.assertEqual((len(by["north/api"]["mitigation"]), len(by["south/api"]["mitigation"])), (1, 0))
        scan_path = os.path.join(tmp, "scan.json")
        with open(scan_path, "w", encoding="utf-8") as fh:
            json.dump(rep, fh)
        self.assertEqual(build_report.main(["--scan", scan_path, "--probe", scan_path, "--out-dir", tmp]), 2)

    def test_same_commit_same_report_on_any_branch_or_folder(self):
        import build_report
        _, rep, _ = self.scan_files({"a.py": "hashlib.md5(b'')\n"})
        git = {"commit": "a" * 40, "commit_short": "a" * 10, "commit_date": "2026-12-01T00:00:00+00:00",
               "uncommitted_changes": 0, "files_not_in_commit": 0, "findings_from_files_not_in_commit": 0}
        rep["projects"][0]["origin"] = "git@example.com:team/shop.git"
        one = json.loads(json.dumps(rep)); two = json.loads(json.dumps(rep))
        one["projects"][0]["git"] = dict(git, branch="main"); one["projects"][0]["name"] = "checkout-a"
        two["projects"][0]["git"] = dict(git, branch="HEAD"); two["projects"][0]["name"] = "checkout-b"
        m1, m2 = build_report.build_model(one, None, None, {}), build_report.build_model(two, None, None, {})
        self.assertEqual(m1["report_id"], m2["report_id"])
        self.assertEqual(m1["projects"][0]["name"], "shop")
        self.assertNotIn("main", build_report.render_md(m1).split("## 1. Result")[0])

    @unittest.skipUnless(shutil.which("git"), "git not available")
    def test_files_outside_the_commit_are_declared(self):
        import build_report
        tmp = tempfile.mkdtemp(prefix="pqc-git-")
        self.addCleanup(shutil.rmtree, tmp, True)
        with open(os.path.join(tmp, "a.py"), "w") as fh:
            fh.write("x = 1\n")
        with open(os.path.join(tmp, ".gitignore"), "w") as fh:
            fh.write(".env\n")
        env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.com", GIT_COMMITTER_NAME="t",
                   GIT_COMMITTER_EMAIL="t@example.com")
        for cmd in (["init", "-q"], ["add", "-A"], ["commit", "-qm", "init"]):
            subprocess.run(["git", "-C", tmp, *cmd], check=True, capture_output=True, env=env)
        with open(os.path.join(tmp, ".env"), "w") as fh:
            fh.write("API_URL=http://api.vendor-demo.io\n")
        _, rep = run_scan(tmp)
        g = rep["projects"][0]["git"]
        self.assertEqual((g["files_not_in_commit"], g["findings_from_files_not_in_commit"]), (1, 1))
        self.assertIn("not part of the commit", build_report.render_md(build_report.build_model(rep, None, None, {})))
        _, strict = run_scan(tmp, "--tracked-only")
        self.assertEqual(strict["projects"][0]["findings"], [])

    def test_silent_server_is_not_called_unsupported(self):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(20)
        port = srv.getsockname()[1]
        stop = threading.Event()

        def serve():
            srv.settimeout(0.2)
            while not stop.is_set():
                try:
                    conn, _ = srv.accept()
                except OSError:
                    continue
                try:
                    conn.recv(4096)
                finally:
                    conn.close()                       # read the hello, answer nothing

        th = threading.Thread(target=serve, daemon=True)
        th.start()
        try:
            res = probe.probe_tls("127.0.0.1", port, 2, "commercial", None, False)
        finally:
            stop.set()
            th.join(2)
            srv.close()
        whats = [f["what"] for f in res["findings"]]
        self.assertIn("TLS 1.3 support not determined", whats)
        self.assertNotIn("TLS 1.3 not supported", whats)
        self.assertTrue(res.get("inconclusive"))
        import build_report
        servers, _, why = build_report.live_items([res], None)
        self.assertIsNone(servers)
        self.assertIn("live_servers", why)

    def test_installer_never_removes_another_skill(self):
        if os.name == "nt" or not shutil.which("bash"):
            self.skipTest("bash not available")
        with tempfile.TemporaryDirectory() as dest:
            other = os.path.join(dest, "pqc-readiness")
            os.makedirs(other)
            with open(os.path.join(other, "SKILL.md"), "w") as fh:
                fh.write("---\nname: something-else\ndescription: x\n---\n")
            with open(os.path.join(other, "notes.txt"), "w") as fh:
                fh.write("keep me")
            run = lambda *a: subprocess.run(["bash", os.path.join(ROOT, "install.sh"), "--dest", dest, *a],  # noqa: E731
                                            capture_output=True, text=True)
            run("--uninstall")
            self.assertTrue(os.path.exists(os.path.join(other, "notes.txt")))
            self.assertEqual(run("--force").returncode, 1)
            self.assertTrue(os.path.exists(os.path.join(other, "notes.txt")))

    def test_scripts_start_the_way_the_skill_runs_them(self):
        """`python3 -I script` (isolated mode) must work: the skill documents exactly this command."""
        scripts = os.path.join(SKILL, "scripts")
        for name in ("crypto_scan.py", "probe_endpoint.py", "outbound_check.py", "build_report.py"):
            r = subprocess.run([sys.executable, "-I", os.path.join(scripts, name), "--help"], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, f"{name}: {r.stderr[-300:]}")
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "a.py"), "w") as fh:
                fh.write("hashlib.md5(b'')\n")
            out = os.path.join(tmp, "pqc-readiness")
            r = subprocess.run([sys.executable, "-I", os.path.join(scripts, "crypto_scan.py"), tmp, "--json",
                                os.path.join(out, "scan.json"), "--quiet"], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr[-300:])
            r = subprocess.run([sys.executable, "-I", os.path.join(scripts, "build_report.py"), "--scan",
                                os.path.join(out, "scan.json"), "--out-dir", out], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr[-300:])
            self.assertTrue(os.path.exists(os.path.join(out, "PQC_READINESS_REPORT.html")))

    def test_versions_agree_and_gitignore_is_anchored(self):
        import build_report
        with open(os.path.join(ROOT, ".claude-plugin", "plugin.json"), encoding="utf-8") as fh:
            version = json.load(fh)["version"]
        self.assertEqual(build_report.TOOL_VERSION, version)
        self.assertEqual(crypto_scan.VERSION, version)
        with open(os.path.join(ROOT, ".gitignore"), encoding="utf-8") as fh:
            ignore = fh.read().split()
        self.assertIn("/pqc-readiness/", ignore)
        self.assertNotIn("pqc-readiness/", ignore)                # would hide skills/pqc-readiness from git


class SecondReviewRegressionTest(ReviewRegressionTest):
    """Defects found by the second independent review (of 1.5.0)."""

    # inherited tests would run twice; keep only the new ones
    for _name in [n for n in dir(ReviewRegressionTest) if n.startswith("test_")]:
        locals()[_name] = None
    del _name

    def test_token_only_urls_and_origins_are_cleaned(self):
        tok = "ghp_" + "A1b2C3d4E5f6G7h8"
        self.assertNotIn(tok, common.redact(f"git+https://{tok}@git.vendor-demo.io/x.git"))
        self.assertEqual(common.clean_url(f"https://{tok}@git.vendor-demo.io/team/x.git?token={tok}"),
                         "https://git.vendor-demo.io/team/x.git")
        self.assertEqual(common.clean_url("git@github.com:team/x.git"), "git@github.com:team/x.git")
        import build_report
        _, rep, _ = self.scan_files({"package.json": json.dumps({"dependencies": {"jose": f"git+https://{tok}@git.vendor-demo.io/x.git"}})})
        m = build_report.build_model(rep, None, None, {})
        for blob in (json.dumps(rep), build_report.render_md(m), build_report.render_html(m)):
            self.assertNotIn(tok, blob)

    def test_binary_certificate_file_does_not_stop_the_scan(self):
        tmp = tempfile.mkdtemp(prefix="pqc-der-")
        self.addCleanup(shutil.rmtree, tmp, True)
        with open(os.path.join(tmp, "a-root.cer"), "wb") as fh:           # first file in the walk
            fh.write(b"\x30\x82\x01\x00" + bytes(range(256)))
        with open(os.path.join(tmp, "b.py"), "w") as fh:
            fh.write("hashlib.md5(b'')\n")
        code, rep = run_scan(tmp)
        self.assertEqual(code, 0)
        self.assertEqual(len(rep["projects"][0]["findings"]), 1)
        self.assertEqual(len(rep["projects"][0]["certificates"]), 1)      # recorded even though it could not be decoded

    def test_live_results_survive_one_inconclusive_test(self):
        import build_report
        target = {"target": "h.vendor-demo.io:443", "type": "tls", "profile": "commercial", "inconclusive": True, "findings": [
            {"severity": "info", "what": "TLS 1.3 support not determined", "note": "timeout", "action": 2},
            {"severity": "critical", "what": "TLS 1.0 accepted", "note": "x", "action": 2}]}
        _, rep, _ = self.scan_files({"a.py": "x = 1\n"})
        m = build_report.build_model(rep, [target], None, {})
        p = m["projects"][0]
        self.assertEqual(p["result"], "ACTION REQUIRED")
        self.assertEqual(p["counts"]["critical"], 1)
        live = next(c for c in p["checks"] if c["key"] == "live_servers")
        self.assertEqual(live["result"], "Fail")
        # nothing learned at all is "Not run", never "Pass"
        for empty in ([], [{"target": "x:443", "type": "tls", "inconclusive": True,
                            "findings": [{"severity": "info", "what": "unreachable", "note": "", "action": 2}]}]):
            m2 = build_report.build_model(rep, empty, [], {})
            by = {c["key"]: c["result"] for c in m2["projects"][0]["checks"]}
            self.assertEqual((by["live_servers"], by["live_outbound"]), ("Not run", "Not run"))

    def test_low_finding_is_not_no_issues(self):
        import build_report
        _, rep, _ = self.scan_files({"src/a.ts": "const c = 'redis://cache:6379';\n"})
        p = build_report.build_model(rep, None, None, {})["projects"][0]
        self.assertEqual(p["result"], "PLAN REQUIRED")
        self.assertEqual(next(c for c in p["checks"] if c["key"] == "plaintext")["result"], "Review")

    def test_strict_report_grades_live_results_strictly(self):
        import build_report
        _, rep, tmp = self.scan_files({"a.py": "x = 1\n"}, "--profile", "cnsa2")
        outbound = [{"runtime": {}, "results": [{"label": "api", "verdict": "hybrid", "group": "X25519MLKEM768"},
                                                {"label": "db", "verdict": "pq", "group": "MLKEM1024"}]}]
        links = next(c for c in build_report.build_model(rep, None, outbound, {})["projects"][0]["checks"] if c["key"] == "live_outbound")
        self.assertEqual({g["title"].split(":")[0]: g["severity"] for g in links["groups"]}, {"api": "low", "db": "ok"})
        scan_path, probe_path = os.path.join(tmp, "scan.json"), os.path.join(tmp, "probe.json")
        with open(scan_path, "w") as fh:
            json.dump(rep, fh)
        with open(probe_path, "w") as fh:
            json.dump([{"target": "h:443", "type": "tls", "profile": "commercial", "findings": []}], fh)
        self.assertEqual(build_report.main(["--scan", scan_path, "--probe", probe_path, "--out-dir", tmp]), 2)

    def test_fix_lines_match_the_protocol_and_hazard(self):
        import build_report
        ssh = {"target": "ssh://h:22", "type": "ssh", "profile": "commercial", "findings": [
            {"severity": "critical", "what": "cipher: 3des-cbc", "note": "x", "action": 5}]}
        _, rep, _ = self.scan_files({"web/nginx.conf": "server {\n ssl_ciphers AES128-SHA:DES-CBC3-SHA;\n}\n"})
        fl = build_report.build_model(rep, [ssh], None, {})["projects"][0]["findings_list"]
        by_title = {f["title"]: f["fix"] for f in fl}
        self.assertNotIn("TLS 1.3", by_title["ssh://h:22: cipher: 3des-cbc"])
        titles = [f["title"] for f in fl if "ssl_ciphers" in f["title"]]
        self.assertEqual(len(set(titles)), 2)                                  # two hazards, two findings
        self.assertTrue(all(f["fix"] for f in fl))

    def test_requirement_status_reflects_what_was_recorded(self):
        import build_report
        _, rep, _ = self.scan_files({"a.py": "x = 1\n"})
        def words(ctx):
            rows = build_report.build_model(rep, None, None, ctx)["projects"][0]["advisory"]
            return {r["ref"]: (r["word"], r["where"]) for r in rows}
        w = words({"detection": "Not deployed", "isolation": "Gateway is on its own VLAN", "mitigation": [{}]})
        self.assertEqual(w["6.5"][0], "Open")                                  # written down as absent is not complete
        self.assertEqual(w["6.4"][0], "Recorded")
        self.assertEqual(w["6.2"][0], "Input needed")                          # an empty row is not a plan
        w = words({"confirmed_none": ["mitigation"], "evidence": {"5.4": "Staged 2026-12-01, OPS-112"}})
        self.assertEqual(w["6.2"][0], "Recorded")
        self.assertEqual(w["5.4"], ("Recorded", "Staged 2026-12-01, OPS-112"))

    def test_projects_with_the_same_folder_name(self):
        import build_report
        _, rep, tmp = self.scan_files({"north/api/a.py": "hashlib.md5(b'')\n", "south/api/a.py": "hashlib.md5(b'')\n"})
        north, south = os.path.join(tmp, "north", "api"), os.path.join(tmp, "south", "api")
        _, one = run_scan(north, south)
        _, two = run_scan(south, north)
        self.assertEqual([p["rel"] for p in one["projects"]], ["north/api", "south/api"])
        self.assertEqual([p["rel"] for p in two["projects"]], ["north/api", "south/api"])      # order of arguments is irrelevant
        ctx = {"mitigation": [{"project": "north/api", "system": "North API", "status": "Open"}]}
        m1, m2 = build_report.build_model(one, None, None, ctx), build_report.build_model(two, None, None, ctx)
        self.assertEqual(build_report.render_md(m1), build_report.render_md(m2))
        status = {p["name"]: next(r["word"] for r in p["advisory"] if r["ref"] == "6.2") for p in m1["projects"]}
        self.assertEqual(status, {"north/api": "Recorded", "south/api": "Input needed"})

    def test_installer_identity_is_frontmatter_only(self):
        if os.name == "nt" or not shutil.which("bash"):
            self.skipTest("bash not available")
        with tempfile.TemporaryDirectory() as dest:
            other = os.path.join(dest, "pqc-readiness")
            os.makedirs(other)
            with open(os.path.join(other, "SKILL.md"), "w") as fh:
                fh.write("---\nname: another-skill\ndescription: x\n---\nExample frontmatter:\n\nname: pqc-readiness\n")
            r = subprocess.run(["bash", os.path.join(ROOT, "install.sh"), "--dest", dest, "--uninstall"], capture_output=True, text=True)
            self.assertTrue(os.path.exists(os.path.join(other, "SKILL.md")), r.stdout)

    def test_second_round_detection_fixes(self):
        _, rep, _ = self.scan_files({
            "vpn/ipsec.conf": "conn a\n    ike=aes256gcm16-prfsha384-ecp384-ke1_ecp384\n",
            "src/db.ts": "const m = 'mongodb://a.vendor-demo.io,b.vendor-demo.io/app?replicaSet=r&tls=true';\n"
                         "const u = 'HTTP://legacy.vendor-demo.io/api';\n",
            "package.json": json.dumps({"scripts": {"release": "codesign --force --sign ID App.app"}}),
            "src/sig.py": "alg = 'Dilithium5'\n",
        })
        t = self.titles(rep)
        self.assertEqual(t.get("IPsec/IKE proposal: aes256gcm16-prfsha384-ecp384-ke1_ecp384"), "high")   # classical twice is not PQ
        self.assertNotIn("Plaintext mongodb:// to a.vendor-demo.io", t)
        self.assertEqual(t.get("Plaintext HTTP:// to legacy.vendor-demo.io".replace("HTTP", "http")), "high")
        self.assertIn("Code / package signing process", t)
        self.assertEqual(t.get("Pre-standard Dilithium"), "low")
        docs = tempfile.mkdtemp(prefix="pqc-docs-")
        self.addCleanup(shutil.rmtree, docs, True)
        with open(os.path.join(docs, "README.md"), "w") as fh:
            fh.write("# docs only\n")
        self.assertEqual(crypto_scan.main([docs, "--discover", "--quiet"]), 2)                           # nothing was scanned

    def test_expired_certificate_is_a_finding(self):
        self.assertEqual(common.expiry_date("Feb  3 10:00:00 2020 GMT"), "2020-02-03")
        info = {"key_algorithm": "ML-DSA-87", "signature_algorithm": "ML-DSA-87", "self_signed": True,
                "not_after": "Feb  3 10:00:00 2020 GMT"}
        sev, note = common.assess_certificate(info, "commercial")
        self.assertEqual(sev, "high")
        self.assertIn("expired on 2020-02-03", note)

    def test_outbound_targets_that_cannot_be_parsed(self):
        import outbound_check as oc
        for bad in ("bot:tok3nValue@host:99x", "https://h.vendor-demo.io:notaport/x"):
            r = oc.safe_check(bad, False, 1, True)
            self.assertEqual(r["verdict"], "not-tested")
            self.assertNotIn("tok3nValue", json.dumps(r))
            self.assertEqual(r["label"], "(invalid target)")


class ThirdReviewRegressionTest(ReviewRegressionTest):
    """Defects found by the third independent review (fixed in 1.8.0)."""

    for _name in [n for n in dir(ReviewRegressionTest) if n.startswith("test_")]:
        locals()[_name] = None
    del _name

    def report(self, scan, probe=None, outbound=None, context=None):
        import build_report
        m = build_report.build_model(scan, probe, outbound, context or {})
        return m, build_report.render_html(m), build_report.render_md(m)

    def test_query_values_and_signing_passwords_are_hidden(self):
        code_value, pw = "Fixture" + "Capability7", "Fixture" + "Pw9x"
        for line in (f'u = "https://fn.vendor-demo.io/api/x?code={code_value}"',
                     f"sign: signtool sign /f cert.pfx /p {pw} /fd SHA256 app.exe",
                     f"jarsigner -storepass {pw} -keystore k.jks app.jar alias",
                     f"openssl pkcs12 -in a.p12 -passin pass:{pw} -nodes"):
            self.assertNotIn(code_value, common.redact(line))
            self.assertNotIn(pw, common.redact(line))
        # settings that describe the connection stay readable
        self.assertIn("tls=true", common.redact("mongodb://db.vendor-demo.io/app?tls=true&replicaSet=rs0"))
        self.assertIn("sslmode=disable", common.redact("postgres://db.vendor-demo.io/app?sslmode=disable"))
        self.assertEqual(common.redact("mkdir -p dist && node build.js --port 8080"), "mkdir -p dist && node build.js --port 8080")
        _, rep, _ = self.scan_files({"package.json": json.dumps({
            "dependencies": {"jsonwebtoken": f"https://feed.vendor-demo.io/pkg.tgz?code={code_value}"},
            "scripts": {"sign": f"signtool sign /f cert.pfx /p {pw} /fd SHA256 app.exe"}})})
        _, page, md = self.report(rep)
        for blob in (json.dumps(rep), page, md):
            self.assertNotIn(code_value, blob)
            self.assertNotIn(pw, blob)

    @unittest.skipUnless(shutil.which("node"), "node not available")
    def test_node_outbound_judges_each_handshake_alone(self):
        script = os.path.join(SKILL, "scripts", "outbound_check.cjs")
        js = ("const o = require(process.argv[1]);"
              "const g = (key, proto, cipher) => { const group = o.groupOf(key, proto, cipher);"
              " return [group, o.gradeDefault({ protocol: proto, cipher, group })]; };"
              "console.log(JSON.stringify(["
              "g({}, 'TLSv1.2', 'AES256-SHA'),"                                # RSA key transport: no ephemeral key at all
              "g({}, 'TLSv1.3', 'TLS_AES_256_GCM_SHA384'),"                    # TLS 1.3, group Node cannot name
              "g({ type: 'ECDH', name: 'X25519', size: 253 }, 'TLSv1.3', 'TLS_AES_256_GCM_SHA384'),"
              "g({ name: 'X25519MLKEM768' }, 'TLSv1.3', 'TLS_AES_256_GCM_SHA384'),"
              "g({ name: 'MLKEM1024' }, 'TLSv1.3', 'TLS_AES_256_GCM_SHA384'),"
              "g({ name: 'X25519MLKEM768' }, 'TLSv1.2', 'ECDHE-RSA-AES256-GCM-SHA384')]))")
        r = subprocess.run(["node", "-e", js, script], capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        rows = json.loads(r.stdout)
        self.assertIn("RSA key transport", rows[0][0])
        self.assertEqual([x[1] for x in rows], ["classical", "unnamed-pq", "classical", "hybrid", "pq", "classical"])
        # the documented way to run it inside a container: piped in on standard input
        with open(script, encoding="utf-8") as fh:
            piped = subprocess.run(["node", "-", "http://sms.vendor-demo.io:8080"], stdin=fh, capture_output=True, text=True, timeout=30)
        self.assertEqual(json.loads(piped.stdout)["results"][0]["verdict"], "plaintext")

    def test_report_does_not_trust_a_pq_verdict_on_old_tls(self):
        _, rep, _ = self.scan_files({"a.py": "x = 1\n"})
        link = {"label": "api", "verdict": "hybrid", "protocol": "TLSv1.2", "cipher": "AES256-SHA", "group": "not reported"}
        m, _, _ = self.report(rep, outbound=[{"runtime": {"node": "v24"}, "results": [link]}])
        self.assertEqual([f["severity"] for f in m["projects"][0]["findings_list"]], ["high"])
        rep["profile"] = "cnsa2"
        strict = {"label": "api", "verdict": "pq", "protocol": "TLSv1.3", "cipher": "TLS_AES_128_GCM_SHA256", "group": "MLKEM1024"}
        m, _, _ = self.report(rep, outbound=[{"runtime": {}, "results": [strict]}])
        self.assertEqual([f["severity"] for f in m["projects"][0]["findings_list"]], ["low"])
        good = dict(strict, cipher="TLS_AES_256_GCM_SHA384")
        m, _, _ = self.report(rep, outbound=[{"runtime": {}, "results": [good]}])
        self.assertEqual(m["projects"][0]["findings_list"], [])

    def test_installer_needs_a_closed_header_and_installs_all_or_nothing(self):
        if os.name == "nt" or not shutil.which("bash"):
            self.skipTest("bash not available")
        installer = os.path.join(ROOT, "install.sh")
        with tempfile.TemporaryDirectory() as dest:
            other = os.path.join(dest, "pqc-readiness")
            os.makedirs(other)
            with open(os.path.join(other, "SKILL.md"), "w") as fh:
                fh.write("---\nname: unrelated\ndescription: the header never closes\n")
            with open(os.path.join(other, "notes.txt"), "w") as fh:
                fh.write("keep me")
            for flag in ("--force", "--uninstall"):
                subprocess.run(["bash", installer, "--dest", dest, flag], capture_output=True, text=True)
                self.assertTrue(os.path.exists(os.path.join(other, "notes.txt")), flag)
        with tempfile.TemporaryDirectory() as home:
            env = {k: v for k, v in os.environ.items() if k != "CLAUDE_CONFIG_DIR"}
            env["HOME"] = home
            run = lambda *a: subprocess.run(["bash", installer, *a], capture_output=True, text=True, env=env)  # noqa: E731
            self.assertEqual(run("--target", "claude").returncode, 0)
            claude = os.path.join(home, ".claude", "skills")
            with open(os.path.join(claude, "pqc-readiness", "old-version"), "w") as fh:
                fh.write("1")
            os.makedirs(os.path.join(home, ".agents"))
            with open(os.path.join(home, ".agents", "skills"), "w") as fh:      # a file where a folder is needed
                fh.write("")
            self.assertNotEqual(run("--target", "claude,agents", "--force").returncode, 0)
            self.assertTrue(os.path.exists(os.path.join(claude, "pqc-readiness", "old-version")))   # first target untouched
            self.assertEqual(sorted(os.listdir(claude)), ["pqc-readiness"])                         # no leftovers

    def test_nothing_scanned_is_not_a_pass(self):
        code, rep, tmp = self.scan_files({"README.md": "hello\n"})
        self.assertEqual(rep["projects"][0]["files_scanned"], 0)
        m, page, md = self.report(rep)
        p = m["projects"][0]
        self.assertEqual((p["result"], p["checks_passed"]), ("NOTHING CHECKED", 0))
        self.assertNotIn("Checked", {r["word"] for r in p["advisory"] if r["where"].startswith("Checklist")})
        self.assertIn("NOTHING CHECKED", page)
        self.assertIn("NOTHING CHECKED", md)
        self.assertEqual(crypto_scan.main([tmp, "--quiet", "--fail-on", "high", "--json", os.path.join(tmp, "o.json")]), 2)

    def test_requirements_are_green_only_with_evidence(self):
        _, rep, _ = self.scan_files({"ci/release.sh": "#!/bin/sh\ncodesign --sign 'Developer ID' MyApp.app\n",
                                     "app.py": "import hashlib\nhashlib.sha256(b'')\n"})
        m, _, _ = self.report(rep)
        rows = {r["ask"]: r for r in m["projects"][0]["advisory"]}
        word = lambda start: next(r["word"] for a, r in rows.items() if a.startswith(start))   # noqa: E731
        self.assertEqual(word("Verify RSA-3072 or P-384"), "N/A")              # no CA certificate to verify
        self.assertEqual(word("Re-sign software"), "Manual")                   # a signing command was seen, not a re-signing
        self.assertEqual(word("After upgrading, use the approved profile"), "Not run")     # needs a live check
        m, _, _ = self.report(rep, context={"evidence": {"5.4": "Not tested yet"}})
        self.assertEqual(next(r["word"] for r in m["projects"][0]["advisory"] if r["ref"] == "5.4"), "Open")

    def test_guidance_matches_what_failed(self):
        import build_report
        _, rep, _ = self.scan_files({
            "krb5.conf": "[libdefaults]\n allow_weak_crypto = true\n",
            "app.py": "import hashlib\npw = hashlib.sha1(password)\n",
            "nginx.conf": "ssl_ecdh_curve X25519;\nssl_ciphers DES-CBC3-SHA:AES128-SHA;\n"})
        probe = [{"target": "h.vendor-demo.io:443", "type": "tls", "profile": "commercial", "findings": [
            {"severity": "ok", "what": "PQ groups: X25519MLKEM768", "note": "", "action": 2},
            {"severity": "high", "what": "leaf cert h.vendor-demo.io: RSA-2048, sha256WithRSAEncryption, issued by R",
             "note": "expired on 2026-01-02; classical", "action": 4},
            {"severity": "medium", "what": "root cert Unexpired Root: RSA-3072, sha256WithRSAEncryption, issued by Unexpired Root",
             "note": "self-signed", "action": 3}]},
            {"target": "ssh://h.vendor-demo.io:22", "type": "ssh", "profile": "commercial", "findings": [
                {"severity": "critical", "what": "cipher 3des-cbc", "note": "broken", "action": 2}]}]
        m, page, md = self.report(rep, probe=probe)
        fixes = {f["title"]: f["fix"] for f in m["projects"][0]["findings_list"]}
        leaf = next(v for k, v in fixes.items() if k.endswith("issued by R"))
        root = next(v for k, v in fixes.items() if "Unexpired Root" in k)
        self.assertIn("expired", leaf)
        self.assertNotIn("expired", root)                    # the word is in the name, not in the assessment
        self.assertNotIn("hybrid", leaf)                     # the server already has a hybrid group
        self.assertIn("allow_weak_crypto", next(v for k, v in fixes.items() if "Kerberos" in k))
        self.assertTrue(any("DES-CBC3-SHA" in k for k in fixes))                 # the title names the suite to remove
        guide = {g["problem"]: g for g in m["projects"][0]["guide"]}
        self.assertIn("Kerberos encryption types", guide)
        self.assertIn("named in the finding", guide["SSH key exchange"]["verify"] if "SSH key exchange" in guide
                      else next(g["verify"] for g in guide.values() if "ssh://" in g["verify"]))
        legacy = " ".join(build_report.GUIDE["legacy"][0])
        self.assertIn("Argon2id", legacy)
        self.assertIn("keep it", " ".join(build_report.GUIDE["app_kex"][0]))
        self.assertLess(" ".join(build_report.GUIDE["key_material"][0]).index("used for"),
                        " ".join(build_report.GUIDE["key_material"][0]).index("history"))
        rep["profile"] = "cnsa2"
        m, _, md = self.report(rep)
        strict = next(g for g in m["projects"][0]["guide"] if "MLKEM1024" in " ".join(g["steps"]))
        self.assertNotIn("delete the line", " ".join(strict["steps"]).lower())
        self.assertIn("--profile cnsa2", strict["verify"])

    def test_certificate_dates_and_rollover(self):
        text = ("        Issuer: CN = Corp Root\n        Validity\n            Not Before: Jan  1 00:00:00 2030 GMT\n"
                "            Not After : Jan  1 00:00:00 2040 GMT\n        Subject: CN = Corp Root\n"
                "            Public Key Algorithm: rsaEncryption\n                Public-Key: (3072 bit)\n"
                "            X509v3 Subject Key Identifier: \n                AA:BB:CC:DD:EE:FF:00:11\n"
                "            X509v3 Authority Key Identifier: \n                keyid:11:22:33:44:55:66:77:88\n"
                "            X509v3 Basic Constraints: critical\n                CA:TRUE\n"
                "    Signature Algorithm: sha256WithRSAEncryption\n")
        info = common.parse_x509_text(text)
        self.assertFalse(info["self_signed"])                 # same name, but signed by another key
        same = common.parse_x509_text(text.replace("keyid:11:22:33:44:55:66:77:88", "keyid:AA:BB:CC:DD:EE:FF:00:11"))
        self.assertTrue(same["self_signed"])
        old = common.AS_OF
        common.AS_OF = "2026-12-07"
        try:
            sev, note = common.assess_certificate(info, "commercial")
        finally:
            common.AS_OF = old
        self.assertEqual(sev, "high")
        self.assertIn("not valid until 2030-01-01", note)

    def test_files_outside_every_project_are_still_scanned(self):
        code, rep, tmp = self.scan_files({
            "network.py": 'URL = "http://api.vendor-demo.io/v1"\n',
            "group/tool.py": "import hashlib\nhashlib.md5(b'')\n",
            "group/app/package.json": '{"name": "app"}',
            "group/app/index.js": "const x = 1;\n"}, "--discover")
        files = sorted(f["file"] for p in rep["projects"] for f in p["findings"])
        self.assertEqual(files, ["group/tool.py", "network.py"])
        self.assertEqual(len(rep["projects"]), 2)
        self.assertEqual(crypto_scan.main([tmp, "--discover", "--quiet", "--fail-on", "high",
                                           "--json", os.path.join(tmp, "out", "o.json")]), 1)

    def test_scanner_never_reads_its_own_output(self):
        _, _, tmp = self.scan_files({"app.py": "import hashlib\nhashlib.md5(b'')\n"})
        out = os.path.join(tmp, "scan.json")
        counts = []
        for _ in range(3):
            self.assertEqual(crypto_scan.main([tmp, "--quiet", "--json", out, "--md", os.path.join(tmp, "scan.md")]), 0)
            with open(out, encoding="utf-8") as fh:
                p = json.load(fh)["projects"][0]
            counts.append((p["files_scanned"], len(p["findings"])))
        self.assertEqual(len(set(counts)), 1, counts)
        with open(os.path.join(tmp, "old-scan.json"), "w") as fh:               # a saved result under another name
            fh.write('{\n "tool": "pqc-readiness/crypto_scan",\n "x": "md5 sha1 http://a.vendor-demo.io"}\n')
        _, rep = run_scan(tmp)
        self.assertEqual((rep["projects"][0]["files_scanned"], len(rep["projects"][0]["findings"])), counts[0])
        self.assertEqual(crypto_scan.main([tmp, "--quiet", "--as-of", "not-a-date", "--json", out]), 2)
        self.assertEqual(crypto_scan.main([tmp, "--quiet", "--as-of", "2026-02-30", "--json", out]), 2)

    def test_connection_strings_and_images_are_read_one_by_one(self):
        _, rep, _ = self.scan_files({
            "db.py": 'A = "mongodb://db1.vendor-demo.io/app"; B = "mongodb://db2.vendor-demo.io/app?tls=true"\n',
            "repl.py": 'C = "mongodb://m1.vendor-demo.io,m2.vendor-demo.io/app?replicaSet=rs0&tls=true"\n',
            "Db.cs": 'var c = "Server=sql.vendor-demo.io;Encrypt=true;TrustServerCertificate=true";\n',
            "Containerfile": "FROM node:16\n"})
        t = self.titles(rep)
        self.assertTrue(any("db1.vendor-demo.io" in k for k in t), t)
        self.assertFalse(any("m1.vendor-demo.io" in k for k in t), t)
        self.assertIn("Database certificate not verified (TrustServerCertificate=true)", t)
        self.assertNotIn("Database/TLS explicitly disabled in connection settings", t)
        self.assertTrue(any("node:16" in r["value"] for r in rep["projects"][0]["runtimes"]))
        self.assertEqual(crypto_scan.image_runtime("registry.local:5000/org/node-caged:25-alpine"), ("node", "25"))
        self.assertEqual(crypto_scan.assess_runtime("python", "3", "image python:3")[0], "info")
        self.assertEqual(crypto_scan.assess_runtime("node", "15", "x")[0], "medium")
        old = crypto_scan.AS_OF
        crypto_scan.AS_OF = "2017-06-15"
        try:
            self.assertNotEqual(crypto_scan.assess_runtime("node", "8", "x")[0], "medium")   # Node 8 was current then
        finally:
            crypto_scan.AS_OF = old

    def test_portfolio_context_stays_with_its_project(self):
        import build_report
        _, rep, _ = self.scan_files({"north/api/package.json": '{"name": "n"}', "north/api/a.js": "const a = 1;\n",
                                     "south/api/package.json": '{"name": "s"}', "south/api/a.js": "const a = 1;\n"},
                                    "--discover")
        names = [p["rel"] for p in rep["projects"]]
        self.assertEqual(names, ["north/api", "south/api"])
        ctx = {"evidence": {"5.4": {"north/api": "Staging run 12"}},
               "certificate_issuers": [{"project": "north/api", "issuer": "NorthCA", "used_for": "web", "pqc_status": "none"}],
               "isolation": {"north/api": "segmented VLAN"}}
        m = build_report.build_model(rep, None, None, ctx)
        north, south = m["projects"]
        row = lambda p: next(r for r in p["advisory"] if r["ref"] == "5.4")       # noqa: E731
        self.assertEqual((row(north)["word"], row(north)["where"]), ("Recorded", "Staging run 12"))
        self.assertNotEqual(row(south)["word"], "Recorded")
        self.assertIn("NorthCA", dict(build_report.ctx_rows(ctx, "north/api"))["Certificate issuers"])
        self.assertEqual(dict(build_report.ctx_rows(ctx, "south/api"))["Certificate issuers"], "")
        self.assertEqual(dict(build_report.ctx_rows(ctx, "south/api"))["Isolation measures"], "")
        deep = [("/a/" + "x/" * 7 + "p", "p"), ("/b/" + "x/" * 7 + "p", "p")]
        self.assertEqual(len({rel for _, rel in crypto_scan.unique_rels(deep)}), 2)

    def test_every_finding_id_is_listed(self):
        import build_report
        ids = [f"F-{i:03d}" for i in (1, 2, 3, 4, 7, 9, 10)]
        self.assertEqual(build_report.ids_text(ids), "F-001 to F-004, F-007, F-009, F-010")
        _, rep, _ = self.scan_files({"a.py": "x = 1\n"})
        _, page, md = self.report(rep)
        self.assertNotIn("fix F-001", page)
        self.assertNotIn("fix F-001", md)
        _, rep, _ = self.scan_files({f"s{i:02d}.py": f'U = "http://h{i}.vendor-demo.io/x"\n' for i in range(12)})
        m, _, md = self.report(rep)
        self.assertNotIn("more)", next(g for g in m["projects"][0]["guide"])["ids"] and md.split("3.1 What to do")[1].split("4. Inventory")[0])
        self.assertIn("pqc-readiness/scan.json", md)                              # reproduce command avoids the scanned tree


class PolicyTest(unittest.TestCase):
    def test_group_lists(self):
        self.assertEqual(common.assess_group_list(["X25519", "secp256r1"], "commercial")[0], "high")
        self.assertEqual(common.assess_group_list(["X25519MLKEM768", "X25519"], "commercial")[0], "ok")
        self.assertEqual(common.assess_group_list(["X25519MLKEM768", "secp224r1"], "commercial")[0], "medium")
        self.assertEqual(common.assess_group_list(["MLKEM1024", "secp384r1"], "cnsa2")[0], "ok")
        self.assertEqual(common.assess_group_list(["SecP384r1MLKEM1024", "secp384r1"], "cnsa2")[0], "low")   # hybrid only
        self.assertEqual(common.assess_group_list(["SecP384r1MLKEM1024", "X25519"], "cnsa2")[0], "medium")
        self.assertEqual(common.assess_group_list(["X25519Kyber768Draft00"], "commercial")[0], "medium")

    def test_protocol_tokens(self):
        self.assertEqual(common.assess_protocol_tokens("TLSv1 TLSv1.2".split())[0], "critical")
        self.assertEqual(common.assess_protocol_tokens(["TLSv1.2"])[0], "high")
        self.assertEqual(common.assess_protocol_tokens("TLSv1.2 TLSv1.3".split())[0], "ok")
        self.assertEqual(common.assess_protocol_tokens("all -SSLv3 -TLSv1 -TLSv1.1".split())[0], "ok")

    def test_cipher_strings(self):
        sevs = [s for s, _ in common.assess_cipher_string("HIGH:!aNULL:!MD5:DES-CBC3-SHA:AES128-SHA")]
        self.assertEqual(sorted(sevs), ["critical", "high"])
        self.assertEqual(common.assess_cipher_string("ECDHE-RSA-AES256-GCM-SHA384:!RC4"), [])

    def test_ssh(self):
        self.assertEqual(common.assess_ssh_kex_list(["mlkem768x25519-sha256", "curve25519-sha256"], "commercial")[0], "ok")
        self.assertEqual(common.assess_ssh_kex_list(["curve25519-sha256"], "commercial")[0], "high")
        self.assertEqual(common.assess_ssh_kex_list(["diffie-hellman-group1-sha1"], "commercial")[0], "critical")
        self.assertEqual(common.ssh_alg_severity("hostkey", "ssh-dss", "commercial")[0], "critical")

    def test_public_keys(self):
        self.assertEqual(common.assess_public_key("rsa", 1024, None, "commercial")[0], "critical")
        self.assertEqual(common.assess_public_key("rsa", 2048, None, "commercial")[0], "medium")
        self.assertEqual(common.assess_public_key("rsa", 2048, None, "cnsa2")[0], "high")
        self.assertEqual(common.assess_public_key("ec", 256, "P-256", "cnsa2")[0], "high")
        self.assertEqual(common.assess_public_key("ec", 384, "P-384", "cnsa2")[0], "medium")
        self.assertEqual(common.assess_public_key("ML-DSA-87", None, None, "cnsa2")[0], "ok")
        self.assertEqual(common.assess_public_key("ML-DSA-65", None, None, "cnsa2")[0], "low")

    def test_redaction(self):
        self.assertNotIn(FAKE_API_KEY, common.redact(f'const api_key = "{FAKE_API_KEY}";'))
        self.assertNotIn(FAKE_PASSWORD, common.redact(f"DB_PASSWORD={FAKE_PASSWORD}", envlike=True))
        jwt = "eyJ" + "hbGciOiJSUzI1NiJ9" + "." + "eyJzdWIiOiIxMjM0NTY3ODkwIn0" + ".sig"
        self.assertNotIn("eyJzdWIi", common.redact(f"Authorization: Bearer {jwt}"))
        self.assertIn("key_size=1024", common.redact("key = rsa.generate_private_key(public_exponent=65537, key_size=1024)"))
        self.assertIn("^9.0.0", common.redact('"jsonwebtoken": "^9.0.0"'))
        self.assertIn("TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
                      common.redact("ssl_ciphers TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384;"))


class _OneShotServer:
    """Tiny local TCP server that answers one connection with canned bytes (no real TLS or SSH)."""

    def __init__(self, reply: bytes, read_first: bool = True, connections: int = 1):
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(5)
        self.port = self.sock.getsockname()[1]
        self.reply, self.read_first, self.connections = reply, read_first, connections
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        for _ in range(self.connections):
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            with conn:
                conn.settimeout(3)
                try:
                    if self.read_first:
                        conn.recv(8192)
                    conn.sendall(self.reply)
                    conn.recv(64)
                except OSError:
                    pass

    def close(self):
        self.sock.close()


def fake_server_hello(group: int, hrr: bool = True, version: int = 0x0304, cipher: int = 0x1302) -> bytes:
    exts = struct.pack("!HHH", 0x002B, 2, version) + struct.pack("!HHH", 0x0033, 2, group)
    random = probe.HRR_RANDOM if hrr else os.urandom(32)
    body = struct.pack("!H", 0x0303) + random + b"\x00" + struct.pack("!H", cipher) + b"\x00"
    body += struct.pack("!H", len(exts)) + exts
    hs = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16" + struct.pack("!HH", 0x0303, len(hs)) + hs


def fake_ssh_kexinit(kex: str, hostkey: str) -> bytes:
    lists = [kex, hostkey, "aes256-gcm@openssh.com", "aes256-gcm@openssh.com", "hmac-sha2-512", "hmac-sha2-512",
             "none", "none", "", ""]
    payload = b"\x14" + os.urandom(16) + b"".join(struct.pack("!I", len(s)) + s.encode() for s in lists)
    payload += b"\x00" + struct.pack("!I", 0)
    pad = 8 - ((len(payload) + 5) % 8)
    pad = pad + 8 if pad < 4 else pad
    packet = struct.pack("!IB", len(payload) + pad + 1, pad) + payload + b"\x00" * pad
    return b"SSH-2.0-FakeSSH_1.0\r\n" + packet


class ProbeTest(unittest.TestCase):
    def test_client_hello_structure(self):
        hello = probe.build_client_hello("example.com", probe.TLS13_SUITES, [0x11EC], True)
        self.assertEqual(hello[0], 0x16)
        self.assertEqual(struct.unpack("!H", hello[3:5])[0], len(hello) - 5)
        self.assertIn(b"example.com", hello)
        self.assertIn(struct.pack("!HHH", 0x000A, 4, 2) + b"\x11\xec", hello)   # supported_groups = [X25519MLKEM768]
        self.assertIn(struct.pack("!HH", 0x0033, 2) + b"\x00\x00", hello)      # empty key_share
        legacy = probe.build_client_hello("10.0.0.1", probe.LEGACY_SUITES, [0x001D], False, legacy_version=0x0301)
        self.assertNotIn(struct.pack("!H", 0x002B), legacy[40:])               # no supported_versions
        self.assertNotIn(b"10.0.0.1", legacy)                                  # no SNI for IP literals

    def test_parse_target(self):
        self.assertEqual(probe.parse_target("example.com"), ("tls", "example.com", 443))
        self.assertEqual(probe.parse_target("example.com:8443"), ("tls", "example.com", 8443))
        self.assertEqual(probe.parse_target("example.com:22"), ("ssh", "example.com", 22))
        self.assertEqual(probe.parse_target("ssh://git.example.com"), ("ssh", "git.example.com", 22))
        self.assertEqual(probe.parse_target("https://example.com/path"), ("tls", "example.com", 443))

    def test_hello_retry_request_is_parsed(self):
        srv = _OneShotServer(fake_server_hello(0x11EC))
        try:
            r = probe.raw_hello("127.0.0.1", srv.port, 3, probe.TLS13_SUITES, [0x11EC], True)
        finally:
            srv.close()
        self.assertEqual(r["result"], "server_hello")
        self.assertTrue(r["hrr"])
        self.assertEqual(r["version"], 0x0304)
        self.assertEqual(common.TLS_GROUP_IDS[r["group"]], "X25519MLKEM768")

    def test_alert_is_parsed(self):
        srv = _OneShotServer(b"\x15\x03\x03\x00\x02\x02\x28")
        try:
            r = probe.raw_hello("127.0.0.1", srv.port, 3, probe.TLS13_SUITES, [0x11EC], True)
        finally:
            srv.close()
        self.assertEqual(r, {"result": "alert", "alert": "handshake_failure"})

    def test_unreachable(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        r = probe.raw_hello("127.0.0.1", port, 2, probe.TLS13_SUITES, [0x11EC], True)
        self.assertEqual(r["result"], "error")

    def test_ssh_probe_with_pq_kex(self):
        srv = _OneShotServer(fake_ssh_kexinit("mlkem768x25519-sha256,curve25519-sha256", "ssh-ed25519"), read_first=False)
        try:
            r = probe.probe_ssh("127.0.0.1", srv.port, 3, "commercial")
        finally:
            srv.close()
        self.assertEqual(r["kex"], ["mlkem768x25519-sha256", "curve25519-sha256"])
        self.assertTrue(any(f["severity"] == "ok" and "PQ hybrid KEX" in f["what"] for f in r["findings"]))

    def test_ssh_probe_without_pq_kex(self):
        srv = _OneShotServer(fake_ssh_kexinit("curve25519-sha256,diffie-hellman-group1-sha1", "ssh-rsa"), read_first=False)
        try:
            r = probe.probe_ssh("127.0.0.1", srv.port, 3, "commercial")
        finally:
            srv.close()
        sevs = {f["what"].split(":")[0]: f["severity"] for f in r["findings"]}
        self.assertEqual(sevs.get("No PQ hybrid KEX"), "high")
        self.assertEqual(sevs.get("Broken KEX offered"), "critical")
        self.assertEqual(sevs.get("hostkey"), "high")


class OutboundCheckTest(unittest.TestCase):
    """Offline checks: plaintext and untestable targets are decided without any network access."""

    SECRET_URL = "redis://user:" + FAKE_PASSWORD + "@cache.vendor-demo.io:6379"

    def test_python_target_resolution(self):
        import outbound_check as oc
        os.environ["PQC_TEST_URL"] = self.SECRET_URL
        try:
            hidden = oc.resolve_target("env:PQC_TEST_URL", False)
            shown = oc.resolve_target("env:PQC_TEST_URL", True)
        finally:
            del os.environ["PQC_TEST_URL"]
        self.assertEqual((hidden["verdict"], hidden["host"], hidden["label"]), ("plaintext", "(hidden)", "PQC_TEST_URL"))
        self.assertEqual(shown["host"], "cache.vendor-demo.io")
        self.assertNotIn(FAKE_PASSWORD, json.dumps([hidden, shown]))
        self.assertEqual(oc.resolve_target("http://sms.vendor-demo.io:8080", False)["verdict"], "plaintext")
        self.assertEqual(oc.resolve_target("mongodb://db.vendor-demo.io/app", False)["verdict"], "plaintext")
        self.assertEqual(oc.resolve_target("postgres://db.vendor-demo.io/app", False)["verdict"], "not-tested")
        self.assertEqual(oc.resolve_target("env:PQC_NOT_SET", False)["verdict"], "not-tested")
        ok = oc.resolve_target("api.vendor-demo.io:8443", False)
        self.assertEqual((ok["connect_host"], ok["port"]), ("api.vendor-demo.io", 8443))
        self.assertEqual(oc.resolve_target("rediss://cache.vendor-demo.io", False)["port"], 6379)

    @unittest.skipUnless(shutil.which("node"), "node not available")
    def test_node_script_offline_verdicts(self):
        script = os.path.join(SKILL, "scripts", "outbound_check.cjs")
        env = dict(os.environ, PQC_TEST_URL=self.SECRET_URL)
        r = subprocess.run(["node", script, "env:PQC_TEST_URL", "http://sms.vendor-demo.io:8080",
                            "postgres://db.vendor-demo.io/app", "env:PQC_NOT_SET"],
                           capture_output=True, text=True, env=env, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        data = json.loads(r.stdout)
        verdicts = [x["verdict"] for x in data["results"]]
        self.assertEqual(verdicts, ["plaintext", "plaintext", "not-tested", "not-tested"])
        self.assertEqual(data["results"][0]["host"], "(hidden)")
        self.assertNotIn(FAKE_PASSWORD, r.stdout)
        self.assertNotIn("cache.vendor-demo.io", r.stdout)
        self.assertIn("hybridCapable", data["runtime"])


class ReportTest(unittest.TestCase):
    """The report must be the same every time for the same check-in and context."""

    CONTEXT = {
        "report_title": "Readiness <Demo>",
        "priority_systems": [{"name": "Public API", "reason": "internet-facing"}],
        "dismissed": [{"file": "src/auth.js", "rule": "md5", "reason": "cache key, not security"}],
        "external_systems": [{"area": "Wi-Fi", "status": "Out of scope", "note": ""}],
        "mitigation": [{"system": "SMS gateway", "owner": "Platform", "problem": "plain HTTP",
                        "interim": "none", "path": "move to HTTPS", "milestone": "2027-01-15", "status": "Open"}],
    }

    @classmethod
    def setUpClass(cls):
        import build_report
        cls.br = build_report
        cls.tmp = tempfile.mkdtemp(prefix="pqc-report-")
        write_tree(cls.tmp)
        cls.app = os.path.join(cls.tmp, "app")
        _, cls.scan = run_scan(cls.app)
        cls.model = build_report.build_model(cls.scan, None, None, cls.CONTEXT)
        cls.html = build_report.render_html(cls.model)
        cls.md = build_report.render_md(cls.model)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def render(self, scan, probe=None, outbound=None, context=None):
        m = self.br.build_model(scan, probe, outbound, self.CONTEXT if context is None else context)
        return m, self.br.render_html(m), self.br.render_md(m)

    def test_same_tree_scanned_twice_gives_identical_report(self):
        _, scan2 = run_scan(self.app)
        m2, html2, md2 = self.render(scan2)
        self.assertEqual(m2["report_id"], self.model["report_id"])
        self.assertEqual(html2, self.html)
        self.assertEqual(md2, self.md)

    def test_report_does_not_depend_on_where_or_when(self):
        other = tempfile.mkdtemp(prefix="pqc-elsewhere-")
        try:
            write_tree(other)
            moved = os.path.join(other, "app")
            _, scan2 = run_scan(moved)
        finally:
            shutil.rmtree(other, ignore_errors=True)
        scan2["generated"] = "1999-01-01 00:00"
        scan2["openssl"] = "/somewhere/else/openssl"
        scan2["projects"][0]["findings"].reverse()          # input order must not matter
        scan2["projects"][0]["dependencies"].reverse()
        m2, html2, _ = self.render(scan2)
        self.assertEqual(m2["report_id"], self.model["report_id"])
        self.assertEqual(html2, self.html)
        for text in (self.html, self.md):
            self.assertNotIn(self.tmp, text)
            self.assertNotIn(self.scan["generated"], text)

    def test_as_of_date_is_shown_and_does_not_change_the_id(self):
        today = self.scan["scan_date"]
        self.assertRegex(today, r"^\d{4}-\d{2}-\d{2}$")
        self.assertIn(f"{today} (date of scan)", self.html)
        self.assertIn(f"{today} (date of scan)", self.md)
        later = json.loads(json.dumps(self.scan))
        later["scan_date"] = "2031-01-15"
        m2, html2, _ = self.render(later)
        self.assertEqual(m2["report_id"], self.model["report_id"])        # same content, same ID, on any day
        self.assertIn("2031-01-15 (date of scan)", html2)
        self.assertEqual(html2.replace("2031-01-15", today), self.html)   # the date line is the only difference
        pinned = json.loads(json.dumps(self.scan))
        pinned["as_of"] = "2026-06-30"
        _, html3, _ = self.render(pinned)
        self.assertIn("2026-06-30 (fixed with --as-of)", html3)

    def test_a_code_change_changes_the_report(self):
        changed = json.loads(json.dumps(self.scan))
        changed["projects"][0]["findings"].pop()
        m2, _, _ = self.render(changed)
        self.assertNotEqual(m2["report_id"], self.model["report_id"])

    def test_every_check_is_listed_even_when_empty(self):
        for c in self.br.CHECKS:
            self.assertIn(html.escape(c["title"]), self.html, c["key"])
            self.assertIn(c["title"], self.md, c["key"])
            self.assertIn(html.escape(self.br.SHORT[c["key"]]), self.html, c["key"])
        self.assertEqual(set(self.br.SHORT), {c["key"] for c in self.br.CHECKS})
        by_key = {c["key"]: c for c in self.model["projects"][0]["checks"]}
        self.assertEqual((by_key["vpn"]["result"], by_key["vpn"]["detail"]), ("N/A", "not present"))
        self.assertEqual(by_key["plaintext"]["result"], "Fail")
        self.assertEqual(by_key["live_servers"]["result"], "Not run")
        self.assertEqual(by_key["identity"]["result"], "Review")

    def test_template_is_fixed(self):
        """Same sections, in the same order, whether or not there is anything to report."""
        sections = ["1. Result", "2. Checklist", "3. Findings", "3.1 What to do", "4. Inventory", "4.1 Algorithms by purpose",
                    "4.2 Algorithms named by the advisory", "4.3 Components", "5. Mitigation plan",
                    "6. Advisory requirements", "7. Context", "8. Set aside after review"]
        _, clean_scan = run_scan(os.path.join(self.tmp, "clean"))
        _, clean_html, clean_md = self.render(clean_scan, context={})
        for page in (self.html, clean_html):
            positions = [page.index(sec) for sec in sections]
            self.assertEqual(positions, sorted(positions))
        for page in (self.md, clean_md):
            positions = [page.index(sec) for sec in sections]
            self.assertEqual(positions, sorted(positions))
        self.assertIn("NO ISSUES FOUND", clean_html)
        # colour: a pass is green, a failure is red, and nothing else is coloured
        self.assertIn('<span class="good">Pass</span>', clean_html)
        self.assertIn('<span class="good">NO ISSUES FOUND IN CHECKS RUN</span>', clean_html)
        self.assertIn('<span class="bad">Fail</span>', self.html)
        self.assertNotIn('<span class="good">Fail</span>', self.html)
        self.assertNotIn('class="good">Not run', self.html)
        self.assertIn("Not provided", clean_html)                 # empty context rows still appear
        self.assertIn("| None |", clean_md)                       # empty tables still appear
        # the checklist always has every check, numbered the same way
        self.assertEqual(clean_md.count("\n| 27 | "), 1)
        self.assertEqual(self.md.count("\n| 27 | "), 1)

    def test_every_finding_has_plain_guidance(self):
        p = self.model["projects"][0]
        guided = {i for g in p["guide"] for i in g["ids"]}
        self.assertEqual(guided, {f["id"] for f in p["findings_list"]})       # no finding is left without guidance
        for g in p["guide"]:
            self.assertTrue(2 <= len(g["steps"]) <= 4, g["problem"])          # short enough to follow
            self.assertTrue(g["verify"])
            self.assertTrue(all(len(step) <= 170 for step in g["steps"]), g["problem"])
        # one row per kind of problem, in the order the findings appear
        self.assertEqual(len({g["problem"] for g in p["guide"]}), len(p["guide"]))
        first = p["findings_list"][0]["id"]
        self.assertIn(first, p["guide"][0]["ids"])
        # every check that can produce a finding has guidance and a fix line
        skip = {"coverage", "inventory", "named", "open_items"}
        for c in self.br.CHECKS:
            if c["key"] not in skip:
                self.assertIn(c["key"], self.br.GUIDE, c["key"])
                self.assertIn(c["key"], self.br.FIX, c["key"])
        for text in ("3.1 What to do", "Then check", "fix F-001"):
            self.assertIn(text, self.html)
            self.assertIn(text, self.md)
        _, clean_scan = run_scan(os.path.join(self.tmp, "clean"))
        clean = self.br.build_model(clean_scan, None, None, {})["projects"][0]
        self.assertEqual(clean["guide"], [])                                  # nothing found, nothing to do

    def test_findings_are_numbered_and_have_a_fix(self):
        fl = self.model["projects"][0]["findings_list"]
        self.assertEqual([f["id"] for f in fl], [f"F-{i:03d}" for i in range(1, len(fl) + 1)])
        ranks = [self.br.RANK[f["severity"]] for f in fl]
        self.assertEqual(ranks, sorted(ranks))                    # worst first
        self.assertTrue(all(f["fix"] for f in fl))
        rsa1024 = next(f for f in fl if f["title"] == "RSA-1024")
        self.assertEqual(rsa1024["fix"], self.br.URGENT_FIX)
        self.assertEqual(self.model["projects"][0]["result"], "ACTION REQUIRED")

    def test_findings_land_under_the_right_check(self):
        by_key = {c["key"]: c for c in self.model["projects"][0]["checks"]}
        titles = lambda key: " | ".join(g["title"] for g in by_key[key]["groups"])  # noqa: E731
        self.assertIn("Plaintext http://", titles("plaintext"))
        self.assertIn("Legacy TLS", titles("tls_version"))
        self.assertIn("Private key", titles("key_material"))
        self.assertIn("RS256", titles("identity"))
        self.assertIn("key transport", titles("app_kex"))
        self.assertIn("pycrypto", titles("dependencies"))
        self.assertIn("node-caged", titles("images"))
        self.assertEqual(by_key["plaintext"]["status"], "action")
        self.assertEqual(by_key["live_servers"]["status"], "notrun")
        self.assertTrue(by_key["open_items"]["groups"])

    def test_inventory_by_purpose(self):
        inv = next(c for c in self.model["projects"][0]["checks"] if c["key"] == "inventory")["inventory"]
        purposes = [r["purpose"] for r in inv]
        self.assertEqual(purposes, sorted(purposes, key=self.br.PURPOSE_ORDER.index))     # fixed order
        by_purpose = {}
        for r in inv:
            by_purpose.setdefault(r["purpose"], []).append(r["algorithm"])
        self.assertTrue(any("key transport" in a for a in by_purpose["Key establishment"]))
        self.assertTrue(any("RS256" in a for a in by_purpose["Signatures and identity"]))
        self.assertTrue(any("Private key" in a for a in by_purpose["Certificates and stored keys"]))
        self.assertIn("Post-quantum (already in use)", by_purpose)
        self.assertIn("4.1 Algorithms by purpose", self.html)

    def test_report_answers_every_advisory_statement(self):
        rows = self.model["projects"][0]["advisory"]
        self.assertEqual(len(rows), len(self.br.ADVISORY))
        self.assertEqual({r["step"] for r in rows}, {0, 1, 2, 3, 4, 5, 6, 7})
        self.assertEqual(rows[0]["ref"], "Intro.1")
        word = {r["ask"]: r["word"] for r in rows}
        find = lambda text: next(v for k, v in word.items() if text in k)   # noqa: E731
        self.assertEqual(find("Flag systems"), "Recorded")                     # priority_systems is in the context
        self.assertEqual(find("isolation"), "Input needed")                    # not provided in this context
        self.assertEqual(find("Identify all TLS-enabled servers"), "Open")     # code checks ran and found issues
        self.assertEqual(find("test environment"), "Manual")
        self.assertTrue(all(r["where"] for r in rows))                         # every row says where its answer is
        keys = {c["key"] for c in self.br.CHECKS}
        for _, _, how in self.br.ADVISORY:
            if how[0] == "checks":
                self.assertTrue(set(how[1]) <= keys, how[1])
        full = dict(self.CONTEXT, isolation="segmented", detection="logs", owner="Platform",
                    asset_owners=[{"asset": "api certificate", "owner": "Platform"}],
                    transition_plan_owner="CTO", certificate_issuers=[{"issuer": "CA", "used_for": "web", "pqc_status": "none"}])
        m, page, md = self.render(self.scan, context=full)
        self.assertFalse([r for r in m["projects"][0]["advisory"] if r["word"] == "Input needed"])
        for text in ("6. Advisory requirements", "Certificate issuers", "Isolation measures", "segmented", "Evidence"):
            self.assertIn(text, page)
            self.assertIn(text, md)
        words = {r["word"] for r in m["projects"][0]["advisory"]}
        self.assertTrue(words <= {"Checked", "Open", "Recorded", "Manual", "Built in", "Not run", "N/A"}, words)
        self.assertNotIn("Done", words)                                        # written down is not done

    def test_dismissed_findings_are_set_aside_with_reason(self):
        p = self.model["projects"][0]
        self.assertEqual([d["reason"] for d in p["dismissed"]], ["cache key, not security"])
        plain, _, _ = self.render(self.scan, context={})
        self.assertEqual(plain["projects"][0]["counts"]["medium"], p["counts"]["medium"] + 1)
        self.assertIn("cache key, not security", self.html)

    def test_context_is_shown_and_escaped(self):
        self.assertIn("Readiness &lt;Demo&gt;", self.html)
        self.assertNotIn("<Demo>", self.html)
        for text in ("Public API", "SMS gateway", "Out of scope"):
            self.assertIn(text, self.html)
            self.assertIn(text, self.md)

    def test_no_secrets_in_report(self):
        for secret in (FAKE_API_KEY, FAKE_PASSWORD, FAKE_KEY_BODY, WG_KEY):
            self.assertNotIn(secret, self.html)
            self.assertNotIn(secret, self.md)

    def test_live_results_fill_the_live_checks(self):
        probe_data = [{"target": "api.vendor-demo.io:443", "type": "tls", "findings": [
            {"severity": "high", "what": "No hybrid/PQ TLS group", "note": "classical only", "action": 2}]}]
        outbound = [{"runtime": {"node": "v24.0.0", "openssl": "3.5.0"}, "results": [
            {"label": "DATABASE_URL", "verdict": "plaintext", "note": "No TLS at all"},
            {"label": "api.vendor-demo.io", "verdict": "hybrid", "protocol": "TLSv1.3", "group": "X25519MLKEM768"}]}]
        m, page, _ = self.render(self.scan, probe_data, outbound)
        by_key = {c["key"]: c for c in m["projects"][0]["checks"]}
        self.assertEqual(by_key["live_servers"]["status"], "action")
        self.assertEqual(by_key["live_outbound"]["groups"][0]["severity"], "critical")
        self.assertNotEqual(m["report_id"], self.model["report_id"])
        self.assertIn("DATABASE_URL: plaintext", page)
        self.assertEqual(by_key["live_servers"]["result"], "Fail")

    def test_cli_writes_both_formats(self):
        with tempfile.TemporaryDirectory() as out:
            scan_path = os.path.join(out, "scan.json")
            with open(scan_path, "w", encoding="utf-8") as fh:
                json.dump(self.scan, fh)
            self.assertEqual(self.br.main(["--scan", scan_path, "--out-dir", out]), 0)
            def read_report():
                with open(os.path.join(out, "PQC_READINESS_REPORT.html"), encoding="utf-8") as fh:
                    return fh.read()

            first = read_report()
            self.assertEqual(self.br.main(["--scan", scan_path, "--out-dir", out]), 0)
            self.assertEqual(read_report(), first)
            self.assertTrue(os.path.exists(os.path.join(out, "PQC_READINESS_REPORT.md")))

    def test_portfolio_report(self):
        _, scan = run_scan(self.tmp, "--discover")
        m, page, md = self.render(scan, context={})
        self.assertEqual([p["name"] for p in m["projects"]], ["app", "clean", "infra"])
        self.assertEqual(page.count("2. Checklist"), 3)
        self.assertIn("## Projects", md)

    def test_scanner_does_not_rescan_its_own_output(self):
        outdir = os.path.join(self.app, "pqc-readiness")
        os.makedirs(outdir, exist_ok=True)
        try:
            with open(os.path.join(outdir, "scan.json"), "w", encoding="utf-8") as fh:
                json.dump(self.scan, fh)
            _, again = run_scan(self.app)
        finally:
            shutil.rmtree(outdir, ignore_errors=True)
        m2, _, _ = self.render(again)
        self.assertEqual(m2["report_id"], self.model["report_id"])


class _HtmlRows(html_parser.HTMLParser):
    """Body rows of every table in an HTML report, as lists of plain-text cells."""

    def __init__(self):
        super().__init__()
        self.rows, self.row, self.cell, self.skip, self.li = [], None, None, False, 0

    def handle_starttag(self, tag, attrs):
        if tag == "tr":
            self.row, self.skip = [], dict(attrs).get("class") == "step"
        elif tag == "th":
            self.skip = True
        elif tag == "td":
            self.cell = []
        elif tag == "br" and self.cell is not None:
            self.cell.append(", ")
        elif tag == "ol":
            self.li = 0
        elif tag == "li" and self.cell is not None:
            self.li += 1
            self.cell.append(f" {self.li}. ")

    def handle_endtag(self, tag):
        if tag == "td" and self.cell is not None:
            self.row.append(_norm_cell("".join(self.cell)))
            self.cell = None
        elif tag == "tr" and self.row is not None:
            if not self.skip and self.row:
                self.rows.append(_trim(self.row))
            self.row = None

    def handle_data(self, data):
        if self.cell is not None:
            self.cell.append(data)


def _norm_cell(s: str) -> str:
    s = re.sub(r"\s+", " ", s).strip()
    return re.sub(r" \(\+(\d+) more\)", r", +\1 more", s)


def _trim(row: list) -> list:
    row = list(row)
    while row and row[-1] == "":
        row.pop()
    return row


def _md_rows(text: str) -> list:
    rows, in_table = [], False
    for line in text.splitlines():
        if not line.startswith("|"):
            in_table = False
            continue
        if re.match(r"^\|(-+\|)+$", line.replace(" ", "")):
            continue
        cells = [_norm_cell(c.replace("\\|", "|").replace("**", "")) for c in re.split(r"(?<!\\)\|", line)[1:-1]]
        if not in_table:
            in_table = True                                # the header row
            continue
        if re.fullmatch(r"Step \d", cells[0]):
            continue                                       # a step heading row
        rows.append(_trim(cells))
    return rows


class HtmlAndMarkdownAgreeTest(unittest.TestCase):
    """The two report files are two views of the same result: every table cell must match."""

    @classmethod
    def setUpClass(cls):
        import build_report
        cls.br = build_report
        cls.tmp = tempfile.mkdtemp(prefix="pqc-agree-")
        write_tree(cls.tmp)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def assertSame(self, scan, probe=None, outbound=None, context=None):
        model = self.br.build_model(scan, probe, outbound, context or {})
        page, text = self.br.render_html(model), self.br.render_md(model)
        parser = _HtmlRows()
        parser.feed(page)
        a, b = parser.rows, _md_rows(text)
        self.assertGreater(len(a), 80)
        self.assertEqual(len(a), len(b))
        for i, (x, y) in enumerate(zip(a, b)):
            self.assertEqual(x, y, f"row {i} differs between HTML and Markdown")
        for p in model["projects"]:
            self.assertIn(p["result"], page)
            self.assertIn(f"**{p['result']}**", text)
        return model

    def test_project_with_many_findings(self):
        _, scan = run_scan(os.path.join(self.tmp, "app"))
        self.assertSame(scan, context=ReportTest.CONTEXT)

    def test_clean_project(self):
        _, scan = run_scan(os.path.join(self.tmp, "clean"))
        m = self.assertSame(scan)
        self.assertEqual(m["projects"][0]["result"], "NO ISSUES FOUND IN CHECKS RUN")

    def test_strict_profile(self):
        _, scan = run_scan(os.path.join(self.tmp, "app"), "--profile", "cnsa2")
        self.assertSame(scan)

    def test_infrastructure_configs(self):
        _, scan = run_scan(os.path.join(self.tmp, "infra"))
        self.assertSame(scan)

    def test_with_live_results(self):
        _, scan = run_scan(os.path.join(self.tmp, "app"))
        probe_data = [{"target": "api.vendor-demo.io:443", "type": "tls", "profile": "commercial", "findings": [
            {"severity": "high", "what": "No hybrid/PQ TLS group", "note": "classical only", "action": 2},
            {"severity": "medium", "what": "leaf cert api: EC (P-256)", "note": "plan ML-DSA", "action": 4}]},
            {"target": "ssh://bastion.vendor-demo.io:22", "type": "ssh", "profile": "commercial", "findings": [
                {"severity": "critical", "what": "cipher: 3des-cbc", "note": "x", "action": 5}]}]
        outbound = [{"runtime": {"node": "v24.0.0", "openssl": "3.5.0"}, "results": [
            {"label": "DATABASE_URL", "verdict": "plaintext", "note": "No TLS at all"},
            {"label": "api.vendor-demo.io", "verdict": "hybrid", "protocol": "TLSv1.3", "group": "X25519MLKEM768"}]}]
        self.assertSame(scan, probe_data, outbound, ReportTest.CONTEXT)

    def test_several_projects(self):
        _, scan = run_scan(self.tmp, "--discover")
        m = self.assertSame(scan)
        self.assertEqual(len(m["projects"]), 3)

    def test_shipped_sample_files_agree(self):
        base = os.path.join(ROOT, "examples", "sample-report")
        with open(os.path.join(base, "PQC_READINESS_REPORT.html"), encoding="utf-8") as fh:
            parser = _HtmlRows()
            parser.feed(fh.read())
        with open(os.path.join(base, "PQC_READINESS_REPORT.md"), encoding="utf-8") as fh:
            self.assertEqual(parser.rows, _md_rows(fh.read()))


class PackagingTest(unittest.TestCase):
    def frontmatter(self):
        with open(os.path.join(SKILL, "SKILL.md"), encoding="utf-8") as fh:
            text = fh.read()
        self.assertTrue(text.startswith("---\n"))
        return text.split("---", 2)[1], text

    def test_skill_frontmatter_rules(self):
        fm, text = self.frontmatter()
        keys = re.findall(r"^([a-z-]+):", fm, re.M)
        self.assertEqual(keys, ["name", "license", "description"])
        name = re.search(r"^name:\s*(\S+)", fm, re.M).group(1)
        self.assertEqual(name, os.path.basename(SKILL))
        desc = " ".join(line.strip() for line in fm.split("description: >-")[1].strip().splitlines())
        self.assertLessEqual(len(desc), 1024)
        self.assertNotIn("<", desc)
        self.assertNotIn(">", desc)
        self.assertLess(len(text.splitlines()), 500)

    def test_every_referenced_file_exists(self):
        _, text = self.frontmatter()
        refs = set(re.findall(r"((?:references|scripts)/[\w.-]+\.(?:md|py))", text))
        self.assertTrue(refs)
        for ref in refs:
            self.assertTrue(os.path.exists(os.path.join(SKILL, ref)), ref)
        on_disk = {"references/" + f for f in os.listdir(os.path.join(SKILL, "references"))}
        self.assertEqual(on_disk - refs, set(), "reference files not mentioned in SKILL.md")

    def test_licence_is_consistent_everywhere(self):
        with open(os.path.join(ROOT, "LICENSE"), encoding="utf-8") as fh:
            licence = fh.read()
        self.assertIn("Apache License", licence)
        self.assertIn("Version 2.0, January 2004", licence)
        self.assertIn("Disclaimer of Warranty", licence)
        self.assertIn("Limitation of Liability", licence)
        self.assertNotIn("MIT License", licence)
        with open(os.path.join(SKILL, "LICENSE.txt"), encoding="utf-8") as fh:
            self.assertEqual(fh.read(), licence)                      # the copy shipped with the skill
        with open(os.path.join(ROOT, "NOTICE"), encoding="utf-8") as fh:
            notice = fh.read()
        with open(os.path.join(SKILL, "NOTICE.txt"), encoding="utf-8") as fh:
            self.assertEqual(fh.read(), notice)
        with open(os.path.join(ROOT, ".claude-plugin", "plugin.json"), encoding="utf-8") as fh:
            self.assertEqual(json.load(fh)["license"], "Apache-2.0")
        fm, _ = self.frontmatter()
        self.assertIn("license: Apache-2.0", fm)
        scripts = os.path.join(SKILL, "scripts")
        files = [os.path.join(scripts, f) for f in os.listdir(scripts) if f.endswith((".py", ".cjs"))]
        files += [os.path.join(ROOT, "install.sh"), os.path.join(ROOT, "tools", "package.sh")]
        for path in files:
            with open(path, encoding="utf-8") as fh:
                self.assertIn("SPDX-License-Identifier: Apache-2.0", fh.read(400), path)
        with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as fh:
            readme = fh.read()
        self.assertIn("without warranties", notice.lower().replace("\n", " "))
        for text in ("Apache License, Version 2.0", "No warranty", "No one is responsible", "Not a company product",
                     "Authorised use only", "Not affiliated with the NSA"):
            self.assertIn(text, readme)

    def test_manifest_versions_agree(self):
        with open(os.path.join(ROOT, ".claude-plugin", "plugin.json"), encoding="utf-8") as fh:
            plugin = json.load(fh)
        with open(os.path.join(ROOT, ".claude-plugin", "marketplace.json"), encoding="utf-8") as fh:
            market = json.load(fh)
        self.assertEqual(plugin["name"], "pqc-readiness")
        self.assertEqual(market["plugins"][0]["version"], plugin["version"])
        with open(os.path.join(ROOT, "CHANGELOG.md"), encoding="utf-8") as fh:
            self.assertIn(plugin["version"], fh.read())

    def test_installer_round_trip(self):
        if os.name == "nt" or not shutil.which("bash"):
            self.skipTest("bash not available")
        with tempfile.TemporaryDirectory() as dest:
            run = lambda *a: subprocess.run(["bash", os.path.join(ROOT, "install.sh"), "--dest", dest, *a],  # noqa: E731
                                            capture_output=True, text=True)
            self.assertEqual(run().returncode, 0)
            self.assertTrue(os.path.exists(os.path.join(dest, "pqc-readiness", "scripts", "crypto_scan.py")))
            self.assertEqual(run().returncode, 1)               # refuses to overwrite
            self.assertEqual(run("--force").returncode, 0)
            self.assertEqual(run("--uninstall").returncode, 0)
            self.assertFalse(os.path.exists(os.path.join(dest, "pqc-readiness")))

    def test_installer_targets_for_other_tools(self):
        if os.name == "nt" or not shutil.which("bash"):
            self.skipTest("bash not available")
        with tempfile.TemporaryDirectory() as home:
            project = os.path.join(home, "proj")
            os.makedirs(project)
            env = {k: v for k, v in os.environ.items() if k != "CLAUDE_CONFIG_DIR"}
            env["HOME"] = home

            def run(*a):
                return subprocess.run(["bash", os.path.join(ROOT, "install.sh"), *a], capture_output=True, text=True, env=env)

            def installed(*parts):
                return os.path.exists(os.path.join(home, *parts, "pqc-readiness", "SKILL.md"))

            # where each target goes, at user level and inside a project
            listing = run("--list", "--target", "claude,agents,codex,gemini,cursor,copilot").stdout.split()
            self.assertEqual([os.path.relpath(x, home) for x in listing],
                             [".claude/skills/pqc-readiness", ".agents/skills/pqc-readiness", ".gemini/skills/pqc-readiness",
                              ".cursor/skills/pqc-readiness", ".copilot/skills/pqc-readiness"])   # codex shares agents
            listing = run("--list", "--target", "all", "--project", project).stdout.split()
            self.assertEqual([os.path.relpath(x, project) for x in listing],
                             [".claude/skills/pqc-readiness", ".agents/skills/pqc-readiness", ".github/skills/pqc-readiness"])

            self.assertEqual(run("--target", "claude,agents").returncode, 0)
            self.assertTrue(installed(".claude", "skills") and installed(".agents", "skills"))
            # a refusal must not leave another target half-installed
            r = run("--target", "copilot,agents")
            self.assertEqual(r.returncode, 1)
            self.assertFalse(installed(".copilot", "skills"))
            self.assertEqual(run("--target", "copilot,agents", "--force").returncode, 0)
            self.assertTrue(installed(".copilot", "skills"))
            self.assertEqual(run("--target", "cursor", "--project", project).returncode, 0)
            self.assertTrue(installed("proj", ".cursor", "skills"))
            self.assertEqual(run("--target", "nonsense").returncode, 2)
            self.assertEqual(run("--target", "all", "--uninstall").returncode, 0)
            self.assertFalse(installed(".claude", "skills") or installed(".agents", "skills") or installed(".copilot", "skills"))
            self.assertTrue(installed("proj", ".cursor", "skills"))             # other installs are left alone

    def test_skill_is_tool_neutral(self):
        for base, _, files in os.walk(SKILL):
            for fn in files:
                if fn.endswith((".md", ".py", ".cjs")):
                    with open(os.path.join(base, fn), encoding="utf-8") as fh:
                        self.assertNotIn("Claude", fh.read(), f"{fn} names a specific AI product")


if __name__ == "__main__":
    unittest.main()
