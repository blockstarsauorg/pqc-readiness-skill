# Changelog

## 1.7.0 (2026-12-07)

- Report: new section 3.1 "What to do". For each kind of problem found it lists the findings it
  covers, two to four plain steps, and how to confirm the fix. The wording is fixed, so the same
  problem always gets the same guidance. Every finding is covered.
- The skill's instructions say how to act on "fix F-002" style requests using that section.

## 1.6.0 (2026-12-07)

Fixes from a second independent review (of 1.5.0). Each has a regression test.

Blockers
- A scan no longer stops on a binary certificate file (a variable was used before it was set).
- When one live test times out, the other results for that server are kept. Before, confirmed
  critical findings could be dropped and the report could say no issues were found.
- More credential routes closed: token-only URLs (`https://TOKEN@host`), git remote URLs, and
  targets the outbound checkers cannot parse are never stored or printed.

Report
- Requirement statuses no longer say "Done" for something that was only written down. The words
  are Checked, Open, Recorded, Input needed, Manual, Built in and Not run, and a new Evidence
  column shows where each answer comes from. A context value such as "Not deployed" reads as Open.
  New context keys: `evidence` (per requirement) and `confirmed_none`.
- A low finding makes its check say Review and the result say PLAN REQUIRED. An empty live input
  counts as Not run, not Pass.
- Fix lines are chosen by check, severity and protocol: a live SSH finding no longer gets a TLS
  fix, RSA key transport and weak ciphers are separate findings with their own fix, and
  below-profile post-quantum findings have one.
- Strict (CNSA) reports refuse probe results collected under the commercial profile, grade
  outbound links against ML-KEM-1024, and rate a hybrid-only group list below pure ML-KEM-1024.
- Portfolio: projects with the same folder name get distinct names in a stable order, and each
  project's requirement statuses use only its own context entries.

Scanner, probe, installer
- Expired certificates are findings. CA bundles keep every member's exception and count under the
  CA check. The project origin is read through git, so linked worktrees give the same report.
- The probe offers every group in its first handshake (a P-521-only server is no longer called
  "no TLS 1.3"), reports untested versions as not tested, and flags finite-field DHE in TLS 1.2.
- The outbound checkers report the group that was negotiated and no longer assume which hybrid.
- Detection: only a post-quantum exchange counts as PQ in IKE proposals; MongoDB multi-host URIs
  with `tls=true` are not plaintext; upper-case schemes match; `package.json` scripts are scanned;
  pre-standard Dilithium is not counted as ML-DSA. Documentation alone is not a project.
- Installer: the identity check reads only the frontmatter, and the old version is kept until the
  new one is in place.

## 1.5.0 (2026-12-07)

Fixes from an independent review of 1.3 by OpenAI Codex. Each has a regression test.

Security
- Credentials no longer reach `scan.json` or the report: dependency versions that are git URLs,
  Wi-Fi keys, VPN pre-shared keys and URL query tokens are redacted, and the outbound checker never
  echoes a value it cannot parse.
- The installer only replaces or removes a folder whose `SKILL.md` declares this skill, and copies
  the new version into place before removing the old one.

Correctness
- Strict (CNSA) profile: curves are matched by exact name, so Brainpool P-384 is no longer treated
  as P-384; P-521 is noted as outside the CNSA 1.0 table; LMS/XMSS certificates are noted as
  outside their approved use; TLS 1.2 suites other than AES-256-GCM-SHA384 are flagged.
- A post-quantum certificate issued under a classical signature is no longer rated Good; the
  issuer is shown. Large CA bundles keep the root-size warning. Binary `.cer`/`.crt` files are read.
- RSA key size is read from RSA-specific fields, so `SHA512withRSA` is not reported as RSA-512.
  An SSH RSA public key is judged by its real size, not by the `ssh-rsa` format name.
- Apache `SSLProtocol -all +TLSv1.2 +TLSv1.3` is parsed correctly. `wpa=0`, non-AES-256 Kerberos
  types and ESP-only proposals no longer get a reassuring result.
- Plaintext links to internal hosts are reported (low), every URL on a line is checked, and
  `ldap://` is included. More spellings are detected (`-algorithm dsa`, `ed448`, BLS12-377,
  `codesign --force --sign`); pre-standard Dilithium5 is no longer equated with ML-DSA-87.
- Probe and outbound checks distinguish "rejected" from "no answer". A handshake that did not
  complete is reported as not determined, and the check counts as Not run, never as a pass or a
  failure. The outbound verdict `hybrid` now means the default handshake negotiated it;
  `hybrid-available` means the server accepts it but the default handshake was classical.

Report
- The same commit gives the same report on any branch and in any folder: the branch name is no
  longer in the report, and the project name comes from the repository.
- Files that were scanned but are not part of the commit (untracked or git-ignored, such as `.env`)
  are counted on the check-in line; `--tracked-only` scans the committed files alone.
- "Algorithms named by the advisory" counts configuration, certificate and live findings too.
- Portfolio reports keep projects apart: names use the relative path, context entries can carry a
  `project`, and live results are refused for a multi-project scan.
- Mitigation plan has the advisory's columns (affected algorithm, criticality). Priority systems
  can list `paths`; their findings are ordered first. New context key `asset_owners`.
- Discovery ignores its own output folder, scans loose files in the root, and exits with an error
  when there is nothing to scan. The scanner creates its output folder.

References
- CNSA 2.0 dates point to the current FAQ (2030 phase-out, 2031 mandate). The TLS 1.2 fallback no
  longer lists finite-field DHE (RFC 10015). The legacy-TLS capture filter and the notes on
  composite certificates and JOSE were corrected. The coverage matrix states only what the tool does.

## 1.4.0 (2026-12-07)

Result of a full audit against the advisory, with an independent review.

- Report: redesigned as a fixed template with no narrative text. Sections: result, checklist of
  all 27 checks, numbered findings with location and a one-line fix, inventory, mitigation plan,
  advisory requirements, context, set-aside findings. The sections and rows are the same in every
  report; empty ones say "None" or "Not provided".
- Report: section 6 lists every statement in the advisory with a reference number and a status
  (Done, Open, Input needed, Manual, Not run).
- Report: section 4.1 records every algorithm by purpose (key establishment, signatures and
  identity, certificates and stored keys, transport, hashing and symmetric encryption,
  post-quantum), as the advisory's inventory step asks; 4.3 lists components and versions.
- Context file: new keys `certificate_issuers` (step 3), `isolation` and `detection` (step 6).
- Scanner: detects DSA keys made with `ssh-keygen -t dsa` and `openssl dsaparam`/`gendsa`, and TLS 1.3
  switched off in code (for example `MaxVersion: tls.VersionTLS12`). Words such as "RSAC" are no
  longer reported as RSA.

## 1.3.0 (2026-12-07)

Works beyond Claude Code.

- `install.sh --target` installs for other AI coding tools: `agents` (the shared `~/.agents/skills`
  folder read by OpenAI Codex CLI and Gemini CLI), `codex`, `gemini`, `cursor`, `copilot`, or
  `all`. Several targets can be given at once, `--project DIR` installs into a repository, and
  `--list` shows the destinations without installing.
- Verified that Codex CLI lists the skill when installed with `--target agents`.
- Added `AGENTS.md` for agents working in this repository, and a snippet for agents without
  skill support.
- The skill's instructions no longer name a specific AI product.

## 1.2.0 (2026-12-04)

Repeatable, readable reports.

- New: `build_report.py` generates the report (HTML and Markdown) from the scan results. The same
  check-in, context file and tool version give a byte-identical report with the same Report ID.
- The report lists every check with what it looks at, why it matters and what it found, including
  checks that found nothing, grouped under the advisory's six steps.
- New: `context.json` holds what only people know (owners, priority systems, set-aside findings
  with reasons, systems outside the repository, mitigation plan), so triage decisions are kept
  between scans.
- Scanner: records the commit, branch and commit date; walks files and orders results in a fixed
  order; skips its own `pqc-readiness/` output folder; `--as-of DATE` pins end-of-life checks.
- The skill no longer writes reports by hand.

## 1.1.0 (2026-12-04)

Fixes from the first run on a real project.

- New: `outbound_check.cjs` (Node) and `outbound_check.py` (Python) test what an app's own runtime
  negotiates when it calls other services: plaintext, classical or hybrid. `env:VAR_NAME` targets
  never print hosts or credentials.
- New: the scanner flags links with no encryption at all: plaintext `http://`, `redis://`,
  `amqp://`, `mqtt://`, `ws://`, `ftp://` and `mongodb://` URLs to non-local hosts, and
  `sslmode=disable` style settings. Credentials inside URLs are redacted.
- Fixed: Docker build-stage names (`FROM base AS runner`) were reported as base images.
- Fixed: derived Node images such as `org/node-caged:25-alpine` were not recognised as Node.
- Changed: end-of-life detection for Node and Python uses release-schedule dates, and odd-numbered
  (non-LTS) Node releases are noted. A `package.json` engines range that still allows an
  end-of-life version is reported as low.
- Docs: a clean scan is not a clean system; check outbound links and deployed URL schemes.

## 1.0.0 (2026-12-04)

First release.

- Skill workflow following the six actions of NSA's "Immediate Actions to Push Toward Post-Quantum"
  advisory (PP-26-4956, December 2026), with `commercial` (NIST) and `cnsa2` (CNSA 2.0) profiles.
- `crypto_scan.py`: static inventory of code, TLS/SSH/IPsec/WireGuard/Wi-Fi/Kerberos configs, SAML
  and JWT algorithms, code-signing steps, dependencies, runtimes, base images, certificates and key
  files. Supports many projects at once (`--discover`) and a CI gate (`--fail-on`).
- `probe_endpoint.py`: live TLS and SSH checks, including hybrid ML-KEM group support.
- Reference files: algorithm tables, TLS/SSH configuration, PKI and signing, software updates,
  mitigation and detection, infrastructure inventory worksheet, report template, and a
  statement-by-statement coverage matrix against the advisory.
