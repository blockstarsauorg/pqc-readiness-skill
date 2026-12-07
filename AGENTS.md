# Agent instructions for this repository

This repository contains **pqc-readiness**, a skill for AI coding agents that assesses post-quantum
cryptography readiness. It follows the open Agent Skills format (a folder with a `SKILL.md`), so it
works in any agent that supports that format.

## If you were asked to run a post-quantum readiness check

Read `skills/pqc-readiness/SKILL.md` and follow it. The scripts it refers to are in
`skills/pqc-readiness/scripts/` and need only Python 3.9+ (and Node for `outbound_check.cjs`).
The report must be built with `scripts/build_report.py`; never write it by hand.

## If you are changing this repository

- The skill lives in `skills/pqc-readiness/`. Keep `SKILL.md` under 500 lines and tool-neutral: do
  not name a specific AI product in the skill's instructions.
- Run the tests before and after a change: `python3 -m unittest discover -s tests -v`.
  They use only the standard library and need no network.
- Tests generate their fixtures at run time. Never commit key material or secret-shaped strings;
  build such strings from fragments, as `tests/test_pqc.py` does.
- When detection rules change, add a fixture line and an assertion in `tests/test_pqc.py`.
- The report must stay deterministic: no timestamps, absolute paths or unordered output in
  `build_report.py`. `ReportTest` enforces this.
- On release, update the version in `.claude-plugin/plugin.json`, `.claude-plugin/marketplace.json`
  and `CHANGELOG.md`; a test checks they agree.
- `install.sh` must keep working on macOS's bash 3.2: no associative arrays or `mapfile`.
- The project is licensed under Apache 2.0. New source files start with an
  `SPDX-License-Identifier: Apache-2.0` line. `skills/pqc-readiness/LICENSE.txt` and `NOTICE.txt`
  must stay identical to the root `LICENSE` and `NOTICE`; a test checks this. Do not add third-party
  code without recording it in `NOTICE`.
