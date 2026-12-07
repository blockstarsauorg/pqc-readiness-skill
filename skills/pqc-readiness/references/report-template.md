# The report: generated, repeatable, and what goes in the context file

The report is **built by `scripts/build_report.py`**, never written by hand. That is what makes it
repeatable:

> same check-in + same `context.json` + same tool version → the same report, byte for byte, with the
> same Report ID

Do not edit `PQC_READINESS_REPORT.html` or `.md` after they are generated, and do not write your
own version of the report. If something in the report is wrong or missing, fix the input (the
context file, or the scan) and build it again.

## Contents
1. Files in `pqc-readiness/`
2. Building the report
3. What the report contains
4. The context file (`context.json`)
5. Rules for triage and dismissals
6. What can change a report
7. Chat summary

## 1. Files in `pqc-readiness/`

| File | Made by | Purpose | Commit it? |
|---|---|---|---|
| `scan.json` | `crypto_scan.py` | Raw scan results; input to the report | optional |
| `context.json` | the assistant with the user | Facts only people know; input to the report | **yes**, it is what makes the report reproducible |
| `probe.json` | `probe_endpoint.py` | Live server results (optional input) | optional |
| `outbound.json` | `outbound_check.cjs` / `.py` | Live outbound-link results (optional input) | optional |
| `PQC_READINESS_REPORT.html` | `build_report.py` | The report to read and share | optional |
| `PQC_READINESS_REPORT.md` | `build_report.py` | Same content as text, for reviews and diffs | optional |

## 2. Building the report

```bash
S=<this skill's dir>/scripts
python3 -I $S/crypto_scan.py . --json pqc-readiness/scan.json
python3 -I $S/build_report.py --scan pqc-readiness/scan.json --context pqc-readiness/context.json --out-dir pqc-readiness
# with live results, when they were collected:
python3 -I $S/build_report.py --scan pqc-readiness/scan.json --context pqc-readiness/context.json \
    --probe pqc-readiness/probe.json --outbound pqc-readiness/outbound.json --out-dir pqc-readiness
```

For many projects, scan with `--discover`; the report then opens with a table of projects and has
one collapsible section per project. Live results apply to single-project reports.

## 3. What the report contains

The report is a fixed template. Every report has the same sections in the same order, and the same
rows in the checklist and requirement tables. A section with nothing to show contains one row that
says "None"; a context field with no value says "Not provided". Nothing is added, removed or
reworded from one report to the next, so two reports can be compared row by row.

| Section | Content |
|---|---|
| Header | Report ID, profile, tool version; project, check-in (commit and date, plus any uncommitted changes and any scanned files that are not part of the commit), owner, files read |
| 1. Result | One of ACTION REQUIRED, PLAN REQUIRED, NO ISSUES FOUND IN CHECKS RUN, NOTHING CHECKED (no file was read); counts per severity; checks passed |
| 2. Checklist | All 27 checks, grouped under the advisory's six steps: what is checked, result, detail |
| 3. Findings | Numbered (F-001 …), worst first, priority systems first within a severity: severity, step, priority system, finding, location, one-line fix |
| 3.1 What to do | One row per kind of problem found: the findings it covers, two to four plain steps, and how to confirm the fix. Fixed text from a catalogue in the script |
| 4. Inventory | 4.1 algorithms by purpose; 4.2 algorithms the advisory names; 4.3 components and versions |
| 5. Mitigation plan | From the context file |
| 6. Advisory requirements | Every statement in the advisory, with a reference number and a status |
| 7. Context | Organisation, plan owner, data lifetime, scope, priority systems, certificate issuers, isolation, detection, systems outside the repository |
| 8. Set aside after review | Findings a person reviewed and dismissed, with the reason |
| Footer | Legend, limits, how to reproduce |

Fixed vocabulary:

- **Checklist result:** *Pass* (nothing wrong found), *Fail* (critical or high finding), *Review*
  (medium or low finding), *Info*, *N/A* (nothing of this kind in the repository), *Not run* (live
  check not performed).
- **Requirement status:** *Checked* (the listed checks ran and nothing is open), *Open* (findings
  exist, or the owner recorded it as not in place), *Recorded* (supplied in the context file; this
  tool cannot verify it), *Input needed* (nothing supplied), *Manual* (a step people carry out, with
  no evidence recorded), *N/A* (nothing of this kind was found to check), *Built in*, *Not run*
  (no result, or the statement needs a live check that was not run). The Evidence column says where the answer comes
  from: checklist numbers, a context key, or the evidence text the owner supplied.
- **Fix:** one fixed line, chosen by check, severity and protocol. The report contains no free-form advice.

Section 3.1 is the guidance for the reader: what to do about each kind of problem, in plain steps.
It is the same wording every time. When the user wants a change made for them, they name the
finding ("fix F-002") and you make that change following "Applying fixes" in SKILL.md.

The report has no narrative text. Do not add any: explanations belong in your chat reply, and
facts belong in the context file.

## 4. The context file (`context.json`)

Everything the scan cannot know goes here. All keys are optional. Keep values short and factual.

```json
{
  "report_title": "Post-Quantum Readiness: Example App",
  "organization": "Example Ltd",
  "owner": "Platform team",
  "transition_plan_owner": "Head of Engineering",
  "data_lifetime": "Customer records: 7 years",
  "scope_note": "This repository and its two production hostnames. Staging and office network are out of scope.",
  "priority_systems": [
    {"name": "Public API", "reason": "Internet-facing; carries customer data", "paths": ["apps/api/**"]}
  ],
  "asset_owners": [
    {"asset": "api.example.com certificate", "owner": "Platform team"},
    {"asset": "Release signing key", "owner": "Build team"}
  ],
  "dismissed": [
    {"file": "src/cache.ts", "rule": "md5", "reason": "MD5 builds a cache key; not a security use."},
    {"file": "docs/**", "contains": "RSA", "reason": "Documentation examples, not code that runs."}
  ],
  "external_systems": [
    {"area": "Wi-Fi", "status": "Out of scope", "note": "Office network is managed separately."},
    {"area": "Identity provider", "status": "Unverified", "note": "Vendor roadmap requested."}
  ],
  "certificate_issuers": [
    {"issuer": "Let's Encrypt", "used_for": "Public website and API", "pqc_status": "No PQ certificates yet; tracking"}
  ],
  "isolation": "The legacy gateway accepts connections only from the API servers.",
  "detection": "Web server logs record TLS version and key-exchange group; reviewed monthly.",
  "mitigation": [
    {"system": "SMS gateway", "owner": "Platform team", "algorithm": "No TLS (plain HTTP)",
     "criticality": "High: all outbound SMS", "interim": "None acceptable",
     "path": "Move to HTTPS, then rotate the password", "milestone": "2027-01-15", "status": "Open"}
  ],
  "notes": ["Provider-controlled: login tokens are RS256, issued by the identity provider."]
}
```

| Key | Meaning |
|---|---|
| `report_title`, `organization`, `owner` | Shown in the header. `owner` is used when the repo has no CODEOWNERS file. |
| `transition_plan_owner` | Who owns the organisation's PQC transition plan (the advisory asks for a coordinated plan). |
| `data_lifetime` | How long the data must stay confidential. This is what makes "record now, decrypt later" urgent or not. |
| `scope_note` | What was and was not assessed. |
| `priority_systems` | The advisory's flagged systems: long-lived sensitive data, mission critical, internet-facing, widely depended on. Add `paths` (globs) so findings in those files are marked and listed first within their severity. |
| `asset_owners` | Advisory step 4: the team that owns each certificate or signing process. The scan cannot know this. |
| `dismissed` | Findings a person reviewed and judged harmless. Each entry needs a `reason` and at least one matcher: `file` (glob), `rule` (scanner rule id), `line`, `contains` (text in the finding title). |
| `external_systems` | Status of systems the scan cannot see: IPsec/VPN, Wi-Fi, identity provider, appliances, HSM/KMS. Use the worksheet in `infrastructure-inventory.md`. `status` is one of *Covered*, *Not applicable*, *Out of scope*, *Unverified*. |
| `certificate_issuers` | Advisory step 3: who issues each certificate (public CA, cloud provider, internal CA) and where that issuer stands on post-quantum certificates. |
| `isolation` | Advisory step 6: how systems that cannot be upgraded are segmented or restricted. One or two sentences. |
| `detection` | Advisory step 6: what monitoring shows weak cryptography still in use, and how the results are reviewed. |
| `mitigation` | The plan of action for what cannot be fixed now, with the advisory's fields: system, owner, affected `algorithm`, mission `criticality`, `interim` measure, `path` forward, `milestone`, `status`. |
| `project` (inside any `dismissed`, `mitigation` or `priority_systems` entry) | For a scan of several projects: the project the entry belongs to, as named in the report. Without it the entry applies to every project. |
| `notes` | Short paragraphs for anything else, such as provider-controlled items. |
| `evidence` | Evidence for a specific advisory statement, keyed by its reference in section 6, for example `{"5.4": "Staged on 2026-12-01, ticket OPS-112"}`. Turns *Manual* or *Input needed* into *Recorded* and is shown in the Evidence column. Evidence that says the step is not done ("Not tested yet") shows as *Open*. For several projects, give one text per project: `{"5.4": {"north/api": "Staged, OPS-112"}}`; use `"*"` for the rest. |
| `confirmed_none` | A list of context keys the owner has reviewed and confirmed are empty, for example `["mitigation"]` when nothing needs a plan. Without it, an empty key reads as *Input needed*. For one project only, use `{"key": "mitigation", "project": "north/api"}`. |
| Per-project text | `isolation`, `detection` and the other single-text keys may be an object keyed by project name (`{"north/api": "segmented", "*": "none"}`). List entries with a `project` key are shown only in that project's section. |

A text value that says the thing is absent ("None", "Not deployed", "TBD") is reported as *Open*,
not as *Recorded*: writing down that detection is not deployed does not complete the step.

## 5. Rules for triage and dismissals

- Triage happens **in the context file**, not in prose. When a finding is a false alarm or a
  non-security use, add a `dismissed` entry with the reason. The report then lists it under
  "Reviewed and set aside" and stops counting it.
- Dismiss narrowly. Prefer `file` + `rule` over a broad glob, so a new real finding elsewhere still shows.
- Never dismiss a finding only to make the numbers look better. If it is real but accepted for
  now, leave it in and add a `mitigation` row instead.
- Never put secrets, tokens, passwords or private hostnames that the user wants kept private into
  the context file. It is meant to be committed.
- Ask the user for the facts in sections 4's keys in one batch. Do not invent owners, dates or
  data lifetimes; leave a key out when the answer is unknown.

## 6. What can change a report

A different report for the same check-in always has a reason, and only these:

| Change | Effect |
|---|---|
| The code or configuration changed (a new commit, or uncommitted edits, which the report flags) | Findings change |
| Files outside the commit changed (untracked or git-ignored, such as `.env`). The check-in line counts them | Findings change. Use `crypto_scan.py --tracked-only` to scan the committed files alone |
| OpenSSL is missing on one machine | Certificate details are missing there |
| `context.json` changed | Dismissals, plan and descriptive sections change |
| Live results changed (`probe.json`, `outbound.json` were collected again and a server changed) | The two live checks change |
| A runtime passed its published end-of-life date | That runtime becomes a finding. Pin with `crypto_scan.py --as-of YYYY-MM-DD` to reproduce an older report exactly |
| The tool version changed | Shown in the header; rules or wording may differ |

Nothing else varies: there are no machine names, branch names or absolute paths in the report.

The header shows one date, "End-of-life judged as of": the day of the scan, or the date fixed with
`--as-of`. Runtime end-of-life and certificate expiry are judged against it. It is shown so the
reader knows when the judgement was made, and it is deliberately not part of the Report ID. Scanning
the same check-in on a later day therefore gives the same Report ID and the same findings; only that
one header line differs. For a byte-identical file, fix the date with `--as-of`.

## 7. Chat summary

After building the report, reply with: the Result line and the counts, the Report ID, the first
five findings by ID exactly as the report lists them, any requirement marked *Input needed*, and
the paths of the files. Quote the report; do not restate it in different words.
