#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The pqc-readiness-skill Authors
# Install the pqc-readiness skill for Claude Code and other AI coding tools.
#
#   ./install.sh                         Claude Code, current user (~/.claude/skills)
#   ./install.sh --target agents         shared folder read by Codex and Gemini CLI (~/.agents/skills)
#   ./install.sh --target claude,agents  several targets at once
#   ./install.sh --target all            claude + agents + copilot
#   ./install.sh --project DIR           install into one project instead of the user's home
#   ./install.sh --dest PATH             install into PATH/pqc-readiness (ignores --target)
#   ./install.sh --force                 replace an existing installation (use this to update)
#   ./install.sh --uninstall             remove the installation for the given targets
#   ./install.sh --list                  show where each target installs, and exit
#
# Targets and their folders (user level / inside a project):
#   claude    ~/.claude/skills     .claude/skills
#   agents    ~/.agents/skills     .agents/skills    (Codex, Gemini CLI; in a project also Cursor, Copilot)
#   codex     same as agents
#   gemini    ~/.gemini/skills     .gemini/skills
#   cursor    ~/.cursor/skills     .cursor/skills
#   copilot   ~/.copilot/skills    .github/skills
#
# When run without a local checkout (for example piped from curl), it clones the repository
# into a temporary directory first. Set PQC_SKILL_REPO to install from a fork.
set -euo pipefail

REPO_URL="${PQC_SKILL_REPO:-https://github.com/blockstarsauorg/pqc-readiness-skill.git}"
SKILL_NAME="pqc-readiness"
TARGETS="claude"
PROJECT=""
DEST_OVERRIDE=""
FORCE=0
UNINSTALL=0
LIST=0

usage() { sed -n '4,25p' "$0" 2>/dev/null | sed 's/^# \{0,1\}//'; }

# Prints the skills folder for a target. $1 = target, $2 = project dir or empty.
target_root() {
  local t="$1" p="$2"
  case "$t" in
    claude)       if [ -n "$p" ]; then echo "$p/.claude/skills"; else echo "${CLAUDE_CONFIG_DIR:-$HOME/.claude}/skills"; fi ;;
    agents|codex) if [ -n "$p" ]; then echo "$p/.agents/skills"; else echo "$HOME/.agents/skills"; fi ;;
    gemini)       if [ -n "$p" ]; then echo "$p/.gemini/skills"; else echo "$HOME/.gemini/skills"; fi ;;
    cursor)       if [ -n "$p" ]; then echo "$p/.cursor/skills"; else echo "$HOME/.cursor/skills"; fi ;;
    copilot)      if [ -n "$p" ]; then echo "$p/.github/skills"; else echo "$HOME/.copilot/skills"; fi ;;
    *) return 1 ;;
  esac
}

# True only for a folder whose SKILL.md declares this skill, so another skill is never removed.
# Only the YAML frontmatter counts: a "name:" line in the body of some other skill does not.
is_this_skill() {
  [ -f "$1/SKILL.md" ] || return 1
  # The header must open on line 1, name this skill, and be closed. A header that never closes is not ours.
  awk -v want="name: $SKILL_NAME" '
    NR == 1 { if ($0 != "---") { bad = 1; exit } next }
    $0 == "---" { closed = 1; exit }
    $0 == want { found = 1 }
    END { exit (!bad && closed && found) ? 0 : 1 }
  ' "$1/SKILL.md"
}

while [ $# -gt 0 ]; do
  case "$1" in
    --target)  [ $# -ge 2 ] || { echo "error: --target needs a value" >&2; exit 2; }
               TARGETS="$2"; shift 2 ;;
    --project) [ $# -ge 2 ] || { echo "error: --project needs a directory" >&2; exit 2; }
               PROJECT="${2%/}"; shift 2 ;;
    --dest)    [ $# -ge 2 ] || { echo "error: --dest needs a path" >&2; exit 2; }
               DEST_OVERRIDE="${2%/}"; shift 2 ;;
    --force)   FORCE=1; shift ;;
    --uninstall) UNINSTALL=1; shift ;;
    --list)    LIST=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "error: unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

[ "$TARGETS" = "all" ] && TARGETS="claude,agents,copilot"

# Resolve targets to a de-duplicated list of skills folders (one per line).
ROOTS=""
if [ -n "$DEST_OVERRIDE" ]; then
  ROOTS="$DEST_OVERRIDE"
else
  OLD_IFS="$IFS"; IFS=","
  for t in $TARGETS; do
    IFS="$OLD_IFS"
    root="$(target_root "$t" "$PROJECT")" || {
      echo "error: unknown target '$t' (use claude, agents, codex, gemini, cursor, copilot or all)" >&2; exit 2; }
    case "
$ROOTS
" in
      *"
$root
"*) ;;                                   # already listed (codex and agents share a folder)
      *) ROOTS="${ROOTS:+$ROOTS
}$root" ;;
    esac
    IFS=","
  done
  IFS="$OLD_IFS"
fi

if [ "$LIST" -eq 1 ]; then
  echo "$ROOTS" | while IFS= read -r root; do echo "$root/$SKILL_NAME"; done
  exit 0
fi

if [ "$UNINSTALL" -eq 1 ]; then
  echo "$ROOTS" | while IFS= read -r root; do
    dest="$root/$SKILL_NAME"
    if is_this_skill "$dest"; then
      rm -rf "$dest"
      echo "Removed $dest"
    else
      echo "Nothing to remove: $dest is not a pqc-readiness installation."
    fi
  done
  exit 0
fi

SELF_DIR=""
if [ -n "${BASH_SOURCE[0]:-}" ] && [ -f "${BASH_SOURCE[0]}" ]; then
  SELF_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
fi
SRC="$SELF_DIR/skills/$SKILL_NAME"
TMP=""
cleanup() { if [ -n "$TMP" ]; then rm -rf "$TMP"; fi; }
trap cleanup EXIT

if [ -z "$SELF_DIR" ] || [ ! -f "$SRC/SKILL.md" ]; then
  command -v git >/dev/null 2>&1 || { echo "error: git is required to download the skill" >&2; exit 1; }
  TMP="$(mktemp -d)"
  echo "Downloading $REPO_URL ..."
  git clone --quiet --depth 1 "$REPO_URL" "$TMP/repo"
  SRC="$TMP/repo/skills/$SKILL_NAME"
  [ -f "$SRC/SKILL.md" ] || { echo "error: skill not found in $REPO_URL" >&2; exit 1; }
fi

# Check every destination before changing anything, so a refusal leaves nothing half-installed.
echo "$ROOTS" | while IFS= read -r root; do
  dest="$root/$SKILL_NAME"
  if [ -e "$dest" ]; then
    if [ "$FORCE" -ne 1 ]; then
      echo "error: $dest already exists. Re-run with --force to replace it." >&2
      exit 1
    fi
    is_this_skill "$dest" || { echo "error: $dest exists but is not the pqc-readiness skill; not touching it." >&2; exit 1; }
  fi
done

# Install in three passes so that a failure at any destination leaves every destination as it was:
#   1. copy the new version next to each destination, 2. swap them all in, 3. only then drop the old versions.
STAGED=""
SWAPPED=""
undo_all() {
  printf '%s\n' "$SWAPPED" | while IFS= read -r root; do
    [ -n "$root" ] || continue
    rm -rf "$root/$SKILL_NAME"
    if [ -e "$root/.$SKILL_NAME.previous.$$" ]; then mv "$root/.$SKILL_NAME.previous.$$" "$root/$SKILL_NAME"; fi
  done
  printf '%s\n' "$STAGED" | while IFS= read -r root; do
    [ -n "$root" ] || continue
    rm -rf "$root/.$SKILL_NAME.installing.$$"
  done
}

while IFS= read -r root; do
  dest="$root/$SKILL_NAME"
  stage="$root/.$SKILL_NAME.installing.$$"
  STAGED="${STAGED:+$STAGED
}$root"
  if ! { mkdir -p "$root" && rm -rf "$stage" && cp -R "$SRC" "$stage"; }; then
    undo_all
    echo "error: could not copy the skill to $root; nothing was changed." >&2
    exit 1
  fi
  find "$stage" -name '__pycache__' -type d -prune -exec rm -rf {} + 2>/dev/null || true
  if ! is_this_skill "$stage"; then
    undo_all
    echo "error: the copy at $stage is incomplete; nothing was changed." >&2
    exit 1
  fi
done <<EOF
$ROOTS
EOF

while IFS= read -r root; do
  dest="$root/$SKILL_NAME"
  stage="$root/.$SKILL_NAME.installing.$$"
  backup="$root/.$SKILL_NAME.previous.$$"
  rm -rf "$backup"
  if [ -e "$dest" ] && ! mv "$dest" "$backup"; then
    undo_all
    echo "error: could not replace $dest; every destination was left as it was." >&2
    exit 1
  fi
  if mv "$stage" "$dest"; then
    SWAPPED="${SWAPPED:+$SWAPPED
}$root"
  else
    if [ -e "$backup" ]; then mv "$backup" "$dest"; fi      # put this one back, then the ones already swapped
    undo_all
    echo "error: could not install to $dest; every destination was left as it was." >&2
    exit 1
  fi
done <<EOF
$ROOTS
EOF

while IFS= read -r root; do
  rm -rf "$root/.$SKILL_NAME.previous.$$"
  echo "Installed pqc-readiness to $root/$SKILL_NAME"
done <<EOF
$ROOTS
EOF

command -v python3 >/dev/null 2>&1 || echo "note: python3 was not found; the skill's scripts need Python 3.9 or newer."
command -v openssl >/dev/null 2>&1 || echo "note: openssl was not found; certificate details will be skipped."
echo "Start a new session in your AI coding tool and ask: \"check this project for post-quantum readiness\"."
