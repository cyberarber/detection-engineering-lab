#!/usr/bin/env bash
# publish-check.sh - privacy gate. Run from the repo root BEFORE every push.
# Blocks (non-zero exit) on secrets, credential material, or private strings.
#
# IMPORTANT: this script holds NO secret values. The sensitive blocklist is
# read from .publish-blocklist, which is git-ignored and must NEVER be
# committed. Keep your real private names / creds / business strings there,
# one regex per line.
set -uo pipefail
cd "$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
fail=0

echo "[1/4] gitleaks secret scan..."
if command -v gitleaks >/dev/null; then
  gitleaks detect --no-git --source . --no-banner --redact -v --exit-code 1 || { echo "  FAIL: gitleaks flagged a secret"; fail=1; }
else
  echo "  WARN: gitleaks not installed (skipping)"
fi

echo "[2/4] structural secret-shape scan..."
# Non-identifying structural patterns, safe to keep in-repo.
STRUCT='[0-9a-f]{32}:::|BEGIN (RSA|OPENSSH|EC|DSA) PRIVATE KEY|AKIA[0-9A-Z]{16}'
if grep -rInE "$STRUCT" --exclude-dir=.git --exclude=publish-check.sh . ; then
  echo "  FAIL: secret-shaped string(s) above"; fail=1
else
  echo "  ok: no structural matches"
fi

echo "[3/4] local blocklist scan (.publish-blocklist)..."
if [ -f .publish-blocklist ]; then
  bfail=0
  while IFS= read -r pat; do
    [ -z "$pat" ] && continue
    case "$pat" in \#*) continue;; esac
    if grep -rInEe "$pat" --exclude-dir=.git --exclude=publish-check.sh --exclude=.publish-blocklist . >/dev/null ; then
      echo "  FAIL: a blocklisted string is present (pattern redacted)"; bfail=1; fail=1
    fi
  done < .publish-blocklist
  [ "$bfail" -eq 0 ] && echo "  ok: no blocklisted strings"
else
  echo "  WARN: no .publish-blocklist found. Create one (git-ignored) with one"
  echo "        regex per line for your private names / creds / business strings."
fi

echo "[4/4] tracked-private-file scan..."
if git ls-files 2>/dev/null | grep -InE '\.sam$|hashes|secretsdump|00-TRACKER|osint-findings|HANDOFF|\.env$|id_(rsa|ed25519)'; then
  echo "  FAIL: a private file is tracked - git rm --cached it"; fail=1
else
  echo "  ok: no private files tracked"
fi

echo
if [ "$fail" -ne 0 ]; then echo "BLOCKED - fix the above before pushing."; exit 1; fi
echo "CLEAN - safe to publish."
