#!/usr/bin/env bash
# The secret gate still catches planted keys: the rules alone, the commit hook,
# and the scan of a repo's history. A rules file can stop matching without any
# error, and then every scan reads "clean".
#
# Every key here is made up, says FAKETEST inside, and is put together at run
# time: a whole one in this file would be stopped by the very gate it tests.
# FAKETEST never follows a - or _ here: that is the mark the scan lets through.
set -uo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
command -v betterleaks >/dev/null 2>&1 || { echo "SKIP: betterleaks is not installed (scripts/ci/install_scanner.sh)"; exit 0; }

T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); echo "  ok   $1"; }
bad() { FAIL=$((FAIL+1)); echo "  FAIL $1"; }

fill="Xq7Rm2Zp9Lk4Wd8Tb3Vn6Hs1Yc5Gj0QfAeUiOxPrMzKtLwDbVnHsYcGjQaEuIoXpRmZkTlWdBvNhSyCgJqFaUe48"
hex="3f9a1c7e5b2d8046"; hex64="$hex${hex:8}${hex:0:8}$hex${hex:4}${hex:0:4}"
up="Q7RZ2PLK4WDT3VNH"
declare -A KEY=(
    [anthropic]="sk-ant-""api03-XFAKETEST${fill:0:84}AA"
    [openai]="sk-""proj-XFAKETEST${fill:0:59}"
    [openrouter]="sk-or-""v1-${hex64}"
    [openrouter-marked]="sk-or-""v1-3FAKETEST${hex64:0:55}"
    [github]="gh""p_XFAKETEST${fill:0:27}"
    [google]="AI""zaSyFAKETEST${fill:0:25}"
    [aws]="AK""IAFAKETEST${up:0:8}"
    [slack]="https://hooks.slack"".com/services/T0FAKETEST/B0FAKETEST/${fill:0:24}"
)
scan() { betterleaks "$@" --config "$REPO/.betterleaks.toml" --redact --no-banner --log-level error >"$T/out" 2>&1; }

echo "== the rules =="
if betterleaks config check --config "$REPO/.betterleaks.toml" >/dev/null 2>&1; then ok "the rules file loads"; else bad "the rules file loads"; fi
for k in "${!KEY[@]}"; do
    mkdir -p "$T/$k"; printf 'value = "%s"\n' "${KEY[$k]}" > "$T/$k/app.py"
    scan fs "$T/$k"; rc=$?
    if [[ $rc -eq 1 ]]; then ok "$k key is caught"; else bad "$k key is caught (exit $rc)"; fi
    if grep -qF -- "${KEY[$k]}" "$T/out"; then bad "$k key is not printed"; fi
done
mkdir -p "$T/azure"; echo "tenant_id: 7c1f0e52-""93ab-4d6e-8b17-2f5a90c4d3e8" > "$T/azure/a.yaml"
scan fs "$T/azure"; [[ $? -eq 1 ]] && ok "Azure tenant id is caught" || bad "Azure tenant id is caught"
mkdir -p "$T/clean"; echo 'print("hello")' > "$T/clean/a.py"
scan fs "$T/clean"; [[ $? -eq 0 ]] && ok "a clean file passes" || bad "a clean file passes"
echo "api_key = \"sk-or-""v1-FAKE${hex64:0:60}\"" > "$T/clean/b.py"
scan fs "$T/clean"; [[ $? -eq 0 ]] && ok "a key marked -FAKE passes" || bad "a key marked -FAKE passes"

echo "== the commit hook and the history scan =="
G="$T/repo"; git init -q "$G"; cd "$G" || exit 1
git config user.name t; git config user.email t@example.invalid
git config core.hooksPath "$REPO/scripts/git-hooks"
git config color.ui always; git config diff.noprefix true      # settings that could blind it
cp "$REPO/.betterleaks.toml" .; echo 'x = 1' > app.py; git add -A
if git commit -qm clean >"$T/out" 2>&1; then ok "a clean commit goes through"; else bad "a clean commit goes through"; cat "$T/out"; fi
printf 'x = "%s"\n' "${KEY[anthropic]}" > app.py; git add app.py
if git commit -qm leak >"$T/out" 2>&1; then bad "a commit with a key is blocked"; else ok "a commit with a key is blocked"; fi
if grep -qF -- "${KEY[anthropic]}" "$T/out"; then bad "the hook does not print the key"; else ok "the hook does not print the key"; fi
git commit -qm leak --no-verify; echo 'x = 2' > app.py; git commit -qam "removed again" 
scan git .; [[ $? -eq 1 ]] && ok "a key deleted later is still found in the history" || bad "a key deleted later is still found in the history"
echo 'nonsense = [' > .betterleaks.toml; echo 'x = 3' > app.py; git add app.py
if git commit -qm x >"$T/out" 2>&1; then bad "a scan that cannot run blocks the commit"; else ok "a scan that cannot run blocks the commit"; fi

echo; echo "$PASS passed, $FAIL failed"
[[ $FAIL -eq 0 ]]
