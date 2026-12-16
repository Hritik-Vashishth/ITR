#!/bin/zsh -f
setopt NO_XTRACE
umask 077
[[ "$(uname -s)" == Darwin ]] || { print -u2 'HELD: owner Mac only'; exit 3; }
repo=Hritik-Vashishth/ITR
ref=${1:?pinned publication commit required}
[[ "$ref" =~ '^[0-9a-f]{40}$' ]] || exit 3
work=$(mktemp -d "$HOME/ITR-Absolute-Closure-XXXXXXXX") || exit 3
print -r -- "Evidence: $work"
py=/opt/homebrew/Cellar/python@3.15/3.15.2/Frameworks/Python.framework/Versions/3.15/bin/python3.15
[[ -x "$py" ]] || py=$(command -v python3) || exit 3
py=$("$py" -I -B -c 'import sys,pathlib; assert sys.platform=="darwin" and sys.version_info >=(3,10); print(pathlib.Path(sys.executable).resolve())') || exit 3
fetch() {
  local path=$1 dest=$2 expected=$3
  gh api "repos/$repo/contents/$path?ref=$ref" -H 'Accept: application/vnd.github.raw+json' > "$dest" || return 3
  local got=$("$py" -I -B -c 'import hashlib,pathlib,sys;print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())' "$dest")
  [[ "$got" == "$expected" ]] || { print -u2 "HELD: digest $path"; return 3; }
}
fetch absolute_closure/candidate.pyz "$work/candidate.pyz" 8c062476e887adcda1b9f0bfe1ad9ba0e584fb0a922b7b2ace86367302260ee8 || exit 3
fetch absolute_closure/qualify.py "$work/qualify.py" e034efac1144bbc6dc546f674352c9331e6e0e1233e5c015805da5bb7930c654 || exit 3
fetch absolute_closure/qualify_transport.py "$work/qualify_transport.py" bf8a7455704a7e6d08235288afed8ffe9ce298ffb1564bf6ab1db65bb5aa1dfc || exit 3
fetch test_remaining_acceptance.py "$work/test_remaining_acceptance.py" 8699e81e9604889ae68d00536fe2e9048480ce5f5d80c2aee88c8ee9abba7068 || exit 3
log="$work/receipt.txt"
{
  print -r -- "ITR ABSOLUTE CLOSURE DELTA / $ref"
  print -r -- 'G09_WINDOWS=DEFERRED G10=HELD HISTORICAL_REPLAY=false'
  "$py" -I -B "$work/qualify.py" "$work/candidate.pyz"
} > "$log" 2>&1
q=$?
print -r -- "DELTA_TEST_EXIT=$q" >> "$log"
if [[ -z "${GH_TOKEN-}" ]]; then
  GH_TOKEN=$(gh auth token --hostname github.com) || GH_TOKEN=''
  export GH_TOKEN
fi
# Candidate native read-only transport; never benchmark POSTs.
"$py" -B "$work/qualify_transport.py" "$work/candidate.pyz" --detail "$work/pairs.jsonl" --wan >> "$log" 2>&1
t=$?
print -r -- "TRANSPORT_EXIT=$t" >> "$log"
cat "$log"
# Use the already-qualified retained reviewed-file relay, not the delta package.
pin=1cce64ff4fb186aa4bd10fde863b84ae18ee300c98075ded9b3d7e44ca8d7301
pkg=$("$py" -I -B - "$HOME/ITR-R2-SPECIALIST-8Hs6ls7u" "${2-}" "$pin" <<'PY'
import hashlib,pathlib,sys
old,explicit,pin=sys.argv[1:]
for p in ([pathlib.Path(explicit)] if explicit else sorted(pathlib.Path(old).glob('*.pyz'))):
 if p.is_file() and not p.is_symlink() and hashlib.sha256(p.read_bytes()).hexdigest()==pin:
  print(p.resolve());break
else:raise SystemExit('HELD: retained specialist package unavailable; evidence remains local')
PY
) || exit 3
digest=$("$py" -I -B -c 'import hashlib,pathlib,sys;d=pathlib.Path(sys.argv[1]).read_bytes();assert 0<len(d)<=8192;print(hashlib.sha256(d).hexdigest())' "$log") || exit 3
"$py" -I -B - "$pkg" "$work/adapter.zsh" <<'PY'
import pathlib,sys,zipfile
with zipfile.ZipFile(sys.argv[1]) as z:pathlib.Path(sys.argv[2]).write_bytes(z.read('finalization-prompt.zsh'))
PY
source "$work/adapter.zsh" "$pkg" "$work/leases" "$py" || exit 3
PROMPT='owner-mac % '; original=$PROMPT
itr-on hritik-vashishth/jdx 1 || exit 3
scope=$ITR_R2_SCOPE
itr-send "$log" "$digest"
delivery=$?
itr-off
closed=$?
"$py" -I -B - "$scope" "$delivery" "$closed" "$PROMPT" "$original" > "$work/post-delivery-closure.txt" <<'PY'
import json,pathlib,sqlite3,sys
scope,delivery,close,prompt,original=sys.argv[1:]
with sqlite3.connect(pathlib.Path(scope)/'lease.db') as db: active=db.execute('SELECT active FROM lease').fetchone()[0]
print(json.dumps(dict(delivery_exit=int(delivery),close_exit=int(close),active=active,prompt_restored=prompt==original)))
raise SystemExit(0 if active==0 and prompt==original and close=='0' else 1)
PY
closure=$?
cat "$work/post-delivery-closure.txt"
print -r -- "Raw evidence retained: $work"
(( delivery == 0 && closure == 0 && q == 0 && t == 0 ))
