#!/bin/zsh -f
setopt NO_XTRACE
umask 077
[[ "$(uname -s)" == Darwin ]] || { print -u2 'HELD: owner Mac only'; exit 3; }
commit=14f462440deeb07ec6b0db3c87e7591e4bb8b88c
repo=Hritik-Vashishth/ITR
pin=1cce64ff4fb186aa4bd10fde863b84ae18ee300c98075ded9b3d7e44ca8d7301
work=$(mktemp -d "$HOME/ITR-Remaining-Acceptance-XXXXXXXX") || exit 3
print -r -- "Evidence directory: $work"
py=/opt/homebrew/Cellar/python@3.15/3.15.2/Frameworks/Python.framework/Versions/3.15/bin/python3.15
[[ -x "$py" ]] || py=$(command -v python3) || exit 3
py=$("$py" -I -B -c 'import sys,pathlib; assert sys.platform=="darwin" and sys.version_info >=(3,10); print(pathlib.Path(sys.executable).resolve())') || exit 3
pkg=$("$py" -I -B - "$HOME/ITR-R2-SPECIALIST-8Hs6ls7u" "${1-}" "$pin" <<'PY'
import hashlib,pathlib,sys
old,explicit,pin=sys.argv[1:];paths=[pathlib.Path(explicit)] if explicit else sorted(pathlib.Path(old).glob('*.pyz'))
for p in paths:
 if p.is_file() and not p.is_symlink() and hashlib.sha256(p.read_bytes()).hexdigest()==pin:
  print(p.resolve());break
else:raise SystemExit('HELD: prior full specialist archive not found; pass exact package path')
PY
) || exit 3
"$py" -I -B "$pkg" interpreter-check || exit 3
gh api "repos/$repo/contents/test_remaining_acceptance.py?ref=$commit" -H 'Accept: application/vnd.github.raw+json' > "$work/test_remaining_acceptance.py" || exit 3
[[ "$(git hash-object "$work/test_remaining_acceptance.py")" == fefcb8f62c3e4995fd7a8933b03bf97fbff42fb5 ]] || exit 3
# Existing account credential only; never print or persist it.
if [[ -z "${GH_TOKEN-}" ]]; then
  GH_TOKEN=$(gh auth token --hostname github.com) || { print -u2 'HELD: existing GitHub authorization unavailable'; exit 3; }
  export GH_TOKEN
fi
log="$work/receipt.txt"
{
  print -r -- "$commit"
  print -r -- "SPECIALIST_FULL_SHA256=$pin"
  print -r -- "TARGETED_PARENT=fd9f2219d62573efaa5ac69b899e2a62a11f81a4"
  print -r -- "HISTORICAL_REPLAY=false"
  print -r -- "ENDURANCE_LAUNCHED=false"
} > "$log"
# 40 local paired blocks and 40 authorized read-only WAN pairs; no test POSTs.
"$py" -I -B "$work/test_remaining_acceptance.py" "$pkg" --detail "$work/pairs.jsonl" --wan >> "$log" 2>&1
q=$?
print -r -- "QUALIFICATION_EXIT=$q" >> "$log"
if [[ -f "$work/pairs.jsonl" ]]; then
  "$py" -I -B - "$work/pairs.jsonl" >> "$log" <<'PY_RAW'
import base64,hashlib,pathlib,sys,zlib
d=pathlib.Path(sys.argv[1]).read_bytes()
print("PAIRED_RAW_BYTES="+str(len(d)))
print("PAIRED_RAW_SHA256="+hashlib.sha256(d).hexdigest())
print("PAIRED_RAW_ZLIB_BASE64="+base64.b64encode(zlib.compress(d,9)).decode("ascii"))
PY_RAW
fi
# Print readable summary, not the encoded detail.
grep -v '^PAIRED_RAW_ZLIB_BASE64=' "$log"
digest=$("$py" -I -B -c 'import hashlib,pathlib,sys;d=pathlib.Path(sys.argv[1]).read_bytes();assert 0<len(d)<=8192;print(hashlib.sha256(d).hexdigest())' "$log") || { print -u2 'HELD: receipt not eligible; raw retained'; exit 3; }
# Native reviewed-file evidence only, no global terminal capture.
"$py" -I -B - "$pkg" "$work/adapter.zsh" <<'PY'
import pathlib,sys,zipfile
with zipfile.ZipFile(sys.argv[1]) as z:pathlib.Path(sys.argv[2]).write_bytes(z.read('finalization-prompt.zsh'))
PY
source "$work/adapter.zsh" "$pkg" "$work/leases" "$py" || exit 3
PROMPT='owner-mac % '; original=$PROMPT
itr-on hritik-vashishth/jdx 1 || exit 3
scope=$ITR_R2_SCOPE
itr-send "$log" "$digest"
delivery_exit=$?
itr-off
close_exit=$?
"$py" -I -B - "$scope" "$delivery_exit" "$close_exit" "$PROMPT" "$original" > "$work/post-delivery-closure.txt" <<'PY'
import json,pathlib,sqlite3,sys
scope,delivery,close,prompt,original=sys.argv[1:]
with sqlite3.connect(pathlib.Path(scope)/'lease.db') as db: active=db.execute('SELECT active FROM lease').fetchone()[0]
print(json.dumps(dict(delivery_exit=int(delivery),close_exit=int(close),active=active,prompt_restored=prompt==original)))
raise SystemExit(0 if active==0 and prompt==original and close=='0' else 1)
PY
closure_exit=$?
cat "$work/post-delivery-closure.txt"
print -r -- "Raw paired rows and local closure: $work"
(( delivery_exit == 0 && closure_exit == 0 && q == 0 ))
