#!/bin/zsh -f
# Explicit one-shot owner-Mac qualification and reviewed evidence delivery; no installation.
setopt NO_XTRACE
umask 077
[[ "$(uname -s)" == Darwin ]] || { print -u2 'HELD: owner Mac only'; exit 3; }
commit=dea1c3d67a45696a2749d58e4db5eccc2eb16ef1
repo=Hritik-Vashishth/ITR
corepin=1cce64ff4fb186aa4bd10fde863b84ae18ee300c98075ded9b3d7e44ca8d7301
old="$HOME/ITR-R2-SPECIALIST-8Hs6ls7u"
work=$(mktemp -d "$HOME/ITR-TARGETED-ACCEPTANCE-XXXXXXXX") || exit 3
print -r -- "Evidence directory: $work"
py=/opt/homebrew/Cellar/python@3.15/3.15.2/Frameworks/Python.framework/Versions/3.15/bin/python3.15
[[ -x "$py" ]] || py=$(command -v python3) || exit 3
py=$("$py" -I -B -c 'import sys,pathlib; assert sys.platform=="darwin" and sys.version_info >= (3,10); print(pathlib.Path(sys.executable).resolve())') || { print -u2 'HELD: existing supported interpreter required'; exit 3; }
# Inspect only the prior dedicated workspace (or explicit first argument); verify actual bytes.
pkg=$("$py" -I -B - "$old" "${1-}" "$corepin" <<'PY'
import hashlib,pathlib,sys
old,explicit,pin=sys.argv[1:]; paths=[pathlib.Path(explicit)] if explicit else sorted(pathlib.Path(old).glob('*.pyz'))
for p in paths:
 if p.is_file() and not p.is_symlink() and hashlib.sha256(p.read_bytes()).hexdigest()==pin:
  print(p.resolve());break
else:raise SystemExit('HELD: prior full specialist pyz not found; pass exact package path; no install/download')
PY
) || exit 3
"$py" -I -B "$pkg" interpreter-check || exit 3
for name in test_acceptance_targeted.py test_acceptance_boundaries.py; do
  case "$name" in
    test_acceptance_targeted.py) pin=d91c59a19d3139a2d8a9be7c3a2482890b21c337;;
    test_acceptance_boundaries.py) pin=8c7abee07a409390c5e23962d01c6795e73523b7;;
  esac
  gh api "repos/$repo/contents/$name?ref=$commit" -H 'Accept: application/vnd.github.raw+json' > "$work/$name" || exit 3
  [[ "$(git hash-object "$work/$name")" == "$pin" ]] || { print -u2 'HELD: source digest'; exit 3; }
done
# Never rerun the earlier qualified Mac shell, package, native fixture or legacy methods.
log="$work/receipt.txt"
{
  print -r -- "$commit"
  print -r -- "SPECIALIST_PARENT=46c7cf3f360d56324be2a5608275ca591f5c9ab0"
  print -r -- "FULL_PACKAGE_SHA256=$corepin"
  print -r -- "OWNER_INTERPRETER=$py"
  print -r -- "HISTORICAL_REPLAY=false"
} > "$log"
env -u GH_TOKEN -u GITHUB_TOKEN -u GH_ENTERPRISE_TOKEN -u GITHUB_ENTERPRISE_TOKEN "$py" -I -B "$work/test_acceptance_targeted.py" "$pkg" --detail "$work/mac-detail.jsonl" >> "$log" 2>&1
q=$?
print -r -- "TARGETED_EXIT=$q" >> "$log"
env -u GH_TOKEN -u GITHUB_TOKEN -u GH_ENTERPRISE_TOKEN -u GITHUB_ENTERPRISE_TOKEN "$py" -I -B "$work/test_acceptance_boundaries.py" "$pkg" >> "$log" 2>&1
b=$?
print -r -- "BOUNDARIES_EXIT=$b" >> "$log"
print -r -- "ENDURANCE_LAUNCHED=false" >> "$log"
cat "$log"
digest=$("$py" -I -B -c 'import hashlib,sys,pathlib;p=pathlib.Path(sys.argv[1]);d=p.read_bytes();assert 0<len(d)<=8192;print(hashlib.sha256(d).hexdigest())' "$log") || { print -u2 'HELD: receipt exceeds native scope; local evidence retained'; exit 3; }
# Only the reviewed synthetic receipt is sent; detailed JSONL remains local.
if [[ -z "${GH_TOKEN-}" ]]; then
  GH_TOKEN=$(gh auth token) || { print -u2 'HELD: existing GitHub authorization unavailable'; exit 3; }
  export GH_TOKEN
fi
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
print -r -- "Local raw evidence: $work"
(( delivery_exit == 0 && closure_exit == 0 && q == 0 && b == 0 ))
