#!/bin/zsh -f
setopt NO_XTRACE
umask 077
[[ "$(uname -s)" == Darwin ]] || exit 3
py=/opt/homebrew/Cellar/python@3.15/3.15.2/Frameworks/Python.framework/Versions/3.15/bin/python3.15
[[ -x "$py" ]] || py=$(command -v python3) || exit 3
py=$("$py" -I -B -c 'import sys,pathlib;print(pathlib.Path(sys.executable).resolve())') || exit 3
work=$("$py" -I -B - "${1-}" <<'PY'
import pathlib,sys
home=pathlib.Path.home()
roots=[pathlib.Path(sys.argv[1])] if sys.argv[1] else sorted(home.glob('ITR-Absolute-Closure-*'),key=lambda p:p.stat().st_mtime,reverse=True)
for p in roots:
 f=p/'receipt.txt'
 if not f.is_file() or f.is_symlink() or (p/'post-delivery-closure.txt').exists() or (p/'delivery-recovery-attempted').exists():continue
 d=f.read_bytes()
 if d.startswith(b'ITR ABSOLUTE CLOSURE DELTA / 26ae9047430d5a9359a07a86137e691b0e20a3f9\n') and b'DELTA_TEST_EXIT=' in d and b'TRANSPORT_EXIT=' in d:
  print(p.resolve());break
else:raise SystemExit('HELD: no matching undelivered completed log')
PY
) || exit 3
print -r -- "Recovering delivery only: $work"
summary="$work/receipt-summary.txt"
"$py" -I -B - "$work" <<'PY'
import hashlib,pathlib,sys
p=pathlib.Path(sys.argv[1]);raw=(p/'receipt.txt').read_bytes()
lines=raw.decode('utf-8','replace').splitlines()
out=['ITR ABSOLUTE CLOSURE DELIVERY RECOVERY','ORIGINAL_COMMIT=26ae9047430d5a9359a07a86137e691b0e20a3f9','HISTORICAL_REPLAY=false','FULL_LOG_LOCAL=true','RAW_LOG_BYTES='+str(len(raw)),'RAW_LOG_SHA256='+hashlib.sha256(raw).hexdigest()]
pair=p/'pairs.jsonl'
if pair.is_file():
 b=pair.read_bytes();out.extend(['RAW_PAIRS_BYTES='+str(len(b)),'RAW_PAIRS_SHA256='+hashlib.sha256(b).hexdigest()])
prefix=('ITR ABSOLUTE CLOSURE DELTA','G09_WINDOWS=','DELTA_TEST_EXIT=','TRANSPORT_EXIT=','G05 ','WAN ','DELTA ','WITNESS ','Ran ','OK','FAILED','Traceback','AssertionError','ERROR:','FAIL:')
for line in lines:
 if line.startswith(prefix) and len(line.encode('utf-8'))<=1400:
  if len(('\n'.join(out+[line])+'\n').encode())<=7500:out.append(line)
out.append('SUMMARY_ONLY=true; original log and raw pairs retained locally')
s=('\n'.join(out)+'\n').encode()
assert 0<len(s)<=8192
target=p/'receipt-summary.txt'
if target.exists():assert target.read_bytes()==s
else:target.write_bytes(s)
print(s.decode(),end='')
PY
[[ $? == 0 ]] || exit 3
pin=1cce64ff4fb186aa4bd10fde863b84ae18ee300c98075ded9b3d7e44ca8d7301
pkg=$("$py" -I -B - "$HOME/ITR-R2-SPECIALIST-8Hs6ls7u" "${2-}" "$pin" <<'PY'
import hashlib,pathlib,sys
old,explicit,pin=sys.argv[1:]
for p in ([pathlib.Path(explicit)] if explicit else sorted(pathlib.Path(old).glob('*.pyz'))):
 if p.is_file() and not p.is_symlink() and hashlib.sha256(p.read_bytes()).hexdigest()==pin:
  print(p.resolve());break
else:raise SystemExit('HELD: retained specialist package unavailable')
PY
) || exit 3
digest=$("$py" -I -B -c 'import hashlib,pathlib,sys;d=pathlib.Path(sys.argv[1]).read_bytes();assert 0<len(d)<=8192;print(hashlib.sha256(d).hexdigest())' "$summary") || exit 3
if [[ -z "${GH_TOKEN-}" ]]; then
 GH_TOKEN=$(gh auth token --hostname github.com) || exit 3
 export GH_TOKEN
fi
"$py" -I -B - "$pkg" "$work/recovery-adapter.zsh" <<'PY'
import pathlib,sys,zipfile
with zipfile.ZipFile(sys.argv[1]) as z:pathlib.Path(sys.argv[2]).write_bytes(z.read('finalization-prompt.zsh'))
PY
[[ $? == 0 ]] || exit 3
source "$work/recovery-adapter.zsh" "$pkg" "$work/leases" "$py" || exit 3
PROMPT='owner-mac % '; original=$PROMPT
itr-on hritik-vashishth/jdx 1 || exit 3
scope=$ITR_R2_SCOPE
# Never blindly repeat a possibly ambiguous write.
( setopt NO_CLOBBER; print -r -- "$digest" > "$work/delivery-recovery-attempted" ) || { itr-off; exit 3; }
itr-send "$summary" "$digest"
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
print -r -- "Original full evidence retained: $work"
(( delivery == 0 && closure == 0 ))
