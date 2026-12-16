"""Owner-Mac delta qualification and full lossless ITR/2 delivery. No historical replay."""
import base64,hashlib,json,os,pathlib,re,shutil,subprocess,sys,tempfile
REPO='Hritik-Vashishth/ITR'; TARGET='Hritik-Vashishth/JDX'
PIN='1cce64ff4fb186aa4bd10fde863b84ae18ee300c98075ded9b3d7e44ca8d7301'
FILES={
'itr_external_witness.py':('fe02f4923e1adb919668db7e68e00f9e3c4c2347','552f7efc2d7a8222a77462daeb3696ec5c26fb2dde53345ded221a9f6705b8c5'),
'itr_witness.py':('25c417b4a1b4be87b90090824a284229765e0391','a3ee21f5a3ec5c0c0830c6480261de63449ee8724b8dfeb7915daa89fe70450a'),
'itr_witnessed_native.py':('bce349f2737afa8cef86a358dc3a8cfbea4c3a44','db048dcd8fea90f8c453bca066cfc0592d762b1de264cec97f93d6ed60b8b584'),
'test_external_witness.py':('d68bde44cd055aa3177a2af6fe0a0f60b15585f9','aff7a307d2a54115a7179ebcfdad99005df13209c97d39851652f2fd71569596')}
def need(ok,msg):
    if not ok:raise RuntimeError(msg)
def sha(b):return hashlib.sha256(b).hexdigest()
def main():
    need(sys.platform=='darwin','owner Mac only')
    os.umask(0o077)
    gh=shutil.which('gh');need(gh,'GitHub CLI unavailable')
    old=pathlib.Path.home()/'ITR-R2-SPECIALIST-8Hs6ls7u'
    choices=[p for p in old.glob('*.pyz') if p.is_file() and not p.is_symlink() and sha(p.read_bytes())==PIN]
    need(bool(choices),'retained reviewed-file package unavailable')
    pkg=choices[0].resolve()
    work=pathlib.Path(tempfile.mkdtemp(prefix='ITR-G07-Delta-',dir=pathlib.Path.home()))
    print('Evidence:',work,flush=True)
    for name,(blob,digest) in FILES.items():
        print('Fetching',name,flush=True)
        out=subprocess.run([gh,'api','--hostname','github.com',f'repos/{REPO}/git/blobs/{blob}'],capture_output=True,check=True,timeout=90).stdout
        j=json.loads(out);need(j['encoding']=='base64' and j['sha']==blob,'blob context')
        b=base64.b64decode(''.join(j['content'].split()),validate=True)
        need(len(b)==j['size'] and hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()==blob and sha(b)==digest,'source pin')
        (work/name).write_bytes(b)
    env=dict(os.environ);env['PYTHONWARNINGS']='error::ResourceWarning'
    log=work/'receipt.txt'
    with log.open('xb') as f:
        f.write((json.dumps(dict(platform=sys.platform,python=sys.version,files=FILES,independent_admin=False,historical_replay=False,receipt_parent=7762973635),sort_keys=True)+'\n').encode());f.flush()
        code=subprocess.run([sys.executable,'-B',str(work/'test_external_witness.py')],stdout=f,stderr=subprocess.STDOUT,env=env).returncode
        f.write(f'G07_DELTA_EXIT={code}\nG07=HELD_EXTERNAL_ADMIN\n'.encode());f.flush();os.fsync(f.fileno())
    raw=log.read_bytes();digest=sha(raw)
    print(raw.decode('utf-8','replace'),end='',flush=True)
    cmd=[sys.executable,'-I','-B',str(pkg),'legacy']
    args=cmd+['relay','--source','file:'+str(log),'--destination','github:'+TARGET+'#1','--reviewed','--expected-sha256',digest,'--directory',str(work/'recovery')]
    result=subprocess.run(args,capture_output=True,env=env)
    (work/'delivery.stdout').write_bytes(result.stdout);(work/'delivery.stderr').write_bytes(result.stderr)
    print(result.stdout.decode('utf-8','replace'),end='',flush=True)
    need(result.returncode==0,'delivery held; retain journal; do not retry')
    ids=re.findall(rb'^Receipt: https://github\.com/Hritik-Vashishth/JDX/issues/1#issuecomment-([0-9]+)\s*$',result.stdout,re.M|re.I)
    need(len(set(ids))==1,'receipt identity held')
    cid=ids[0].decode()
    remote=subprocess.run(cmd+['fetch','--repo',TARGET,'--issue','1','--comment',cid],capture_output=True,env=env,check=True).stdout
    need(remote==raw,'remote reconstruction mismatch')
    print('AUTO-ITR VERIFIED',cid,len(raw),digest,flush=True)
    return code
if __name__=='__main__':raise SystemExit(main())
