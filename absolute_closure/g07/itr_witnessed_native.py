"""Opt-in witnessed native send. Does not alter historical CLI or release admission."""
import hashlib, pathlib, os, sys, argparse
import itr_external_witness as witness

def witnessed_send(root,path,expected,client,witness_root,public,peer,native):
    """Preflight the same immutable bytes and lease before the witness grant.
    Historical native journal remains authoritative for external side effects."""
    root=pathlib.Path(root); path=pathlib.Path(path)
    s=native.state(root)
    if not s['active']: raise ValueError('WITNESS_HELD')
    data=native.reviewed_file(path,expected)
    if hashlib.sha256(data).hexdigest()!=expected: raise ValueError('WITNESS_HELD')
    event=witness.digest(witness.wire(['ITR-WITNESSED-NATIVE/1',s['repo'],s['issue'],expected]))
    def effect(head):
        current=native.state(root)
        if not current['active'] or current['repo']!=s['repo'] or current['issue']!=s['issue']:
            raise ValueError('WITNESS_HELD')
        return native.native_send(root,path,expected,client)
    return witness.guarded_dispatch(witness_root,public,peer,event,effect)

def main():
    p=argparse.ArgumentParser()
    p.add_argument('candidate');p.add_argument('root');p.add_argument('file');p.add_argument('sha256')
    p.add_argument('witness_root');p.add_argument('public_key');p.add_argument('ssh_host');p.add_argument('--reviewed',action='store_true',required=True)
    a=p.parse_args()
    pkg=pathlib.Path(a.candidate).resolve()
    if hashlib.sha256(pkg.read_bytes()).hexdigest()!='8c062476e887adcda1b9f0bfe1ad9ba0e584fb0a922b7b2ace86367302260ee8':
        raise ValueError('candidate pin')
    sys.path.insert(0,str(pkg));import itr_finalization as native
    if str(pkg) not in native.__file__:raise ValueError('candidate import')
    pub=witness.secure_file(a.public_key,witness.KEY_LIMIT,private=False)
    with native.Native(os.environ.get('GH_TOKEN','')) as client:
        status,cid=witnessed_send(a.root,a.file,a.sha256,client,a.witness_root,pub,witness.ssh_peer(a.ssh_host),native)
        print(status,cid);return 0 if status=='ACKED' else 3
if __name__=='__main__':
    try:raise SystemExit(main())
    except Exception:
        print('WITNESS_HELD',file=sys.stderr);raise SystemExit(3)
