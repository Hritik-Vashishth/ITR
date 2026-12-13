"""Owner-only fixed read-only probe; no auth token access or header logging."""
import json, re, subprocess, sys, time, unittest
from test_discernment import bind

REPO='Hritik-Vashishth/JDX'
CID=7674103280
DIGEST='cd8356c3c595b755e06782a254bf48215fd0191e7c835206814a84d98d562b01'
ISSUE='https://api.github.com/repos/'+REPO+'/issues/1'


def parse(raw):
    header,sep,body=raw.partition(b'\r\n\r\n')
    if not sep: header,sep,body=raw.partition(b'\n\n')
    if not sep: raise ValueError('header separator')
    lines=header.decode('ascii').splitlines()
    m=re.fullmatch(r'HTTP/\d(?:\.\d)? ([1-5]\d\d)(?: .*)?',lines[0])
    if not m: raise ValueError('status')
    fields={}
    for line in lines[1:]:
        k,colon,v=line.partition(':'); k=k.lower()
        if not colon: raise ValueError('header syntax')
        if k=='etag':
            if k in fields: raise ValueError('duplicate etag')
            fields[k]=v.strip()
    return int(m[1]),fields,body


def validate(body):
    obj=json.loads(body)
    if obj.get('id')!=CID or obj.get('issue_url','').lower()!=ISSUE.lower(): raise ValueError('route')
    tag,raw=obj['body'].split('\n',1); receipt=json.loads(raw)
    if tag!='ITR/2 RECEIPT' or receipt.get('sha256')!=DIGEST or receipt.get('transfer')!=bind(REPO,1,DIGEST): raise ValueError('receipt identity')
    return receipt


def run():
    base=['gh','api','--hostname','github.com']
    try:
        meta=json.loads(subprocess.run(base+['repos/'+REPO],capture_output=True,check=True,timeout=30).stdout)
        if meta.get('private') is not True or meta.get('visibility')!='private' or meta.get('full_name','').lower()!=REPO.lower(): raise ValueError('private route')
    except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError):
        print('WAN_PREFLIGHT_HELD'); return 1
    rows=[]; etag=None; cached=None
    for i in range(8):
        mode='conditional' if i%2 else 'fresh'; row={'mode':mode,'index':i+1}; rows.append(row)
        if mode=='conditional' and (etag is None or cached is None):
            row['outcome']='HELD_NO_ETAG'; break
        args=base+['--include','repos/'+REPO+'/issues/comments/'+str(CID)]
        if mode=='conditional': args+=['-H','If-None-Match: '+etag]
        start=time.monotonic_ns()
        try:
            p=subprocess.run(args,capture_output=True,timeout=30)
            row['ns']=time.monotonic_ns()-start; row['cli_exit']=p.returncode
            status,headers,body=parse(p.stdout); row.update(status=status,body_bytes=len(body))
            if status==200 and p.returncode==0:
                receipt=validate(body)
                if mode=='fresh':
                    cached=receipt; candidate=headers.get('etag',''); etag=candidate if re.fullmatch(r'(?:W/)?"[\x21\x23-\x7e]{1,200}"',candidate) else None
                elif receipt!=cached: raise ValueError('changed receipt')
                row['outcome']='VERIFIED_200'
            elif status==304 and mode=='conditional' and not body.strip() and cached is not None: row['outcome']='VERIFIED_304_METADATA'
            else: row['outcome']='HELD_HTTP'; break
        except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError):
            row['ns']=time.monotonic_ns()-start; row['outcome']='HELD_ERROR'; break
        if i<7: time.sleep(1)
    print('WAN_DISCERNMENT',json.dumps(rows))
    return 0 if len(rows)==8 and all(r['outcome'].startswith('VERIFIED_') for r in rows) else 1


class Tests(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(parse(b'HTTP/2.0 304 Not Modified\r\nETag: "x"\r\n\r\n'),(304,{'etag':'"x"'},b''))
        self.assertEqual(parse(b'HTTP/1.1 200 OK\nETag: W/"y"\n\n{}'),(200,{'etag':'W/"y"'},b'{}'))
        for bad in (b'HTTP/2 200 OK',b'BAD\n\n',b'HTTP/2 200 OK\nETag: "x"\nETag: "y"\n\n'):
            with self.assertRaises(ValueError): parse(bad)
    def test_validate(self):
        r={'sha256':DIGEST,'transfer':bind(REPO,1,DIGEST)}
        obj={'id':CID,'issue_url':ISSUE,'body':'ITR/2 RECEIPT\n'+json.dumps(r)}
        self.assertEqual(validate(json.dumps(obj).encode()),r)
        for key,value in [('id',1),('issue_url',ISSUE+'x'),('body','ITR/2 RECEIPT\n{}')]:
            with self.assertRaises(ValueError): validate(json.dumps(dict(obj,**{key:value})).encode())


if __name__=='__main__':
    if sys.argv[1:]==['--wan']: sys.exit(run())
    unittest.main(verbosity=2)
