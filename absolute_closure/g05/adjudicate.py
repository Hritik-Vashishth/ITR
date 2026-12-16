"""Independent arithmetic verifier for retained paired data. No network or experiment replay."""
import pathlib,json,hashlib,statistics,math,random,sys
MAC='404607bda0420b07cbc69789714c618cf610158c27b4ff4728ead0ffdc56dd75'
# Exact pin from the published Linux changed-runtime record.
LINUX='bc9b76589ca1302a16850cb62efb4cfa22ead519a4be4912bc93c9d49f55a779'
WAN={ 'calibration':(7740739579,2536,'06f79adb5a7655f797e57bdc87c192b85caa6f9c9b76181584071bb87d98aa75'),
'holdout':(7749318364,3521,'2760a2d16279af3322d63b922b87798d9f95c6e18706d99989c92cbfcfc0bf3a')}
def check(ok,msg):
    if not ok: raise ValueError(msg)
def read(path,pin,count):
    b=pathlib.Path(path).read_bytes()
    check(hashlib.sha256(b).hexdigest()==pin,'raw hash')
    rows=[json.loads(x) for x in b.splitlines()]
    check(len(rows)==count,'row count')
    return rows
def cohort(rows,scope,wan=False):
    rng=random.Random(7749318364);stats={}
    for stage,n in [('calibration',30),('holdout',10)]:
        rs=[r for r in rows if r['stage']==stage]
        check(len(rs)==n and [r['n'] for r in rs]==list(range(n)), 'stage ordering')
        ratios=[]
        for r in rs:
            order=['fresh','reuse'];rng.shuffle(order);check(r['order']==order,'randomization')
            a,b=r['fresh'],r['reuse']
            check(a['requests']==b['requests']==3 and a['connects']==3 and b['connects']==1,'counts')
            check((a['bytes'],a['sha256'])==(b['bytes'],b['sha256']) and min(a['ns'],b['ns'])>0,'payload parity')
            if wan:check((r['receipt'],a['bytes'],a['sha256'])==WAN[stage],'WAN pin')
            ratios.append(b['ns']/a['ns'])
        wins=sum(x<.9 for x in ratios);p=sum(math.comb(n,k) for k in range(wins,n+1))/2**n
        med=statistics.median(ratios);mx=max(ratios)
        stats[stage]=dict(n=n,median_ratio=med,max_ratio=mx,wins=wins,p=p,admit=med<=.9 and p<=.05 and mx<=1.1)
    return dict(scope=scope,results=stats,admit=all(x['admit'] for x in stats.values()))
if __name__=='__main__':
    mac=read(sys.argv[1],MAC,80);linux=read(sys.argv[2],LINUX,40)
    results=[cohort(mac[:40],'Mac local'),cohort(mac[40:],'Mac WAN',True),cohort(linux,'Linux local')]
    print(json.dumps(dict(receipt=7762973635,results=results,linux_wan='HELD',default_policy='fresh',global_gate='HELD'),indent=2))
