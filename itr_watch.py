"""Opt-in scoped capture and request listener. No remote command execution."""
import argparse,datetime as dt,io,json,os,plistlib,re,shutil,stat,subprocess,sys,time
from pathlib import Path
from itr import gh,destination
from itr_v2 import private_directory,post
from itr_recovery import save,deliver
from itr_platform import exclusive_lock,private_path
from itr_security import screen,OVERLAP

REQUEST="ITR/REQUEST 1\nsnapshot"
LABEL="org.itr.request-relay"
LIMIT=24000-512
TTL=300
def root():return private_directory("~/.itr/request-relay")
def now():return dt.datetime.now(dt.timezone.utc)
def stamp(t):return t.strftime("%Y-%m-%dT%H:%M:%SZ")
def read_json(p):
    private_path(p,directory=False)
    with p.open() as f:return json.load(f)
def state(r):return read_json(r/"state.json")
def config(r):return read_json(r/"config.json")
def validate_request(c,cfg,cursor,clock):
    if type(c.get("id")) is not int or c["id"]<=cursor or c.get("body")!=REQUEST:return False
    if c.get("user",{}).get("login","").lower()!=cfg["requester"].lower():return False
    if c.get("user",{}).get("id")!=cfg["requester_id"]:return False
    if c.get("created_at")!=c.get("updated_at"):return False
    try:t=dt.datetime.strptime(c["created_at"],"%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)
    except (KeyError,ValueError,TypeError):return False
    return 0<=(clock-t).total_seconds()<=TTL and c["created_at"]>=cfg["enabled_at"]
def fetch(cfg):
    endpoint=destination(cfg["repo"],cfg["issue"])
    since=stamp(now()-dt.timedelta(seconds=TTL))
    pages=json.loads(gh("api","--hostname","github.com","--paginate","--slurp",endpoint+"?per_page=100&since="+since))
    return [c for page in pages for c in page]
def snapshot(r,cid):
    p=r/"capture.json"
    if not p.exists():return f"ITR snapshot request {cid}\nNO_CAPTURE: Run a designated local command through itr watch capture.\n".encode()
    a=read_json(p)
    header=f"ITR snapshot request {cid}\nCapture: {a['state']} | captured UTC: {a['updated']} | exit: {a['exit']} | tail truncated: {a['truncated']}\n"
    if a["blocked"]:return (header+"BLOCKED: sensitive-data pattern detected in this capture.\n").encode()
    body=a["tail"].encode("utf-8")
    if len(body)>LIMIT or screen(io.BytesIO(body)):return (header+"BLOCKED: snapshot fails size or sensitive-data screening.\n").encode()
    return header.encode()+body
def capture(r,argv):
    if argv and argv[0]=="--":argv=argv[1:]
    if not argv:raise ValueError("local capture requires a command")
    config(r)
    with exclusive_lock(r/"capture.lock"):
        tail=b"";carry=b"";blocked=False;total=0
        def update(status,exitcode):
            # Cut on a UTF-8 boundary; invalid sequences are rendered explicitly.
            text=tail.decode("utf-8",errors="replace")
            while len(text.encode("utf-8"))>LIMIT:text=text[1:]
            save(r/"capture.json",{"state":status,"updated":stamp(now()),"exit":exitcode,
                "truncated":total>len(tail),"blocked":blocked,"tail":"" if blocked else text})
        update("running",None)
        try:
            with subprocess.Popen(argv,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.STDOUT) as p:
                while chunk:=p.stdout.read1(4096):
                    total+=len(chunk)
                    if screen(io.BytesIO(carry+chunk)):blocked=True
                    carry=(carry+chunk)[-OVERLAP:]
                    tail=(tail+chunk)[-LIMIT:]
                    update("running",None)
                    sys.stdout.buffer.write(chunk);sys.stdout.buffer.flush()
                code=p.wait()
        except BaseException:
            update("interrupted",None);raise
        update("completed",code)
        return code if code>=0 else 128-code
def cycle(r,cfg):
    s=state(r);cursor=s["cursor"]
    comments=sorted(fetch(cfg),key=lambda c:c.get("id",0))
    requests=[c for c in comments if validate_request(c,cfg,cursor,now())]
    if not requests:return
    c=requests[-1];cid=c["id"]
    # Consume the request durably before any network POST. No ambiguous retry.
    save(r/"state.json",{"cursor":cid,"status":"claimed"})
    import tempfile
    try:
        with tempfile.TemporaryDirectory(dir=r) as d:
            p=Path(d)/"snapshot"
            with p.open("xb") as f:f.write(snapshot(r,cid))
            receipt=deliver(cfg["repo"],cfg["issue"],p,str(r/"recovery"),screen=True)
        save(r/"state.json",{"cursor":cid,"status":"delivered","receipt":receipt})
    except Exception:
        save(r/"state.json",{"cursor":cid,"status":"delivery-unconfirmed"})
        print("ITR request delivery unconfirmed; no automatic repeat",file=sys.stderr,flush=True)
def serve(r):
    with exclusive_lock(r/"listener.lock"):
        while True:
            try:cycle(r,config(r))
            except Exception:print("ITR request poll failed; retrying read only",file=sys.stderr,flush=True)
            time.sleep(10)
def install(r,args):
    if sys.platform!="darwin":raise ValueError("LaunchAgent installation requires macOS")
    if not args.consent:raise ValueError("explicit consent to scoped automatic private relay required")
    destination(args.repo,args.issue)
    user=json.loads(gh("api","--hostname","github.com","user"))
    if not isinstance(user.get("login"),str) or type(user.get("id")) is not int:raise ValueError("cannot identify requester")
    cfg={"repo":args.repo,"issue":args.issue,"requester":user["login"],"requester_id":user["id"],"enabled_at":stamp(now())}
    if (r/"config.json").exists():raise ValueError("already configured; uninstall first")
    executable=Path(sys.executable).resolve()
    code=Path(__file__).resolve()
    # A zipapp invokes its top-level entry; source installations invoke itr.py.
    if not code.is_file():
        app=Path(sys.argv[0]).resolve()
        if not app.is_file():raise ValueError("cannot locate installed ITR")
    else:app=code.parent/"itr.py"
    ghpath=shutil.which("gh")
    if not ghpath:raise ValueError("gh required")
    agents=Path.home()/"Library/LaunchAgents";agents.mkdir(parents=True,exist_ok=True)
    plist=agents/(LABEL+".plist")
    if plist.exists() or plist.is_symlink():raise ValueError("LaunchAgent already exists")
    save(r/"config.json",cfg);save(r/"state.json",{"cursor":0,"status":"installed"})
    env={"PATH":str(Path(ghpath).parent)+":/usr/bin:/bin:/usr/sbin:/sbin","HOME":str(Path.home())}
    for key in ("GH_CONFIG_DIR","XDG_CONFIG_HOME"):
        if os.environ.get(key):env[key]=os.environ[key]
    payload={"Label":LABEL,"ProgramArguments":[str(executable),str(app),"watch","serve"],
        "EnvironmentVariables":env,"RunAtLoad":True,"KeepAlive":True,"ThrottleInterval":15,
        "StandardOutPath":str(r/"listener.stdout"),"StandardErrorPath":str(r/"listener.stderr")}
    with plist.open("xb") as f:plistlib.dump(payload,f)
    subprocess.run(["/bin/launchctl","bootstrap",f"gui/{os.getuid()}",str(plist)],check=True)
    print("ITR request relay installed; designated captures only")
def uninstall(r):
    plist=Path.home()/"Library/LaunchAgents"/(LABEL+".plist")
    if plist.exists():
        subprocess.run(["/bin/launchctl","bootout",f"gui/{os.getuid()}",str(plist)],check=True)
        plist.unlink()
    for name in ("config.json","state.json"):
        (r/name).unlink(missing_ok=True)
def main(argv):
    os.umask(0o077)
    p=argparse.ArgumentParser(prog="itr watch");sub=p.add_subparsers(dest="action",required=True)
    a=sub.add_parser("install");a.add_argument("--repo",required=True);a.add_argument("--issue",type=int,required=True);a.add_argument("--consent",action="store_true")
    a=sub.add_parser("capture");a.add_argument("command",nargs=argparse.REMAINDER)
    sub.add_parser("serve");sub.add_parser("status");sub.add_parser("uninstall")
    args=p.parse_args(argv);r=root()
    if args.action=="install":install(r,args)
    elif args.action=="capture":return capture(r,args.command)
    elif args.action=="serve":serve(r)
    elif args.action=="status":print(json.dumps({"config":config(r),"state":state(r)},sort_keys=True))
    elif args.action=="uninstall":uninstall(r)
    return 0
