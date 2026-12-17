"""Provider proof gate for a future trusted conversation-origin integration.

No live origin provider is configured or supplied. An agent/browser tab list
is not a provider. The API is inert unless an explicitly trusted signer is
integrated and its public key pinned out of band. Do not substitute fixtures.
"""
import hashlib,json,pathlib,re,secrets,shutil,subprocess,tempfile,threading,time

AUDIENCE="hritik-vashishth/itr-bridge:automatic-binding-II"
MAX_PROOF_AGE=30
HEX=re.compile(r"[0-9a-f]{64}")
class Held(Exception): pass
def need(ok,msg):
    if not ok: raise Held(msg)
def canonical(obj):
    return json.dumps(obj,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()

class Gate:
    def __init__(self, provider=None, key=None, key_sha256=None, *, clock=time.time):
        self.provider=provider; self.key=key; self.key_sha256=key_sha256
        self.clock=clock; self.lock=threading.Lock(); self.pending={}
    def ready(self):
        return bool(isinstance(self.provider,str) and self.provider and isinstance(self.key,bytes)
                    and isinstance(self.key_sha256,str) and HEX.fullmatch(self.key_sha256)
                    and hashlib.sha256(self.key).hexdigest()==self.key_sha256 and shutil.which("openssl"))
    def challenge(self, conversation, session, issue):
        # Trusted integration must independently obtain origin; caller-provided
        # values are the *expected* targets, not evidence of origin.
        need(self.ready(),"HELD_NO_TRUSTED_ORIGIN_PROVIDER")
        need(isinstance(conversation,str) and HEX.fullmatch(conversation) and isinstance(session,str) and HEX.fullmatch(session) and type(issue) is int and issue>1,"target schema")
        with self.lock:
            now=int(self.clock())
            self.pending={k:v for k,v in self.pending.items() if now<v["expires"]}
            need(len(self.pending)<128,"challenge bound")
            nonce=secrets.token_hex(32)
            q=dict(version=2,audience=AUDIENCE,provider=self.provider,action="ITR RADIO",conversation=conversation,session=session,issue=issue,nonce=nonce,issued=now,expires=now+MAX_PROOF_AGE)
            self.pending[nonce]=q
            return dict(q)
    def verify(self, proof, signature):
        need(self.ready(),"HELD_NO_TRUSTED_ORIGIN_PROVIDER")
        need(type(proof) is dict and type(signature) is bytes and 0<len(signature)<=1024,"proof shape")
        nonce=proof.get("nonce")
        need(isinstance(nonce,str) and HEX.fullmatch(nonce),"nonce")
        with self.lock:
            expected=self.pending.pop(nonce,None) # one attempt, even invalid
        need(expected is not None and canonical(proof)==canonical(expected),"challenge mismatch or replay")
        now=int(self.clock())
        need(expected["issued"]<=now<expected["expires"],"expired or rollback")
        # Verify the canonical assertion using an explicitly pinned signer key.
        # No shell, no remote fetch, no key creation, isolated temporary files.
        with tempfile.TemporaryDirectory(prefix="itr-origin-proof-") as d:
            p=pathlib.Path(d)
            (p/"public.pem").write_bytes(self.key)
            (p/"assertion.json").write_bytes(canonical(proof))
            (p/"signature").write_bytes(signature)
            result=subprocess.run([shutil.which("openssl"),"dgst","-sha256","-verify",str(p/"public.pem"),"-signature",str(p/"signature"),str(p/"assertion.json")],capture_output=True,timeout=10)
            need(result.returncode==0,"signature rejected")
        return dict(expected)
    def pair(self, registry, proof, signature):
        claim=self.verify(proof,signature)
        current=registry.discover(claim["conversation"])
        need(current["session"]==claim["session"] and current["issue"]==claim["issue"] and current["state"]=="pending","registry target changed")
        need(int(self.clock())<claim["expires"],"expired before CAS")
        return registry.pair(claim["conversation"],claim["session"])

if __name__=="__main__":
    # Explicit read-only capability gate; deliberately no URL/marker override.
    g=Gate()
    print("EXACT_BROWSER_PAIRING=HELD_NO_TRUSTED_ORIGIN_PROVIDER")
    print("NO_REGISTRATION_OR_PAIRING_MUTATION")
    raise SystemExit(2)
