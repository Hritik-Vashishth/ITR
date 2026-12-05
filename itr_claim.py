"""Persistent remote reservation; no automatic release, force update or takeover."""
import json
import re
import secrets
from urllib.parse import quote
from subprocess import SubprocessError

def checked_sha(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{40}", value):
        raise ValueError("invalid Git object SHA")
    return value

def api(endpoint, payload=None):
    from itr import gh
    args = ["api", "--hostname", "github.com", endpoint]
    if payload is not None:
        args += ["--method", "POST", "--input", "-"]
    return json.loads(gh(*args, payload=json.dumps(payload) if payload is not None else None))

def prepare(repo):
    # Unique owner object. Its tree is unchanged; no source branch is modified.
    meta = api("repos/" + repo)
    if meta.get("private") is not True or meta.get("visibility") != "private":
        raise ValueError("remote claim requires private repository")
    if api("repos/" + repo + "/actions/permissions").get("enabled") is not False:
        raise ValueError("remote claim requires verified disabled GitHub Actions")
    base = api("repos/" + repo + "/commits/" + quote(meta["default_branch"], safe=""))
    parent = checked_sha(base["sha"])
    tree = checked_sha(base["commit"]["tree"]["sha"])
    result = api("repos/" + repo + "/git/commits", {
        "message": "ITR transfer reservation " + secrets.token_hex(32),
        "tree": tree, "parents": [parent]})
    return checked_sha(result["sha"])

def ensure(repo, identity, owner, confirmed=False):
    # Caller also checks issue/destination. Only an atomic create is allowed.
    if not isinstance(identity, str) or not re.fullmatch(r"[0-9a-f]{64}", identity):
        raise ValueError("invalid transfer identity")
    checked_sha(owner)
    ref = "heads/itr-claims/" + identity
    prefix = "repos/" + repo + "/git/"
    if not confirmed:
        # Reservation creation must not cause workflow execution.
        if api("repos/" + repo + "/actions/permissions").get("enabled") is not False:
            raise ValueError("remote claim requires verified disabled GitHub Actions")
        try:
            api(prefix + "refs", {"ref": "refs/" + ref, "sha": owner})
        except (SubprocessError, ValueError, KeyError):
            # A lost response or an existing ref is not permission to send.
            # Readback must prove ownership, even after a successful create.
            pass
    result = api(prefix + "ref/" + ref)
    if result.get("ref") != "refs/" + ref or result.get("object", {}).get("sha") != owner:
        raise ValueError("remote transfer reserved by another journal; refusing delivery")
    return True
