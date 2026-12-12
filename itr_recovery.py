"""Opt-in crash recovery for ITR/2. POSIX local lock; no automatic ambiguous POST retry."""
import hashlib
import json
import os
from itr_platform import exclusive_lock, sync_directory, private_path
import tempfile
from pathlib import Path
import itr_v2 as v2

def save(path, state):
    fd, name = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(state, f, sort_keys=True)
            f.flush()
            os.fsync(f.fileno())
        os.replace(name, path)
        sync_directory(path.parent)
    finally:
        if os.path.exists(name):
            os.unlink(name)

def reconcile(repo, issue, body):
    from itr import gh, destination
    endpoint = destination(repo, issue)
    # Exhaust all pages; never interpret a failed listing as absence.
    pages = json.loads(gh("api", "--hostname", "github.com", "--paginate",
                          "--slurp", endpoint + "?per_page=100"))
    matches = [c["id"] for page in pages for c in page if c.get("body") == body]
    if len(matches) != 1:
        raise ValueError("ambiguous delivery: expected exactly one matching comment; inspect issue")
    cid = matches[0]
    if v2.read(repo, issue, cid) != body:
        raise ValueError("reconciliation readback mismatch")
    return cid

def deliver(repo, issue, source, directory, resume=False, *, screen=False, remote_claim=False, expected_sha256=None):
    from itr import destination
    destination(repo, issue)
    directory = v2.private_directory(directory)
    # Private disk snapshot: one pass over the original, bounded memory.
    with tempfile.TemporaryFile(dir=directory) as snapshot:
        full = hashlib.sha256()
        total = 0
        with Path(source).open("rb") as original:
            while chunk := original.read(v2.CHUNK):
                total += len(chunk)
                if total > v2.MAX_BYTES:
                    raise ValueError('transfer exceeds byte limit')
                snapshot.write(chunk)
                full.update(chunk)
        if not total:
            raise ValueError("empty recovery payload")
        if expected_sha256 is not None and full.hexdigest() != expected_sha256:
            raise ValueError("reviewed digest does not match snapshot")
        snapshot.seek(0)
        if screen:
            import itr_security
            hits = itr_security.screen(snapshot)
            if hits:
                raise ValueError("sensitive-data rules matched: " + ", ".join(hits))
            snapshot.seek(0)
        identity = hashlib.sha256(json.dumps([repo.lower(), issue, full.hexdigest()]).encode()).hexdigest()
        return deliver_snapshot(repo, issue, snapshot, directory, identity, resume, remote_claim)

def deliver_snapshot(repo, issue, snapshot, directory, identity, resume, remote_claim=False):
    path = directory / (identity + ".json")
    with exclusive_lock(directory / (identity + ".lock")):
        if path.is_symlink() or path.exists():
            private_path(path, directory=False)
            state = json.loads(path.read_text())
        else:
            state = {"ids": [], "pending": None}
        if state.get("identity", identity) != identity:
            raise ValueError("journal identity mismatch")
        state["identity"] = identity
        # Existing journals must reproduce exact RC2 comment bodies.
        policy = state.get("encoding_policy", "legacy-preview-v1" if path.exists() else "compact-v1")
        if policy not in v2.transport.POLICIES:
            raise ValueError("unknown journal encoding policy")
        state["encoding_policy"] = policy
        if path.exists() and state.get("remote_claim", False) != remote_claim:
            raise ValueError("cannot change remote claim policy of existing transfer")
        state["remote_claim"] = remote_claim
        if remote_claim:
            import itr_claim
            if "claim_owner" not in state:
                state["claim_owner"] = itr_claim.prepare(repo)
                save(path, state)
            itr_claim.ensure(repo, identity, state["claim_owner"], state.get("claim_confirmed", False))
            state["claim_confirmed"] = True
            save(path, state)
        # Pin serialization before first remote effect.
        save(path, state)
        def emit(body, index):
            ids = state["ids"]
            if index < len(ids):
                cid = ids[index]
                if v2.read(repo, issue, cid) != body:
                    raise ValueError("checkpoint readback mismatch")
                return cid
            if index != len(ids):
                raise ValueError("invalid checkpoint order")
            if state["pending"] is not None:
                if not resume or state["pending"] != body:
                    raise ValueError("pending delivery; use --resume after inspecting issue")
                cid = reconcile(repo, issue, body)
            else:
                if remote_claim:
                    itr_claim.ensure(repo, identity, state["claim_owner"], True)
                state["pending"] = body
                save(path, state)
                cid = v2.post(repo, issue, body)
            ids.append(cid)
            state["pending"] = None
            save(path, state)
            return cid
        return v2.send_stream(repo, issue, snapshot,
                              emit=emit, transfer=identity, policy=policy)
