#!/usr/bin/env python3
"""Explicit live test: synthetic content, private issue, real POST then injected interruption."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import secrets
import sys
import tempfile
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import itr
import itr_recovery as recovery
import itr_v2 as v2

class InjectedInterruption(Exception):
    pass

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--repo", required=True)
    p.add_argument("--issue", type=int, required=True)
    p.add_argument("--approved-live", action="store_true", required=True)
    args = p.parse_args()
    itr.destination(args.repo, args.issue)
    root = v2.private_directory("~/.itr/qualification")
    # Preserve journals and evidence even on a failed qualification.
    directory = Path(tempfile.mkdtemp(prefix="live-", dir=root))
    print("Live qualification evidence directory:", directory, flush=True)
    for stage in ("part", "receipt"):
        path = directory / (stage + ".txt")
        data = ("ITR synthetic live qualification " + stage + " " + secrets.token_hex(16) + "\n").encode() * 750
        path.write_bytes(data)
        journal = directory / (stage + "-journal")
        digest = hashlib.sha256(data).hexdigest()
        real = v2.post
        accepted = []
        def interrupt(repo, issue, body):
            cid = real(repo, issue, body)
            accepted.append(cid)
            if stage == "part" or body.startswith("ITR/2 RECEIPT"):
                raise InjectedInterruption("accepted remote comment before checkpoint")
            return cid
        try:
            with patch.object(v2, "post", side_effect=interrupt):
                recovery.deliver(args.repo, args.issue, path, journal, screen=True, expected_sha256=digest)
        except InjectedInterruption:
            pass
        else:
            raise AssertionError("interruption was not injected")
        if not accepted:
            raise AssertionError("no confirmed remote acceptance")
        state_path, = journal.glob("*.json")
        state = json.loads(state_path.read_text())
        if not state["pending"]:
            raise AssertionError("pending checkpoint missing")
        receipt = recovery.deliver(args.repo, args.issue, path, journal, True, screen=True, expected_sha256=digest)
        out = io.BytesIO()
        v2.retrieve(args.repo, args.issue, receipt, out)
        if out.getvalue() != data:
            raise AssertionError("live reconstructed payload mismatch")
        state = json.loads(state_path.read_text())
        if state["pending"] is not None or state["ids"][:len(accepted)] != accepted:
            raise AssertionError("accepted comment IDs not reused")
        if len(state["ids"]) != (len(data)+v2.CHUNK-1)//v2.CHUNK+1:
            raise AssertionError("unexpected checkpoint count")
        if recovery.deliver(args.repo, args.issue, path, journal, screen=True, expected_sha256=digest) != receipt:
            raise AssertionError("completed transfer did not reuse receipt")
        print(f"LIVE ACCEPTED-{stage.upper()} RECOVERY PASS receipt={receipt} sha256={digest}", flush=True)

if __name__ == "__main__":
    main()
