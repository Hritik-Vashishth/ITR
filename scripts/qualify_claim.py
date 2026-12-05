#!/usr/bin/env python3
"""Live contention test on a dedicated private repo; creates a persistent claim."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import itr
import itr_claim
import itr_v2

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--repo", required=True)
    p.add_argument("--issue", required=True, type=int)
    p.add_argument("--approved-dedicated-repo", action="store_true", required=True)
    args = p.parse_args()
    itr.destination(args.repo, args.issue)
    if itr_claim.api("repos/" + args.repo + "/actions/permissions").get("enabled") is not False:
        raise ValueError("Actions must be disabled")
    root = itr_v2.private_directory("~/.itr/qualification")
    directory = Path(tempfile.mkdtemp(prefix="claim-", dir=root))
    print("Evidence directory:", directory, flush=True)
    data = ("ITR SYNTHETIC CLAIM " + secrets.token_hex(32) + "\n").encode()
    report = directory / "report"
    report.write_bytes(data)
    digest = hashlib.sha256(data).hexdigest()
    identity = hashlib.sha256(json.dumps([args.repo.lower(), args.issue, digest]).encode()).hexdigest()
    cli = str(Path(__file__).resolve().parents[1] / "itr.py")
    processes = []
    try:
        for n in (1, 2):
            log = (directory / f"client-{n}.log").open("wb")
            try:
                child = subprocess.Popen([sys.executable, cli, "recover", str(report),
                    "--repo", args.repo, "--issue", str(args.issue), "--directory",
                    str(directory / f"journal-{n}"), "--reviewed", "--remote-claim",
                    "--screen", "--expected-sha256", digest], stdout=log, stderr=subprocess.STDOUT)
                processes.append(child)
            finally:
                log.close()
        codes = [child.wait(timeout=300) for child in processes]
    finally:
        for child in processes:
            if child.poll() is None:
                child.kill()
                child.wait()
    if sorted(codes) != [0, 1]:
        raise AssertionError(f"unexpected exit codes: {codes}")
    winner = codes.index(0) + 1
    loser = 3 - winner
    states = {n: json.loads((directory / f"journal-{n}" / (identity + ".json")).read_text()) for n in (1, 2)}
    win, lose = states[winner], states[loser]
    if not win["claim_confirmed"] or win["pending"] is not None or len(win["ids"]) != 2:
        raise AssertionError("winner journal invalid")
    if lose.get("claim_confirmed") or lose["ids"] or lose["pending"] is not None:
        raise AssertionError("loser journal indicates a write")
    if win["claim_owner"] == lose["claim_owner"]:
        raise AssertionError("owners must be distinct")
    itr_claim.ensure(args.repo, identity, win["claim_owner"], True)
    import io
    out = io.BytesIO()
    itr_v2.retrieve(args.repo, args.issue, win["ids"][-1], out)
    if out.getvalue() != data:
        raise AssertionError("winner payload mismatch")
    endpoint = itr.destination(args.repo, args.issue)
    pages = json.loads(itr.gh("api", "--hostname", "github.com", "--paginate", "--slurp", endpoint + "?per_page=100"))
    ids = []
    for page in pages:
        for comment in page:
            header, _, raw = comment["body"].partition("\n")
            if header not in ("ITR/2 PART", "ITR/2 RECEIPT"):
                continue
            try:
                record = json.loads(raw)
            except ValueError:
                continue
            if isinstance(record, dict) and record.get("transfer") == identity:
                ids.append(comment["id"])
    if sorted(ids) != sorted(win["ids"]):
        raise AssertionError("unexpected remote records for transfer")
    print(f"LIVE INDEPENDENT-JOURNAL CONTENTION PASS receipt={win['ids'][-1]} sha256={digest}")
    print("Scope: two local processes, not two physical hosts. Claim ref and journals retained.")

if __name__ == "__main__":
    main()
