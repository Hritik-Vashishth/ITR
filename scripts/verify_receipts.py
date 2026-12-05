#!/usr/bin/env python3
"""Independent ITR/2 verifier; no import from the ITR implementation."""
import argparse
import base64
import hashlib
import json
import re
import subprocess
import tempfile
import zlib

CHUNK = 24000

def read_comment(repo, issue, cid):
    if type(cid) is not int or cid < 1:
        raise ValueError("invalid comment ID")
    result = subprocess.run(["gh", "api", "--hostname", "github.com",
        f"repos/{repo}/issues/comments/{cid}"], capture_output=True, check=True,
        text=True, timeout=30)
    obj = json.loads(result.stdout)
    if obj.get("issue_url", "").lower() != f"https://api.github.com/repos/{repo}/issues/{issue}".lower():
        raise ValueError("wrong issue")
    return obj["body"]

def parse(body, kind):
    header, sep, raw = body.partition("\n")
    if header != "ITR/2 " + kind or not sep:
        raise ValueError("wrong record type")
    record = json.loads(raw)
    if not isinstance(record, dict):
        raise ValueError("invalid record")
    return record

def verify(repo, issue, cid, expected_digest=None, reader=read_comment):
    receipt = parse(reader(repo, issue, cid), "RECEIPT")
    count, total = receipt["parts"], receipt["bytes"]
    if type(count) is not int or type(total) is not int or count < 1 or not (count-1)*CHUNK < total <= count*CHUNK:
        raise ValueError("invalid length metadata")
    digest = receipt["sha256"]
    if not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest):
        raise ValueError("invalid receipt digest")
    if expected_digest is not None and digest != expected_digest:
        raise ValueError("trusted digest mismatch")
    transfer = receipt.get("transfer")
    if transfer is not None:
        expected_transfer = hashlib.sha256(json.dumps([repo.lower(), issue, digest]).encode()).hexdigest()
        if transfer != expected_transfer:
            raise ValueError("invalid transfer identity")
    previous = receipt["last"]
    with tempfile.TemporaryFile() as out:
        for index in range(count, 0, -1):
            part = parse(reader(repo, issue, previous), "PART")
            if type(part["index"]) is not int or part["index"] != index or part.get("transfer") != transfer:
                raise ValueError("invalid chain identity or order")
            expected = total - (count-1)*CHUNK if index == count else CHUNK
            data = base64.b64decode(part["base64"], validate=True)
            codec = part.get("codec", "raw")
            if codec == "zlib":
                decoder = zlib.decompressobj()
                data = decoder.decompress(data, expected+1)
                if not decoder.eof or decoder.unused_data or decoder.unconsumed_tail:
                    raise ValueError("invalid compressed frame")
            elif codec != "raw":
                raise ValueError("unknown codec")
            if len(data) != expected or hashlib.sha256(data).hexdigest() != part["sha256"]:
                raise ValueError("part digest or length mismatch")
            out.seek((index-1)*CHUNK)
            out.write(data)
            previous = part["previous"]
        if previous is not None:
            raise ValueError("invalid chain root")
        out.seek(0)
        full = hashlib.sha256()
        while data := out.read(CHUNK):
            full.update(data)
        if full.hexdigest() != digest:
            raise ValueError("full digest mismatch")
    return total, count, digest

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--repo", required=True)
    p.add_argument("--issue", required=True, type=int)
    p.add_argument("receipts", nargs="+", help="COMMENT_ID:TRUSTED_SHA256")
    args = p.parse_args()
    if not re.fullmatch(r"[A-Za-z0-9-]+/[A-Za-z0-9_.-]+", args.repo) or args.repo.split("/")[1] in (".", "..") or args.issue < 1:
        p.error("invalid destination")
    for spec in args.receipts:
        cid, expected = spec.split(":", 1)
        total, count, digest = verify(args.repo, args.issue, int(cid), expected)
        print(f"INDEPENDENT RECEIPT PASS {cid} {total} bytes {count} parts {digest}")

if __name__ == "__main__":
    main()
