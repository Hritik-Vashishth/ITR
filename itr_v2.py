"""ITR/2: ordered multipart delivery with a final verified receipt."""
import base64
import hashlib
import json
import os
import stat
from pathlib import Path
import subprocess
import sys
import tempfile
import zlib

import itr_transport as transport

CHUNK = transport.CHUNK
MAX_BYTES = transport.MAX_BYTES

def sha(data):
    return hashlib.sha256(data).hexdigest()

encode = transport.encode
decode = transport.decode

def post(repo, issue, body):
    from itr import gh, destination
    endpoint = destination(repo, issue)
    try:
        result = json.loads(gh("api", "--hostname", "github.com", endpoint,
            "--method", "POST", "--input", "-", payload=json.dumps({"body": body})))
        cid = result["id"]
        if type(cid) is not int or cid < 1:
            raise ValueError("invalid comment ID")
    except (subprocess.SubprocessError, ValueError, KeyError, TypeError) as exc:
        raise ValueError("delivery unconfirmed; inspect the issue before retrying") from exc
    print("Posted comment ID:", cid, flush=True)
    if read(repo, issue, cid) != body:
        raise ValueError("remote readback mismatch")
    return cid

def read(repo, issue, cid):
    from itr import gh
    if type(cid) is not int or cid < 1:
        raise ValueError("invalid comment ID")
    result = json.loads(gh("api", "--hostname", "github.com",
        f"repos/{repo}/issues/comments/{cid}"))
    expected = f"https://api.github.com/repos/{repo}/issues/{issue}"
    if result.get("issue_url", "").lower() != expected.lower():
        raise ValueError("comment belongs to another issue")
    return result["body"]

def send_stream(repo, issue, stream, emit=None, transfer=None, policy='compact-v1'):
    import itr_security
    if emit is None:
        emit = lambda body, index: post(repo, issue, body)
    cid, digest = transport.send(repo, issue, stream, emit, transfer, policy, screen=itr_security.screen)
    print("Receipt:", f"https://github.com/{repo}/issues/{issue}#issuecomment-{cid}")
    print("VERIFIED SHA256:", digest)
    return cid


def retrieve(repo, issue, cid, output, *, receipt_check=None):
    from itr import destination, unpack
    destination(repo, issue)
    staging = private_directory('~/.itr/recovery') if os.name == 'nt' else None
    return transport.retrieve(repo, issue, cid, output, read, unpack, receipt_check=receipt_check, staging=staging)


def private_directory(directory):
    directory = Path(directory).expanduser()
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    from itr_platform import private_path
    private_path(directory, directory=True)
    return directory

def remember(directory, path):
    fd, marker = tempfile.mkstemp(prefix=".last-", dir=directory)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(path.name)
    os.replace(marker, directory / "last")

def ingest(stream, directory):
    """Save an explicitly exported transcript or other input, byte for byte."""
    directory = private_directory(directory)
    fd, name = tempfile.mkstemp(prefix="run-", suffix=".log", dir=directory)
    path = Path(name)
    total = 0
    with os.fdopen(fd, "wb") as log:
        while data := stream.read(CHUNK):
            log.write(data)
            total += len(data)
    if not total:
        path.unlink()
        raise ValueError("empty input; no capture recorded")
    remember(directory, path)
    print("ITR log:", path, file=sys.stderr, flush=True)
    return path

def capture(command, directory):
    if not command:
        raise ValueError("command required after --")
    directory = private_directory(directory)
    # Unique files avoid overwriting other sessions.
    fd, name = tempfile.mkstemp(prefix="run-", suffix=".log", dir=directory)
    path = Path(name)
    print("ITR log:", path, file=sys.stderr, flush=True)
    with os.fdopen(fd, "wb") as log:
        try:
            with subprocess.Popen(command, stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT) as child:
                while data := child.stdout.read1(65536):
                    log.write(data)
                    log.flush()
                    sys.stdout.buffer.write(data)
                    sys.stdout.buffer.flush()
                code = child.wait()
        except OSError as exc:
            code = 127
            log.write(("\nITR launch error: " + str(exc) + "\n").encode("utf-8"))
        log.write(("\nITR exit status: " + str(code) + "\n").encode("ascii"))
    remember(directory, path)
    return code if code >= 0 else 128 - code

def last_path(directory):
    directory = private_directory(directory)
    name = (directory / "last").read_text(encoding="utf-8")
    if Path(name).name != name or not name.startswith("run-") or not name.endswith(".log"):
        raise ValueError("invalid last capture pointer")
    return directory / name
