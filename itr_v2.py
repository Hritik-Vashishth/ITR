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

CHUNK = 24000

def sha(data):
    return hashlib.sha256(data).hexdigest()

def encode(kind, fields):
    return "ITR/2 " + kind + "\n" + json.dumps(fields, sort_keys=True, separators=(",", ":"))

def decode(body, kind):
    header, raw = body.split("\n", 1)
    if header != "ITR/2 " + kind:
        raise ValueError("unexpected ITR record type")
    fields = json.loads(raw)
    if not isinstance(fields, dict):
        raise ValueError("invalid record")
    return fields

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

def send_stream(repo, issue, stream, emit=None, transfer=None):
    if emit is None:
        emit = lambda body, index: post(repo, issue, body)
    # Each part is independently checked. Only the final receipt marks completion.
    full = hashlib.sha256()
    previous = None
    count = total = 0
    while True:
        data = stream.read(CHUNK)
        if not data:
            break
        count += 1
        total += len(data)
        full.update(data)
        fields = {"index": count, "previous": previous,
            "sha256": sha(data), "base64": base64.b64encode(data).decode("ascii")}
        if transfer is not None:
            fields["transfer"] = transfer
        compressed = zlib.compress(data, 6)
        if len(compressed) < len(data):
            fields["codec"] = "zlib"
            fields["base64"] = base64.b64encode(compressed).decode("ascii")
        # Optional readable copy for consumers that cannot run a decoder.
        # Base64 is always authoritative; omit the copy if it would exceed the budget.
        fields["text_preview"] = data.decode("utf-8", errors="replace")
        body = encode("PART", fields)
        if len(body) > 60000:
            del fields["text_preview"]
            body = encode("PART", fields)
        previous = emit(body, count - 1)
    if not count:
        raise ValueError("empty report; capture output before sending")
    fields = {"parts": count, "bytes": total, "sha256": full.hexdigest(), "last": previous}
    if transfer is not None:
        fields["transfer"] = transfer
    receipt = encode("RECEIPT", fields)
    cid = emit(receipt, count)
    print("Receipt:", f"https://github.com/{repo}/issues/{issue}#issuecomment-{cid}")
    print("VERIFIED SHA256:", full.hexdigest())
    return cid

def retrieve(repo, issue, cid, output, *, receipt_check=None):
    from itr import destination, unpack
    destination(repo, issue)
    body = read(repo, issue, cid)
    if body.startswith("ITR/1\n"):
        if receipt_check is not None:
            raise ValueError("authenticated retrieval requires an ITR/2 receipt")
        output.write(unpack(body))
        return
    receipt = decode(body, "RECEIPT")
    if receipt_check is not None:
        receipt_check(receipt)
    count, total, previous = receipt["parts"], receipt["bytes"], receipt["last"]
    if type(count) is not int or count < 1 or type(total) is not int or total < 1:
        raise ValueError("invalid receipt")
    if not (count - 1) * CHUNK < total <= count * CHUNK:
        raise ValueError("invalid receipt length")
    transfer = receipt.get("transfer")
    if transfer is not None:
        expected_transfer = sha(json.dumps([repo.lower(), issue, receipt["sha256"]]).encode())
        if transfer != expected_transfer:
            raise ValueError("receipt transfer identity mismatch")
    # Reverse chain permits bounded comment sizes without a growing ID manifest.
    # Use disk-backed temporary storage and publish nothing until fully verified.
    with tempfile.TemporaryFile() as tmp:
        for index in range(count, 0, -1):
            part = decode(read(repo, issue, previous), "PART")
            if part.get("transfer") != transfer:
                raise ValueError("part transfer identity mismatch")
            if type(part["index"]) is not int or part["index"] != index:
                raise ValueError("part order mismatch")
            data = base64.b64decode(part["base64"], validate=True)
            expected = total - (count - 1) * CHUNK if index == count else CHUNK
            codec = part.get("codec", "raw")
            if codec == "zlib":
                decoder = zlib.decompressobj()
                try:
                    data = decoder.decompress(data, expected + 1)
                except zlib.error as exc:
                    raise ValueError("invalid compressed part") from exc
                if not decoder.eof or decoder.unused_data or decoder.unconsumed_tail:
                    raise ValueError("invalid compressed part")
            elif codec != "raw":
                raise ValueError("unsupported codec")
            if len(data) != expected or sha(data) != part["sha256"]:
                raise ValueError("part integrity mismatch")
            tmp.seek((index - 1) * CHUNK)
            tmp.write(data)
            previous = part["previous"]
        if previous is not None:
            raise ValueError("unexpected chain predecessor")
        tmp.seek(0)
        full = hashlib.sha256()
        while data := tmp.read(CHUNK):
            full.update(data)
        if full.hexdigest() != receipt["sha256"]:
            raise ValueError("report integrity mismatch")
        tmp.seek(0)
        while data := tmp.read(CHUNK):
            output.write(data)

def private_directory(directory):
    directory = Path(directory).expanduser()
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    meta = directory.lstat()
    if not stat.S_ISDIR(meta.st_mode) or meta.st_uid != os.getuid() or meta.st_mode & 0o077:
        raise ValueError("capture directory must be an owner-only directory (chmod 700)")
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
