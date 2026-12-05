"""Small explicit adapter registry. No dynamic imports from untrusted URIs."""
import hashlib
import os
import re
import tempfile
from pathlib import Path
import itr_recovery
import itr_security

def file_source(value, stdin):
    return Path(value).expanduser().open("rb")

def stdin_source(value, stdin):
    if value:
        raise ValueError("stdin source must be stdin:")
    from contextlib import nullcontext
    return nullcontext(stdin)

def local_destination(value, path, digest, options):
    target = Path(value).expanduser()
    # Create atomically without silently overwriting any existing destination.
    fd, name = tempfile.mkstemp(dir=target.parent)
    try:
        full = hashlib.sha256()
        with os.fdopen(fd, "wb") as out, path.open("rb") as src:
            while chunk := src.read(24000):
                out.write(chunk)
                full.update(chunk)
            out.flush()
            os.fsync(out.fileno())
        if full.hexdigest() != digest:
            raise ValueError("local copy digest mismatch")
        os.link(name, target)
    finally:
        os.unlink(name)
    print("VERIFIED SHA256:", digest)

def github_destination(value, path, digest, options):
    match = re.fullmatch(r"([A-Za-z0-9-]+/[A-Za-z0-9_.-]+)#([1-9][0-9]*)", value)
    if not match:
        raise ValueError("GitHub destination must be github:OWNER/REPO#ISSUE")
    if not options.get("reviewed"):
        raise ValueError("remote relay requires --reviewed")
    return itr_recovery.deliver(match[1], int(match[2]), path,
        options.get("directory", "~/.itr/recovery"), options.get("resume", False),
        screen=True, remote_claim=options.get("remote_claim", False),
        expected_sha256=digest)

SOURCES = {"file": file_source, "stdin": stdin_source}
DESTINATIONS = {"file": local_destination, "github": github_destination}

def resolve(spec, registry):
    scheme, sep, value = spec.partition(":")
    if not sep or scheme not in registry:
        raise ValueError("unsupported adapter scheme")
    return registry[scheme], value

def relay(source, destination, stdin, **options):
    from itr_v2 import private_directory
    reader, source_value = resolve(source, SOURCES)
    writer, destination_value = resolve(destination, DESTINATIONS)
    root = private_directory(options.get("directory", "~/.itr/recovery"))
    with tempfile.TemporaryDirectory(dir=root) as directory:
        path = Path(directory) / "snapshot"
        full = hashlib.sha256()
        with reader(source_value, stdin) as src, path.open("xb") as out:
            while chunk := src.read(24000):
                full.update(chunk)
                out.write(chunk)
        digest = full.hexdigest()
        expected = options.get("expected_sha256")
        if expected is not None and expected != digest:
            raise ValueError("reviewed digest mismatch")
        with path.open("rb") as src:
            hits = itr_security.screen(src)
        if hits:
            raise ValueError("sensitive-data rules matched: " + ", ".join(hits))
        return writer(destination_value, path, digest, options)
