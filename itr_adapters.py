"""Small explicit adapter registry. No dynamic imports from untrusted URIs."""
import hashlib
import os
import re
import tempfile
from pathlib import Path
import sys
from contextlib import contextmanager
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
    if os.name == 'nt':
        from itr_platform import private_path
        private_path(target.parent, directory=True)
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
    import itr_recovery
    if os.name == 'posix':
        from itr_v2 import private_directory, MAX_BYTES
        from itr_continuity import retain
        root = private_directory(options.get("directory", "~/.itr/recovery"))
        path = retain(root, path, digest, MAX_BYTES)
        print("ITR retained source:", path.absolute(), file=sys.stderr, flush=True)
        print("ITR recovery journal:", root.absolute(), file=sys.stderr, flush=True)
    return itr_recovery.deliver(match[1], int(match[2]), path,
        options.get("directory", "~/.itr/recovery"), options.get("resume", False),
        screen=True, remote_claim=options.get("remote_claim", False),
        expected_sha256=digest)

@contextmanager
def github_source(value, stdin):
    from itr_v2 import retrieve, private_directory
    match = re.fullmatch(r"([A-Za-z0-9-]+/[A-Za-z0-9_.-]+)#([1-9][0-9]*)@([1-9][0-9]*)", value)
    if not match:
        raise ValueError("GitHub source must be github:OWNER/REPO#ISSUE@RECEIPT")
    # Retrieval verifies all parts before exposing a stream.
    with tempfile.TemporaryFile(dir=private_directory("~/.itr/recovery")) as stream:
        retrieve(match[1], int(match[2]), int(match[3]), stream)
        stream.seek(0)
        yield stream

def stdout_destination(value, path, digest, options):
    if value:
        raise ValueError("stdout destination must be stdout:")
    output = options.get("stdout")
    if output is None:
        output = sys.stdout.buffer
    with path.open("rb") as src:
        while chunk := src.read(24000):
            output.write(chunk)
    output.flush()
    print("VERIFIED SHA256:", digest, file=sys.stderr)

def last_source(value, stdin):
    from itr_v2 import last_path
    return last_path(value or "~/.itr").open("rb")

SOURCES = {"file": file_source, "stdin": stdin_source, "github": github_source, "last": last_source}
DESTINATIONS = {"file": local_destination, "github": github_destination, "stdout": stdout_destination}

def register_adapter(registry, scheme, adapter):
    """Explicit registration by trusted application code only."""
    if registry is not SOURCES and registry is not DESTINATIONS:
        raise ValueError("unknown registry")
    if not re.fullmatch(r"[a-z][a-z0-9+.-]*", scheme) or scheme in registry or not callable(adapter):
        raise ValueError("invalid or existing adapter")
    registry[scheme] = adapter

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
        total = 0
        from itr_v2 import MAX_BYTES
        with reader(source_value, stdin) as src, path.open("xb") as out:
            while chunk := src.read(24000):
                total += len(chunk)
                if writer is github_destination and total > MAX_BYTES:
                    raise ValueError("transfer exceeds byte limit")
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
