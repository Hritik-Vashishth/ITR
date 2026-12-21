"""Owner Mac controller for the exact, scoped ITR snapshot protocol."""
import argparse
from functools import partial
import io
import json
import os
from pathlib import Path
import plistlib
import re
import signal
import subprocess
import sys
import time
import tempfile
import uuid

import itr
import itr_watch as watch
from itr_platform import exclusive_lock, private_path
from itr_recovery import deliver, save
from itr_v2 import private_directory, retrieve

# The owner binding is generated into the pinned release archive at build time.
try:
    from owner_binding import REPO, ISSUE, ACCOUNT, ACCOUNT_ID
except ModuleNotFoundError:
    REPO = ISSUE = ACCOUNT = ACCOUNT_ID = None
VERSION = "owner-relay-3"
LABEL = "org.itr.request-relay.owner-relay-3"
LEASE_SECONDS = 900
DOMAIN = f"gui/{os.getuid()}"
JOB = f"{DOMAIN}/{LABEL}"
GH = "/opt/homebrew/bin/gh"
_OWNER_CACHE = {}


def owner_identity(pid):
    if type(pid) is not int or pid <= 1:
        raise ValueError("invalid owner PID")
    p = subprocess.run(["/bin/ps", "-p", str(pid), "-o", "lstart="],
                       env={**os.environ, "LC_ALL": "C"}, capture_output=True, text=True, timeout=3)
    value = p.stdout.strip()
    if p.returncode or not value:
        raise Stopped
    return {"pid": pid, "birth": value}


def owner_live(entry):
    owner = entry["owner"]
    pid = owner["pid"]
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    key = (pid, owner["birth"])
    t = time.monotonic()
    if key in _OWNER_CACHE and 0 <= t - _OWNER_CACHE[key] < 2:
        return True
    try:
        ok = owner_identity(pid) == owner
    except (Stopped, OSError, ValueError, subprocess.SubprocessError):
        return False
    if ok:
        _OWNER_CACHE.clear()
        _OWNER_CACHE[key] = t
    return ok


def authorize_owner(pid):
    parent = os.getppid()
    if pid is None or pid == parent:
        return owner_identity(parent)
    p = subprocess.run(["/bin/ps", "-p", str(parent), "-o", "ppid="],
                       capture_output=True, text=True, timeout=3)
    if p.returncode or p.stdout.strip() != str(pid):
        raise ValueError("owner must be the parent Terminal or its direct supervisor")
    return owner_identity(pid)


class Stopped(Exception):
    """Consent revoked or expired."""


def launch(*args):
    return subprocess.run(("/bin/launchctl", *map(str, args)),
                          capture_output=True, text=True, timeout=15)


def config(root):
    cfg = watch.config(root)
    if (cfg["repo"], cfg["issue"], cfg["requester"], cfg["requester_id"]) != (
            REPO, ISSUE, ACCOUNT, ACCOUNT_ID) or type(cfg["issue"]) is not int:
        raise ValueError("unexpected bridge configuration")
    cursor = watch.state(root)["cursor"]
    if type(cursor) is not int or cursor < 0:
        raise ValueError("invalid durable cursor")
    private_directory(root / "recovery")
    return cfg


def active(root):
    try:
        entry = watch.read_json(root / "active-owner-relay-3.json")
    except FileNotFoundError:
        raise Stopped from None
    if entry.get("revoked"):
        raise Stopped
    if not re.fullmatch(r"[0-9a-f]{32}", entry["scope"]):
        raise ValueError("invalid scope")
    if entry["mode"] == "session":
        if not owner_live(entry):
            raise Stopped
    elif not (0 <= time.monotonic() - entry["start"] < LEASE_SECONDS
              and 0 <= time.time() - entry["wall"] < LEASE_SECONDS):
        raise Stopped
    private_path(root / "scopes" / entry["scope"], directory=True)
    return entry


def locked(path):
    try:
        with exclusive_lock(path):
            return False
    except BlockingIOError:
        return True


def status(root):
    try:
        entry = active(root)
        scope = root / "scopes" / entry["scope"]
        if locked(scope / "service.lock"):
            marker = watch.read_json(scope / "service.json")
            if marker["version"] == VERSION and 0 <= time.monotonic() - marker["at"] < 60:
                return marker["status"]
    except (Stopped, FileNotFoundError):
        pass
    return None


def prepare(root, mode, owner=None):
    cfg = config(root)
    if mode == "session" and owner is None:
        owner = authorize_owner(None)
    try:
        entry = active(root)
        if entry["mode"] != mode or (mode == "session" and entry["owner"] != owner):
            raise RuntimeError("use itr off before switching supervisor or owning Terminal")
        return entry
    except Stopped:
        scopes = private_directory(root / "scopes")
        scope = scopes / uuid.uuid4().hex
        scope.mkdir(mode=0o700)
        entry = {"scope": scope.name, "mode": mode, "start": time.monotonic(),
                 "wall": time.time(), "cutoff": watch.stamp(watch.now())}
        if mode == "session":
            entry["owner"] = owner
        save(scope / "config.json", cfg)
        private_directory(scope / "outbox")
        save(root / "active-owner-relay-3.json", entry)
        return entry


def service_plist(root):
    return root / (LABEL + ".plist")


def job_loaded(root):
    job = launch("print", JOB)
    if job.returncode == 113:
        return False
    if job.returncode:
        raise RuntimeError("LaunchAgent ownership could not be verified")
    if not re.search(rf"(?m)^\s*path = {re.escape(str(service_plist(root)))}\s*$", job.stdout):
        raise RuntimeError("LaunchAgent label belongs to another job")
    return True


def start_job(root):
    launcher = Path(sys.argv[0]).resolve().with_name("run")
    private_path(launcher, directory=False)
    payload = {
        "Label": LABEL, "ProgramArguments": [str(launcher), "serve"],
        "RunAtLoad": True, "KeepAlive": {"SuccessfulExit": False},
        "ThrottleInterval": 15,
        "StandardOutPath": str(root / (VERSION + ".stdout")),
        "StandardErrorPath": str(root / (VERSION + ".stderr")),
    }
    path = service_plist(root)
    if path.is_symlink() or path.exists():
        private_path(path, directory=False)
        if plistlib.loads(path.read_bytes()) != payload:
            raise RuntimeError("LaunchAgent definition differs from the pinned runtime")
    else:
        with path.open("xb") as file:
            plistlib.dump(payload, file)
    result = launch("bootstrap", DOMAIN, path)
    if result.returncode:
        match = re.search(r"Bootstrap failed: (\d+)", result.stderr)
        detail = f" ({match[1]})" if match else ""
        raise RuntimeError(f"LaunchAgent bootstrap failed{detail}; select itr on --session for Terminal supervision")


def off(root):
    path = root / "active-owner-relay-3.json"
    try:
        entry = watch.read_json(path)
    except FileNotFoundError:
        entry = {}
    # Revoke before waiting. Every transport call independently checks consent.
    if entry and not entry.get("revoked"):
        save(path, {**entry, "revoked": True})
    until = time.monotonic() + 35
    while locked(root / "listener.lock"):
        if time.monotonic() >= until:
            raise RuntimeError("listener shutdown unconfirmed")
        time.sleep(0.1)
    if entry.get("mode") == "launch" and job_loaded(root):
        launch("bootout", JOB)
        if job_loaded(root):
            raise RuntimeError("LaunchAgent cleanup unconfirmed")
    path.unlink(missing_ok=True)


def transport(check, *args, payload=None):
    check()
    env = {"HOME": str(Path.home()), "PATH": "/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin",
           "GH_PROMPT_DISABLED": "1"}
    return subprocess.run((GH, *args), env=env, input=payload, text=True, capture_output=True,
                          check=True, timeout=12).stdout


def authenticate():
    account = json.loads(itr.gh("api", "--hostname", "github.com", "user"))
    if account.get("login", "").lower() != ACCOUNT.lower() or account.get("id") != ACCOUNT_ID:
        raise PermissionError("pinned GitHub identity mismatch")


def process(root, scope, cfg, comments, check):
    state = watch.state(root)
    cursor = state["cursor"]
    requests = [c for c in comments if watch.validate_request(c, cfg, cursor, watch.now())]
    if requests:
        request = max(requests, key=lambda item: item["id"])
        cid = request["id"]
        path = scope / "outbox" / f"{cid}.json"
        if not path.exists():
            snapshot = watch.snapshot(scope, cid).decode()
            save(path, {"request": cid, "created": request["created_at"], "text": snapshot,
                        "sha256": itr.digest(snapshot.encode()), "attempts": 0})
        save(root / "state.json", {"cursor": cid, "status": "queued", "scope": scope.name})
    elif state["status"] == "queued" and state.get("scope") == scope.name:
        cid = cursor
        path = scope / "outbox" / f"{cid}.json"
    else:
        return True

    item = watch.read_json(path)
    request = next((c for c in comments if c.get("id") == cid), None)
    if (not request or request.get("created_at") != item["created"]
            or not watch.validate_request(request, cfg, cid - 1, watch.now())):
        save(root / "state.json", {"cursor": cid, "status": "expired-or-rejected", "scope": scope.name})
        return True
    if item.get("receipt"):
        save(root / "state.json", {"cursor": cid, "status": "delivered",
                                  "receipt": item["receipt"], "sha256": item["sha256"]})
        return True

    # Each attempt is journaled before delivery. An ambiguous POST is never repeated.
    item["attempts"] += 1
    save(path, item)
    if item["attempts"] > 3:
        save(root / "state.json", {"cursor": cid, "status": "delivery-unconfirmed", "scope": scope.name})
        return False
    def authorized(*args, payload=None):
        if "--method" in args and not watch.validate_request(request, cfg, cid - 1, watch.now()):
            raise PermissionError("request expired before posting")
        return original(*args, payload=payload)

    check()
    original = itr.gh
    with tempfile.TemporaryDirectory(dir=scope) as directory:
        source = Path(directory) / "snapshot"
        source.write_bytes(item["text"].encode())
        try:
            itr.gh = authorized
            receipt = deliver(REPO, ISSUE, source, str(root / "recovery"),
                              screen=True, expected_sha256=item["sha256"])
        except (OSError, ValueError, subprocess.SubprocessError):
            # The existing journal refuses any POST with an ambiguous pending record.
            return False
        finally:
            itr.gh = original
    item["receipt"] = receipt
    save(path, item)
    save(root / "state.json", {"cursor": cid, "status": "delivered",
                              "receipt": receipt, "sha256": item["sha256"]})
    return True


def serve(root, mode):

    def ending(_signal, _frame):
        nonlocal stopping
        stopping = True

    def check():
        if stopping or active(root) != entry:
            raise Stopped

    def report(message):
        nonlocal previous
        save(scope / "service.json", {"version": VERSION, "at": time.monotonic(), "status": message})
        if message != previous:
            print(message, flush=True)
        previous = message

    entry = active(root)
    if entry["mode"] != mode:
        raise Stopped
    scope = root / "scopes" / entry["scope"]
    previous = None
    original = itr.gh, watch.gh
    stopping = False
    handlers = {sig: signal.signal(sig, ending) for sig in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM)}
    try:
        with exclusive_lock(root / "listener.lock"):
            check()
            (scope / "service.json").unlink(missing_ok=True)
            with exclusive_lock(scope / "service.lock"):
                itr.gh = watch.gh = partial(transport, check)
                config(root)
                report("LOCAL READY | checking native transport")
                delay = 5
                while True:
                    check()
                    cfg = config(root)
                    cfg["enabled_at"] = max(cfg["enabled_at"], entry["cutoff"])
                    try:
                        authenticate()
                        comments = [c for c in watch.fetch(cfg)
                                    if (c.get("created_at") or "") > entry["cutoff"]]
                        check()
                        flushed = process(root, scope, cfg, comments, check)
                        report("CONNECTED | authenticated private bridge polling" if flushed else
                               "LOCAL READY | delivery unconfirmed; inspect durable evidence")
                        delay = 5
                    except PermissionError:
                        report("LOCAL READY | transport held: pinned identity mismatch")
                        delay = min(delay * 2, 20)
                    except (subprocess.SubprocessError, OSError, ValueError, KeyError, TypeError):
                        report("LOCAL READY | transport offline/unverified; durable evidence retained")
                        delay = min(delay * 2, 20)
                    until = time.monotonic() + delay
                    while time.monotonic() < until:
                        check()
                        time.sleep(0.25)
    except Stopped:
        return
    finally:
        itr.gh, watch.gh = original
        for sig, handler in handlers.items():
            signal.signal(sig, handler)


def verify(receipt, request):
    if min(receipt, request) < 1:
        raise ValueError("positive receipt and request IDs required")
    original = itr.gh
    try:
        itr.gh = partial(transport, lambda: None)
        itr.destination(REPO, ISSUE)
        comment = json.loads(itr.gh("api", "--hostname", "github.com",
                                    f"repos/{REPO}/issues/comments/{receipt}"))
        author = comment["user"]
        if (author["id"] != ACCOUNT_ID or author["login"].lower() != ACCOUNT.lower()
                or comment["created_at"] != comment["updated_at"]
                or comment["issue_url"].lower() != f"https://api.github.com/repos/{REPO}/issues/{ISSUE}".lower()
                or not comment["body"].startswith("ITR/2 RECEIPT\n")):
            raise ValueError("untrusted receipt")
        output = io.BytesIO()
        expected = itr.itr_v2.decode(comment["body"], "RECEIPT")

        def same_receipt(fields):
            if fields != expected:
                raise ValueError("receipt changed during verification")

        retrieve(REPO, ISSUE, receipt, output, receipt_check=same_receipt)
        body = output.getvalue()
        if not body.startswith(f"ITR snapshot request {request}\n".encode()):
            raise ValueError("receipt belongs to another request")
        print(f"VERIFIED request={request} receipt={receipt} sha256={itr.digest(body)}", flush=True)
        sys.stdout.buffer.write(body)
    finally:
        itr.gh = original


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(prog="itr")
    sub = parser.add_subparsers(dest="action", required=True)
    on = sub.add_parser("on")
    on.add_argument("--session", action="store_true")
    on.add_argument("--owner-pid", type=int)
    for name in ("off", "status", "version", "serve"):
        sub.add_parser(name)
    verifier = sub.add_parser("verify")
    verifier.add_argument("receipt", type=int)
    verifier.add_argument("--request", type=int, required=True)
    sub.add_parser("capture").add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    try:
        if REPO is None:
            raise RuntimeError("owner binding is missing from the pinned runtime")
        if args.action == "version":
            print(VERSION)
            return 0
        if args.action == "verify":
            verify(args.receipt, args.request)
            return 0
        if args.action == "on" and not args.session and args.owner_pid is not None:
            raise ValueError("owner PID only applies to Terminal session")
        if args.action == "on" and args.session and not sys.stdin.isatty():
            raise RuntimeError("session supervision requires a Terminal")
        root = watch.root()
        if args.action == "serve":
            serve(root, "launch")
        elif args.action == "status":
            current = status(root)
            if current:
                print(current)
            elif locked(root / "listener.lock"):
                print("LOCAL STATUS UNVERIFIED | listener lock held")
            else:
                print("OFF | no ready owned listener")
        elif args.action == "capture":
            config(root)
            if not status(root):
                raise RuntimeError("no ready owned listener for designated capture")
            return watch.capture(root / "scopes" / active(root)["scope"], args.command)
        else:
            with exclusive_lock(root / "control.lock"):
                if args.action == "off":
                    off(root)
                    print("OFF | capture, outbox and receipts retained")
                    return 0
                if current := status(root):
                    print(current)
                    return 0
                if locked(root / "listener.lock"):
                    raise RuntimeError("listener lock already held; start deferred")
                prepare(root, "session" if args.session else "launch",
                        authorize_owner(args.owner_pid) if args.session else None)
                if not args.session:
                    try:
                        if not job_loaded(root):
                            start_job(root)
                        else:
                            launch("kickstart", JOB)
                    except BaseException:
                        # Retain scope data, and clear only the activation if no worker started.
                        if not locked(root / "listener.lock"):
                            (root / "active-owner-relay-3.json").unlink(missing_ok=True)
                        raise
            if args.session:
                print("Terminal supervision selected; keep this terminal open", flush=True)
                serve(root, "session")
            else:
                until = time.monotonic() + 15
                while time.monotonic() < until:
                    if (current := status(root)) and "checking" not in current:
                        print(current)
                        return 0
                    time.sleep(0.25)
                if not (current := status(root)):
                    raise RuntimeError("owned listener readiness unconfirmed")
                print(current)
        return 0
    except (KeyboardInterrupt, Stopped):
        return 0
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError, RuntimeError) as exc:
        print("HELD: " + (str(exc) if isinstance(exc, RuntimeError) else "runtime or service check failed"),
              file=sys.stderr)
        return 1
