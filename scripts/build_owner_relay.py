#!/usr/bin/env python3
"""Build the versioned owner relay using the existing, pinned Mac Python."""
import argparse
import hashlib
from pathlib import Path
import shlex
import sys
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from build import MODULES
from scoped_relay import VERSION

PYTHON = "/opt/homebrew/Cellar/python@3.15/3.15.3/Frameworks/Python.framework/Versions/3.15/bin/python3.15"


def build(parent, binding):
    directory = Path(parent).resolve() / VERSION
    directory.mkdir(mode=0o700)
    archive = directory / "relay.pyz"
    with zipfile.ZipFile(archive, "x", compression=zipfile.ZIP_DEFLATED) as bundle:
        bundle.writestr("__main__.py", "from scoped_relay import main\nraise SystemExit(main())\n")
        bundle.writestr("owner_binding.py", "".join(
            f"{key} = {value!r}\n" for key, value in binding.items()))
        for module in (*MODULES, "scoped_relay"):
            bundle.write(ROOT / (module + ".py"), module + ".py")
    archive.chmod(0o600)
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    launcher = directory / "run"
    with launcher.open("x") as file:
        file.write(f"""#!/bin/sh
set -eu
app={shlex.quote(str(archive))}
python={shlex.quote(PYTHON)}
actual=$(/usr/bin/shasum -a 256 "$app" 2>/dev/null) || actual=
if [ "${{actual%% *}}" != '{digest}' ] || [ "$("$python" --version 2>/dev/null)" != 'Python 3.15.3' ]; then
    echo 'HELD: pinned ITR runtime failed integrity or version check' >&2
    exit 1
fi
exec "$python" -I -B "$app" "$@"
""")
    launcher.chmod(0o700)
    print(f"{launcher} sha256={digest}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("parent")
    parser.add_argument("--repo", required=True)
    parser.add_argument("--issue", type=int, required=True)
    parser.add_argument("--account", required=True)
    parser.add_argument("--account-id", type=int, required=True)
    args = parser.parse_args()
    if min(args.issue, args.account_id) < 1:
        parser.error("positive issue and account IDs required")
    build(args.parent, {"REPO": args.repo, "ISSUE": args.issue,
                        "ACCOUNT": args.account, "ACCOUNT_ID": args.account_id})
