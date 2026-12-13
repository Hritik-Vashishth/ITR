#!/usr/bin/env python3
"""Build a portable ITR archive with no third-party packages."""
import argparse
from pathlib import Path
import zipfile

MODULES = ("itr_continuity", "itr", "itr_v2", "itr_recovery", "itr_security", "itr_claim", "itr_adapters", "itr_platform", "itr_watch", "itr_outbox", "itr_session", "itr_live", "itr_activate", "itr_transport", "itr_guard", "itr_terminal", "itr_terminal_cli")

def build(target):
    root = Path(__file__).resolve().parent
    target = Path(target)
    # Do not overwrite an existing artifact.
    with zipfile.ZipFile(target, "x", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("__main__.py", "from itr import main\nraise SystemExit(main())\n")
        for module in MODULES:
            archive.write(root / (module + ".py"), module + ".py")
        archive.write(root / "LICENSE", "LICENSE")
    return target

if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("output", nargs="?", default="itr.pyz")
    print(build(p.parse_args().output))
