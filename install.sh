#!/bin/sh
set -eu
# Install a launcher pointing to this checkout; never modify shell startup files.
root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
python3 -c 'import sys; assert sys.version_info >= (3,10), "Python 3.10+ required"'
python3 - "$root" <<'PY'
import os, pathlib, shlex, sys
root = pathlib.Path(sys.argv[1])
dest = pathlib.Path.home() / ".local" / "bin"
dest.mkdir(parents=True, exist_ok=True)
target = dest / "itr"
body = "#!/bin/sh\nexec python3 " + shlex.quote(str(root / "itr.py")) + ' "$@"\n'
try:
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o700)
except FileExistsError:
    if target.is_symlink() or not target.is_file() or target.read_text() != body:
        raise SystemExit("Existing launcher differs; inspect it manually.")
else:
    with os.fdopen(fd, "w") as f:
        f.write(body)
print("Installed:", target)
print('If needed: export PATH="$HOME/.local/bin:$PATH"')
PY
