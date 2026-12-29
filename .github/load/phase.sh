#!/usr/bin/env bash
# one order in memory: without wiqa, with the published version and with this one, then where the time goes
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); WORK=$(mktemp -d); cd "$WORK"
python3 -m venv v; v/bin/pip -q install fastapi
v/bin/pip -q install --target published --no-deps wiqa
for i in 1 2 3; do for lib in none "$WORK/published" "$1"; do echo -n "$(basename "$lib") "; v/bin/python "$HERE/phase.py" "$lib" "$WORK/shop.db"; done; done
v/bin/python "$HERE/phase.py" "$1" "$WORK/shop.db" profile | grep -v '^$' | cut -c1-140
