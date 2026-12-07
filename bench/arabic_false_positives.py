"""Run real Arabic text through every Wiqa check and count false positives.

Each text is pushed through the paths a real app would use, all written SAFELY, so any finding is a
false positive:
  * request level: JSON field, query-string value, form field (NoSQL operator, ReDoS, XSS checks)
  * MongoDB query level: {"name": text} and {"name": {"$regex": re.escape(text)}}
  * SQL query level: bound parameter, and a correctly escaped literal ('' for ') in = and LIKE

Usage:  python -m bench.arabic_false_positives [DATA_DIR]
DATA_DIR holds UTF-8 .txt files, one text per line (default: bench/data). A built-in set of tricky
lines (bench/seed_ar.txt) is always included.
"""
from __future__ import annotations

import re
import sys
import time
from collections import Counter
from pathlib import Path

import shlex
import socket

from wiqa import command_guard, context, mongo_guard, path_guard, sql_guard, ssrf_guard, upload_guard
from wiqa.detect import scan_form, scan_json, scan_query

HERE = Path(__file__).parent
EXAMPLES_PER_KIND = 5


def load(data_dir: Path) -> dict[str, list[str]]:
    sources = {"seed": (HERE / "seed_ar.txt").read_text(encoding="utf-8").splitlines()}
    if data_dir.is_dir():
        for path in sorted(data_dir.glob("*.txt")):
            sources[path.stem] = path.read_text(encoding="utf-8").splitlines()
    return {name: [line.strip() for line in lines if line.strip() and not line.startswith("#")]
            for name, lines in sources.items()}


def findings_for(text: str) -> list[tuple[str, str]]:
    out = [(f.kind, "request") for f in scan_json({"name": text})]
    out += [(f.kind, "request") for f in scan_query([("q", text)])]
    out += [(f.kind, "request") for f in scan_form([("comment", text)])]

    inputs = context.collect([("q", text)], {"name": text}, [], "/search", [])
    for spec in ({"name": text}, {"name": {"$regex": re.escape(text)}}):
        out += [(f.kind, "mongo") for f in mongo_guard.check(spec, inputs, "mongo.items.find")]
    for dialect in ("sqlite", "postgresql", "mysql"):
        escaped = text.replace("'", "''")
        if dialect == "mysql":  # MySQL also treats backslash as an escape inside string literals
            escaped = escaped.replace("\\", "\\\\")
        for sql in ("SELECT * FROM items WHERE name = ?",
                    f"SELECT * FROM items WHERE name = '{escaped}'",
                    f"SELECT * FROM items WHERE name LIKE '%{escaped}%'"):
            out += [(f.kind, "sql") for f in sql_guard.check(sql, inputs, dialect)]

    # the 0.5 guards, with the text used the way a correctly written app uses it
    for windows in (False, True):
        quoted = shlex.quote(text) if not windows else '"' + text.replace('"', '""') + '"'
        if windows and any(ch in text for ch in '"%'):
            continue  # cmd.exe has no safe quoting for these; apps must not use shell=True there
        out += [(f.kind, "command") for f in command_guard.check_shell(f"convert {quoted} out.png", inputs, windows)]
    out += [(f.kind, "command") for f in command_guard.check_argv(["convert", "--", text, "out.png"], inputs)]
    safe_name = text.replace("/", "_").replace("\\", "_")
    out += [(f.kind, "path") for f in path_guard.check(f"uploads/{safe_name}.txt", inputs)]
    public = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.215.14", 443))]
    out += [(f.kind, "ssrf") for f in ssrf_guard.check(text, public, inputs)]

    # 0.9: the text uploaded as a note, as a caption file, and as an SVG drawing's title
    for name, content in ((f"{safe_name}.txt", text.encode()), ("caption.jpg", text.encode()),
                          ("logo.svg", f"<svg><title>{text}</title></svg>".encode())):
        finding = upload_guard.check_upload(upload_guard.Upload("file", name, "", content))
        out += [(finding.kind, "upload")] if finding else []
    return out


def main() -> int:
    data_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else HERE / "data"
    sources = load(data_dir)
    total = flagged = 0
    by_kind: Counter[str] = Counter()
    examples: dict[str, list[str]] = {}
    started = time.perf_counter()
    for name, lines in sources.items():
        source_flagged = 0
        for text in lines:
            total += 1
            found = findings_for(text)
            if found:
                flagged += 1
                source_flagged += 1
                for kind, layer in set(found):
                    key = f"{kind}@{layer}"
                    by_kind[key] += 1
                    examples.setdefault(key, [])
                    if len(examples[key]) < EXAMPLES_PER_KIND:
                        examples[key].append(text[:160])
        print(f"{name:<24} {len(lines):>7} texts   {source_flagged:>5} flagged")
    elapsed = time.perf_counter() - started
    rate = 100 * flagged / total if total else 0.0
    print(f"\nTOTAL {total} texts, {flagged} false positives ({rate:.3f}%), {elapsed:.1f}s "
          f"({1e6 * elapsed / max(total, 1):.0f} us/text for all checks)")
    for key, count in by_kind.most_common():
        print(f"\n{key}: {count}")
        for line in examples[key]:
            print("   ", line)
    return 1 if flagged else 0


if __name__ == "__main__":
    raise SystemExit(main())
