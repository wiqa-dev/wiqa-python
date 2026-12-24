"""The oldest reasonable and the newest version of each library wiqa hooks, each in an environment of its own.

    python tests/versions/run.py              all of them (the database ones need WIQA_DATABASES=1 and the servers of tests.yml)
    python tests/versions/run.py flask-2      one

For each: a small app or a few calls, run three times (wiqa off, monitor, block) by scenario.py. The answers must be the
same off and in monitor, and in block only the attacks may differ, as blocked:KIND. Environments are made in
WIQA_VERSIONS (by default a folder in the temp directory) and kept, so a second run only runs.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = Path(os.environ.get("WIQA_VERSIONS") or Path(tempfile.gettempdir()) / "wiqa-versions-py")
DATABASES = bool(os.environ.get("WIQA_DATABASES"))
SERVER = {"pymysql", "psycopg2", "psycopg", "asyncpg", "pymongo"}

# environment name: (scenario target, requirements)
MATRIX = {
    "flask-2": ("flask", ["Flask>=2.3,<3", "Werkzeug<3"]),
    "flask-3": ("flask", ["Flask>=3"]),
    "django-4.2": ("django", ["Django>=4.2,<4.3"]),
    "django-new": ("django", ["Django"]),
    "starlette-old": ("starlette", ["starlette==0.27.0", "anyio<4"]),
    "starlette-new": ("starlette", ["starlette"]),
    "fastapi-old": ("fastapi", ["fastapi==0.100.1", "pydantic<2"]),
    "fastapi-new": ("fastapi", ["fastapi"]),
    "sqlalchemy-1.4": ("sqlalchemy", ["SQLAlchemy>=1.4,<1.5"]),
    "sqlalchemy-2": ("sqlalchemy", ["SQLAlchemy>=2"]),
    "psycopg2-old": ("psycopg2", ["psycopg2-binary==2.9.9"]),
    "psycopg2-new": ("psycopg2", ["psycopg2-binary"]),
    "psycopg-3.1": ("psycopg", ["psycopg[binary]>=3.1,<3.2"]),
    "psycopg-new": ("psycopg", ["psycopg[binary]"]),
    "pymysql-old": ("pymysql", ["PyMySQL==1.0.3", "cryptography"]),
    "pymysql-new": ("pymysql", ["PyMySQL", "cryptography"]),
    "pymongo-3.12": ("pymongo", ["pymongo==3.12.3"]),
    "pymongo-4": ("pymongo", ["pymongo>=4"]),
    "asyncpg-old": ("asyncpg", ["asyncpg==0.29.0"]),
    "asyncpg-new": ("asyncpg", ["asyncpg"]),
}


def environment(name: str, requirements: list[str]) -> Path:
    directory = ROOT / name
    python = directory / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    if not python.exists():
        subprocess.run([sys.executable, "-m", "venv", str(directory)], check=True)
        done = subprocess.run([str(python), "-m", "pip", "install", "-q", "--disable-pip-version-check", *requirements],
                              capture_output=True, text=True)
        if done.returncode:
            raise RuntimeError(done.stderr.strip()[-600:])
    return python


def scenario(python: Path, target: str, mode: str) -> dict:
    done = subprocess.run([str(python), "-W", "ignore", str(HERE / "scenario.py"), target, mode], capture_output=True, text=True,
                          timeout=300, cwd=HERE.parent.parent, encoding="utf-8", errors="replace")
    if done.returncode:
        return {"error": (done.stderr.strip().splitlines() or ["?"])[-1][:300]}
    return json.loads(done.stdout.strip().splitlines()[-1])


def judge(off: dict, monitor: dict, block: dict) -> list[str]:
    """What differs where it must not."""
    if "error" in off:
        return [f"without wiqa: {off['error']}"]
    wrong = []
    for label, got in (("monitor", monitor), ("block", block)):
        if "error" in got:
            wrong.append(f"{label}: {got['error']}")
    if wrong:
        return wrong
    for (name, base), (_, seen) in zip(off["answers"], monitor["answers"]):
        if base != seen:
            wrong.append(f"monitor {name}: {seen} instead of {base}")
    for (name, base), (_, seen) in zip(off["answers"], block["answers"]):
        refused = seen == "blocked:sql-injection" or seen == "blocked:nosql-injection" or (
            isinstance(seen, list) and seen[:1] == [403] and str(seen[-1]).startswith("blocked:"))
        if base != seen and not (refused and name.startswith(("attack", "operator-from-user"))):
            wrong.append(f"block {name}: {seen} instead of {base}")
    attacks = [n for n, _ in off["answers"] if n.startswith(("attack-built", "operator-from-user"))]
    refused_names = [n for n, seen in block["answers"] if "blocked:" in json.dumps(seen)]
    wrong += [f"block {n}: the attack was not refused" for n in attacks if n not in refused_names]
    return wrong


def main(names: list[str]) -> int:
    ROOT.mkdir(parents=True, exist_ok=True)
    bad = ran = 0
    for name in names or list(MATRIX):
        target, requirements = MATRIX[name]
        if target in SERVER and not DATABASES:
            print(f"{name}: skipped (needs WIQA_DATABASES=1)")
            continue
        try:
            python = environment(name, requirements)
        except RuntimeError as error:
            bad += 1
            print(f"{name}: could not be installed: {error}")
            continue
        results = [scenario(python, target, mode) for mode in ("off", "monitor", "block")]
        wrong = judge(*results)
        ran += 1
        version = subprocess.run([str(python), "-m", "pip", "list", "--format=freeze"], capture_output=True, text=True).stdout
        shown = [line for line in version.splitlines() if line.split("==")[0].lower() in
                 {r.split("[")[0].split(">")[0].split("<")[0].split("=")[0].lower() for r in requirements}]
        print(f"{name} ({', '.join(shown)}): {'ok' if not wrong else 'DIFFERENT'}", flush=True)
        for line in wrong:
            print(f"  {line}")
        bad += bool(wrong)
    print(f"{ran} environments run, {bad} with a difference")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
