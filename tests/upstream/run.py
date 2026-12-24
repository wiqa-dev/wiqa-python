"""Runs libraries' own test suites three times: without Wiqa, in monitor mode and in block mode. Every call counts as
made during a request (wiqa_plugin.py). A test that passes without Wiqa and not with it is a fault of ours.

    python tests/upstream/run.py            all of them
    python tests/upstream/run.py pymysql    one (needs the servers of tests.yml for the database ones)
    WIQA_ONLY="tests/test_sql.py" python tests/upstream/run.py psycopg      only these files of the suite (psycopg's takes 40 minutes)

Each test counts as one request (state left by the one before is cleared). Needs pytest older than 9 for flask's suite.

The libraries' sources are cloned (at the tag of the installed version) under WIQA_UPSTREAM, by default a folder
in the temp directory. Database suites use databases whose names start with agent_py_ and never touch others.
"""
from __future__ import annotations

import importlib.metadata
import os
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = Path(os.environ.get("WIQA_UPSTREAM") or Path(tempfile.gettempdir()) / "wiqa-upstream-py")
MINUTES = 60
MYSQL = {"host": "127.0.0.1", "port": 3306, "user": "root", "password": "wiqa"}
PG_DSN = "host=127.0.0.1 port=5432 user=wiqa password=wiqa dbname=agent_py_psycopg"
MONGO = "mongodb://127.0.0.1:27017"


def mysql_setup(directory: Path) -> None:
    import json

    import pymysql
    with pymysql.connect(**MYSQL) as connection, connection.cursor() as cursor:
        for name in ("agent_py_pymysql1", "agent_py_pymysql2"):
            cursor.execute(f"CREATE DATABASE IF NOT EXISTS {name}")
    databases = [{**MYSQL, "database": "agent_py_pymysql1", "use_unicode": True, "local_infile": True},
                 {**MYSQL, "database": "agent_py_pymysql2"}]
    (directory / "pymysql" / "tests" / "databases.json").write_text(json.dumps(databases), encoding="utf-8")


def postgres_setup(directory: Path) -> None:
    import psycopg
    with psycopg.connect(PG_DSN.replace("agent_py_psycopg", "wiqa"), autocommit=True) as connection:
        if not connection.execute("SELECT 1 FROM pg_database WHERE datname = 'agent_py_psycopg'").fetchone():
            connection.execute("CREATE DATABASE agent_py_psycopg")


def mongo_setup(directory: Path) -> None:
    """Databases of the suite get our prefix, so nothing of anyone else's is touched."""
    import re
    for path in (directory / "test").rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        fixed = re.sub(r"(?<!agent_py_)pymongo_test", "agent_py_pymongo_test", text)
        if fixed != text:
            path.write_text(fixed, encoding="utf-8")


# installed: the library under test is the installed one (same version as the clone), only the tests come from the clone
# name: package (for the version), repo, tag formats to try, pytest arguments, environment, setup, extra requirements
SUITES = {
    "pymysql": dict(package="PyMySQL", repo="PyMySQL/PyMySQL", args=[
        "pymysql/tests",
        # these create users, which is the server's, not ours
        "--deselect", "pymysql/tests/test_connection.py::TestAuthentication",
        "--deselect", "pymysql/tests/test_issues.py::TestGitHubIssues::test_issue_17",
    ], setup=mysql_setup),
    "psycopg": dict(package="psycopg", repo="psycopg/psycopg", args=[
        *os.environ.get("WIQA_ONLY", "tests").split(), "-m", "not slow and not timing and not gc", "-p", "no:randomly", "-p", "no:asyncio",
        "--ignore=tests/crdb", "--ignore=tests/pool", "--ignore=tests/pq", "-x", "--maxfail=1000",
    ], env={"PSYCOPG_TEST_DSN": PG_DSN, "PSYCOPG_IMPL": "binary"}, setup=postgres_setup),
    "pymongo": dict(package="pymongo", repo="mongodb/mongo-python-driver", args=[
        "test/test_collection.py", "test/test_cursor.py", "test/test_bulk.py", "test/test_crud_v1.py", "test/test_database.py",
        "test/test_collation.py", "test/test_comment.py", "test/test_common.py", "-W", "ignore",
    ], env={"DB_IP": "127.0.0.1", "DB_PORT": "27017"}, setup=mongo_setup, installed=True),
    "aiohttp": dict(package="aiohttp", repo="aio-libs/aiohttp", args=[
        "tests/test_client_functional.py", "tests/test_client_session.py", "tests/test_web_functional.py",
        "tests/test_client_request.py", "tests/test_connector.py", "-o", "addopts=", "-W", "ignore",
    ], installed=True),
    "flask": dict(package="Flask", repo="pallets/flask", args=["tests", "-p", "no:asyncio", "--ignore=tests/test_cli.py"], installed=True),
    "starlette": dict(package="starlette", repo="Kludex/starlette", args=["tests", "-p", "no:asyncio", "--ignore=tests/middleware/test_opentelemetry.py"], installed=True),
    "jinja2": dict(package="Jinja2", repo="pallets/jinja", args=["tests", "-p", "no:asyncio"], installed=True),
}


def clone(name: str, suite: dict) -> Path:
    directory = ROOT / name
    if directory.exists():
        return directory
    version = importlib.metadata.version(suite["package"])
    for tag in (f"v{version}", version):
        done = subprocess.run(["git", "clone", "-q", "--depth", "1", "--branch", tag, f"https://github.com/{suite['repo']}",
                               str(directory)], capture_output=True, text=True)
        if done.returncode == 0:
            return directory
    raise SystemExit(f"{name}: no tag for version {version}: {done.stderr.strip()}")


def read_results(path: Path) -> tuple[set[str], dict[str, str]]:
    passed: set[str] = set()
    why: dict[str, str] = {}
    if not path.exists():
        return passed, why
    for case in ET.parse(path).getroot().iter("testcase"):
        key = f"{case.get('classname')}::{case.get('name')}"
        bad = next((c for c in case if c.tag in ("failure", "error")), None)
        if bad is not None:
            why[key] = (bad.get("message") or "")[:300].replace("\n", " ")
        elif not any(c.tag == "skipped" for c in case):
            passed.add(key)
    return passed, why


def attempt(directory: Path, suite: dict, mode: str, label: str) -> dict:
    out = ROOT / f"{directory.name}-{label}"
    log = Path(f"{out}.log")
    log.write_text("", encoding="utf-8")
    env = {**os.environ, **suite.get("env", {}), "WIQA_MODE": mode, "WIQA_UPSTREAM_LOG": str(log),
           "PYTHONPATH": os.pathsep.join([*([] if suite.get("installed") else [str(directory)]), str(HERE)]),
           "PYTHONDONTWRITEBYTECODE": "1"}
    plugin = ["-p", "wiqa_plugin"] if mode != "off" else []
    command = [sys.executable, *(["-P"] if suite.get("installed") else []), "-m", "pytest", "-o", f"cache_dir={out}-cache",
               f"--junitxml={out}.xml", "-q", *plugin, *suite["args"]]
    try:
        done = subprocess.run(command, cwd=directory, env=env, capture_output=True, text=True, timeout=25 * MINUTES)
        tail = done.stdout.strip().splitlines()[-1:] or done.stderr.strip().splitlines()[-3:]
    except subprocess.TimeoutExpired:
        tail = ["timed out"]
    passed, why = read_results(Path(f"{out}.xml"))
    lines = log.read_text(encoding="utf-8").splitlines()
    return {"passed": passed, "why": why, "tail": tail, "notes": [line.split("\t") for line in lines if line],
            "faults": sum(line.startswith("FAULT") for line in lines)}


def main(names: list[str]) -> int:
    ROOT.mkdir(parents=True, exist_ok=True)
    bad = 0
    for name in names or list(SUITES):
        suite = SUITES[name]
        directory = clone(name, suite)
        if "setup" in suite:
            suite["setup"](directory)
        alone = attempt(directory, suite, "off", "off")
        print(f"{name} off: {len(alone['passed'])} pass ({alone['tail'][-1] if alone['tail'] else ''})", flush=True)
        if not alone["passed"]:
            bad += 1
            print(f"{name}: its suite did not run")
            continue
        for mode in ("monitor", "block"):
            first = attempt(directory, suite, mode, mode)
            lost = sorted(alone["passed"] - first["passed"])
            if lost:  # a flaky test passes the second time, a broken one does not
                again = attempt(directory, suite, mode, mode + "2")
                lost = [test for test in lost if test not in again["passed"]]
                first["why"] = {**first["why"], **again["why"]}
                first["notes"] += again["notes"]
                first["faults"] += again["faults"]
            findings = sorted({n[2] for n in first["notes"] if len(n) > 2 and n[0] in ("FINDING", "BLOCKED") and n[1] != "(import)"})
            print(f"{name} {mode}: {len(alone['passed']) - len(lost)} of {len(alone['passed'])} pass, "
                  f"{first['faults']} faults, {len(findings)} kinds of findings", flush=True)
            for test in lost:
                near = [f"{n[0]} {n[2]}" for n in first["notes"] if len(n) > 2 and n[1].endswith(test.split("::", 1)[-1])]
                print(f"  lost: {test}: {first['why'].get(test, '')} {near[:3]}")
            for finding in findings[:20]:
                print(f"  finding: {finding}")
            bad += len(lost) + first["faults"]
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
