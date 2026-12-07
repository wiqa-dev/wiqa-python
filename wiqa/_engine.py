"""Bridge to the Wiqa engine written in Rust, loaded as a native library with ctypes (no extra packages).

The structural checks (SQL, shell, argv, path, SSRF hosts and address classes, ReDoS and XSS patterns)
run in the same Rust engine that wiqa-node uses through WebAssembly, so both libraries give the same
answer for the same input. Everything else (hooks, request context, the response checks, IDOR,
uploads...) stays in Python.

The library is wiqa/_native/wiqa_engine.dll, libwiqa_engine.so or libwiqa_engine.dylib, shipped inside
the wheel for each platform, or the file named by WIQA_ENGINE_LIB. To build it yourself, run
`cargo build --release` in https://github.com/wiqa-dev/wiqa-engine and copy the library there.
Results are (kind, location, detail) tuples, so this module imports nothing from the rest of wiqa.
"""
from __future__ import annotations

import ctypes
import functools
import os
import re
import struct
import sys
from pathlib import Path
from typing import Iterable, Optional, Tuple

OP_SQL, OP_SHELL, OP_ARGV, OP_PATH, OP_USER_HOSTS, OP_CLASSIFY, OP_REGEX, OP_XSS, OP_SCAN = range(1, 10)
_NAMES = {"win32": "wiqa_engine.dll", "darwin": "libwiqa_engine.dylib"}

Result = Optional[Tuple[str, str, str]]


def _library_path() -> Path:
    override = os.environ.get("WIQA_ENGINE_LIB")
    if override:
        return Path(override)
    return Path(__file__).with_name("_native") / _NAMES.get(sys.platform, "libwiqa_engine.so")


def _load() -> ctypes.CDLL:
    path = _library_path()
    if not path.is_file():
        raise ImportError(f"wiqa: the Rust engine was not found at {path}. Install a wheel for this platform "
                          "(pip install wiqa), or build https://github.com/wiqa-dev/wiqa-engine with "
                          "`cargo build --release` and copy the library there, or set WIQA_ENGINE_LIB.")
    lib = ctypes.CDLL(str(path))
    lib.wiqa_alloc.argtypes = [ctypes.c_uint32]
    lib.wiqa_alloc.restype = ctypes.c_void_p
    lib.wiqa_free.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    lib.wiqa_free.restype = None
    # the engine only reads the input, so Python's own bytes buffer is passed as is (no copy)
    lib.wiqa_call_native.argtypes = [ctypes.c_uint32, ctypes.c_char_p, ctypes.c_uint32,
                                     ctypes.POINTER(ctypes.c_uint32)]
    lib.wiqa_call_native.restype = ctypes.c_void_p
    return lib


_lib = _load()


_native = _lib.wiqa_call_native
_free = _lib.wiqa_free
_pack = struct.Struct("<I").pack


def call(op: int, args: Iterable[object]) -> str:
    """One engine call: one trip into Rust, a second one only to free a non-empty answer.

    The engine is pure and each call owns its buffers, so threads need no lock. Most calls find
    nothing and answer with an empty result, which owns no memory and is not freed.
    """
    payload = b"".join(_pack(len(e)) + e for e in (str(a).encode("utf-8", "replace") for a in args))
    out_len = ctypes.c_uint32(0)
    out = _native(op, payload, len(payload), ctypes.byref(out_len))
    size = out_len.value
    if not size:
        return ""
    try:
        return ctypes.string_at(out, size).decode("utf-8", "replace")
    finally:
        _free(out, size)


def _result(line: str) -> Result:
    if not line:
        return None
    kind, location, detail = line.split("\t", 2)
    return kind, location, detail


# The engine ignores user text without SQL punctuation or an SQL keyword (keywords are ASCII), so text
# with neither is dropped here and plain Arabic or numbers never cost a trip into Rust. This is a
# superset of the engine's own test, so it never drops text the engine would look at.
_SQL_MAY_MATTER = re.compile(r"""['"`;()=<>|&+\-*/#%,]|[A-Za-z]""")


def check_sql(sql: str, users: Iterable[str], dialect: str = "") -> Result:
    # only text that appears in the statement can change it
    hits = [u for u in users if u and u in sql and _SQL_MAY_MATTER.search(u)]
    return _result(call(OP_SQL, [sql, dialect, *hits])) if hits else None


def check_shell(command: str, users: Iterable[str], windows: bool) -> Result:
    hits = [u for u in users if u and u in command]
    return _result(call(OP_SHELL, [command, "1" if windows else "0", *hits])) if hits else None


def check_argv(argv: list[str], users: Iterable[str]) -> Result:
    hits = [u for u in users if u and any(u in a for a in argv)]
    return _result(call(OP_ARGV, [len(argv), *argv, *hits])) if hits else None


def check_path(path: str, users: Iterable[str]) -> Result:
    hits = [u for u in users if u and (u in path or "%" in u)]  # percent-encoded values are compared decoded
    return _result(call(OP_PATH, [path, *hits])) if hits else None


def user_hosts(strings: Iterable[str]) -> set[str]:
    out = call(OP_USER_HOSTS, list(strings))
    return set(out.split("\n")) if out else set()


@functools.lru_cache(maxsize=4096)
def classify(address: str) -> str | None:
    return call(OP_CLASSIFY, [address]) or None


def regex_risk(value: str) -> bool:
    return call(OP_REGEX, [value]) == "1"


def xss_risk(value: str) -> bool:
    return call(OP_XSS, [value]) == "1"
