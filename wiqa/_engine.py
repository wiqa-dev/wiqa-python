"""Bridge to the Wiqa engine written in Rust, loaded as a native library with ctypes (no extra packages).

The structural checks (SQL, shell, argv, path, SSRF hosts and address classes, ReDoS and XSS patterns)
run in the same Rust engine that wiqa-node uses through WebAssembly, so both libraries give the same
answer for the same input. Uploaded files are judged there too, piece by piece (Scan). Everything else
(hooks, request context, the response checks, IDOR...) stays in Python.

The library is wiqa/_native/wiqa_engine.dll, libwiqa_engine.so or libwiqa_engine.dylib, shipped inside
the wheel for each platform, or the file named by WIQA_ENGINE_LIB. To build it yourself, run
`cargo build --release` in https://github.com/wiqa-dev/wiqa-engine and copy the library there.
Results are (kind, location, detail) tuples, so this module imports nothing from the rest of wiqa.
"""
from __future__ import annotations

import ctypes
import functools
import json
import os
import re
import struct
import sys
from pathlib import Path
from typing import Callable, Iterable, Optional, Tuple

OP_SQL, OP_SHELL, OP_ARGV, OP_PATH, OP_USER_HOSTS, OP_CLASSIFY, OP_REGEX, OP_XSS, OP_SCAN, OP_RECORD, OP_TEMPLATE, OP_FORMS, OP_REWRITTEN, OP_CORES, OP_ESSENCE = range(1, 16)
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
    lib.wiqa_scan_new.argtypes = [ctypes.c_char_p, ctypes.c_uint32]
    lib.wiqa_scan_new.restype = ctypes.c_void_p
    lib.wiqa_scan_step.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_uint32, ctypes.c_uint32,
                                   ctypes.POINTER(ctypes.c_uint32)]
    lib.wiqa_scan_step.restype = ctypes.c_void_p
    lib.wiqa_scan_free.argtypes = [ctypes.c_void_p]
    lib.wiqa_scan_free.restype = None
    return lib


_lib = _load()


_native = _lib.wiqa_call_native
_free = _lib.wiqa_free
_pack = struct.Struct("<I").pack


def _encode(args: Iterable[object]) -> bytes:
    pieces = []
    for arg in args:
        piece = str(arg).encode("utf-8", "replace")
        pieces.append(_pack(len(piece)))
        pieces.append(piece)
    return b"".join(pieces)


def call(op: int, args: Iterable[object]) -> str:
    """One engine call: one trip into Rust, a second one only to free a non-empty answer.

    The engine is pure and each call owns its buffers, so threads need no lock. Most calls find
    nothing and answer with an empty result, which owns no memory and is not freed.
    """
    payload = _encode(args)
    out_len = ctypes.c_uint32(0)
    out = _native(op, payload, len(payload), ctypes.byref(out_len))
    size = out_len.value
    if not size:
        return ""
    try:
        return ctypes.string_at(out, size).decode("utf-8", "replace")
    finally:
        _free(out, size)


class Scan:
    """An upload judged while it arrives: Scan("file", field, name, type) or Scan("multipart", the
    request's Content-Type).

    push(piece) and finish() return what the piece revealed: ("finding", field, detail), ("field", name,
    value), ("file", field, name) or ("overflow", "", ""). One thread at a time.
    """

    PIECE = 1 << 20

    def __init__(self, *args: str) -> None:
        payload = _encode(args)
        self._scan = _lib.wiqa_scan_new(payload, len(payload))

    def _step(self, piece: bytes, last: bool) -> list[tuple[str, str, str]]:
        if not self._scan:
            return []
        out_len = ctypes.c_uint32(0)
        out = _lib.wiqa_scan_step(self._scan, piece, len(piece), int(last), ctypes.byref(out_len))
        size = out_len.value
        if not size:
            return []
        answer = ctypes.string_at(out, size)
        _free(out, size)
        parts, at = [], 0
        while at < size:
            end = at + 4 + int.from_bytes(answer[at:at + 4], "little")
            parts.append(answer[at + 4:end].decode("utf-8", "replace"))
            at = end
        return list(zip(parts[::3], parts[1::3], parts[2::3]))

    def push(self, piece: bytes) -> list[tuple[str, str, str]]:
        if len(piece) <= self.PIECE:
            return self._step(bytes(piece), False)
        events: list[tuple[str, str, str]] = []
        for at in range(0, len(piece), self.PIECE):
            events += self._step(bytes(piece[at:at + self.PIECE]), False)
        return events

    def finish(self) -> list[tuple[str, str, str]]:
        events = self._step(b"", True)
        self.close()
        return events

    def close(self) -> None:
        scan, self._scan = self._scan, None
        if scan:
            _lib.wiqa_scan_free(scan)

    def __del__(self) -> None:
        if getattr(self, "_scan", None):
            self.close()


def _result(line: str) -> Result:
    if not line:
        return None
    kind, location, detail = line.split("\t", 2)
    return kind, location, detail


# With thousands of values the engine, which looks for all of them at once, is quicker than one search for each.
_ONE_BY_ONE = 100_000_000  # values times characters of text


def _present(text: str, users: Iterable[str]) -> list[str]:
    users = [u for u in users if u and len(u) <= len(text)]
    return users if len(users) * len(text) > _ONE_BY_ONE else [u for u in users if u in text]


# Keep the existing guarded SQL call and fault behavior, including ordinary ASCII words.
_SQL_MAY_MATTER = re.compile(r"""['"`;()=<>|&+\-*/#%,]|[A-Za-z]""")


# only ASCII letters: the others may change their length with their case
_LOWER = {upper: upper + 32 for upper in range(ord("A"), ord("Z") + 1)}


def lower(text: str) -> str:
    return text.lower() if text.isascii() else text.translate(_LOWER)


def forms(users: Iterable[str], kind: str, most: int) -> list[str]:
    """What an app may make of these texts that could be an attack by itself (wiqa-engine/src/forms.rs), up to `most`
    bytes long: to be looked for in lower(statement). kind: sql or shell."""
    out = call(OP_FORMS, [most, kind, *users])
    return json.loads(out) if out else []


def check_sql(sql: str, users: Iterable[str], dialect: str = "") -> Result:
    # only text that appears in the statement can change it
    hits = [u for u in _present(sql, users) if _SQL_MAY_MATTER.search(u)]
    return _result(call(OP_SQL, [sql, dialect, *hits])) if hits else None


_LONG_PLAIN = 10_000  # a longer statement is not looked at in a moment first


@functools.lru_cache(maxsize=2000)
def _cores(sql: str) -> tuple[str, ...]:
    out = call(OP_CORES, [lower(sql)])
    return tuple(json.loads(out)) if out else ()


def essence(users: Iterable[str]) -> str:
    """What is left of these texts when all that an app may add, drop or spell in another way is gone."""
    texts = [u for u in users if not (u.isalnum() and u.isascii() and u.lower() not in _SQL_WORDS)]
    return call(OP_ESSENCE, texts) if texts else ""


# sql::meaningful is false for an ASCII word that is not one of its keywords, and then the text is nothing in the essence.
_SQL_WORDS = frozenset(
    "or and not union select insert update delete drop exec execute sleep benchmark waitfor having order group limit "
    "offset like null into from where".split())
_LONGEST_KEPT = 512


@functools.lru_cache(maxsize=1000)
def _essence_of(text: str) -> str:
    return essence((text,))


def essence_kept(texts: list[str]) -> str:
    """essence() for texts that many requests share: the browser's name, rows of the app's own tables. Never for what a
    user typed: these stay in memory."""
    if len(texts) > 50:
        return essence(texts)
    return "".join([_essence_of(t) if len(t) <= _LONGEST_KEPT else essence((t,)) for t in texts])


def may_be_rewritten(sql: str, of: Callable[[], str]) -> bool:
    """Can what an app made of the user's texts stand in this statement as an attack (wiqa-engine/src/glance.rs)? False is
    certain, and spares making their forms. of(): the essence of the texts, asked for only when the statement has anything
    that an attack could be a part of."""
    if len(sql) > _LONG_PLAIN:
        return True
    cores = _cores(sql)
    if not cores:
        return False
    texts = of()  # an empty core stands for too many: it is in every text, and in none too
    for core in cores:
        if core in texts:
            return True
    return False


# For a statement longer than this, what an app may make of the texts is not brought here.
_LONG_STATEMENT = 20_000


def check_rewritten(sql: str, users: Iterable[str], dialect: str = "", made: Callable[[], list[str]] | None = None) -> Result:
    """The statement against what the app may have made of these texts. made(): their forms, when somebody keeps them."""
    if made and len(sql) <= _LONG_STATEMENT:
        return check_sql(lower(sql), made(), dialect)
    return _result(call(OP_REWRITTEN, [lower(sql), dialect, *users]))


def check_template(source: str, users: Iterable[str], syntax: str) -> Result:
    """User text that is code in a template. syntax: jinja, mako, ejs, handlebars, pug, lodash."""
    hits = [u for u in _present(source, users) if len(u) > 1]
    return _result(call(OP_TEMPLATE, [source, syntax, *hits])) if hits else None


def records_of(sql: str, dialect: str, table: str) -> list[tuple[str, list[str], str, list[tuple[str, str, bool, list[str]]]]]:
    """The records a statement names in one table (wiqa-engine/src/record.rs), one per place the table stands:
    (table as written, columns the WHERE mentions, what a SELECT reads, [(column, the type it is cast to, in an arm of an OR,
    values)])."""
    found = []
    for one in filter(None, call(OP_RECORD, [sql, dialect, table]).split("\x1e")):
        _verb, written, mentioned, selected, *conditions = one.split("\n")
        named = []
        for line in conditions:
            read, *values = line.split("\t")
            column, cast, either = (read.split("\x1f") + ["", ""])[:3]
            named.append((column, cast, bool(either), values))
        found.append((written, mentioned.split(","), selected, named))
    return found


def check_shell(command: str, users: Iterable[str], windows: bool) -> Result:
    hits = _present(command, users)
    return _result(call(OP_SHELL, [command, "1" if windows else "0", *hits])) if hits else None


def check_argv(argv: list[str], users: Iterable[str]) -> Result:
    given = set(argv)  # only a whole argument can be an option the user chose
    hits = [u for u in users if u and u in given]
    return _result(call(OP_ARGV, [len(argv), *argv, *hits])) if hits else None


def check_path(path: str, users: Iterable[str]) -> Result:
    users = list(users)  # percent-encoded values are compared decoded
    hits = list(dict.fromkeys([*_present(path, users), *(u for u in users if "%" in u)]))
    return _result(call(OP_PATH, [path, *hits])) if hits else None


def user_hosts(strings: Iterable[str]) -> set[str]:
    out = call(OP_USER_HOSTS, list(strings))
    return set(out.split("\n")) if out else set()


@functools.lru_cache(maxsize=4096)
def classify(address: str) -> str | None:
    return call(OP_CLASSIFY, [address]) or None


def scan_values(values: Iterable[str]) -> list[tuple[int, str]]:
    """OP_SCAN returns both request checks for every value in one native call."""
    return [(int(index), kind) for index, kind in
            (line.split("\t") for line in call(OP_SCAN, values).splitlines())]


def regex_risk(value: str) -> bool:
    return call(OP_REGEX, [value]) == "1"


def xss_risk(value: str) -> bool:
    return call(OP_XSS, [value]) == "1"
