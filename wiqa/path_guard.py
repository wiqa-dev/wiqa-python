"""Path traversal: user text that makes a file path leave the folder the app meant.

Hooks open() (builtins and io, so pathlib, anyio and Starlette's FileResponse are covered), os.open
and the os functions that delete or list. It fires only when a value the user sent appears in the
path and either
  * the user supplied the start of the path and it is absolute (/etc/passwd, C:\\..., ~/.ssh) or
    climbs with "..", or
  * the app supplied the start (uploads/ + name) and the final path ends up outside that folder, or
  * the user value carries a NUL byte.
A name like "report.pdf", Arabic file names, or "a/../b" that stays inside the folder never fire.
"""
from __future__ import annotations

import builtins
import io
import os
import re
import threading
from typing import Any, Callable
from urllib.parse import unquote

from . import context
from .detect import Finding

_DRIVE = re.compile(r"^[A-Za-z]:[\\/]")
_SEPARATORS = re.compile(r"[\\/]")
_local = threading.local()
_originals: dict[str, Callable[..., Any]] = {}


def _suspect(value: str) -> bool:
    if "\x00" in value or value.startswith(("/", "\\", "~")) or _DRIVE.match(value):
        return True
    return ".." in _SEPARATORS.split(value)


def suspects(strings: list[str]) -> list[str]:
    found: dict[str, None] = {}
    for value in strings:
        for variant in (value, unquote(value)):
            if _suspect(variant):
                found[variant] = None
    return list(found)


def _inside(path: str, folder: str) -> bool:
    path, folder = os.path.normpath(path), os.path.normpath(folder or ".")
    if path == folder:
        return True
    if folder == ".":
        return not os.path.isabs(path) and _SEPARATORS.split(path)[0] != ".."
    try:
        return os.path.commonpath([os.path.abspath(path), os.path.abspath(folder)]) == os.path.abspath(folder)
    except ValueError:  # different drives
        return False


def check(path: str, inputs: context.RequestInputs) -> list[Finding]:
    for user in inputs.derived("path_suspects", suspects):
        index = path.find(user)
        if index == -1:
            continue
        if "\x00" in user:
            return [Finding("path-traversal", "file", "null-byte")]
        base = path[:index]
        if not base:
            if ".." in _SEPARATORS.split(user):
                return [Finding("path-traversal", "file", "dot-dot")]
            if os.path.normpath(path) == os.path.normpath(user) and len(user.strip("/\\~")) > 0:
                # the user chose the whole path (open(user_value)); a user value that only happens to be a
                # prefix ("/home" while the app opens /home/app/config.json) is not enough
                return [Finding("path-traversal", "file", "absolute-path")]
            continue
        folder = base if base.endswith(("/", "\\")) else os.path.dirname(base)
        if not _inside(path, folder):
            return [Finding("path-traversal", "file", "dot-dot" if ".." in user else "absolute-path")]
    return []


def _check(target: Any) -> None:
    if isinstance(target, int) or getattr(_local, "busy", False):
        return
    inputs = context.current()
    if inputs is None:
        return
    _local.busy = True
    try:
        try:
            path = os.fsdecode(target)
        except TypeError:
            return
        findings = check(path, inputs)
    finally:
        _local.busy = False
    for finding in findings:
        inputs.handle(finding)


def _wrap(name: str, original: Callable[..., Any], paths: int = 1) -> Callable[..., Any]:
    def guarded(*args: Any, **kwargs: Any) -> Any:
        # the leading path argument(s) (rename/replace have two), or the usual keyword names
        for target in list(args[:paths]) + [kwargs[k] for k in ("file", "path", "src", "dst") if k in kwargs]:
            if isinstance(target, (str, bytes, os.PathLike)):
                _check(target)
        return original(*args, **kwargs)

    guarded.__name__ = getattr(original, "__name__", name)
    guarded.__doc__ = getattr(original, "__doc__", None)
    guarded._wiqa = True  # type: ignore[attr-defined]
    return guarded


_OS_FUNCTIONS = ("open", "remove", "unlink", "rmdir", "listdir", "scandir", "rename", "replace")


def install() -> list[str]:
    if getattr(builtins.open, "_wiqa", False):
        return []
    original_open = builtins.open
    _originals["open"] = original_open
    guarded_open = _wrap("open", original_open)
    builtins.open = guarded_open
    if io.open is original_open:
        io.open = guarded_open
    patched = ["open"]
    for name in _OS_FUNCTIONS:
        original = getattr(os, name, None)
        if original is not None and not getattr(original, "_wiqa", False):
            setattr(os, name, _wrap(name, original, 2 if name in ("rename", "replace") else 1))
            patched.append(f"os.{name}")
    return patched
