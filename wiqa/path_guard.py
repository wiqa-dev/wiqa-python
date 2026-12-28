"""Path traversal: user text that makes a file path leave the folder the app meant.

Hooks open() (builtins and io, so pathlib, anyio and Starlette's FileResponse are covered), os.open
and the os functions that delete or list. It fires only when a value the user sent appears in the
path and either
  * the user supplied the start of the path and it is absolute (/etc/passwd, C:\\..., ~/.ssh) or
    climbs with "..", or
  * the app supplied the start (uploads/ + name) and the final path ends up outside that folder, or
  * the user value carries a NUL byte, or
  * the user named the file as an address (file:///etc/passwd), which urllib opens.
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

from . import _engine, context
from .detect import Finding

_DRIVE = re.compile(r"^[A-Za-z]:[\\/]")
_SEPARATORS = re.compile(r"[\\/]")
_FILE_ADDRESS = re.compile(r"^\s*<?\s*(?:url:)?\s*file:", re.I)  # as urllib reads it, "<URL:file:///x>" included
_PATH_USER = re.compile(r"\x00|\.\.|^[/\\~]|^[A-Za-z]:[\\/]|%|(?i:" + _FILE_ADDRESS.pattern + ")")  # user text that can make a path escape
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
    """Judged by the Rust engine: user text that makes the path leave the folder the app meant."""
    users = inputs.derived("path_users", lambda strings: [v for v in strings if _PATH_USER.search(v)])
    if not users:
        return []
    result = _engine.check_path(path, users)
    if result:
        return [Finding(*result)]
    finding = _joined_escape(path, users) or _chosen_whole(path, users)
    return [finding] if finding else []


_LONG_PREFIX = re.compile(r"^[\\/]{2}[?.][\\/]")  # \\?\C:\... and //./C:/... name the same file as C:\...
_ABSOLUTE = re.compile(r"^[/\\]|^[A-Za-z]:[/\\]")
_PATH_MARKS = re.compile(r"[/\\~.]")


def _canonical(value: str) -> str:
    r"""One spelling of a path, so C:/a\b, c:\A\b and \\?\C:\a\b compare equal on Windows."""
    plain = _LONG_PREFIX.sub("", value)
    if os.name == "nt":
        return os.path.normcase(os.path.abspath(plain))
    return os.path.abspath(plain)


def _addressed(value: str) -> set[str]:
    """The paths that file:///etc/passwd may stand for: urllib opens those."""
    start = _FILE_ADDRESS.match(value)
    if start is None:
        return set()
    rest = value[start.end():].strip()
    if "<" in start.group():
        rest = rest.removesuffix(">").strip()
    found = set()
    for address in (rest, rest.split("#", 1)[0]):
        path = "/" + address[2:].partition("/")[2] if address.startswith("//") else address  # without the host
        for variant in (path, unquote(path)):
            found.add(variant[1:].replace("|", ":", 1) if re.match(r"^/[A-Za-z][:|]", variant) and os.name == "nt" else variant)
    return found


def _chosen_whole(path: str, users: list[str]) -> Finding | None:
    r"""os.path.join(folder, user) with an absolute user value drops the folder, and Path.resolve() or
    abspath() rewrite the slashes ("C:/Windows/win.ini" opens as C:\Windows\win.ini), so the user's text is
    no longer in the path. An absolute user value that names the very file being opened is the attack."""
    try:
        target = _canonical(path)
    except (ValueError, OSError):
        return None
    for value in users:
        for variant in {value, unquote(value), *_addressed(value)}:
            if not _ABSOLUTE.match(variant) or not _PATH_MARKS.sub("", variant):
                continue
            try:
                chosen = _canonical(variant)
            except (ValueError, OSError):
                continue
            # a rooted value with no drive (/Users/x) lands on whichever drive the folder is on
            same = chosen == target or (os.name == "nt" and not _DRIVE.match(_LONG_PREFIX.sub("", variant))
                                        and chosen[2:] == target[2:])
            if same:
                return Finding("path-traversal", "file", "absolute-path")
    return None


def _joined_escape(path: str, users: list[str]) -> Finding | None:
    """os.path.normpath / Path.resolve turn "uploads/../../etc/passwd" into "/etc/passwd", so the user's
    text is no longer in the path. A value that climbs out and whose remaining tail ends the path is the
    same attack. "a/../b" stays inside after normalising and never fires."""
    import posixpath

    target = "/" + path.replace("\\", "/")
    for value in users:
        for variant in {value, unquote(value)}:
            normal = posixpath.normpath(variant.replace("\\", "/"))
            if not normal.startswith("../"):
                continue
            tail = re.sub(r"^(\.\./)+", "", normal)
            if tail and target.endswith("/" + tail):
                return Finding("path-traversal", "file", "dot-dot")
    return None


@context.harmless()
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


def _wrap(name: str, original: Callable[..., Any], paths: int = 1, home: str = "os") -> Callable[..., Any]:
    def guarded(*args: Any, **kwargs: Any) -> Any:
        # the leading path argument(s) (rename/replace have two), or the usual keyword names
        for target in list(args[:paths]) + [kwargs[k] for k in ("file", "path", "src", "dst") if k in kwargs]:
            if isinstance(target, (str, bytes, os.PathLike)):
                _check(target)
        return original(*args, **kwargs)

    return context.swapped(guarded, original, home)


_OS_FUNCTIONS = ("open", "remove", "unlink", "rmdir", "listdir", "scandir", "rename", "replace")


def install() -> list[str]:
    if getattr(builtins.open, "_wiqa", False):
        return []
    original_open = builtins.open
    _originals["open"] = original_open
    guarded_open = _wrap("open", original_open, home="builtins")
    builtins.open = guarded_open
    if io.open is original_open:
        io.open = guarded_open
    patched = ["open"]
    for name in _OS_FUNCTIONS:
        original = getattr(os, name, None)
        if original is not None and not getattr(original, "_wiqa", False):
            guarded = _wrap(name, original, 2 if name in ("rename", "replace") else 1)
            setattr(os, name, guarded)
            _listed_like(original, guarded)
            patched.append(f"os.{name}")
    return patched


def _listed_like(original: Callable[..., Any], guarded: Callable[..., Any]) -> None:
    """os.supports_fd and its relatives hold the functions themselves: shutil.rmtree picks its symlink-safe way
    from them when it is imported, so the guarded function must be in every set its original is in."""
    for family in ("supports_fd", "supports_dir_fd", "supports_follow_symlinks", "supports_effective_ids"):
        members = getattr(os, family, None)
        if members is not None and original in members:
            members.add(guarded)
