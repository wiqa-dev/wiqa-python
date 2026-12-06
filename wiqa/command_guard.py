"""Command injection: user text that changes the shape of a shell command.

Hooks subprocess.Popen (which also covers run, call, check_output, os.popen and asyncio subprocesses)
and os.system. Like the SQL guard it only fires when a value the user sent appears in the command and
that value is not fully quoted: a shell metacharacter (; | & ` $ ( ) < > newline) from the user that
the shell would act on, a quote from the user that ends the quoting, or the user choosing the program
itself or one of its options. shlex.quote(user_text) and list arguments with shell=False never fire.
"""
from __future__ import annotations

import os
import subprocess
import threading
from typing import Any

from . import context
from .detect import Finding

POSIX_META = set(";|&`$()<>\n\r")
WINDOWS_META = set("&|<>^\n\r%")
POSIX_OPERATORS = set(";|&()<>\n\r")
WINDOWS_OPERATORS = set("&|<>\n\r")
MAX_COMMAND_LEN = 20_000

_local = threading.local()
_original_popen_init = subprocess.Popen.__init__
_original_system = os.system


Word = list[tuple[str, bool]]  # (character, expandable): expandable means $ ` % would act on it


def _posix_words(command: str) -> list[Word]:
    """Split like sh: quotes removed, operators end words. Each char keeps whether expansion applies."""
    words: list[Word] = []
    word: Word = []
    in_word = False
    quote = ""
    i = 0
    while i < len(command):
        ch = command[i]
        if quote == "'":
            if ch == "'":
                quote = ""
            else:
                word.append((ch, False))
        elif quote == '"':
            if ch == '"':
                quote = ""
            elif ch == "\\" and i + 1 < len(command) and command[i + 1] in '$`"\\\n':
                i += 1
                word.append((command[i], False))
            else:
                word.append((ch, True))
        elif ch == "\\" and i + 1 < len(command):
            i += 1
            if command[i] != "\n":  # backslash-newline is a line continuation
                word.append((command[i], False))
            in_word = True
        elif ch in "'\"":
            quote, in_word = ch, True
        elif ch.isspace() and ch not in "\n\r":
            if in_word:
                words.append(word)
            word, in_word = [], False
        elif ch in POSIX_OPERATORS:
            if in_word:
                words.append(word)
            words.append([])  # operator: a word boundary nothing can be "inside"
            word, in_word = [], False
        else:
            word.append((ch, True))
            in_word = True
        i += 1
    if in_word:
        words.append(word)
    return words


def _windows_words(command: str) -> list[Word]:
    """cmd.exe: "..." quoting, ^ escapes outside quotes, % expands everywhere."""
    words: list[Word] = []
    word: Word = []
    in_word = False
    quoted = False
    i = 0
    while i < len(command):
        ch = command[i]
        if ch == '"':
            quoted, in_word = not quoted, True
        elif ch == "%":
            word.append((ch, True))
            in_word = True
        elif quoted:
            word.append((ch, False))
        elif ch == "^" and i + 1 < len(command):
            i += 1
            word.append((command[i], False))
            in_word = True
        elif ch.isspace() and ch not in "\n\r":
            if in_word:
                words.append(word)
            word, in_word = [], False
        elif ch in WINDOWS_OPERATORS:
            if in_word:
                words.append(word)
            words.append([])
            word, in_word = [], False
        else:
            word.append((ch, False))
            in_word = True
        i += 1
    if in_word:
        words.append(word)
    return words


def _safe_occurrences(words: list[Word], user: str, windows: bool) -> int:
    """How many times the user text sits inside one word as plain data (nothing expands in it)."""
    active = "%" if windows else "$`"
    count = 0
    for word in words:
        value = "".join(ch for ch, _ in word)
        index = value.find(user)
        while index != -1:
            span = word[index:index + len(user)]
            if not any(expandable and ch in active for ch, expandable in span):
                count += 1
            index = value.find(user, index + 1)
    return count


def check_shell(command: str, inputs: context.RequestInputs, windows: bool | None = None) -> list[Finding]:
    """User text in a shell command is safe only if every copy of it is plain data inside one word.

    Each raw copy of the text must be matched by a copy that the shell would see as data inside a single
    word. Text that the shell splits into several words or operators, or in which $ ` (or % on Windows)
    would expand, is an injection. Quoting with shlex.quote always passes, even when the text itself
    contains quotes.
    """
    if len(command) > MAX_COMMAND_LEN:
        return []
    windows = os.name == "nt" if windows is None else windows
    meta = WINDOWS_META if windows else POSIX_META
    words: list[Word] | None = None
    for user in inputs.strings:
        if not any(ch in meta or ch in "'\"" for ch in user):
            continue
        raw = command.count(user)
        if raw == 0:
            continue
        words = words if words is not None else (_windows_words(command) if windows else _posix_words(command))
        if _safe_occurrences(words, user, windows) < raw:
            return [Finding("command-injection", "shell", _describe(user))]
    return []


def check_argv(argv: list[str], inputs: context.RequestInputs) -> list[Finding]:
    """shell=False: arguments are safe, except an option the user slipped in (git --upload-pack=..., -o file).

    The program name itself is not checked: a user searching for "git" while the app runs git is normal.
    """
    user_options = {s for s in inputs.strings if _looks_like_option(s)}
    for arg in argv[1:]:
        if arg == "--":
            break  # end of options: everything after it is data, whatever it starts with
        if arg in user_options:
            return [Finding("command-injection", "exec", "option-injection")]
    return []


def _looks_like_option(value: str) -> bool:
    return len(value) > 1 and value[0] == "-" and (value[1].isalpha() or value[1] == "-")


def _describe(user: str) -> str:
    for marker, label in ((";", "command-chaining"), ("&&", "command-chaining"), ("||", "command-chaining"),
                          ("|", "pipe"), ("`", "substitution"), ("$(", "substitution"), ("$", "variable"),
                          (">", "redirect"), ("<", "redirect"), ("\n", "newline"), ("&", "background"),
                          ("'", "quote-breakout"), ('"', "quote-breakout")):
        if marker in user:
            return label
    return "structure-change"


def _check(args: Any, shell: bool) -> None:
    inputs = context.current()
    if inputs is None or getattr(_local, "busy", False):
        return
    _local.busy = True
    try:
        if isinstance(args, (bytes, os.PathLike)):
            args = os.fsdecode(args)
        if isinstance(args, str):
            findings = check_shell(args, inputs) if shell or os.name == "nt" else check_argv([args], inputs)
        else:
            argv = [os.fsdecode(a) if isinstance(a, (bytes, os.PathLike)) else str(a) for a in args]
            findings = check_shell(argv[0], inputs) if shell and argv else check_argv(argv, inputs)
    finally:
        _local.busy = False
    for finding in findings:
        inputs.handle(finding)


def _popen_init(self: Any, args: Any, *rest: Any, **kwargs: Any) -> None:
    shell = kwargs.get("shell", rest[7] if len(rest) > 7 else False)  # shell is Popen's 9th parameter
    _check(args, bool(shell))
    _original_popen_init(self, args, *rest, **kwargs)


def _system(command: Any) -> int:
    _check(command, True)
    return _original_system(command)


def install() -> list[str]:
    if getattr(subprocess.Popen.__init__, "_wiqa", False):
        return []
    _popen_init._wiqa = True  # type: ignore[attr-defined]
    subprocess.Popen.__init__ = _popen_init  # type: ignore[method-assign]
    os.system = _system
    return ["subprocess.Popen", "os.system"]
