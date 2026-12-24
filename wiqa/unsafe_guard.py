"""Unsafe deserialization, weak password hashing and JWT misuse.

* Unsafe deserialization (an attack, blocked): pickle.loads, or yaml.load / yaml.unsafe_load with a loader
  that can build arbitrary objects (Loader, UnsafeLoader), on data the user sent: a request value or a cookie, as is, base64- or hex-decoded. Loading
  such data runs the attacker's code on the server. The app loading its own cache or files never fires.
* Code built from user text (an attack, blocked): eval() or exec() on code that contains a call the user
  typed, eval(f"({request.args['expr']})"). Short values and text without a call never count, so code a
  library generates (a template compiled during the request) does not fire on ordinary words.
* Weak password hashing (a weakness in the code, logged once, never blocked): a password-like field
  from the request passed to md5 or sha1 directly (or with a salt in front or behind). A leaked database
  hashed that way is cracked in hours.
* JWT misuse (logged once, never blocked), PyJWT and python-jose: an HMAC secret shorter than 32 bytes or
  a well-known one ("secret", "changeme"...), decoding with the signature check off, or allowing "none".
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import logging
import pickle
import threading
from typing import Any, Callable

from . import context
from .detect import Finding

MIN_SECRET_BYTES = 32
MIN_PASSWORD_LEN = 4
MIN_CODE_TAINT = 8
WELL_KNOWN_SECRETS = {
    "secret", "secret_key", "secretkey", "changeme", "change-me", "password", "jwt_secret", "jwt-secret",
    "your-secret-key", "your_secret_key", "mysecret", "supersecret", "super-secret", "secret123", "123456",
    "development", "dev", "test", "key", "default",
}
# md5 and sha1 only: sha256(password) is also how Django's BCryptSHA256 pre-hashes before bcrypt, so
# flagging the sha2 family would warn about correct code.
FAST_HASHES = ("md5", "sha1")
# FullLoader cannot build arbitrary objects since PyYAML 5.4, so it is not judged; Loader/UnsafeLoader can
SAFE_YAML_LOADERS = ("SafeLoader", "CSafeLoader", "BaseLoader", "CBaseLoader", "FullLoader", "CFullLoader")

_local = threading.local()
_logger = logging.getLogger("wiqa")
_noticed_outside: set[tuple[str, str]] = set()


# ---------- shared ----------

def _busy() -> bool:
    return getattr(_local, "busy", False)


@context.harmless()
def _note(finding: Finding) -> None:
    """A weakness: through the request's engine when there is one, else straight to the wiqa logger once."""
    inputs = context.current()
    if inputs is not None and inputs.notice is not None:
        inputs.note(finding)
        return
    key = (finding.kind, finding.detail)
    if key not in _noticed_outside:
        _noticed_outside.add(key)
        from .messages import explain

        text = explain(finding)
        _logger.warning("wiqa %s %s op=%s | %s | الحل: %s", finding.kind, finding.location, finding.detail,
                        text["ar"], text["fix_ar"])


# ---------- deserialization ----------

def _decodings(value: str) -> list[bytes]:
    raw = value.encode("utf-8", errors="ignore")
    out = [raw]
    compact = value.strip()
    if len(compact) >= 8:
        padded = compact + "=" * (-len(compact) % 4)
        for decode in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                out.append(decode(padded))
            except (binascii.Error, ValueError):
                pass
        try:
            out.append(bytes.fromhex(compact))
        except ValueError:
            pass
    return out


def user_payloads(inputs: context.RequestInputs) -> set[bytes]:
    return inputs.derived("payloads", lambda strings: {d for v in list(strings) + inputs.cookies
                                                       for d in _decodings(v) if len(d) >= 2})


def check_deserialize(data: Any, inputs: context.RequestInputs, kind: str) -> list[Finding]:
    if isinstance(data, str):
        data = data.encode("utf-8", errors="ignore")
    if not isinstance(data, (bytes, bytearray, memoryview)):
        return []
    if bytes(data) in user_payloads(inputs):
        return [Finding("unsafe-deserialization", kind, "user-data")]
    return []


@context.harmless()
def _guard_deserialize(data: Any, kind: str) -> None:
    inputs = context.current()
    if inputs is None or _busy():
        return
    _local.busy = True
    try:
        findings = check_deserialize(data, inputs, kind)
    finally:
        _local.busy = False
    for finding in findings:
        inputs.handle(finding)


# ---------- eval / exec ----------

def check_code(code: Any, inputs: context.RequestInputs, kind: str) -> list[Finding]:
    """User text with a call in it, inside code about to run: the whole code, or wrapped by the app."""
    if isinstance(code, (bytes, bytearray)):
        code = bytes(code).decode("utf-8", errors="replace")
    if not isinstance(code, str):
        return []
    for value in inputs.strings:
        if value == code.strip() and "(" in value or (len(value) >= MIN_CODE_TAINT and "(" in value
                                                         and value in code):
            return [Finding("unsafe-deserialization", kind, "user-data")]
    return []


def _patch_code_runners() -> list[str]:
    import builtins
    import sys

    if getattr(builtins.eval, "_wiqa", False):
        return []
    original_eval, original_exec = builtins.eval, builtins.exec

    def guard(code: Any, kind: str) -> None:
        inputs = context.current()
        if inputs is None or _busy():
            return
        _local.busy = True
        try:
            findings = check_code(code, inputs, kind)
        finally:
            _local.busy = False
        for finding in findings:
            inputs.handle(finding)

    # eval(expr) and exec(code) without namespaces run in the caller's: hand them on unchanged
    def eval_(source: Any, /, globals: Any = None, locals: Any = None) -> Any:  # noqa: A002
        guard(source, "eval")
        if globals is None:
            frame = sys._getframe(1)
            globals, locals = frame.f_globals, frame.f_locals if locals is None else locals
        return original_eval(source, globals, locals)

    def exec_(source: Any, /, globals: Any = None, locals: Any = None, **kwargs: Any) -> Any:  # noqa: A002
        guard(source, "exec")
        if globals is None:
            frame = sys._getframe(1)
            globals, locals = frame.f_globals, frame.f_locals if locals is None else locals
        return original_exec(source, globals, locals, **kwargs)

    builtins.eval, builtins.exec = context.swapped(eval_, original_eval), context.swapped(exec_, original_exec)
    try:  # it runs its own code to rebuild a traceback, and counts the frames: ours would hide the template's line
        import jinja2.debug
        jinja2.debug.exec = original_exec  # type: ignore[attr-defined]
    except ImportError:
        pass
    return ["eval", "exec"]


def _yaml_loader_unsafe(loader: Any) -> bool:
    return loader is None or getattr(loader, "__name__", "") not in SAFE_YAML_LOADERS


# ---------- password hashing ----------

def check_hash(data: Any, inputs: context.RequestInputs, algorithm: str) -> list[Finding]:
    if not inputs.secrets or not isinstance(data, (bytes, bytearray, memoryview, str)):
        return []
    blob = bytes(data) if not isinstance(data, str) else data.encode("utf-8", errors="ignore")
    for secret in inputs.secrets:
        password = secret.encode("utf-8", errors="ignore")
        if len(password) >= MIN_PASSWORD_LEN and (blob == password or blob.startswith(password)
                                                  or blob.endswith(password)):
            return [Finding("weak-password-hash", f"hashlib.{algorithm}", algorithm)]
    return []


@context.harmless()
def _guard_hash(data: Any, algorithm: str) -> None:
    inputs = context.current()
    if inputs is None or _busy() or not inputs.secrets or not isinstance(data, (bytes, bytearray, memoryview, str)):
        return
    for finding in check_hash(data, inputs, algorithm):
        _note(finding)


# ---------- JWT ----------

def check_jwt_key(key: Any, algorithm: Any) -> list[Finding]:
    algorithm = str(algorithm or "HS256")
    if not algorithm.upper().startswith("HS") or not isinstance(key, (str, bytes)):
        return []
    raw = key.encode("utf-8") if isinstance(key, str) else key
    if raw.decode("utf-8", errors="ignore").strip().lower() in WELL_KNOWN_SECRETS:
        return [Finding("jwt-misuse", "jwt", "well-known-secret")]
    if len(raw) < MIN_SECRET_BYTES:
        return [Finding("jwt-misuse", "jwt", "short-secret")]
    return []


def check_jwt_decode(key: Any, algorithms: Any, options: Any) -> list[Finding]:
    found: list[Finding] = []
    if isinstance(options, dict) and options.get("verify_signature") is False:
        found.append(Finding("jwt-misuse", "jwt", "signature-not-verified"))
    names = [algorithms] if isinstance(algorithms, str) else list(algorithms or [])
    if any(str(a).lower() == "none" for a in names):
        found.append(Finding("jwt-misuse", "jwt", "alg-none-allowed"))
    hmac = [a for a in names if str(a).upper().startswith("HS")]
    if hmac and not found:
        found.extend(check_jwt_key(key, hmac[0]))
    return found


# ---------- install ----------

def _patch_pickle() -> list[str]:
    original = pickle.loads
    if getattr(original, "_wiqa", False):
        return []

    def loads(data: Any, *args: Any, **kwargs: Any) -> Any:
        _guard_deserialize(data, "pickle")
        return original(data, *args, **kwargs)

    pickle.loads = context.swapped(loads, original, "pickle")
    return ["pickle.loads"]


def _patch_yaml() -> list[str]:
    try:
        import yaml
    except ImportError:
        return []
    if getattr(yaml.load, "_wiqa", False):
        return []
    original_load = yaml.load
    original_unsafe = getattr(yaml, "unsafe_load", None)

    def load(stream: Any, Loader: Any = None, *args: Any, **kwargs: Any) -> Any:  # noqa: N803 (PyYAML's name)
        if _yaml_loader_unsafe(Loader):
            _guard_deserialize(stream, "yaml")
        return original_load(stream, Loader, *args, **kwargs)

    yaml.load = context.swapped(load, original_load)
    patched = ["yaml.load"]
    for name, original in (("unsafe_load", original_unsafe),):
        if original is None:
            continue

        def make(orig: Callable[..., Any]) -> Callable[..., Any]:
            def wrapper(stream: Any, *args: Any, **kwargs: Any) -> Any:
                _guard_deserialize(stream, "yaml")
                return orig(stream, *args, **kwargs)
            return context.swapped(wrapper, orig)

        setattr(yaml, name, make(original))
        patched.append(f"yaml.{name}")
    return patched


def _patch_hashlib() -> list[str]:
    if getattr(hashlib.md5, "_wiqa", False):
        return []
    patched = []
    for name in FAST_HASHES:
        original = getattr(hashlib, name, None)
        if original is None:
            continue

        def make(orig: Callable[..., Any], algorithm: str) -> Callable[..., Any]:
            def constructor(*args: Any, **kwargs: Any) -> Any:
                _guard_hash(args[0] if args else kwargs.get("data", kwargs.get("string")), algorithm)
                return orig(*args, **kwargs)
            constructor = context.like(constructor, orig, "hashlib")  # not swapped: see context.swapped
            constructor.__name__ = constructor.__qualname__ = algorithm  # hashlib finds it by that name
            return constructor

        setattr(hashlib, name, make(original, name))
        patched.append(f"hashlib.{name}")
    original_new = hashlib.new

    def new(name: str, *args: Any, **kwargs: Any) -> Any:
        if isinstance(name, str) and name.lower().replace("-", "") in FAST_HASHES:
            _guard_hash(args[0] if args else kwargs.get("data", kwargs.get("string")), name.lower())
        return original_new(name, *args, **kwargs)

    hashlib.new = context.like(new, original_new)
    return patched + ["hashlib.new"]


def _patch_jwt_module(module: Any, label: str) -> list[str]:
    if getattr(module.encode, "_wiqa", False):
        return []
    original_encode, original_decode = module.encode, module.decode

    def encode(payload: Any, key: Any, algorithm: Any = "HS256", *args: Any, **kwargs: Any) -> Any:
        for finding in check_jwt_key(key, algorithm):
            _note(finding)
        return original_encode(payload, key, algorithm, *args, **kwargs)

    def decode(token: Any, key: Any = "", *args: Any, **kwargs: Any) -> Any:
        algorithms = kwargs.get("algorithms", args[0] if args else None)
        options = kwargs.get("options", args[1] if len(args) > 1 else None)
        for finding in check_jwt_decode(key, algorithms, options):
            _note(finding)
        return original_decode(token, key, *args, **kwargs)

    module.encode, module.decode = context.like(encode, original_encode), context.like(decode, original_decode)
    return [f"{label}.encode", f"{label}.decode"]


def _patch_jwt() -> list[str]:
    patched: list[str] = []
    try:
        import jwt

        if hasattr(jwt, "encode") and hasattr(jwt, "decode"):
            patched += _patch_jwt_module(jwt, "jwt")
    except ImportError:
        pass
    try:
        from jose import jwt as jose_jwt

        patched += _patch_jwt_module(jose_jwt, "jose.jwt")
    except ImportError:
        pass
    return patched


def install() -> list[str]:
    return _patch_pickle() + _patch_yaml() + _patch_hashlib() + _patch_jwt() + _patch_code_runners()
