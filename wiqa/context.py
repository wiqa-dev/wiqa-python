"""Per-request record of what the user sent, so database-level guards can tell user input from app code.

The middleware collects every string the client controls (query string, body, path segments, a few
headers) and every operator-shaped object ({"$ne": ""}) into a RequestInputs, and stores it in a
ContextVar for the duration of the request. The MongoDB and SQL guards read it when a query runs.
Outside a request (scripts, background jobs) there is no RequestInputs and the guards do nothing.
"""
from __future__ import annotations

import base64
import binascii
import contextvars
import functools
import inspect
import logging
import json
import re
import threading
from dataclasses import MISSING, dataclass, field, fields
from typing import Any, Callable, Iterable
from urllib.parse import unquote

from . import _engine
from .allow import UNREAD, spares
from .detect import Finding

# Every value the user sent is kept whole: a cap that dropped values or cut them short would let an attacker
# pad the request and slip the real payload past the checks. Only absurd requests go over these, and they
# are flagged as oversized-input instead of being half-inspected.
MAX_TOTAL_CHARS = 8_000_000
MAX_OPERATOR_VALUES = 5_000
MAX_DEPTH = 256
TRACKED_HEADERS = (b"user-agent", b"referer")
_BASE64 = re.compile(r"^[A-Za-z0-9+/_-]+={0,2}$")
_NOT_TEXT = re.compile(r"[\x00-\x08\x0e-\x1f\ufffd]")  # control bytes or broken UTF-8: not text
_PROXY_HEADER = re.compile(r"^x-(forwarded|real-ip|request-id|amzn|cloud|vercel|nf-)")


class WiqaBlocked(Exception):
    """Raised by a database guard in block mode, before the query reaches the database."""

    def __init__(self, finding: Finding) -> None:
        super().__init__(f"blocked by wiqa: {finding.kind} at {finding.location}")
        self.finding = finding


def _changed(method: Callable[..., Any]) -> Callable[..., Any]:
    def change(self: _Strings, *args: Any, **kwargs: Any) -> Any:
        self._known = None
        return method(self, *args, **kwargs)
    return change


class _Strings(list[str]):
    """An appendable input list whose membership index follows app edits too."""

    def __init__(self, values: Iterable[str]) -> None:
        super().__init__(values)
        self._known: set[str] | None = None

    def known(self) -> set[str]:
        if self._known is None:
            self._known = set(self)
        return self._known

    def append(self, value: str) -> None:
        super().append(value)
        if self._known is not None:
            self._known.add(value)

    for _method in ('__setitem__', '__delitem__', 'insert', 'pop', 'remove', 'clear', 'extend',
                    '__iadd__', '__imul__', 'sort', 'reverse'):
        locals()[_method] = _changed(getattr(list, _method))


class _Extensions:
    __slots__ = ("__dict__",)


@dataclass(slots=True)
class RequestInputs(_Extensions):
    strings: list[str] = field(default_factory=list)
    operator_values: list[dict] = field(default_factory=list)
    mode: str = "monitor"
    path: str = ""
    report: Callable[[Finding], None] | None = None
    seen: set[tuple[str, str, str]] = field(default_factory=set)
    # First finding that stopped a query in block mode. Kept here as well as raised, because frameworks
    # (Flask, Django) and app code (try/except Exception) often turn the exception into a 500; the
    # middleware sees this and sends the 403 instead.
    blocked: Finding | None = None
    # per-request values the guards derive once from strings (path suspects, user hosts...)
    cache: dict[str, Any] = field(default_factory=dict)
    # IDOR: values the user used to name records (path segments, id-like fields), and who they are
    id_values: set[str] = field(default_factory=set)
    user_set: bool = False
    no_user: bool = False  # counted as a request that never said who the user is
    admin: bool = False
    owners: frozenset[str] = frozenset()
    # password-like field values and cookie values: only compared in memory, never logged
    secrets: list[str] = field(default_factory=list)
    cookies: list[str] = field(default_factory=list)
    # header values (Referer, User-Agent) and the request's own host: never a user-chosen SSRF target
    header_values: set[str] = field(default_factory=set)
    own_host: str = ""
    # the site's own host names (Host, X-Forwarded-Host): a redirect there is never an open redirect
    own_hosts: set[str] = field(default_factory=set)
    # why the request could not be inspected whole ("" when it could)
    overflow: str = ""
    # text read back from the database during this request (second-order injection)
    stored: dict[str, None] = field(default_factory=dict)
    # mass assignment: the body and form fields as sent, the setting, and the log-only reporter
    mass_body: Any = None
    mass_pairs: list[tuple[str, str]] = field(default_factory=list)
    mass_fields: list[tuple[str, Any]] = field(default_factory=list)
    mass_assignment: str = "log"
    warn: Callable[[Finding], None] | None = None
    # weaknesses in the app's code (weak hashing, JWT misuse): logged, never blocked, not an attack
    notice: Callable[[Finding], None] | None = None
    # what the owner declared as wanted: (host, port) users may name, and fields that hold HTML
    internal_hosts: frozenset[tuple[str, int]] = frozenset()
    allows: Callable[[Finding], bool] = lambda finding: False
    # part of the request could not be read, so nobody knows what else the user sent
    unread: bool = False
    # names of the checks that only log on this path (paths)
    eased: frozenset[str] = frozenset()
    # (table, id) of records already found to be this user's
    judged: set[tuple[str, ...]] = field(default_factory=set)

    def note(self, finding: Finding) -> None:
        if self.notice is not None:
            self.notice(finding)

    def add_form(self, pairs: list[tuple[str, str]]) -> None:
        """Text fields that arrived after the app started (a form too big to read first)."""
        late = collect([], None, pairs, "", [])
        if not isinstance(self.strings, _Strings):
            self.strings = _Strings(self.strings)
        known = self.strings.known()
        self.header_values.difference_update(late.strings)
        for value in late.strings:
            if value not in known:
                self.strings.append(value)
        self.id_values |= late.id_values
        self.operator_values.extend(late.operator_values)
        self.secrets.extend(late.secrets)
        self.mass_pairs.extend(pairs)
        from .mass import is_privileged, plain
        self.mass_fields.extend((plain(k), v) for k, v in pairs if is_privileged(k) and v)
        self.overflow = self.overflow or late.overflow
        self.cache.clear()

    def derived(self, key: str, build: Callable[[list[str]], Any]) -> Any:
        if key not in self.cache:
            self.cache[key] = build(self.strings)
        return self.cache[key]

    def forms(self, kind: str, size: int) -> list[str]:
        """What an app may make of what the user sent, for a statement ("sql") or a command ("shell") of `size` characters."""
        most = 1 << (max(size * 4, 4096) - 1).bit_length()  # bytes; some room, so that few statements ask anew
        return self.derived(f"{kind} {most} {len(self.strings)}", lambda strings: _engine.forms(strings, kind, most))

    def unread_essence(self) -> str | None:
        return None

    def essence(self) -> str:
        """The user's texts as _engine.may_be_rewritten looks at them."""
        return self.derived(f"essence {len(self.strings)}", _engine.essence)

    def first_of(self, *checks: Callable[[], Finding | None]) -> tuple[Finding | None, bool]:
        """The first finding of these checks that this path is not spared, and whether none found anything: one that
        only logs here must not hide the next."""
        clean = True
        for check in checks:
            finding = check()
            if finding is None:
                continue
            clean = False
            if not spares(self.eased, finding):
                return finding, False
            self.handle(finding)
        return None, clean

    def handle(self, finding: Finding) -> None:
        """Report a database-level finding once per request; raise in block mode."""
        if finding.detail in UNREAD or finding.kind == "oversized-input":
            self.unread = True
        if spares(self.eased, finding):
            if self.warn is not None:
                self.warn(finding)
            return
        key = (finding.kind, finding.location, finding.detail)
        if key not in self.seen:
            self.seen.add(key)
            if self.report is not None:
                self.report(finding)
        if self.mode == "block":
            if self.blocked is None:
                self.blocked = finding
            raise WiqaBlocked(finding)


_current: contextvars.ContextVar[RequestInputs | None] = contextvars.ContextVar("wiqa_request", default=None)


def current() -> RequestInputs | None:
    return _current.get()


_told: set[str] = set()


def fault(place: str, error: BaseException) -> None:
    """A mistake of wiqa's own, said once per place."""
    if place not in _told:
        _told.add(place)
        logging.getLogger("wiqa").error(
            "wiqa: an internal error in %s, please report it. In monitor mode the app goes on, unchecked at this place.",
            place, exc_info=error)


def harmless(empty: Callable[[], Any] = lambda: None) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """For a check: in monitor mode an error of wiqa's own ends in the log and the answer is empty(), never an error
    in the app. In block mode it is raised, because an attack that breaks a check must not get through."""
    def wrap(fn: Callable[..., Any]) -> Callable[..., Any]:
        def survive(error: Exception, args: tuple) -> Any:
            mode = getattr(current(), "mode", None) or getattr(args[0] if args else None, "mode", None)
            if mode != "monitor" or isinstance(error, WiqaBlocked):
                raise error
            fault(f"{fn.__module__}.{fn.__qualname__}", error)
            return empty()

        if inspect.iscoroutinefunction(fn):
            @functools.wraps(fn)
            async def checked_async(*args: Any, **kwargs: Any) -> Any:
                try:
                    return await fn(*args, **kwargs)
                except Exception as error:
                    return survive(error, args)
            return checked_async

        @functools.wraps(fn)
        def checked(*args: Any, **kwargs: Any) -> Any:
            try:
                return fn(*args, **kwargs)
            except Exception as error:
                return survive(error, args)
        return checked
    return wrap


def like(wrapper: Callable[..., Any], original: Any, home: str | None = None) -> Callable[..., Any]:
    """Marks the wrapper as ours and gives it the name, docs, module and signature of what it replaces: pickle finds a
    function by its module and name (multiprocessing sends os.remove that way), and inspect reads its signature.
    home: the module the function is looked up in, when that is not the one it says it comes from (os.remove says nt)."""
    functools.update_wrapper(wrapper, original)
    if home:
        wrapper.__module__ = home
    wrapper._wiqa = True  # type: ignore[attr-defined]
    return wrapper


_swaps: list[tuple[Any, Any]] = []
_KEPT = {("jinja2.debug", "exec")}  # see unsafe_guard: a frame more there hides the template's line


def swapped(wrapper: Callable[..., Any], original: Any, home: str | None = None) -> Callable[..., Any]:
    """like(), for a function put in place of one in a module (os.remove, socket.getaddrinfo). Modules that took the
    original by name before wiqa was set up (from os import remove) get the wrapper too, when rebind() runs. Only for
    functions whose guard refuses an attack: a library that kept the original in a table (aiohttp's {16: md5}) and
    compares it with its own name (hashfunc is md5) would see two different objects. Functions that only note a
    weakness (hashlib, jwt) use like() and stay as they were for modules that already hold them."""
    _swaps.append((original, like(wrapper, original, home)))
    return wrapper


def rebind() -> None:
    """Replace the originals held under any name in any module (not wiqa's own, nor the C parts of the standard library)."""
    import sys

    table = {id(original): hooked for original, hooked in _swaps}
    for name, module in list(sys.modules.items()):
        held = getattr(module, "__dict__", None)
        compiled = str(getattr(module, "__file__", "") or "").endswith((".pyd", ".so"))  # nt, _io, _hashlib...
        if not isinstance(held, dict) or name.startswith("wiqa") or compiled or (
                name != "__main__" and not hasattr(module, "__file__")):
            continue
        for key, value in list(held.items()):
            hooked = table.get(id(value))
            if hooked is not None and key != "__wrapped__" and (name, key) not in _KEPT:
                held[key] = hooked
    _swaps.clear()


def activate(inputs: RequestInputs) -> contextvars.Token:
    return _current.set(inputs)


def deactivate(token: contextvars.Token) -> None:
    _current.reset(token)


class _TextCollector:
    __slots__ = ("inputs", "strings", "total")

    def __init__(self, inputs):
        self.inputs = inputs
        self.strings = {}
        self.total = 0

    def keep(self, value: str) -> None:
        if not value or value in self.strings:
            return
        self.total += len(value)
        if self.total > MAX_TOTAL_CHARS:
            self.inputs.overflow = "too-much-text"
            return
        self.strings[value] = None

    def add(self, value: str, depth: int = 0) -> None:
        if not isinstance(value, str) or not value:
            return
        self.keep(value)
        # apps often tidy a value before use: " x' OR 1=1-- ".strip(), or email.lower()
        trimmed = value.strip()
        if trimmed != value:
            self.keep(trimmed)
        lower = value.lower()
        if lower != value:
            self.keep(lower)
        # a base64 value (a pagination cursor, a token) is read decoded as well
        if len(trimmed) >= 8 and _BASE64.match(trimmed):
            decoded = _b64(trimmed)
            if decoded and not _NOT_TEXT.search(decoded):
                self.add(decoded, depth + 1)
        # JSON sent inside a value (?filter={"name": ...}, a text body the app json.loads) is read too
        if trimmed[:1] in ("{", "[") and depth < 4:
            try:
                parsed = json.loads(trimmed)
            except RecursionError:
                self.inputs.overflow = "too-deep"
                return
            except ValueError:
                return
            _walk(parsed, self.add, self.inputs, depth + 1)



def _collect_all(
    query_pairs: Iterable[tuple[str, str]],
    body: Any,
    form_pairs: Iterable[tuple[str, str]],
    path: str,
    headers: Iterable[tuple[bytes, bytes]],
    *, text_only: bool = False, inputs=None,
) -> RequestInputs:
    if inputs is None:
        inputs = RequestInputs(path=path)
    collector = _TextCollector(inputs)
    add = collector.add
    ids = inputs.id_values if not text_only else None
    pairs = list(query_pairs) + list(form_pairs)
    for key, value in pairs:
        add(key)
        add(value)
        if not text_only and _is_id_key(key) and value:
            ids.update(id_spellings(value))
        if not text_only and value and _is_secret_key(key):
            inputs.secrets.append(value)
        operator = _bracket_operator(key)
        if operator:
            _add_operator(inputs, {operator: value})
    if isinstance(body, str):
        add(body)
    else:
        _walk(body, add, inputs, 0)
    if not text_only:
        _collect_ids(body, ids, False, 0)
    if not text_only and isinstance(body, dict):
        inputs.secrets.extend(v for k, v in body.items() if isinstance(k, str) and isinstance(v, str) and v
                              and _is_secret_key(k))
    for segment in path.split("/"):
        add(unquote(segment))
        add(segment)
        if segment and not text_only:
            ids.update(id_spellings(unquote(segment)))

    def add_header(text: str) -> None:
        # a value that the address or the body names too is one the user chose, wherever else it stands
        inputs.header_values.update(form for form in (text, text.strip(), text.lower()) if form not in collector.strings)
        add(text)

    for name, value in headers:
        name = name.lower()
        if isinstance(name, str):
            name = name.encode("latin-1")
        text = value if isinstance(value, str) else value.decode("latin-1")
        if name in TRACKED_HEADERS:
            add_header(text)
        elif name == b"host" and not text_only:
            inputs.own_host = text.rsplit(":", 1)[0].strip("[]").lower()
            _own_host(inputs, text)
        elif name == b"x-forwarded-host" and not text_only:
            _own_host(inputs, text)
        elif name == b"cookie":
            for cookie in _cookie_values(text):
                inputs.cookies.append(cookie)
                add_header(cookie)
        elif name.startswith(b"x-") and not _PROXY_HEADER.match(name.decode("latin-1")):
            # X-Tenant, X-Api-Version...: apps read them and sometimes build queries from them
            add_header(text)

    inputs.strings = list(collector.strings)
    inputs.mass_body = body
    inputs.mass_pairs = pairs
    inputs.mass_fields = _mass_fields(body, pairs)
    return inputs


def _mass_fields(body: Any, pairs: Iterable[tuple[str, str]]) -> list[tuple[str, Any]]:
    from .mass import is_privileged, plain, sent_fields
    return sent_fields(body) + [(plain(key), value) for key, value in pairs if is_privileged(key) and value]


class _CollectedField:
    __slots__ = ("slot", "part")

    def __init__(self, name, part):
        self.slot = getattr(RequestInputs, name)
        self.part = part

    def __get__(self, inputs, owner=None):
        if inputs is None:
            return self
        if not inputs._ready & self.part:
            inputs._materialize(self.part)
        return self.slot.__get__(inputs, owner)

    def __set__(self, inputs, value):
        if not inputs._ready & self.part:
            inputs._materialize(self.part)  # read later, the request would take the place of what is set here
        self.slot.__set__(inputs, value)


_DEFAULTS = {f.name: (f.default, f.default_factory) for f in fields(RequestInputs)}


class _LazyInputs(RequestInputs):
    """The request, read the first time a check asks for it. Threads of one request share it: a part is announced as
    ready only once it is whole, or a second query at the same moment would be judged against no user text."""
    __slots__ = ("_source", "_ready", "_lock", "_texts")

    def unread_essence(self) -> str | None:
        """The essence of the texts as they were sent, when nobody read them yet: the other spellings that collect() gives
        them have the same one (_plain_texts() let through no text that holds another)."""
        if self._ready & 1:
            return None
        essence = self.cache.get("unread_essence")
        if essence is None:
            from . import _engine
            agent = next((value for name, value in self._source[4] if name == b"user-agent"), None)
            agent = agent.decode("latin-1") if isinstance(agent, bytes) else None
            essence = _engine.essence_kept([agent]) if agent else ""
            essence += _engine.essence([text for text in self._texts if text != agent])
            self.cache["unread_essence"] = essence
        return essence


    def __getattr__(self, name):
        default = _DEFAULTS.get(name)
        if default is None:
            raise AttributeError(name)
        with self._lock:
            try:
                return object.__getattribute__(self, name)  # another thread made it meanwhile
            except AttributeError:
                value, factory = default
                value = factory() if factory is not MISSING else value
                setattr(self, name, value)
                return value

    strings = _CollectedField("strings", 1)
    operator_values = _CollectedField("operator_values", 1)
    cookies = _CollectedField("cookies", 1)
    header_values = _CollectedField("header_values", 1)
    id_values = _CollectedField("id_values", 2)
    secrets = _CollectedField("secrets", 4)
    own_host = _CollectedField("own_host", 8)
    own_hosts = _CollectedField("own_hosts", 8)
    mass_pairs = _CollectedField("mass_pairs", 16)
    mass_fields = _CollectedField("mass_fields", 32)

    def _materialize(self, part) -> None:
        with self._lock:
            if self._ready & part:
                return
            whole = RequestInputs(path=self.path)
            try:
                _read_part(part, self._source, whole)
            except Exception as error:
                if self.mode != "monitor":
                    raise
                fault("context.collect", error)
            for name in _PARTS[part]:
                getattr(_LazyInputs, name).slot.__set__(self, getattr(whole, name))
            self._ready |= part


_PARTS = {part: [name for name, field_ in vars(_LazyInputs).items()
                 if isinstance(field_, _CollectedField) and field_.part == part] for part in (1, 2, 4, 8, 16, 32)}


def _read_part(part: int, source, inputs: RequestInputs) -> None:
    query, body, form, path, headers = source
    if part == 1:
        _collect_all(query, body, form, path, headers, text_only=True, inputs=inputs)
    elif part == 2:
        ids = inputs.id_values
        for key, value in (*query, *form):
            if value and _is_id_key(key):
                ids.update(id_spellings(value))
        _collect_ids(body, ids, False, 0)
        for segment in path.split("/"):
            if segment:
                ids.update(id_spellings(unquote(segment)))
    elif part == 4:
        inputs.secrets = [v for k, v in (*query, *form) if v and _is_secret_key(k)]
        if isinstance(body, dict):
            inputs.secrets.extend(v for k, v in body.items() if isinstance(k, str) and
                                  isinstance(v, str) and v and _is_secret_key(k))
    elif part == 16:
        inputs.mass_pairs = list(query) + list(form)
    elif part == 32:
        inputs.mass_fields = _mass_fields(body, (*query, *form))
    else:
        for name, value in headers:
            name = name.lower()
            if isinstance(name, str):
                name = name.encode("latin-1")
            if name == b"host":
                text = value if isinstance(value, str) else value.decode("latin-1")
                inputs.own_host = text.rsplit(":", 1)[0].strip("[]").lower()
                _own_host(inputs, text)
            elif name == b"x-forwarded-host":
                _own_host(inputs, value if isinstance(value, str) else value.decode("latin-1"))


def collect(query_pairs, body, form_pairs, path, headers, *, lazy=False) -> RequestInputs:
    if not lazy:
        return _collect_all(query_pairs, body, form_pairs, path, headers)
    # These pairs and the parsed body are private to the middleware. Header lists belong to the app.
    snapshot = headers if hasattr(headers, "budget") else tuple(headers.items() if isinstance(headers, dict) else headers)
    source = (query_pairs, body, form_pairs, path, snapshot)
    inputs = _LazyInputs.__new__(_LazyInputs)
    inputs._lock = threading.RLock()
    inputs._ready = 0
    inputs.path = path
    inputs.mass_body = body
    inputs._source = source
    # Prove the collection budgets before the app acts. Ordinary text needs no transformations here.
    inputs._texts = _plain_texts(source)
    return _collect_all(*source) if inputs._texts is None else inputs


def _plain_texts(source) -> list[str] | None:
    """All that was sent, or None when it has to be read at once: near a limit, or with a text inside another."""
    query, body, form, path, headers = source
    pending = [(body, 0)] if body is not None else []
    texts = [v for pair in (*query, *form) for v in pair]
    if path and path != "/":
        texts.extend(path.split("/"))
    # A header may have many cookies. Its length also bounds the split cookie values.
    for name, value in (headers.budget() if hasattr(headers, "budget") else headers):
        name = name.lower()
        if isinstance(name, str):
            name = name.encode("latin-1")
        if name == b"cookie":
            texts.extend(_cookie_values(value if isinstance(value, str) else value.decode("latin-1")))
        elif name in TRACKED_HEADERS or (name.startswith(b"x-") and
                not _PROXY_HEADER.match(name.decode("latin-1"))):
            texts.append(value if isinstance(value, str) else value.decode("latin-1"))
    while pending:
        node, depth = pending.pop()
        if depth >= MAX_DEPTH:  # what is in it may be too deep
            return None
        if isinstance(node, dict):
            texts.extend(map(str, node))
            children = node.values()
        elif isinstance(node, list):
            children = node
        else:
            children = (node,)
            depth -= 1
        for value in children:
            if isinstance(value, str):
                texts.append(value)
            elif isinstance(value, (dict, list)):
                pending.append((value, depth + 1))
            elif isinstance(value, (int, float)) and not isinstance(value, bool):
                texts.append(str(value))
    # Without nested encodings, raw + stripped + lower is at most four times the text
    # (lower can expand Unicode). Near a limit, retain the exact deduplicated calculation.
    line = "\0".join(texts)
    if len(line) * 4 > MAX_TOTAL_CHARS or line.count("$") >= MAX_OPERATOR_VALUES or "%" in line:
        return None
    if ("{" in line or "[" in line) and any(text.lstrip()[:1] in ("{", "[") for text in texts):
        return None
    # strip() takes these off and the engine does not; and it reads a long text otherwise than a short one, which such a
    # text may become when it is stripped or put in lower case.
    if _STRIPPED_HERE_ONLY.search(line) or (len(line) > MAX_UNREAD_TEXT and any(len(text) > MAX_UNREAD_TEXT for text in texts)):
        return None
    # Nested JSON and base64 can add operators or reach the depth limit.
    for found in _MAY_BE_BASE64.finditer(line):
        if _is_base64(found.group(1)):
            return None
    return texts


MAX_UNREAD_TEXT = 1000  # characters: at most 4000 bytes, and the engine's limit for a short text is 4096
_STRIPPED_HERE_ONLY = re.compile(r"[\x1c-\x1f]")
_MAY_BE_BASE64 = re.compile(r"(?:^|\0)\s*([A-Za-z0-9+/_-]{6,}={0,2})\s*(?=\0|\Z)")


def _is_base64(trimmed: str) -> bool:
    if len(trimmed) < 8 or not _BASE64.match(trimmed):
        return False
    decoded = _b64(trimmed)
    return bool(decoded) and not _NOT_TEXT.search(decoded)


def _b64(text: str) -> str:
    if len(text.rstrip("=")) % 4 == 1:
        return ""
    padded = text + "=" * (-len(text) % 4)
    try:
        raw = base64.b64decode(padded.replace("-", "+").replace("_", "/"), validate=True)
    except (binascii.Error, ValueError):
        return ""
    return raw.decode("utf-8", errors="replace")


def _own_host(inputs: RequestInputs, value: str) -> None:
    host = value.split(",")[0].strip().lower()
    if host:
        inputs.own_hosts.add(host)
        inputs.own_hosts.add(re.sub(r":\d+$", "", host))


def _is_secret_key(key: str) -> bool:
    from .response_guard import SECRET_KEY

    return bool(SECRET_KEY.search(key))


def _cookie_values(header: str) -> list[str]:
    values = []
    # every cookie counts (no cap: fifty dummy cookies must not hide the real one); frameworks differ on
    # %-decoding cookie values, so both the raw and the decoded value are tracked
    for part in header.split(";"):
        if "=" in part:
            raw = part.split("=", 1)[1].strip().strip('"')
            for value in dict.fromkeys((raw, unquote(raw))):
                if value:
                    values.append(value)
    return values


def _is_id_key(key: str) -> bool:
    from .idor import ID_KEY  # local: idor imports this module

    return bool(ID_KEY.search(key.split("[")[0]))


_HEX_ID = re.compile(r"\{?[0-9a-f]{8}-?(?:[0-9a-f]{4}-?){3}[0-9a-f]{12}\}?|[0-9a-f]{24}", re.IGNORECASE)
_WHOLE_NUMBER = re.compile(r"[+-]?[\d_]{1,40}(?:\.0*)?")


def id_spellings(sent: str) -> set[str]:
    """The same record written another way: " 02001", "+2001", "2_001", Arabic digits (int() reads them all),
    "2001.0" (pydantic does), an upper-case ObjectId, a UUID in capitals, in braces or without hyphens."""
    text = sent.strip()
    spellings = {sent, text}
    if _WHOLE_NUMBER.fullmatch(text):
        try:
            spellings.add(str(int(text.split(".")[0])))
        except ValueError:  # "_1", "1__2": int() refuses them too
            pass
    if _HEX_ID.fullmatch(text):
        plain = text.strip("{}").lower()
        spellings.add(plain)
        digits = plain.replace("-", "")
        if len(digits) == 32:
            spellings.add("-".join((digits[:8], digits[8:12], digits[12:16], digits[16:20], digits[20:])))
    if "," in text:  # ?ids=1,2,3 names three records
        for one in text.split(","):
            if one:
                spellings |= id_spellings(one)
    return spellings


def _collect_ids(node: Any, ids: set[str], under_id_key: bool, depth: int) -> None:
    """Values of id-like JSON fields ({"order_id": 1053}, {"ids": ["a", "b"]}), numbers included."""
    if depth > MAX_DEPTH:
        return
    if isinstance(node, dict):
        for key, value in node.items():
            _collect_ids(value, ids, isinstance(key, str) and _is_id_key(key), depth + 1)
    elif isinstance(node, list):
        for item in node:
            _collect_ids(item, ids, under_id_key, depth + 1)
    elif under_id_key and isinstance(node, (str, int, float)) and not isinstance(node, bool):
        ids.update(id_spellings(str(node)))


def _bracket_operator(key: str) -> str | None:
    """password[$ne] -> "$ne" (the shape qs-style parsers turn into {"$ne": value})."""
    start = key.find("[$")
    if start == -1 or not key.endswith("]"):
        return None
    return key[start + 1:-1].strip()


def _add_operator(inputs: RequestInputs, value: dict) -> None:
    if len(inputs.operator_values) < MAX_OPERATOR_VALUES:
        inputs.operator_values.append(value)
    else:
        inputs.overflow = "too-many-operators"


def _walk(node: Any, add: Callable[..., None], inputs: RequestInputs, depth: int) -> None:
    if depth > MAX_DEPTH:
        inputs.overflow = "too-deep"
        return
    if isinstance(node, dict):
        if any(str(k).startswith("$") for k in node):
            _add_operator(inputs, node)
        for key, value in node.items():
            add(str(key))
            operator = _bracket_operator(str(key))
            if operator:
                _add_operator(inputs, {operator: value})
            _walk(value, add, inputs, depth + 1)
    elif isinstance(node, list):
        for item in node:
            _walk(item, add, inputs, depth + 1)
    elif isinstance(node, str):
        add(node, depth)
    elif isinstance(node, (int, float)) and not isinstance(node, bool):
        add(str(node))
