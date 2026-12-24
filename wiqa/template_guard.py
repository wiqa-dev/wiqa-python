"""Template injection and XML that reads files.

* The app builds a template out of user text (render_template_string("Hello " + name)), so tags the user typed run
  on the server. Hooked: Jinja2 (Environment.from_string, which Template() and Flask use), Django's Template, Mako.
  Passing the text as a value (render_template_string("Hello {{ name }}", name=name)) is safe and never fires. What
  counts as code is the engine's to say (wiqa-engine/src/template.rs): naming a value ({{ first_name }}), as people do
  in a mail template editor, is let through; anything else is refused, except for admins (set_user(id, admin=True)).
* An XML document whose DTD declares an external entity (<!ENTITY x SYSTEM "file:///etc/passwd">), parsed by lxml
  during a request. Python's own xml package has not followed such entities since 3.7.1.
"""
from __future__ import annotations

import abc
import functools
import gzip
import re
from typing import Any, Callable

from . import _engine, context
from .detect import Finding

# <!ENTITY x SYSTEM "file">; or a declaration put together out of character references (<!ENTITY % a "<!ENT&#x49;TY ...">)
_EXTERNAL = re.compile(r"""<!ENTITY\s+(?:(?:%\s+)?[^\s>]+\s+(?:SYSTEM|PUBLIC)\s|%\s+[^\s>]+\s+(?:"[^"]*&#|'[^']*&#))""")
# encodings that can write "<!ENTITY" in other letters; no real document uses them
_DISGUISED = re.compile(r"""<\?xml[^>]{0,200}?encoding\s*=\s*["'][^"'>]{0,40}?(?:utf-?7|java|c99)""", re.IGNORECASE)
_HEAD = 256
# a value that has begun and not ended: <!ENTITY % a "...
_OPEN_VALUE = re.compile(rb"""<!ENTITY\s+(%\s+)?[^\s>]+\s+(?:"[^"]*|'[^']*)\Z""")
_LXML = ("fromstring", "XML", "fromstringlist", "parse")
_PIECE = 65_536


@context.harmless()
def check(source: Any, syntax: str, name: str) -> None:
    inputs = context.current()
    if inputs is None or inputs.admin or not isinstance(source, str):
        return
    hit = _engine.check_template(source, inputs.strings, syntax)
    if hit is not None:
        inputs.handle(Finding(hit[0], name, hit[2]))


def _watched(original: Callable[..., Any], syntax: str, name: str, keyword: str) -> Callable[..., Any]:
    @functools.wraps(original)
    def guarded(self: Any, *args: Any, **kwargs: Any) -> Any:
        source = args[0] if args else kwargs.get(keyword)
        if name == "django.template" and (args[1:2] or [kwargs.get("origin")])[0] is not None:
            source = None  # a template file of the app's own, not text put together during the request
        check(source.decode("utf-8", "replace") if isinstance(source, bytes) else source, syntax, name)
        return original(self, *args, **kwargs)
    guarded._wiqa = True  # type: ignore[attr-defined]
    return guarded


@context.harmless(bool)
def has_external_entity(data: Any) -> bool:
    if isinstance(data, (bytes, bytearray)):
        # an XML parser reads UTF-16 as well: without its zero bytes the ASCII part of it is plain text
        data = bytes(data).replace(b"\x00", b"").decode("latin-1")
    return isinstance(data, str) and (_EXTERNAL.search(data) is not None or _DISGUISED.search(data[:_HEAD]) is not None)


def _content(source: Any) -> Any:
    """What a parser is about to read, without moving a file object on."""
    if isinstance(source, (list, tuple)):
        parts = [p if isinstance(p, bytes) else str(p).encode("utf-8", "replace") for p in source]
        return b"".join(parts)
    if hasattr(source, "read"):
        if not _rewinds(source):
            return None  # the parser reads it, not us
        try:
            at = source.tell()
            try:
                return source.read()
            finally:
                source.seek(at)
        except Exception:
            return None
    return source


def _rewinds(source: Any) -> bool:
    """Can what is read be read again? A network stream has tell() too, and what is read from it is gone."""
    if isinstance(source, gzip.GzipFile):  # it says yes whatever it reads from
        return _rewinds(source.fileobj)
    try:
        seekable = getattr(source, "seekable", None)
        if seekable is not None and not seekable():
            return False
        source.seek(source.tell())  # before Python 3.11 SpooledTemporaryFile has no seekable()
        return True
    except Exception:
        return False


class _Declared:
    """Looks for an external entity in a document that comes in pieces."""

    def __init__(self) -> None:
        self._tail = b""
        self._head = b""
        self._value = b""  # the quote of a parameter entity's value that goes on in the next piece
        self._last = b""

    @context.harmless(bool)
    def found_in(self, piece: Any) -> bool:
        data = piece.encode("utf-8", "replace") if isinstance(piece, str) else bytes(piece)
        data = data.replace(b"\x00", b"")
        if self._referenced(data):
            return True
        if len(self._head) < _HEAD:
            self._head += data[:_HEAD - len(self._head)]
            if _DISGUISED.search(self._head.decode("latin-1")):
                return True
        data = self._tail + data
        start = data.rfind(b"<")
        tail = re.sub(rb"\s+", b" ", data[start:]) if start >= 0 else b""
        # only a declaration that may go on in the next piece is kept; nobody's has a name this long
        self._tail = tail if tail[:8] == b"<!ENTITY"[:len(tail)] else b""
        value = _OPEN_VALUE.search(data)
        if value:
            self._tail = b"" if value.start() == start else self._tail  # its value has begun, so it names no file
            if value[1]:
                self._value, self._last = value[0][value.end(1) - value.start():].split(None, 1)[1][:1], data[-1:]
        return has_external_entity(data) or len(self._tail) > _PIECE

    def _referenced(self, piece: bytes) -> bool:
        """A character reference in the value of a parameter entity that began in an earlier piece."""
        if not self._value or not piece:
            return False
        value, closed, _rest = piece.partition(self._value)
        found = b"&#" in self._last + value
        self._last = value[-1:]
        if closed:
            self._value = b""
        return found


def _refuse_entities(found: bool, name: str) -> None:
    inputs = context.current()
    if found and inputs is not None:
        inputs.handle(Finding("xml-external-entity", f"lxml.{name}", "external-entity"))


def _file_declares(source: Any) -> bool:
    """The same for a file iterparse is about to read: piece by piece, since it is made for files of any size."""
    if not _rewinds(source):
        return False  # the parser reads it, not us
    try:
        at = source.tell()
        try:
            declared = _Declared()
            return any(declared.found_in(piece) for piece in iter(lambda: source.read(_PIECE), source.read(0)))
        finally:
            source.seek(at)
    except (AttributeError, OSError, ValueError):
        return False


class _SameKind(abc.ABCMeta):
    """isinstance(parser, etree.XMLParser) stays true for the parsers lxml makes itself. ABCMeta, so that an app's class can
    be both a parser and one of its own abstract classes."""

    def __instancecheck__(cls, instance: Any) -> bool:
        return isinstance(instance, cls.__mro__[1]) if cls.__dict__.get("_wiqa") else super().__instancecheck__(instance)

    def __subclasscheck__(cls, other: type) -> bool:
        return issubclass(other, cls.__mro__[1]) if cls.__dict__.get("_wiqa") else super().__subclasscheck__(other)


def _watched_class(original: Any, name: str) -> Any:
    """lxml's classes are written in C and cannot be patched, so a subclass with the check takes the name."""
    def __init__(self: Any, *args: Any, **kwargs: Any) -> None:
        source = args[0] if args else kwargs.get("source")
        if context.current() is not None and hasattr(source, "read"):
            _refuse_entities(_file_declares(source), name)
        original.__init__(self, *args, **kwargs)

    def feed(self: Any, data: Any) -> Any:
        if context.current() is not None:
            declared = self.__dict__.setdefault("_wiqa_declared", _Declared())
            _refuse_entities(declared.found_in(data), name)
        return original.feed(self, data)

    methods = {"__init__": __init__} if name == "iterparse" else {"feed": feed}
    return _SameKind(original.__name__, (original,), {"_wiqa": True, "__module__": original.__module__,
                                                      "__doc__": original.__doc__, **methods})


def _watched_xml(original: Callable[..., Any], name: str) -> Callable[..., Any]:
    from_file = name == "parse"

    @functools.wraps(original)
    def guarded(*args: Any, **kwargs: Any) -> Any:
        inputs = context.current()
        source = args[0] if args else next((kwargs[k] for k in ("text", "strings", "source") if k in kwargs), None)
        # parse("settings.xml") names a file of the app's own
        if inputs is not None and not (from_file and isinstance(source, (str, bytes))) and has_external_entity(_content(source)):
            inputs.handle(Finding("xml-external-entity", f"lxml.{name}", "external-entity"))
        return original(*args, **kwargs)
    guarded._wiqa = True  # type: ignore[attr-defined]
    return guarded


def _patch(owner: Any, method: str, syntax: str, name: str, keyword: str) -> list[str]:
    original = owner.__dict__.get(method)
    if original is None or getattr(original, "_wiqa", False):
        return []
    setattr(owner, method, _watched(original, syntax, name, keyword))
    return [f"{name}.{owner.__name__}"]


def install() -> list[str]:
    done: list[str] = []
    try:
        from jinja2 import Environment
        done += _patch(Environment, "from_string", "jinja", "jinja2", "source")
    except ImportError:
        pass
    try:
        from django.template.base import Template as DjangoTemplate
        done += _patch(DjangoTemplate, "__init__", "jinja", "django.template", "template_string")
    except ImportError:
        pass
    try:
        from mako.template import Template as MakoTemplate
        done += _patch(MakoTemplate, "__init__", "mako", "mako", "text")
    except ImportError:
        pass
    try:
        from lxml import etree
    except ImportError:
        return done
    for name in _LXML:
        original = getattr(etree, name, None)
        if original is None or getattr(original, "_wiqa", False):
            continue
        setattr(etree, name, _watched_xml(original, name))
        done.append(f"lxml.{name}")
    for name in ("iterparse", "XMLParser", "XMLPullParser", "ETCompatXMLParser"):
        original = getattr(etree, name, None)
        if isinstance(original, type) and not original.__dict__.get("_wiqa"):
            setattr(etree, name, _watched_class(original, name))
            done.append(f"lxml.{name}")
    return done
