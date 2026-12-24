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

import functools
import re
from typing import Any, Callable

from . import _engine, context
from .detect import Finding

_EXTERNAL = re.compile(r"<!ENTITY\s+(?:%\s+)?[^\s>]+\s+(?:SYSTEM|PUBLIC)\s")
_LXML = ("fromstring", "XML", "fromstringlist", "parse", "iterparse")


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
    return isinstance(data, str) and _EXTERNAL.search(data) is not None


def _content(source: Any) -> Any:
    """What a parser is about to read, without moving a file object on."""
    if isinstance(source, (list, tuple)):
        parts = [p if isinstance(p, bytes) else str(p).encode("utf-8", "replace") for p in source]
        return b"".join(parts)
    if hasattr(source, "read") and hasattr(source, "seek"):
        try:
            at = source.tell()
            try:
                return source.read()
            finally:
                source.seek(at)
        except Exception:  # not seekable: the parser reads it, not us
            return None
    return source


def _watched_xml(original: Callable[..., Any], name: str) -> Callable[..., Any]:
    from_file = name in ("parse", "iterparse")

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
        if original is None or getattr(original, "_wiqa", False) or isinstance(original, type):
            continue  # iterparse is a class: apps subclass it, so it stays
        setattr(etree, name, _watched_xml(original, name))
        done.append(f"lxml.{name}")
    return done
