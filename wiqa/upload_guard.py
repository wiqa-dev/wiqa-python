"""Uploaded files: a file that is not what it claims to be, or that would run code when opened.

Reads multipart/form-data bodies (up to max_upload bytes; larger uploads pass unread) and judges each
file by its content, not its name alone. A finding needs one of:
  * disguised: the name or declared type says image, PDF, audio, video or text, but the content is a web
    page with script, a program (MZ/ELF) or contains PHP code. The classic "avatar.jpg" that is really
    a page that steals the session of whoever opens it.
  * active-svg: an SVG with <script>, an on...= handler, javascript: or <foreignObject>. Served from your
    site it runs as your site.
  * active-html: an HTML file with script in it.
  * server-script: a .php/.phtml/.phar/.asp/.aspx/.jsp file with server code in it, or a .htaccess /
    web.config (files that change how the web server treats the folder).
A real photo, a PDF, a PNG renamed to .jpg, a CSV, a Word file, plain text and plain SVG drawings pass.
The file name also joins the request's strings, so the path guard sees "../../etc/passwd" names.
"""
from __future__ import annotations

import html
import re
from dataclasses import dataclass
from email.message import Message
from email.parser import BytesHeaderParser
from urllib.parse import unquote

from .detect import Finding

DEFAULT_MAX_UPLOAD = 20_000_000
READER_CHARS = 1_000_000  # markup up to this size is read tag by tag; beyond it the plain search below decides

_IMAGE = {"jpg", "jpeg", "png", "gif", "webp", "bmp", "ico", "tif", "tiff", "heic", "avif"}
_DOCUMENT = {"pdf", "txt", "csv", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "odt", "ods", "rtf"}
_MEDIA = {"mp3", "mp4", "m4a", "wav", "ogg", "webm", "mov", "avi", "mkv", "aac", "flac"}
_PASSIVE = _IMAGE | _DOCUMENT | _MEDIA
_PASSIVE_TYPES = ("image/", "audio/", "video/", "application/pdf", "text/plain", "text/csv")
_SERVER_SCRIPT_EXT = {"php", "php3", "php4", "php5", "php7", "phtml", "phar", "pht", "asp", "aspx", "ashx",
                      "asmx", "jsp", "jspx", "cgi"}
_SERVER_CONFIG = {".htaccess", "web.config", ".user.ini"}
_MARKUP_EXT = {"html", "htm", "xhtml", "shtml", "xml", "xsl", "xslt"}
_MARKUP_TYPE = re.compile(r"text/html|^(?:application|text)/(?:xhtml\+)?xml")

_SERVER_CODE = re.compile(rb"<\?(?!xml\b)|<%|<jsp:", re.IGNORECASE)
_MARKUP_START = re.compile(rb"^\s*(?:<!doctype\s+html|<html|<script|<svg|<\?xml|<iframe|<body|<head|<meta"
                           rb"|<object|<embed)", re.IGNORECASE)
# Elements that run or embed code wherever they appear (x:script covers an XHTML namespace inside XML).
_ACTIVE_ELEMENT = re.compile(r"<(?:[a-z][\w-]{0,60}:)?(?:script|iframe|object|embed|foreignobject)\b")  # lower case
_SCRIPT_IN_IMAGE = re.compile(rb"<script[\s>]", re.IGNORECASE)  # GIF89a/<script> runs if sniffed as HTML
_LINK_ATTRIBUTE = re.compile(r"^(?:xlink:)?(?:href|src|action|formaction|values|to|from|by)$")
# What the tag reader looks for, as text anywhere: rules most files out, and decides the huge ones, so padding
# in front of the script hides nothing. Each pattern starts with fixed text and runs in one pass (20 MB of
# hostile markup: well under a second).
_TO_SPACE = str.maketrans(dict.fromkeys("\t\n\r\f\v/\"'", " "))
_HANDLER_TEXT = re.compile(r" on(?!(?:e|es|ce|ly|to|going|ward)\b)[a-z]+ *=")
_ANIMATED_HANDLER = re.compile(r"attributename=[\"']?(?:on|&)")
_ENTITY_LINK = re.compile(r"=[\"']?&")
_HIDDEN_LINK = re.compile(r"(?:href|src|action|values|to|from|by)=[\"']?[^>\"'=]{0,160}&(?:#|colon|tab|newline)")


def _may_run(lowered: str) -> bool:
    if _HANDLER_TEXT.search(lowered.translate(_TO_SPACE)):
        return True
    packed = "".join(lowered.split())
    if "attributename=" in packed and _ANIMATED_HANDLER.search(packed):
        return True
    return "javascript:" in packed or ("&" in packed and bool(_ENTITY_LINK.search(packed) or _HIDDEN_LINK.search(packed)))


_HANDLER = re.compile(r"^on[a-z]+$")
_NAME_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_:.-")
_ASCII_LETTERS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")


_OWN_ENTITY = re.compile(r"\s*&(?!(?:amp|quot|apos|lt|gt|#|colon|tab|newline)\b|#)", re.IGNORECASE)  # "&x;", defined in the file
LINK_CHARS = 160  # "javascript:" with every letter written as &#x0000006a;


def _markup_text(content: bytes) -> str:
    """One character per byte, except UTF-16 markup, which browsers read and a byte search would not."""
    if content[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return content.decode("utf-16", errors="replace")
    return content.decode("latin-1")


def active_markup(head: bytes) -> bool:
    """True when markup carries script: an active element, an on* handler, a javascript: link target, or
    SVG animation that sets one (<set attributeName="onmouseover">). One pass with a small tag reader, so
    a crafted file cannot make it slow. "javascript:" as plain text (a drawing's title) is not script."""
    t = _markup_text(head)
    lowered = t.lower()
    if _ACTIVE_ELEMENT.search(lowered):
        return True
    may_run = _may_run(lowered)
    if not may_run or len(t) > READER_CHARS:
        return may_run
    n = len(t)

    def skip_space(k: int) -> int:
        while k < n and t[k].isspace():
            k += 1
        return k

    i = t.find("<")
    while 0 <= i < n:
        if i + 1 >= n or t[i + 1] not in _ASCII_LETTERS:
            i = t.find("<", i + 1)
            continue
        j = i + 1
        while j < n and t[j] in _NAME_CHARS:
            j += 1
        quote = ""
        while j < n:
            c = t[j]
            if quote:
                if c == quote:
                    quote = ""
                j += 1
                continue
            if c == ">":
                break
            if c in "\"'":
                quote = c
                j += 1
                continue
            if not c.isspace() and c != "/":
                j += 1
                continue
            start = skip_space(j + 1)
            k = start
            while k < n and t[k] in _NAME_CHARS:
                k += 1
            name = t[start:k].lower()
            eq = skip_space(k)
            if name and eq < n and t[eq] == "=":
                v = skip_space(eq + 1)
                if v < n and t[v] in "\"'":
                    v += 1
                written = t[v:v + LINK_CHARS]
                value = "".join(html.unescape(written).split()).lower()
                if _HANDLER.match(name):
                    return True
                if _LINK_ATTRIBUTE.match(name) and (value.startswith("javascript:") or _OWN_ENTITY.match(written)):
                    return True
                if name == "attributename" and re.match(r"on[a-z]", value):
                    return True
            j = k if k > j + 1 else j + 1
        i = t.find("<", j) if j < n else -1
    return False


_PHP_IN_BINARY = re.compile(rb"<\?php(?:\s|$)", re.IGNORECASE)  # PHP needs the space; never there by chance in a photo
_PROGRAM_MAGIC = (b"MZ", b"\x7fELF")


@dataclass(frozen=True)
class Upload:
    field: str
    filename: str
    content_type: str
    head: bytes  # the whole content: code can sit behind any amount of padding


def parse_multipart(body: bytes, content_type: str) -> tuple[list[tuple[str, str]], list[Upload]]:
    """(text fields, files) of a multipart/form-data body; ([], []) when it cannot be parsed."""
    match = re.search(r'boundary="?([^";]+)"?', content_type, re.IGNORECASE)
    if not match:
        return [], []
    delimiter = b"--" + match.group(1).strip().encode("latin-1")
    fields: list[tuple[str, str]] = []
    files: list[Upload] = []
    # every part is read, however many: the body itself is bounded by max_upload, and a cap on parts or
    # on field length would let padding push the real payload past the check
    for part in body.split(delimiter)[1:]:
        if part.startswith(b"--"):
            break  # closing delimiter
        head, sep, content = part.partition(b"\r\n\r\n")
        if not sep:
            continue
        if content.endswith(b"\r\n"):
            content = content[:-2]
        headers: Message = BytesHeaderParser().parsebytes(head.lstrip(b"\r\n"))
        disposition = str(headers.get("content-disposition", ""))
        name = _param(disposition, "name")
        filename = _param(disposition, "filename")
        if filename is None:
            if name is not None:
                fields.append((name, content.decode("utf-8", errors="replace")))
            continue
        files.append(Upload(name or "", filename, str(headers.get("content-type", "")).lower(),
                            content))
    return fields, files


def _param(header: str, key: str) -> str | None:
    match = re.search(rf'(?:^|;)\s*{key}(\*?)="?([^";]*)"?', header, re.IGNORECASE)
    if not match:
        return None
    value = match.group(2)
    if match.group(1) and "''" in value:  # RFC 5987: filename*=utf-8''%D8%B5%D9%88%D8%B1%D8%A9.jpg
        value = unquote(value.split("''", 1)[1])
    return value


def _basename(filename: str) -> str:
    return filename.replace("\\", "/").rsplit("/", 1)[-1].lower().rstrip(". ")


def _extension(filename: str) -> str:
    base = _basename(filename)
    return base.rsplit(".", 1)[-1] if "." in base else ""


def check_upload(upload: Upload) -> Finding | None:
    location = f"upload.{upload.field or 'file'}"
    ext = _extension(upload.filename)
    head = upload.head
    if _basename(upload.filename) in _SERVER_CONFIG:
        return Finding("malicious-upload", location, "server-config")
    if ext in _SERVER_SCRIPT_EXT and _SERVER_CODE.search(head):
        return Finding("malicious-upload", location, "server-script")
    if ext == "svg" or "svg" in upload.content_type:
        return Finding("malicious-upload", location, "active-svg") if active_markup(head) else None
    if ext in _MARKUP_EXT or _MARKUP_TYPE.search(upload.content_type):
        return Finding("malicious-upload", location, "active-html") if active_markup(head) else None
    claims_passive = ext in _PASSIVE or upload.content_type.startswith(_PASSIVE_TYPES)
    if claims_passive and _disguised(head, ext):
        return Finding("malicious-upload", location, "disguised")
    return None


def _disguised(head: bytes, ext: str) -> bool:
    if _PHP_IN_BINARY.search(head):
        return True  # PHP hidden in a picture: runs if the server ever includes the file
    if _MARKUP_START.match(_markup_text(head[:2048]).removeprefix("\ufeff").removeprefix("\xef\xbb\xbf").encode("utf-8")) and active_markup(head):
        return True  # a web page with script, named like a picture or a document
    if ext in _IMAGE and _SCRIPT_IN_IMAGE.search(head):
        return True  # an image that is also a page: runs if a browser ever sniffs it as HTML
    return ext in _IMAGE | _MEDIA | {"pdf"} and head.startswith(_PROGRAM_MAGIC)


def check_uploads(uploads: list[Upload]) -> list[Finding]:
    return [f for f in (check_upload(u) for u in uploads) if f is not None]
