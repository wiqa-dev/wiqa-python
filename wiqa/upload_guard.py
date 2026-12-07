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

import re
from dataclasses import dataclass
from email.message import Message
from email.parser import BytesHeaderParser
from urllib.parse import unquote

from .detect import Finding

DEFAULT_MAX_UPLOAD = 20_000_000
SNIFF_BYTES = 64_000  # content checked per file: enough for headers, markup and embedded code
MAX_PARTS = 200
MAX_FIELD_LEN = 10_000

_IMAGE = {"jpg", "jpeg", "png", "gif", "webp", "bmp", "ico", "tif", "tiff", "heic", "avif"}
_DOCUMENT = {"pdf", "txt", "csv", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "odt", "ods", "rtf"}
_MEDIA = {"mp3", "mp4", "m4a", "wav", "ogg", "webm", "mov", "avi", "mkv", "aac", "flac"}
_PASSIVE = _IMAGE | _DOCUMENT | _MEDIA
_PASSIVE_TYPES = ("image/", "audio/", "video/", "application/pdf", "text/plain", "text/csv")
_SERVER_SCRIPT_EXT = {"php", "php3", "php4", "php5", "php7", "phtml", "phar", "pht", "asp", "aspx", "ashx",
                      "asmx", "jsp", "jspx", "cgi"}
_SERVER_CONFIG = {".htaccess", "web.config", ".user.ini"}

_SERVER_CODE = re.compile(rb"<\?php|<\?=|<%[=@\s]|<jsp:", re.IGNORECASE)
_MARKUP_START = re.compile(rb"^\s*(?:<!doctype\s+html|<html|<script|<svg|<\?xml|<iframe|<body|<head|<meta"
                           rb"|<object|<embed)", re.IGNORECASE)
# javascript: only as a link target: the words "javascript:" in a drawing's title are just text
_ACTIVE_MARKUP = re.compile(rb"<script|<iframe|<object|<embed|<foreignobject|"
                            rb"<[a-z][^>]*\son[a-z]+\s*=|<[a-z][^>]*\s(?:xlink:)?(?:href|src|action|formaction)"
                            rb"\s*=\s*[\"']?\s*javascript:", re.IGNORECASE)
_PHP_IN_BINARY = re.compile(rb"<\?php", re.IGNORECASE)  # 5 bytes: never there by chance in a real photo
_PROGRAM_MAGIC = (b"MZ", b"\x7fELF")


@dataclass(frozen=True)
class Upload:
    field: str
    filename: str
    content_type: str
    head: bytes  # the first SNIFF_BYTES of the content


def parse_multipart(body: bytes, content_type: str) -> tuple[list[tuple[str, str]], list[Upload]]:
    """(text fields, files) of a multipart/form-data body; ([], []) when it cannot be parsed."""
    match = re.search(r'boundary="?([^";]+)"?', content_type, re.IGNORECASE)
    if not match:
        return [], []
    delimiter = b"--" + match.group(1).strip().encode("latin-1")
    fields: list[tuple[str, str]] = []
    files: list[Upload] = []
    for part in body.split(delimiter)[1:MAX_PARTS + 1]:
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
                fields.append((name, content[:MAX_FIELD_LEN].decode("utf-8", errors="replace")))
            continue
        files.append(Upload(name or "", filename, str(headers.get("content-type", "")).lower(),
                            content[:SNIFF_BYTES]))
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
        return Finding("malicious-upload", location, "active-svg") if _ACTIVE_MARKUP.search(head) else None
    if ext in ("html", "htm", "xhtml", "shtml") or "text/html" in upload.content_type:
        return Finding("malicious-upload", location, "active-html") if _ACTIVE_MARKUP.search(head) else None
    claims_passive = ext in _PASSIVE or upload.content_type.startswith(_PASSIVE_TYPES)
    if claims_passive and _disguised(head, ext):
        return Finding("malicious-upload", location, "disguised")
    return None


def _disguised(head: bytes, ext: str) -> bool:
    if _PHP_IN_BINARY.search(head):
        return True  # PHP hidden in a picture: runs if the server ever includes the file
    if _MARKUP_START.match(head[:2048]) and _ACTIVE_MARKUP.search(head):
        return True  # a web page with script, named like a picture or a document
    return ext in _IMAGE | _MEDIA | {"pdf"} and head.startswith(_PROGRAM_MAGIC)


def check_uploads(uploads: list[Upload]) -> list[Finding]:
    return [f for f in (check_upload(u) for u in uploads) if f is not None]
