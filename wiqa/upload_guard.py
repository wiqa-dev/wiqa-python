"""Uploaded files: a file that is not what it claims to be, or that would run code when opened.

Every multipart/form-data body is judged by the Rust engine piece by piece, as it arrives: up to
max_upload bytes before the app runs, and beyond that while the app reads it, each piece before the app
gets it. So a file of any size is read whole, and none of it is kept in memory for the check. A finding
needs one of:
  * disguised: the name or declared type says image, PDF, audio, video or text, but the content is a web
    page with script, a program (MZ/ELF) or contains PHP code. The classic "avatar.jpg" that is really
    a page that steals the session of whoever opens it.
  * active-svg: an SVG with <script>, an on...= handler, javascript: or <foreignObject>. Served from your
    site it runs as your site.
  * active-html: an HTML file with script in it.
  * server-script: a .php/.phtml/.phar/.asp/.aspx/.jsp file with server code in it, or a .htaccess /
    web.config (files that change how the web server treats the folder).
  * malformed: a body written so that two parsers would read different files in it.
A real photo, a PDF, a PNG renamed to .jpg, a CSV, a Word file, plain text and plain SVG drawings pass.
The file name also joins the request's strings, so the path guard sees "../../etc/passwd" names.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from . import _engine, context
from .detect import Finding, scan_form

DEFAULT_MAX_UPLOAD = 20_000_000


@dataclass(frozen=True)
class Upload:
    field: str
    filename: str
    content_type: str
    head: bytes  # the content


def _findings(events: list[tuple[str, str, str]]) -> list[Finding]:
    found = [Finding("malicious-upload", f"upload.{name or 'file'}", detail)
             for kind, name, detail in events if kind == "finding"]
    if any(kind == "overflow" for kind, _, _ in events):
        found.append(Finding("oversized-input", "body", "too-much-text"))
    return found


def check_upload(upload: Upload) -> Finding | None:
    """Judge one file whose content is at hand."""
    scan = _engine.Scan("file", upload.field, upload.filename, upload.content_type)
    found = _findings(scan.push(upload.head) or scan.finish())
    return found[0] if found else None


@dataclass
class FormScan:
    """One multipart body on its way in. fields: the text fields and file names seen so far."""

    scan: _engine.Scan
    fields: list[tuple[str, str]] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    inputs: context.RequestInputs | None = None  # set when the app starts: from then on findings are handled
    ended: bool = False

    @classmethod
    def start(cls, content_type: str) -> FormScan | None:
        # which boundary it names is the engine's to say (multipart.rs); without one no parser can read the body
        return cls(_engine.Scan("multipart", content_type)) if "boundary" in content_type.lower() else None

    def feed(self, piece: bytes, last: bool = False) -> None:
        """Judges a piece the app has not seen yet. Raises WiqaBlocked in block mode once the app runs."""
        if self.ended or not (piece or last):
            return
        try:
            events = self.scan.push(piece) if piece else []
            if last:
                events += self.scan.finish()
                self.ended = True
        except Exception as error:  # a mistake of wiqa's own: nobody knows what the form holds
            self.ended = True
            context.fault("upload_guard", error)
            events = [("finding", "", "unreadable")]
        fresh = [(name if kind == "field" else f"{name}.filename", value)
                 for kind, name, value in events if kind in ("field", "file")]
        findings = _findings(events)
        if self.inputs is None:
            self.fields += fresh
            self.findings += findings
            return
        if fresh:
            self.inputs.add_form(fresh)
            findings += [f for f in scan_form(fresh) if not self.inputs.allows(f)]
        for finding in findings:
            self.inputs.handle(finding)
