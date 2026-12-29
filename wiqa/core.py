"""What every Wiqa middleware shares, whatever the server interface (ASGI or WSGI).

The ASGI middleware (FastAPI, Starlette, Litestar, Django ASGI) and the WSGI middleware (Flask, Django)
only translate their request format into plain values and call Engine; the decisions, the log line,
the blocked response and the ban list live here once.
"""
from __future__ import annotations

import copy
import ipaddress
import json
import logging
import secrets
import sys
from datetime import datetime, timezone
from typing import Any, Callable, Iterable, Mapping

from . import allow, ban, context, cross_site, logged_path, mass, mongo_guard, redirect, response_guard, sql_guard, upload_guard
from .detect import Finding, scan_request
from .messages import explain

cross_site_module = cross_site

MODES = ("monitor", "block")
# Bodies are read whole to be judged; a JSON or form body over this is reported as oversized-input rather
# than passed on unread (an attacker would otherwise pad the body past the limit).
DEFAULT_MAX_BODY = 8_000_000
BLOCK_STATUS = 403
DEFAULT_BAN_MINUTES = 15
DEFAULT_BLOCK_MESSAGE = "تم رفض الطلب لأسباب أمنية. / Request blocked for security reasons."
DEFAULT_BAN_MESSAGE = ("تم إيقاف طلباتك مؤقتًا بسبب محاولات مريبة متكررة. حاول تاني بعد {minutes} دقيقة. / "
                       "Your requests are paused after repeated suspicious attempts. Try again in {minutes} minutes.")
DEFAULT_LOGIN_MINUTES = 15
DEFAULT_LOGIN_MESSAGE = ("محاولات دخول غلط كتير. حاول تاني بعد {minutes} دقيقة. / "
                         "Too many failed sign-in attempts. Try again in {minutes} minutes.")
DEFAULT_ERROR_MESSAGE = "حصل خطأ في السيرفر. / Something went wrong on our side."
LOCKED_STATUS = 429
ERROR_STATUS = 500
PROXY_HEADERS = ("cf-connecting-ip", "x-forwarded-for", "x-real-ip")


def install_guards() -> list[str]:
    """Patch the database layers that are installed. Idempotent; returns what was newly patched."""
    from . import command_guard, django_guard, driver_guard, path_guard, ssrf_guard, template_guard, unsafe_guard  # local: heavy

    own_level = "sqlalchemy" in sys.modules or "django" in sys.modules  # asked first: the hooks import them too
    done = (mongo_guard.install() + sql_guard.install() + django_guard.install() + driver_guard.install()
            + command_guard.install() + path_guard.install() + ssrf_guard.install() + unsafe_guard.install()
            + template_guard.install())
    context.rebind()
    if done and not own_level:  # the first time only
        driver_guard.warn_of_early_connections()
    return done


LOGIN_SPRAY_FACTOR = 4  # failures across all accounts from one address, before its sign-ins lock


class RequestState:
    __slots__ = ("engine", "path", "ip", "attacked", "safe_body", "flat_body", "unread", "_reference")

    def __init__(self, engine, path, ip, attacked=False):
        self.engine, self.path, self.ip = engine, path, ip
        self.attacked = attacked
        self.safe_body = False
        self.flat_body = False
        self.unread = False  # the body was passed on without being judged
        self._reference = None

    def __str__(self):
        if self._reference is None:
            self._reference = self.engine.new_reference()
        return self._reference

    def report(self, finding):
        self.attacked = True
        self.engine.report(finding, self.path, self.ip, self)

    def notice(self, finding):
        self.engine.notice(finding, self.path, self.ip, self)

    def allows(self, finding):
        return self.engine.allows_html(self.path, finding)

    def warn(self, finding):
        key = (finding.kind, finding.location, finding.detail)
        seen = context.current().seen
        if key not in seen:
            seen.add(key)
            self.engine._log_event(finding, self.path, self.ip, self)


class Engine:
    def __init__(
        self,
        mode: str = "monitor",
        max_body: int = DEFAULT_MAX_BODY,
        logger: logging.Logger | None = None,
        on_finding: Callable[[Finding, str], None] | None = None,
        guard_queries: bool = True,
        block_message: str | None = None,
        ban_after: int | None = None,
        ban_minutes: float = DEFAULT_BAN_MINUTES,
        ban_message: str | None = None,
        client_ip_header: str | None = None,
        login_limit: int | None = None,
        login_minutes: float = DEFAULT_LOGIN_MINUTES,
        hide_errors: bool = True,
        trusted_proxies: int = 1,
        max_upload: int = upload_guard.DEFAULT_MAX_UPLOAD,
        cross_site: str = "log",
        trusted_origins: Iterable[str] | None = None,
        events_file: str | None = None,
        bans_file: str | None = None,
        redirect_hosts: Iterable[str] | None = None,
        mass_assignment: str = "log",
        internal_hosts: Iterable[str] | None = None,
        html_fields: Mapping[str, Iterable[str]] | None = None,
        paths: Mapping[str, str | Iterable[str]] | None = None,
        hide_paths: Iterable[str] | None = None,
    ) -> None:
        if mode not in MODES:
            raise ValueError(f"mode must be one of {MODES}, got {mode!r}")
        if cross_site not in cross_site_module.CROSS_SITE_MODES:
            raise ValueError(f"cross_site must be one of {cross_site_module.CROSS_SITE_MODES}, got {cross_site!r}")
        if mass_assignment not in mass.MODES:
            raise ValueError(f"mass_assignment must be one of {mass.MODES}, got {mass_assignment!r}")
        self.mode = mode
        self.max_body = max_body
        self.logger = logger or logging.getLogger("wiqa")
        self.on_finding = on_finding
        self.guard_queries = guard_queries
        self.block_message = block_message or DEFAULT_BLOCK_MESSAGE
        self.ban_message = ban_message or DEFAULT_BAN_MESSAGE
        # in monitor mode nobody is banned, so nothing is written that a later switch to block would enforce
        self.bans = ban.BanList(ban_after, ban_minutes,
                                file=ban.BansFile(bans_file) if bans_file and ban_after and mode == "block" else None)
        self.client_ip_header = client_ip_header.lower() if client_ip_header else None
        self._proxy_warned = False
        self.logins = ban.BanList(login_limit, login_minutes)
        self.login_sprays = ban.BanList(login_limit * LOGIN_SPRAY_FACTOR if login_limit else None, login_minutes)
        self.form_mistakes = ban.BanList(1 if login_limit else None, login_minutes)
        self.hide_errors = hide_errors
        self.trusted_proxies = max(1, trusted_proxies)
        self.max_upload = max_upload
        self.cross_site = cross_site
        self.trusted_origins = cross_site_module.normalize_origins(trusted_origins)
        self.events_file = events_file
        self.redirect_hosts = redirect.normalize_hosts(redirect_hosts)
        self.mass_assignment = mass_assignment
        self.internal_hosts = allow.normalize_internal_hosts(internal_hosts)
        self.allows_html = allow.html_rule(html_fields)
        self.path_rule = allow.path_rules(paths)
        self.logged_path = logged_path.hider(hide_paths)
        self.spared = False  # True for the engine that only watches, see at()
        self._watching: Engine | None = None
        self._warned: set[str] = set()
        if guard_queries:
            install_guards()

    # ---- settings for one path ----

    def at(self, path: str) -> Engine:
        """The engine for one path: this one, or on a path set to "monitor" the same one refusing nothing and counting nobody."""
        rule = self.path_rule(path) if self.mode == "block" else None
        if rule is None or not rule.monitor:
            return self
        if self._watching is None:
            watching = copy.copy(self)  # the same bans, logger and files
            watching.mode, watching.spared = "monitor", True
            self._watching = watching
        return self._watching

    def eased_on(self, path: str) -> frozenset[str]:
        """The names of the checks that only log on this path."""
        rule = self.path_rule(path)
        return rule.kinds if rule else frozenset()

    def refused(self, findings: list[Finding], path: str, ip: str | None, ref: str) -> list[Finding]:
        """The findings that count here. Those of a check turned off for this path are logged and left out."""
        eased = self.eased_on(path) if findings else frozenset()
        for finding in findings if eased else ():
            if allow.spares(eased, finding):
                self._log_event(finding, path, ip, ref)
        return [f for f in findings if not allow.spares(eased, f)] if eased else findings

    # ---- request facts ----

    def client_ip(self, headers: Mapping[str, str], peer: str | None) -> str | None:
        """The address to ban and log. headers must have lower-case names."""
        if self.client_ip_header:
            # a list header (X-Forwarded-For) starts with whatever the client typed; each proxy appends the
            # address it saw, so the trustworthy entry is counted from the right
            entries = [e.strip() for e in headers.get(self.client_ip_header, "").split(",") if e.strip()]
            if entries:
                chosen = entries[-min(self.trusted_proxies, len(entries))]
                if _valid_ip(chosen):
                    return chosen
        return peer

    def check_proxy_setup(self, headers: Mapping[str, str], peer: str | None) -> None:
        """Warn once when bans are on but every client would look like the proxy."""
        if self._proxy_warned or not self.bans.enabled or self.client_ip_header:
            return
        behind_proxy = [h for h in PROXY_HEADERS if h in headers]
        if behind_proxy or not ban.bannable(peer):
            self._proxy_warned = True
            hint = behind_proxy[0] if behind_proxy else "x-forwarded-for"
            self.logger.warning(
                "wiqa: ban_after is set but requests arrive through a proxy (%s), so every user shares one "
                "address. Set client_ip_header=%r, or bans may hit everyone (loopback is never banned).",
                peer, hint,
            )

    @staticmethod
    def new_reference() -> str:
        return secrets.token_hex(4)

    @context.harmless(list)
    def scan_request(self, query_pairs: list[tuple[str, str]], body: Any,
                     form_pairs: list[tuple[str, str]], path: str = "/", safe_query: bool = False, safe_body: bool = False,
                     flat_body: bool = False) -> list[Finding]:
        findings = scan_request(query_pairs, body, form_pairs, safe_query, safe_body, flat_body)
        return [f for f in findings if not self.allows_html(path, f)] if findings else findings

    @context.harmless()
    def cross_site_check(self, method: str, headers: Mapping[str, str], path: str, ip: str | None,
                         ref: str) -> Finding | None:
        """A forged cross-site request. Returned only when it must be blocked; otherwise just logged."""
        if self.cross_site == "off":
            return None
        finding = cross_site_module.check(method, headers, self.trusted_origins)
        if finding is None:
            return None
        if self.cross_site == "block" and self.mode == "block" and finding.kind not in self.eased_on(path):
            return finding
        self._log_event(finding, path, ip, ref)
        return None

    def collect(self, query_pairs: Any, body: Any, form_pairs: Any, path: str, headers: Any) -> context.RequestInputs:
        """What the user sent, for the hooks."""
        return self._collect(query_pairs, body, form_pairs, path, headers) or context.RequestInputs(path=path)

    @context.harmless()
    def _collect(self, *args: Any) -> context.RequestInputs:
        return context.collect(*args, lazy=True)

    @context.harmless()
    def prepare(self, inputs: context.RequestInputs, report: Callable[[Finding], None], path: str,
                ip: str | None, ref: str) -> Finding | None:
        """Set up the per-request record. Returns the oversized-input finding when the request could
        not be inspected whole (it was reported through report)."""
        inputs.mode = self.mode
        inputs.report = report
        inputs.mass_assignment = self.mass_assignment
        inputs.internal_hosts = self.internal_hosts
        inputs.eased = self.eased_on(path)
        if isinstance(ref, RequestState):
            inputs.notice = ref.notice
            inputs.allows = ref.allows
            inputs.warn = ref.warn
            inputs.unread = ref.unread
        else:
            inputs.notice = lambda finding: self.notice(finding, path, ip, ref)
            inputs.allows = lambda finding: self.allows_html(path, finding)

            def warn(finding):
                key = (finding.kind, finding.location, finding.detail)
                if key not in inputs.seen:
                    inputs.seen.add(key)
                    self._log_event(finding, path, ip, ref)
            inputs.warn = warn
        if inputs.overflow:
            finding = Finding("oversized-input", "request", inputs.overflow)
            if not self.refused([finding], path, ip, ref):
                return None
            report(finding)
            return finding
        return None

    @context.harmless(bool)
    def redirect_blocked(self, location: str | None, inputs: context.RequestInputs | None) -> bool:
        """An open redirect in the response. True when the response must be replaced (block mode)."""
        return redirect.inspect(location, inputs, self.redirect_hosts)

    # ---- events file (for the monthly report) ----

    def _event(self, action: str, kind: str, detail: str, path: str, ip: str | None, ref: str) -> None:
        if not self.events_file:
            return
        line = json.dumps({"time": datetime.now(timezone.utc).isoformat(timespec="seconds"), "action": action,
                           "kind": kind, "detail": detail, "path": self.logged_path(path), "ip": ip or "-", "ref": str(ref)},
                          ensure_ascii=False)
        try:
            ban.append(self.events_file, line + "\n")
        except OSError as error:  # a full disk must not take the app down
            self.logger.error("wiqa: cannot write events_file %s: %s", self.events_file, error)

    # ---- outcomes ----

    def _logged(self, finding: Finding, path: str) -> Finding:
        """What is wrong with a whole answer is found at its path, which is hidden there too."""
        return Finding(finding.kind, self.logged_path(path), finding.detail) if finding.location == path else finding

    @context.harmless()
    def report(self, finding: Finding, path: str, ip: str | None, ref: str) -> None:
        shown = self._logged(finding, path)
        text = explain(shown)
        self.logger.warning(
            "wiqa %s %s %s %s op=%s ip=%s ref=%s | %s | الحل: %s",
            self.mode, finding.kind, self.logged_path(path), shown.location, finding.detail, ip or "-", ref,
            text["ar"], text["fix_ar"],
        )
        self._event("blocked" if self.mode == "block" else "seen", finding.kind, finding.detail, path, ip, ref)
        if self.on_finding is not None:
            self.on_finding(finding, path)

    @context.harmless()
    def record_attack(self, ip: str | None, path: str, ref: str) -> None:
        """One request with findings finished: count a strike and log when it starts a ban."""
        if not self.spared and self.bans.strike(ip):
            minutes = round(self.bans.seconds / 60)
            action = "banned" if self.mode == "block" else "would-ban"
            self.logger.warning("wiqa %s %s ip=%s minutes=%s ref=%s (after %s attacks)",
                                self.mode, action, ip, minutes, ref, self.bans.ban_after)
            self._event(action, "ban", str(minutes), path, ip, ref)

    def ban_seconds_left(self, ip: str | None) -> float:
        """Seconds left when this client is banned and bans are enforced (block mode), else 0."""
        return self.bans.remaining(ip) if self.mode == "block" else 0.0

    def blocked_response(self, finding: Finding, ref: str) -> tuple[int, list[tuple[str, str]], bytes]:
        return self._json(BLOCK_STATUS, {
            "detail": self.block_message, "error": "blocked_by_wiqa", "kind": finding.kind, "reference": str(ref),
        })

    def banned_response(self, seconds_left: float, ref: str) -> tuple[int, list[tuple[str, str]], bytes]:
        minutes = max(1, round(seconds_left / 60))
        status, headers, body = self._json(BLOCK_STATUS, {
            "detail": self.ban_message.format(minutes=minutes), "error": "banned_by_wiqa", "reference": str(ref),
        })
        return status, headers + [("retry-after", str(int(seconds_left) + 1))], body

    # ---- login brute force ----

    def _login_locks(self, path: str) -> bool:
        return self.mode == "block" and "brute-force" not in self.eased_on(path)

    def _login_counts(self, ip: str | None, path: str, accounts: list[str]) -> list[tuple[ban.BanList, str]]:
        """What a login counts for: all of its address, and each account it names.

        Not the path: "/login", "/LOGIN" and "/login/" may all lead to the same page.
        """
        # what is only watched, on one path or in monitor mode, locks nobody out elsewhere
        source = f"{ip}" if self._login_locks(path) else f"watched {ip}"
        return [(self.login_sprays, source), *((self.logins, f"{source} {account}") for account in accounts or [""])]

    def login_locked_seconds(self, ip: str | None, path: str, login_attempt: bool, accounts: list[str]) -> float:
        """Counts this login before it is tried, so that many at once cannot all slip by."""
        if not login_attempt or not self._login_locks(path):
            return 0.0
        counts = self._login_counts(ip, path, accounts)
        for i, (bans, key) in enumerate(counts):
            seconds = bans.attempt(ip, key)
            if seconds:
                for before, its in counts[:i]:
                    before.take_back(its)
                return seconds
        return 0.0

    @context.harmless()
    def record_login(self, ip: str | None, path: str, status: int, ref: str, accounts: list[str],
                     mark: str = "") -> None:
        """A login attempt finished with this status (0: nobody knows, the count stays).

        Two counts per address: failures for one account (a success on that same account clears them, so a
        user's typos are forgiven), and all failures whatever the account, never cleared by a success, with
        a higher limit. An attacker who logs into their own account between guesses at someone else's, or who
        tries many accounts, is still locked. A 400 for secrets that were tried on an account before is a mistake
        in another field of the form: it does not count for that account, only for the address.
        """
        worked, failed = 200 <= status < 300, not status or status in response_guard.LOGIN_FAILURE_STATUS
        counts = self._login_counts(ip, path, accounts)
        forgiven = worked and len(accounts) == 1  # with several, nobody knows whose login worked
        locked = False
        if mark and status in response_guard.FORM_MISTAKE_STATUS:
            again = [one for one in counts[1:] if not self.form_mistakes.strike(ip, f"{one[1]} {mark}")]
            for bans, key in again if self._login_locks(path) else ():
                bans.take_back(key)
            counts = [one for one in counts if one not in again]
        if self._login_locks(path):
            if failed:
                locked = any(bans.remaining(ip, key) > 0 for bans, key in counts)
            else:
                for bans, key in counts:
                    bans.take_back(key, forgiven and bans is self.logins)
        elif failed and status:
            locked = any([bans.strike(ip, key) for bans, key in counts])
        elif forgiven:
            self.logins.forgive(counts[1][1])
        if locked:
            action = "login-locked" if self.mode == "block" else "would-lock-login"
            self._log_event(Finding("brute-force", path, action), path, ip, ref)

    def login_locked_response(self, seconds_left: float, ref: str) -> tuple[int, list[tuple[str, str]], bytes]:
        minutes = max(1, round(seconds_left / 60))
        status, headers, body = self._json(LOCKED_STATUS, {
            "detail": DEFAULT_LOGIN_MESSAGE.format(minutes=minutes), "error": "login_locked_by_wiqa",
            "reference": str(ref),
        })
        return status, headers + [("retry-after", str(int(seconds_left) + 1))], body

    # ---- error leaks and settings ----

    @context.harmless(bool)
    def leaked_error(self, body: bytes, path: str, ip: str | None, ref: str) -> bool:
        """Log a 5xx body that shows internals. True when it must be replaced (block mode)."""
        detail = response_guard.leak_detail(body)
        if detail is None:
            return False
        self._log_event(Finding("error-leak", path, detail), path, ip, ref)
        return self.mode == "block" and self.hide_errors and "error-leak" not in self.eased_on(path)

    def debug_traceback(self, path: str, ip: str | None, ref: str) -> None:
        """An exception reached the framework's debug page (Starlette debug=True)."""
        self._log_event(Finding("error-leak", path, "debug-traceback"), path, ip, ref)

    def error_response(self, ref: str) -> tuple[int, list[tuple[str, str]], bytes]:
        return self._json(ERROR_STATUS, {"detail": DEFAULT_ERROR_MESSAGE, "error": "server_error", "reference": str(ref)})

    @context.harmless(lambda: (None, []))
    def response_facts(self, headers, scheme, request_headers):
        return response_guard.header_facts(headers, False, scheme, request_headers)

    @context.harmless()
    def check_settings(self, headers: list[tuple[str, str]], https: bool, app: Any, path: str, warnings=None) -> None:
        """Warn once per process about risky cookies, CORS and DEBUG."""
        for key, detail in (response_guard.header_warnings(headers, https) if warnings is None else warnings) + response_guard.debug_warnings(app):
            if key not in self._warned and len(self._warned) < 1_000:
                self._warned.add(key)
                self._log_event(Finding("misconfig", path, detail), path, None, "-")

    @context.harmless()
    def notice(self, finding: Finding, path: str, ip: str | None, ref: str) -> None:
        """A weakness in the app's code: logged once per process per place, never blocked."""
        key = f"{finding.kind}|{finding.location}|{finding.detail}"
        if key not in self._warned and len(self._warned) < 1_000:
            self._warned.add(key)
            self._log_event(finding, path, ip, ref)

    def _log_event(self, finding: Finding, path: str, ip: str | None, ref: str) -> None:
        """Log a finding that is not an attack by this client (no strike)."""
        text = explain(self._logged(finding, path))
        self.logger.warning("wiqa %s %s %s op=%s ip=%s ref=%s | %s | الحل: %s",
                            self.mode, finding.kind, self.logged_path(path), finding.detail, ip or "-", ref, text["ar"], text["fix_ar"])
        self._event("warning", finding.kind, finding.detail, path, ip, ref)
        if self.on_finding is not None:
            self.on_finding(finding, path)

    @staticmethod
    def _json(status: int, payload: dict[str, Any]) -> tuple[int, list[tuple[str, str]], bytes]:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers = [("content-type", "application/json; charset=utf-8"), ("content-length", str(len(body)))]
        return status, headers, body


def _valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False
