"""What every Wiqa middleware shares, whatever the server interface (ASGI or WSGI).

The ASGI middleware (FastAPI, Starlette, Litestar, Django ASGI) and the WSGI middleware (Flask, Django)
only translate their request format into plain values and call Engine; the decisions, the log line,
the blocked response and the ban list live here once.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import secrets
from typing import Any, Callable, Mapping

from . import ban, mongo_guard, sql_guard
from .detect import Finding, scan_form, scan_json, scan_query
from .messages import explain

MODES = ("monitor", "block")
DEFAULT_MAX_BODY = 1_000_000
BLOCK_STATUS = 403
DEFAULT_BAN_MINUTES = 15
DEFAULT_BLOCK_MESSAGE = "تم رفض الطلب لأسباب أمنية. / Request blocked for security reasons."
DEFAULT_BAN_MESSAGE = ("تم إيقاف طلباتك مؤقتًا بسبب محاولات مريبة متكررة. حاول تاني بعد {minutes} دقيقة. / "
                       "Your requests are paused after repeated suspicious attempts. Try again in {minutes} minutes.")
PROXY_HEADERS = ("cf-connecting-ip", "x-forwarded-for", "x-real-ip")


def install_guards() -> list[str]:
    """Patch the database layers that are installed. Idempotent; returns what was newly patched."""
    from . import command_guard, django_guard, path_guard, ssrf_guard  # local: Django is optional and heavy

    return (mongo_guard.install() + sql_guard.install() + django_guard.install()
            + command_guard.install() + path_guard.install() + ssrf_guard.install())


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
    ) -> None:
        if mode not in MODES:
            raise ValueError(f"mode must be one of {MODES}, got {mode!r}")
        self.mode = mode
        self.max_body = max_body
        self.logger = logger or logging.getLogger("wiqa")
        self.on_finding = on_finding
        self.guard_queries = guard_queries
        self.block_message = block_message or DEFAULT_BLOCK_MESSAGE
        self.ban_message = ban_message or DEFAULT_BAN_MESSAGE
        self.bans = ban.BanList(ban_after, ban_minutes)
        self.client_ip_header = client_ip_header.lower() if client_ip_header else None
        self._proxy_warned = False
        if guard_queries:
            install_guards()

    # ---- request facts ----

    def client_ip(self, headers: Mapping[str, str], peer: str | None) -> str | None:
        """The address to ban and log. headers must have lower-case names."""
        if self.client_ip_header:
            value = headers.get(self.client_ip_header, "")
            first = value.split(",")[0].strip()
            if _valid_ip(first):
                return first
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

    def scan_request(self, query_pairs: list[tuple[str, str]], body: Any,
                     form_pairs: list[tuple[str, str]]) -> list[Finding]:
        findings = scan_query(query_pairs)
        if body is not None:
            findings.extend(scan_json(body))
        findings.extend(scan_form(form_pairs))
        return findings

    # ---- outcomes ----

    def report(self, finding: Finding, path: str, ip: str | None, ref: str) -> None:
        text = explain(finding)
        self.logger.warning(
            "wiqa %s %s %s %s op=%s ip=%s ref=%s | %s | الحل: %s",
            self.mode, finding.kind, path, finding.location, finding.detail, ip or "-", ref,
            text["ar"], text["fix_ar"],
        )
        if self.on_finding is not None:
            self.on_finding(finding, path)

    def record_attack(self, ip: str | None, path: str, ref: str) -> None:
        """One request with findings finished: count a strike and log when it starts a ban."""
        if self.bans.strike(ip):
            minutes = round(self.bans.seconds / 60)
            action = "banned" if self.mode == "block" else "would-ban"
            self.logger.warning("wiqa %s %s ip=%s minutes=%s ref=%s (after %s attacks)",
                                self.mode, action, ip, minutes, ref, self.bans.ban_after)

    def ban_seconds_left(self, ip: str | None) -> float:
        """Seconds left when this client is banned and bans are enforced (block mode), else 0."""
        return self.bans.remaining(ip) if self.mode == "block" else 0.0

    def blocked_response(self, finding: Finding, ref: str) -> tuple[int, list[tuple[str, str]], bytes]:
        return self._json(BLOCK_STATUS, {
            "detail": self.block_message, "error": "blocked_by_wiqa", "kind": finding.kind, "reference": ref,
        })

    def banned_response(self, seconds_left: float, ref: str) -> tuple[int, list[tuple[str, str]], bytes]:
        minutes = max(1, round(seconds_left / 60))
        status, headers, body = self._json(BLOCK_STATUS, {
            "detail": self.ban_message.format(minutes=minutes), "error": "banned_by_wiqa", "reference": ref,
        })
        return status, headers + [("retry-after", str(int(seconds_left) + 1))], body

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
