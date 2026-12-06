"""Temporary bans for clients that keep attacking. Off unless ban_after is set.

A "strike" is one request that produced at least one finding. ban_after strikes from the same IP within
ban_minutes bans that IP for ban_minutes. State is in memory, per process: with several workers each
keeps its own count, so the effective threshold is per worker.

Loopback addresses are never banned. Behind a reverse proxy (nginx, Cloudflare) every request can
appear to come from the proxy, so banning by that address would ban every user: the middleware takes
the real address from client_ip_header when it is set, and warns when it is not.
"""
from __future__ import annotations

import ipaddress
import threading
import time
from dataclasses import dataclass
from typing import Callable

MAX_TRACKED = 100_000


@dataclass
class _Entry:
    strikes: int
    window_start: float
    banned_until: float = 0.0


class BanList:
    def __init__(self, ban_after: int | None, ban_minutes: float,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self.ban_after = max(0, int(ban_after or 0))
        self.seconds = max(1.0, float(ban_minutes) * 60)
        self._clock = clock
        self._entries: dict[str, _Entry] = {}
        self._lock = threading.Lock()  # WSGI servers call this from several threads

    @property
    def enabled(self) -> bool:
        return self.ban_after > 0

    def remaining(self, ip: str | None, key: str | None = None) -> float:
        """Seconds left on this IP's ban (or on key, e.g. "ip path"), 0 when it is not banned."""
        if not self.enabled or not ip:
            return 0.0
        with self._lock:
            entry = self._entries.get(key or ip)
            if entry is None:
                return 0.0
            return max(0.0, entry.banned_until - self._clock())

    def strike(self, ip: str | None, key: str | None = None) -> bool:
        """Count one attacking request. Returns True when this strike starts a ban."""
        if not self.enabled or not bannable(ip):
            return False
        key = key or ip
        now = self._clock()
        with self._lock:
            entry = self._entries.get(key)
            if entry is None or (now - entry.window_start > self.seconds and entry.banned_until <= now):
                if len(self._entries) >= MAX_TRACKED:
                    self._prune(now)
                entry = _Entry(strikes=0, window_start=now)
                self._entries[key] = entry
            entry.strikes += 1
            if entry.strikes >= self.ban_after and entry.banned_until <= now:
                entry.banned_until = now + self.seconds
                return True
            return False

    def forgive(self, key: str | None) -> None:
        """Forget the count for key unless it is banned (a successful login after a typo)."""
        if not key:
            return
        with self._lock:
            entry = self._entries.get(key)
            if entry is not None and entry.banned_until <= self._clock():
                del self._entries[key]

    def _prune(self, now: float) -> None:
        expired = [ip for ip, e in self._entries.items()
                   if e.banned_until <= now and now - e.window_start > self.seconds]
        for ip in expired:
            del self._entries[ip]
        if len(self._entries) >= MAX_TRACKED:  # still full: drop the oldest windows
            oldest = sorted(self._entries, key=lambda k: self._entries[k].window_start)
            for ip in oldest[: MAX_TRACKED // 10]:
                del self._entries[ip]


def bannable(ip: str | None) -> bool:
    if not ip:
        return False
    try:
        return not ipaddress.ip_address(ip).is_loopback
    except ValueError:
        return False
