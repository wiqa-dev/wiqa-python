"""Temporary bans for clients that keep attacking. Off unless ban_after is set.

A "strike" is one request that produced at least one finding. ban_after strikes from the same IP within
ban_minutes bans that IP for ban_minutes. Strikes are counted in memory, per process: with several workers each
keeps its own count. With bans_file, a ban itself is written down, so it survives a restart and holds in every
process that uses the same file (wiqa-node writes the same format).

Loopback addresses are never banned. Behind a reverse proxy (nginx, Cloudflare) every request can
appear to come from the proxy, so banning by that address would ban every user: the middleware takes
the real address from client_ip_header when it is set, and warns when it is not.
"""
from __future__ import annotations

import ipaddress
import logging
import os
import threading
import time
from dataclasses import dataclass
from typing import Callable

MAX_TRACKED = 100_000


def append(path: str, line: str) -> None:
    """Adds a line in one step, so that processes writing at the same moment do not write over each other."""
    if os.name == "nt":
        file = _open_to_append(path)  # Python's own append mode on Windows finds the end first, then writes
    else:
        file = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o666)
    try:
        os.write(file, line.encode("utf-8"))
    finally:
        os.close(file)


def _open_to_append(path: str) -> int:
    import ctypes
    import msvcrt
    from ctypes import wintypes

    create = ctypes.WinDLL("kernel32", use_last_error=True).CreateFileW
    create.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD,
                       wintypes.DWORD, wintypes.HANDLE]
    create.restype = wintypes.HANDLE
    append_data, share_all, open_always = 0x4, 0x7, 4
    handle = create(os.path.abspath(path), append_data, share_all, None, open_always, 0x80, None)
    if handle in (None, wintypes.HANDLE(-1).value):
        raise ctypes.WinError(ctypes.get_last_error())
    return msvcrt.open_osfhandle(handle, os.O_WRONLY | os.O_BINARY)


class BansFile:
    """One line per ban, "<until, in epoch seconds> <address>". Lines are only added, so processes can share it."""

    CHECK_EVERY = 1.0  # seconds
    MAX_SIZE = 1_000_000  # over this, a process that starts drops the bans that ended

    def __init__(self, path: str | os.PathLike[str]) -> None:
        self.path = os.fspath(path)
        self._read_to = 0
        self._next = 0.0
        self._warned = False
        try:
            if os.path.exists(self.path) and os.path.getsize(self.path) > self.MAX_SIZE:
                self._shorten()
            open(self.path, "ab").close()  # a path that cannot be written shows at startup, not at the first ban
        except OSError as error:
            self._warn(error)

    def _warn(self, error: OSError) -> None:
        if not self._warned:
            self._warned = True
            logging.getLogger("wiqa").error("wiqa: bans_file %s cannot be used, bans stay in memory: %s", self.path, error)

    def _shorten(self) -> None:
        kept = [f"{until} {ip}\n" for until, ip in self._parse(self._bytes(0)) if until > time.time()]
        short = f"{self.path}.{os.getpid()}"
        with open(short, "w", encoding="ascii") as handle:
            handle.writelines(kept)
        os.replace(short, self.path)

    def _bytes(self, start: int) -> bytes:
        with open(self.path, "rb") as handle:
            handle.seek(start)
            return handle.read()

    @staticmethod
    def _parse(data: bytes) -> list[tuple[float, str]]:
        found = []
        for line in data.decode("ascii", "replace").splitlines():
            until, _, ip = line.partition(" ")
            try:
                found.append((float(until), ip.strip()))
            except ValueError:
                continue
        return [(until, ip) for until, ip in found if bannable(ip)]

    def add(self, ip: str, seconds: float) -> None:
        try:
            append(self.path, f"{time.time() + seconds:.0f} {ip}\n")
        except OSError as error:
            self._warn(error)

    def fresh(self) -> list[tuple[float, str]]:
        """Bans written since the last look: (seconds left, address)."""
        now = time.monotonic()
        if now < self._next:
            return []
        self._next = now + self.CHECK_EVERY
        try:
            size = os.path.getsize(self.path)
            if size == self._read_to:
                return []
            data = self._bytes(0 if size < self._read_to else self._read_to)
        except FileNotFoundError:
            self._read_to = 0
            return []
        except OSError as error:
            self._warn(error)
            return []
        whole = data[:data.rfind(b"\n") + 1]  # another process may be in the middle of a line
        self._read_to = (0 if size < self._read_to else self._read_to) + len(whole)
        return [(until - time.time(), ip) for until, ip in self._parse(whole) if until > time.time()]


@dataclass
class _Entry:
    strikes: int
    window_start: float
    banned_until: float = 0.0


class BanList:
    def __init__(self, ban_after: int | None, ban_minutes: float,
                 clock: Callable[[], float] = time.monotonic, file: BansFile | None = None) -> None:
        self.ban_after = max(0, int(ban_after or 0))
        self.seconds = max(1.0, float(ban_minutes) * 60)
        self._clock = clock
        self._entries: dict[str, _Entry] = {}
        self._file = file if self.ban_after else None
        self._lock = threading.Lock()  # WSGI servers call this from several threads

    @property
    def enabled(self) -> bool:
        return self.ban_after > 0

    def remaining(self, ip: str | None, key: str | None = None) -> float:
        """Seconds left on this IP's ban (or on key, e.g. "ip path"), 0 when it is not banned."""
        if not self.enabled or not ip:
            return 0.0
        with self._lock:
            self._read_file()
            entry = self._entries.get(key or ip)
            if entry is None:
                return 0.0
            return max(0.0, entry.banned_until - self._clock())

    def _read_file(self) -> None:
        for left, ip in self._file.fresh() if self._file is not None else ():
            now = self._clock()
            entry = self._entries.setdefault(ip, _Entry(strikes=self.ban_after, window_start=now))
            entry.banned_until = max(entry.banned_until, now + min(left, self.seconds))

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
                if self._file is not None:
                    self._file.add(key, self.seconds)
                return True
            return False

    def attempt(self, ip: str | None, key: str) -> float:
        """Count one that is only about to happen. The seconds key is stopped for when it may not, or 0."""
        if not self.enabled or not bannable(ip):
            return 0.0
        self.strike(ip, key)
        with self._lock:
            entry = self._entries.get(key)
            if entry is None or entry.strikes <= self.ban_after:
                return 0.0
            return max(1.0, entry.banned_until - self._clock())

    def take_back(self, key: str, forgive: bool = False) -> None:
        """An attempt that turned out harmless does not count, nor do those before it when they are forgiven."""
        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                return
            if forgive or entry.strikes <= 1:
                del self._entries[key]
            else:
                entry.strikes, entry.banned_until = min(entry.strikes, self.ban_after) - 1, 0.0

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
