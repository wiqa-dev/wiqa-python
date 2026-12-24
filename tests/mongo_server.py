"""A tiny MongoDB server for tests: enough of the wire protocol (OP_MSG) for the real pymongo and Motor to
connect, find, getMore, update and delete. It understands equality, $in, $or and $and, projections and
batches, nothing else. Every command that reached it is kept in .commands."""
from __future__ import annotations

import socketserver
import struct
import threading
from contextlib import contextmanager
from typing import Any, Iterator

import bson
from bson.int64 import Int64

OP_REPLY, OP_QUERY, OP_MSG = 1, 2004, 2013
NAMESPACE = "shop.orders"


def matches(doc: dict, spec: dict) -> bool:
    for key, want in spec.items():
        if key == "$or":
            if not any(matches(doc, part) for part in want):
                return False
        elif key == "$and":
            if not all(matches(doc, part) for part in want):
                return False
        elif isinstance(want, dict) and "$in" in want:
            if doc.get(key) not in want["$in"]:
                return False
        elif doc.get(key) != want:
            return False
    return True


def project(doc: dict, fields: dict | None) -> dict:
    if not fields:
        return dict(doc)
    return {k: v for k, v in doc.items() if k == "_id" and fields.get("_id", 1) or fields.get(k)}


class _Handler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        rest: list[dict] = []
        while head := self._read(16):
            size, request_id, _, op = struct.unpack("<iiii", head)
            data = self._read(size - 16)
            if op == OP_QUERY:
                at = data.index(b"\0", 4) + 9
                reply = self._hello()
                body = struct.pack("<iqii", 8, 0, 0, 1) + bson.encode(reply)
                self._send(request_id, OP_REPLY, body)
                assert at
                continue
            rest = self._message(request_id, data, rest)

    def _message(self, request_id: int, data: bytes, rest: list[dict]) -> list[dict]:
        command, at = {}, 4
        while at < len(data):
            kind, at = data[at], at + 1
            (size,) = struct.unpack_from("<i", data, at)
            if kind == 0:
                command.update(bson.decode(data[at:at + size]))
            else:
                end = data.index(b"\0", at + 4)
                command[data[at + 4:end].decode()] = bson.decode_all(data[end + 1:at + size])
            at += size
        reply, rest = self._answer(command, rest)
        self._send(request_id, OP_MSG, struct.pack("<i", 0) + b"\0" + bson.encode({**reply, "ok": 1.0}))
        return rest

    def _answer(self, command: dict, rest: list[dict]) -> tuple[dict, list[dict]]:
        name, docs = next(iter(command)), self.server.docs
        if name not in ("hello", "ping", "isMaster", "ismaster", "endSessions"):
            self.server.commands.append(name)
        if name == "find":
            found = [project(d, command.get("projection")) for d in docs if matches(d, command.get("filter", {}))]
            found = found[:abs(command.get("limit") or len(found) or 1)]
            size = command.get("batchSize", len(found))
            more = found[size:]  # one open cursor per connection; a find that fits in one batch leaves it open
            return {"cursor": {"id": Int64(7 if more else 0), "ns": NAMESPACE, "firstBatch": found[:size]}}, more or rest
        if name == "getMore":
            return {"cursor": {"id": Int64(0), "ns": NAMESPACE, "nextBatch": rest}}, []
        if name == "delete":
            gone = [d for one in command["deletes"] for d in docs if matches(d, one["q"])]
            self.server.docs = [d for d in docs if d not in gone]
            return {"n": len(gone)}, rest
        if name == "update":
            hit = [d for one in command["updates"] for d in docs if matches(d, one["q"])]
            return {"n": len(hit), "nModified": len(hit)}, rest
        return self._hello(), rest

    @staticmethod
    def _hello() -> dict:
        return {"ismaster": True, "isWritablePrimary": True, "maxBsonObjectSize": 16777216, "maxWriteBatchSize": 100000,
                "maxMessageSizeBytes": 48000000, "minWireVersion": 0, "maxWireVersion": 25, "ok": 1.0}

    def _read(self, size: int) -> bytes:
        data = b""
        while len(data) < size:
            try:
                part = self.request.recv(size - len(data))
            except OSError:
                return b""
            if not part:
                return b""
            data += part
        return data

    def _send(self, request_id: int, op: int, body: bytes) -> None:
        self.request.sendall(struct.pack("<iiii", 16 + len(body), 0, request_id, op) + body)


class _Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    docs: list[dict[str, Any]]
    commands: list[str]


@contextmanager
def mongo_server(docs: list[dict[str, Any]]) -> Iterator[_Server]:
    server = _Server(("127.0.0.1", 0), _Handler)
    server.docs, server.commands = list(docs), []
    server.url = f"mongodb://127.0.0.1:{server.server_address[1]}/?directConnection=true"
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
