"""A small, local stand-in for an OAST collaborator (standard library only).

Listens on the lab's internal Docker network only:

  udp/53, tcp/53  DNS     answers A queries for *.<OAST_DOMAIN> with this container's IP and logs them;
                          every other name gets NXDOMAIN (and is not forwarded anywhere)
  tcp/80          HTTP    logs any request, answers with a tiny page
  tcp/5432        PG      logs PostgreSQL start-up packets (user / database) from dblink, then refuses
  tcp/8000        API     GET/DELETE /api/interactions?collab=<id>, GET /api/health  (academy only)

Interactions are kept in memory (bounded) and are never sent anywhere else.
"""
from __future__ import annotations

import json
import os
import socket
import socketserver
import struct
import threading
import uuid
from collections import deque
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

DOMAIN = os.environ.get("OAST_DOMAIN", "oast.nexamart.internal").lower().strip(".")
MY_IP = os.environ.get("OAST_IP", "127.0.0.1")
LOG: deque = deque(maxlen=5000)
LOCK = threading.Lock()


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def correlate(name: str) -> tuple[str, str]:
    """'secret.abc123.oast.nexamart.internal' -> ('abc123', 'secret')."""
    name = (name or "").lower().strip(".").split(":")[0]
    if not name.endswith(DOMAIN):
        return "", ""
    labels = name[: -len(DOMAIN)].strip(".").split(".") if name != DOMAIN else []
    if not labels or labels == [""]:
        return "", ""
    return labels[-1], ".".join(labels[:-1])


def record(kind: str, collab: str, extracted: str, detail: str, client: str, **extra) -> None:
    item = {"id": uuid.uuid4().hex[:12], "timestamp": _now(), "type": kind, "collab_id": collab,
            "extracted": extracted, "detail": detail[:300], "client": client, **extra}
    with LOCK:
        LOG.appendleft(item)
    print(json.dumps(item), flush=True)


# ---------------------------------------------------------------------- DNS
def parse_qname(data: bytes, offset: int = 12) -> tuple[str, int]:
    labels = []
    while offset < len(data):
        length = data[offset]
        if length == 0:
            return ".".join(labels), offset + 1
        if length & 0xC0:
            raise ValueError("compression not expected in questions")
        labels.append(data[offset + 1: offset + 1 + length].decode("ascii", "replace"))
        offset += 1 + length
    raise ValueError("truncated name")


def dns_answer(data: bytes, client: str, proto: str) -> bytes | None:
    if len(data) < 17:
        return None
    tid, flags = struct.unpack(">HH", data[:4])
    try:
        qname, end = parse_qname(data)
        qtype, qclass = struct.unpack(">HH", data[end:end + 4])
    except Exception:
        return None
    question = data[12:end + 4]
    collab, extracted = correlate(qname)
    rd = flags & 0x0100
    if collab:
        record("dns", collab, extracted, f"{proto.upper()} query {qname} type {qtype}", client, qname=qname)
        answers = b""
        count = 0
        if qtype in (1, 255):  # A / ANY
            answers = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 5, 4) + socket.inet_aton(MY_IP)
            count = 1
        header = struct.pack(">HHHHHH", tid, 0x8400 | rd, 1, count, 0, 0)
        return header + question + answers
    header = struct.pack(">HHHHHH", tid, 0x8003 | rd, 1, 0, 0, 0)  # NXDOMAIN, nothing forwarded
    return header + question


class UDPDNS(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        resp = dns_answer(data, self.client_address[0], "udp")
        if resp:
            sock.sendto(resp, self.client_address)


class TCPDNS(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            ln = struct.unpack(">H", self.request.recv(2))[0]
            data = self.request.recv(ln)
            resp = dns_answer(data, self.client_address[0], "tcp")
            if resp:
                self.request.sendall(struct.pack(">H", len(resp)) + resp)
        except Exception:
            pass


# ---------------------------------------------------------------------- PostgreSQL start-up packets (dblink)
class PGLogger(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            self.request.settimeout(5)
            raw = self.request.recv(8)
            if len(raw) == 8 and struct.unpack(">I", raw[4:8])[0] == 80877103:  # SSLRequest
                self.request.sendall(b"N")
                raw = self.request.recv(8)
            length = struct.unpack(">I", raw[:4])[0]
            body = raw[8:] + self.request.recv(max(0, length - 8))
            parts = body.split(b"\x00")
            params = {parts[i].decode(errors="replace"): parts[i + 1].decode(errors="replace")
                      for i in range(0, len(parts) - 1, 2) if parts[i]}
            host = self.server.last_dns_name if hasattr(self.server, "last_dns_name") else ""
            user, db = params.get("user", ""), params.get("database", "")
            collab = ""
            with LOCK:
                for item in LOG:
                    if item["type"] == "dns" and item["client"] == self.client_address[0]:
                        collab = item["collab_id"]
                        break
            record("pg", collab, f"user={user} db={db}", f"PostgreSQL start-up user={user} database={db}",
                   self.client_address[0], user=user, database=db, host=host)
            msg = b"SFATAL\x00C28P01\x00Mauthentication failed\x00\x00"
            self.request.sendall(b"E" + struct.pack(">I", len(msg) + 4) + msg)
        except Exception:
            pass


# ---------------------------------------------------------------------- HTTP collaborator + API
class Collaborator(BaseHTTPRequestHandler):
    server_version = "collab/1.0"

    def _any(self):
        host = self.headers.get("Host", "")
        collab, extracted = correlate(host)
        u = urlparse(self.path)
        if not collab:
            for seg in u.path.strip("/").split("/"):
                if seg:
                    collab = seg if len(seg) == 10 else collab
        q = u.query
        record("http", collab, extracted or q, f"{self.command} http://{host}{self.path}", self.client_address[0],
               host=host, path=u.path, query=q)
        body = b"<html><body>ok</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = do_PUT = do_HEAD = _any

    def log_message(self, *args):
        pass


class Api(BaseHTTPRequestHandler):
    def _json(self, obj, code=200):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlparse(self.path)
        if u.path == "/api/health":
            return self._json({"ok": True, "domain": DOMAIN})
        if u.path == "/api/interactions":
            collab = parse_qs(u.query).get("collab", [""])[0]
            with LOCK:
                items = [i for i in LOG if not collab or i["collab_id"] == collab]
            return self._json(items[:500])
        self._json({"error": "not found"}, 404)

    def do_DELETE(self):
        u = urlparse(self.path)
        if u.path == "/api/interactions":
            collab = parse_qs(u.query).get("collab", [""])[0]
            with LOCK:
                keep = [i for i in LOG if collab and i["collab_id"] != collab]
                LOG.clear()
                LOG.extend(keep)
            return self._json({"ok": True})
        self._json({"error": "not found"}, 404)

    def log_message(self, *args):
        pass


class ThreadingUDP(socketserver.ThreadingMixIn, socketserver.UDPServer):
    allow_reuse_address = True


class ThreadingTCP(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main() -> None:
    bind = os.environ.get("OAST_BIND", "0.0.0.0")
    servers = [
        ThreadingUDP((bind, 53), UDPDNS), ThreadingTCP((bind, 53), TCPDNS), ThreadingTCP((bind, 5432), PGLogger),
        ThreadingHTTPServer((bind, 80), Collaborator), ThreadingHTTPServer((bind, 8000), Api),
    ]
    for srv in servers:
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    print(f"collaborator listening for *.{DOMAIN} on {MY_IP}", flush=True)
    threading.Event().wait()


if __name__ == "__main__":
    main()
