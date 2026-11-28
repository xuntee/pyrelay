#!/usr/bin/env python3
"""
pyrelay - Relay Bridge (bridge.py)

A lightweight, zero-dependency, secure multi-server relay bridge.
Connects multiple remote target servers (server.py) and clients (client.py)
through a single public endpoint.

Features:
  - Zero third-party dependencies (Python 3.7+ stdlib only)
  - Mutual challenge-response authentication (HMAC-SHA256, no plaintext token on wire)
  - Per-session authenticated stream encryption (HKDF-SHA256 + SHA256-CTR + Encrypt-then-MAC)
  - Optional TLS 1.2/1.3 transport wrapping (--tls-cert / --tls-key)
  - Multi-server node registry with metadata, tags, heartbeat & disconnect cleanup
  - Concurrent multi-client routing with binary-safe framing (supports commands & file transfer)
"""

import argparse
import hashlib
import hmac
import json
import logging
import os
import secrets
import signal
import socket
import ssl
import struct
import sys
import threading
import time
import uuid
from typing import Dict, Optional, Tuple

PROTOCOL_VERSION = 1
MAX_FRAME_SIZE = 16 * 1024 * 1024  # 16 MiB
DEFAULT_PORT = 9981
DEFAULT_HEARTBEAT_TIMEOUT = 90.0

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
log = logging.getLogger("bridge")


# ---------------------------------------------------------------------------
# Crypto & Framing (Pure Python stdlib, self-contained)
# ---------------------------------------------------------------------------

def _hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def _hkdf_expand(prk: bytes, info: bytes, length: int = 32) -> bytes:
    out = b""
    t = b""
    counter = 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        out += t
        counter += 1
    return out[:length]


def _sha256_ctr_xor(key: bytes, seq: int, data: bytes) -> bytes:
    if not data:
        return b""
    n = len(data)
    blocks = (n + 31) // 32
    prefix = key + struct.pack(">Q", seq)
    ks = bytearray(blocks * 32)
    for i in range(blocks):
        ks[i * 32:(i + 1) * 32] = hashlib.sha256(prefix + struct.pack(">I", i)).digest()
    ks_bytes = bytes(ks[:n])
    return (int.from_bytes(data, "big") ^ int.from_bytes(ks_bytes, "big")).to_bytes(n, "big")


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed")
        buf.extend(chunk)
    return bytes(buf)


def _send_raw_json(sock: socket.socket, obj: dict) -> None:
    raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    sock.sendall(struct.pack(">I", len(raw)) + raw)


def _recv_raw_json(sock: socket.socket, max_size: int = 65536) -> dict:
    length = struct.unpack(">I", _recv_exact(sock, 4))[0]
    if length > max_size:
        raise ValueError(f"handshake frame too large: {length}")
    raw = _recv_exact(sock, length)
    return json.loads(raw.decode("utf-8"))


class SecureChannel:
    """Thread-safe authenticated & encrypted framed channel."""

    def __init__(
        self,
        sock: socket.socket,
        send_enc_key: bytes,
        send_mac_key: bytes,
        recv_enc_key: bytes,
        recv_mac_key: bytes,
    ):
        self.sock = sock
        self._send_enc = send_enc_key
        self._send_mac = send_mac_key
        self._recv_enc = recv_enc_key
        self._recv_mac = recv_mac_key
        self._send_seq = 0
        self._recv_seq = 0
        self._send_lock = threading.Lock()
        self._recv_lock = threading.Lock()
        self._closed = False

    def send_frame(self, header: dict, body: bytes = b"") -> None:
        hdr_bytes = json.dumps(header, separators=(",", ":")).encode("utf-8")
        plaintext = struct.pack(">I", len(hdr_bytes)) + hdr_bytes + body
        if len(plaintext) > MAX_FRAME_SIZE:
            raise ValueError(f"frame exceeds MAX_FRAME_SIZE ({len(plaintext)})")
        with self._send_lock:
            if self._closed:
                raise ConnectionError("channel closed")
            seq = self._send_seq
            self._send_seq += 1
            ct = _sha256_ctr_xor(self._send_enc, seq, plaintext)
            seq_bytes = struct.pack(">Q", seq)
            tag = hmac.new(self._send_mac, seq_bytes + ct, hashlib.sha256).digest()
            frame = seq_bytes + tag + ct
            self.sock.sendall(struct.pack(">I", len(frame)) + frame)

    def recv_frame(self) -> Tuple[dict, bytes]:
        with self._recv_lock:
            frame_len = struct.unpack(">I", _recv_exact(self.sock, 4))[0]
            if frame_len < 40 or frame_len > MAX_FRAME_SIZE + 64:
                raise ValueError(f"invalid frame length: {frame_len}")
            frame = _recv_exact(self.sock, frame_len)
            seq = struct.unpack(">Q", frame[:8])[0]
            if seq != self._recv_seq:
                raise ValueError(f"sequence mismatch: expected {self._recv_seq}, got {seq}")
            tag = frame[8:40]
            ct = frame[40:]
            expected_tag = hmac.new(self._recv_mac, frame[:8] + ct, hashlib.sha256).digest()
            if not hmac.compare_digest(tag, expected_tag):
                raise ValueError("MAC verification failed")
            self._recv_seq += 1
            plaintext = _sha256_ctr_xor(self._recv_enc, seq, ct)
            hdr_len = struct.unpack(">I", plaintext[:4])[0]
            if 4 + hdr_len > len(plaintext):
                raise ValueError("corrupt frame header")
            header = json.loads(plaintext[4:4 + hdr_len].decode("utf-8"))
            body = plaintext[4 + hdr_len:]
            return header, body

    def close(self) -> None:
        self._closed = True
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass


def bridge_handshake(sock: socket.socket, token: str) -> dict:
    """Perform mutual HMAC challenge-response handshake from bridge side."""
    s_nonce = secrets.token_bytes(32)
    _send_raw_json(sock, {"v": PROTOCOL_VERSION, "type": "hello", "nonce": s_nonce.hex()})

    auth = _recv_raw_json(sock)
    if auth.get("v") != PROTOCOL_VERSION or auth.get("type") != "auth":
        _send_raw_json(sock, {"v": PROTOCOL_VERSION, "type": "auth_err", "error": "invalid handshake"})
        raise ValueError("invalid auth message")

    role = auth.get("role")
    if role not in ("server", "client"):
        _send_raw_json(sock, {"v": PROTOCOL_VERSION, "type": "auth_err", "error": "invalid role"})
        raise ValueError(f"invalid role: {role}")

    try:
        c_nonce = bytes.fromhex(auth["nonce"])
        if len(c_nonce) != 32:
            raise ValueError("bad nonce length")
    except Exception:
        _send_raw_json(sock, {"v": PROTOCOL_VERSION, "type": "auth_err", "error": "invalid nonce"})
        raise ValueError("invalid client nonce")

    token_bytes = token.encode("utf-8")
    expected_proof = hmac.new(
        token_bytes, b"peer:" + s_nonce + c_nonce + role.encode("utf-8"), hashlib.sha256
    ).hexdigest()

    if not hmac.compare_digest(str(auth.get("proof", "")), expected_proof):
        _send_raw_json(sock, {"v": PROTOCOL_VERSION, "type": "auth_err", "error": "unauthorized"})
        raise PermissionError("authentication failed")

    bridge_proof = hmac.new(
        token_bytes, b"bridge:" + s_nonce + c_nonce + role.encode("utf-8"), hashlib.sha256
    ).hexdigest()

    meta = auth.get("meta") if isinstance(auth.get("meta"), dict) else {}
    return_info = {"proof": bridge_proof, "s_nonce": s_nonce, "c_nonce": c_nonce, "role": role, "meta": meta}
    return return_info


def finalize_bridge_channel(sock: socket.socket, token: str, hs: dict, assigned_id: str) -> SecureChannel:
    _send_raw_json(
        sock,
        {
            "v": PROTOCOL_VERSION,
            "type": "auth_ok",
            "proof": hs["proof"],
            "id": assigned_id,
        },
    )
    prk = _hkdf_extract(hs["s_nonce"] + hs["c_nonce"], token.encode("utf-8"))
    # Peer->Bridge keys are bridge's recv keys; Bridge->Peer keys are bridge's send keys
    p2b_enc = _hkdf_expand(prk, b"p2b_enc", 32)
    p2b_mac = _hkdf_expand(prk, b"p2b_mac", 32)
    b2p_enc = _hkdf_expand(prk, b"b2p_enc", 32)
    b2p_mac = _hkdf_expand(prk, b"b2p_mac", 32)
    return SecureChannel(sock, b2p_enc, b2p_mac, p2b_enc, p2b_mac)


# ---------------------------------------------------------------------------
# Bridge Sessions & Registry
# ---------------------------------------------------------------------------

class ServerSession:
    def __init__(self, node_id: str, channel: SecureChannel, addr: tuple, meta: dict):
        self.node_id = node_id
        self.channel = channel
        self.addr = addr
        self.meta = meta
        self.connected_at = time.time()
        self.last_seen = time.time()
        self.active_reqs: Dict[str, str] = {}  # req_id -> client_id
        self.lock = threading.Lock()

    def to_dict(self) -> dict:
        return {
            "node_id": self.node_id,
            "addr": f"{self.addr[0]}:{self.addr[1]}",
            "hostname": self.meta.get("hostname", ""),
            "os": self.meta.get("os", ""),
            "arch": self.meta.get("arch", ""),
            "user": self.meta.get("user", ""),
            "cwd": self.meta.get("cwd", ""),
            "tags": self.meta.get("tags", []),
            "readonly": bool(self.meta.get("readonly", False)),
            "allowed_root": self.meta.get("allowed_root") or "",
            "python": self.meta.get("python", ""),
            "connected_at": int(self.connected_at),
            "uptime_sec": int(time.time() - self.connected_at),
            "last_seen_sec": round(time.time() - self.last_seen, 1),
        }


class ClientSession:
    def __init__(self, client_id: str, channel: SecureChannel, addr: tuple):
        self.client_id = client_id
        self.channel = channel
        self.addr = addr
        self.connected_at = time.time()
        self.last_seen = time.time()


class BridgeServer:
    def __init__(
        self,
        host: str,
        port: int,
        token: str,
        tls_cert: Optional[str] = None,
        tls_key: Optional[str] = None,
        heartbeat_timeout: float = DEFAULT_HEARTBEAT_TIMEOUT,
    ):
        self.host = host
        self.port = port
        self.token = token
        self.tls_cert = tls_cert
        self.tls_key = tls_key
        self.heartbeat_timeout = heartbeat_timeout

        self._lock = threading.RLock()
        self.servers: Dict[str, ServerSession] = {}
        self.clients: Dict[str, ClientSession] = {}
        self._stop_event = threading.Event()
        self._listen_sock: Optional[socket.socket] = None
        self._ssl_ctx: Optional[ssl.SSLContext] = None

        if tls_cert and tls_key:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.load_cert_chain(certfile=tls_cert, keyfile=tls_key)
            self._ssl_ctx = ctx

    def start(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.host, self.port))
        sock.listen(64)
        sock.settimeout(1.0)
        self._listen_sock = sock

        reaper = threading.Thread(target=self._reaper_loop, name="reaper", daemon=True)
        reaper.start()

        tls_label = "TLS+E2E" if self._ssl_ctx else "E2E-HMAC-CTR"
        log.info("Bridge listening on %s:%d [%s]", self.host, self.port, tls_label)

        try:
            while not self._stop_event.is_set():
                try:
                    conn, addr = sock.accept()
                except socket.timeout:
                    continue
                except OSError:
                    if self._stop_event.is_set():
                        break
                    raise
                t = threading.Thread(
                    target=self._handle_conn, args=(conn, addr), daemon=True
                )
                t.start()
        finally:
            self.stop()

    def stop(self) -> None:
        self._stop_event.set()
        if self._listen_sock:
            try:
                self._listen_sock.close()
            except OSError:
                pass
        with self._lock:
            for s in list(self.servers.values()):
                s.channel.close()
            for c in list(self.clients.values()):
                c.channel.close()
            self.servers.clear()
            self.clients.clear()

    def _reaper_loop(self) -> None:
        while not self._stop_event.wait(10.0):
            now = time.time()
            stale_servers = []
            with self._lock:
                for nid, sess in self.servers.items():
                    if now - sess.last_seen > self.heartbeat_timeout:
                        stale_servers.append((nid, sess))
            for nid, sess in stale_servers:
                log.warning("Server '%s' timed out (no heartbeat for %.0fs), closing", nid, self.heartbeat_timeout)
                sess.channel.close()

    def _handle_conn(self, raw_sock: socket.socket, addr: tuple) -> None:
        sock = raw_sock
        try:
            sock.settimeout(15.0)
            if self._ssl_ctx:
                sock = self._ssl_ctx.wrap_socket(raw_sock, server_side=True)
            hs = bridge_handshake(sock, self.token)
            role = hs["role"]
            meta = hs["meta"]

            if role == "server":
                requested_name = str(meta.get("name") or "").strip()
                if not requested_name:
                    host_part = str(meta.get("hostname") or "node").strip()
                    requested_name = f"{host_part}-{secrets.token_hex(2)}"
                replace = bool(meta.get("replace", True))
                with self._lock:
                    existing = self.servers.get(requested_name)
                    if existing is not None:
                        if replace:
                            log.warning("Replacing existing server session '%s'", requested_name)
                            existing.channel.close()
                        else:
                            _send_raw_json(
                                sock,
                                {"v": PROTOCOL_VERSION, "type": "auth_err", "error": f"node '{requested_name}' already connected"},
                            )
                            sock.close()
                            return
                    channel = finalize_bridge_channel(sock, self.token, hs, requested_name)
                    sock.settimeout(None)
                    sess = ServerSession(requested_name, channel, addr, meta)
                    self.servers[requested_name] = sess
                log.info(
                    "[SERVER +] '%s' connected from %s:%d (os=%s, user=%s, tags=%s)",
                    requested_name, addr[0], addr[1], meta.get("os"), meta.get("user"), meta.get("tags"),
                )
                self._server_loop(sess)
            else:
                client_id = f"cli-{uuid.uuid4().hex[:10]}"
                channel = finalize_bridge_channel(sock, self.token, hs, client_id)
                sock.settimeout(None)
                sess = ClientSession(client_id, channel, addr)
                with self._lock:
                    self.clients[client_id] = sess
                log.info("[CLIENT +] %s connected from %s:%d", client_id, addr[0], addr[1])
                self._client_loop(sess)
        except PermissionError:
            log.warning("Auth failed from %s:%d", addr[0], addr[1])
            try:
                sock.close()
            except OSError:
                pass
        except Exception as e:
            log.debug("Connection error from %s:%d: %s", addr[0], addr[1], e)
            try:
                sock.close()
            except OSError:
                pass

    def _server_loop(self, sess: ServerSession) -> None:
        try:
            while not self._stop_event.is_set():
                header, body = sess.channel.recv_frame()
                sess.last_seen = time.time()
                mtype = header.get("type")

                if mtype == "ping":
                    sess.channel.send_frame({"type": "pong", "ts": header.get("ts")})
                    continue

                if mtype == "meta_update":
                    if isinstance(header.get("meta"), dict):
                        sess.meta.update(header["meta"])
                    continue

                client_id = header.get("client_id")
                req_id = header.get("req_id")
                is_final = header.get("final", True)

                if req_id and is_final:
                    with sess.lock:
                        sess.active_reqs.pop(req_id, None)

                if not client_id:
                    continue

                with self._lock:
                    client = self.clients.get(client_id)
                if client is None:
                    continue
                try:
                    client.channel.send_frame(header, body)
                except Exception:
                    pass
        except Exception as e:
            log.info("[SERVER -] '%s' disconnected (%s)", sess.node_id, e)
        finally:
            sess.channel.close()
            with self._lock:
                if self.servers.get(sess.node_id) is sess:
                    del self.servers[sess.node_id]
            # Notify any clients waiting on in-flight requests for this server
            with sess.lock:
                pending = list(sess.active_reqs.items())
                sess.active_reqs.clear()
            for req_id, client_id in pending:
                with self._lock:
                    client = self.clients.get(client_id)
                if client:
                    try:
                        client.channel.send_frame(
                            {
                                "type": "error",
                                "req_id": req_id,
                                "node": sess.node_id,
                                "error": f"server '{sess.node_id}' disconnected during request",
                                "final": True,
                            }
                        )
                    except Exception:
                        pass

    def _client_loop(self, sess: ClientSession) -> None:
        try:
            while not self._stop_event.is_set():
                header, body = sess.channel.recv_frame()
                sess.last_seen = time.time()
                mtype = header.get("type")
                req_id = header.get("req_id")

                if mtype == "ping":
                    sess.channel.send_frame({"type": "pong", "ts": header.get("ts")})
                    continue

                if mtype == "list_nodes":
                    tag_filter = header.get("tag")
                    with self._lock:
                        nodes = [s.to_dict() for s in self.servers.values()]
                    if tag_filter:
                        nodes = [n for n in nodes if tag_filter in n.get("tags", [])]
                    nodes.sort(key=lambda n: n["node_id"])
                    sess.channel.send_frame(
                        {"type": "list_nodes_resp", "req_id": req_id, "ok": True, "nodes": nodes, "final": True}
                    )
                    continue

                target_node = header.get("node")
                if not target_node:
                    sess.channel.send_frame(
                        {"type": "error", "req_id": req_id, "error": "missing 'node' target", "final": True}
                    )
                    continue

                with self._lock:
                    server = self.servers.get(target_node)

                if server is None:
                    sess.channel.send_frame(
                        {
                            "type": "error",
                            "req_id": req_id,
                            "node": target_node,
                            "error": f"node '{target_node}' not found or offline",
                            "final": True,
                        }
                    )
                    continue

                header["client_id"] = sess.client_id
                if req_id:
                    with server.lock:
                        server.active_reqs[req_id] = sess.client_id

                try:
                    server.channel.send_frame(header, body)
                except Exception as e:
                    if req_id:
                        with server.lock:
                            server.active_reqs.pop(req_id, None)
                    sess.channel.send_frame(
                        {
                            "type": "error",
                            "req_id": req_id,
                            "node": target_node,
                            "error": f"failed to forward to '{target_node}': {e}",
                            "final": True,
                        }
                    )
        except Exception as e:
            log.info("[CLIENT -] %s disconnected (%s)", sess.client_id, e)
        finally:
            sess.channel.close()
            with self._lock:
                self.clients.pop(sess.client_id, None)


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="pyrelay secure multi-server relay bridge"
    )
    p.add_argument("--host", default="0.0.0.0", help="Bind address (default: 0.0.0.0)")
    p.add_argument("--port", type=int, default=int(os.environ.get("PYRELAY_PORT", DEFAULT_PORT)),
                   help=f"Listen port (default: {DEFAULT_PORT} or $PYRELAY_PORT)")
    p.add_argument("--token", default=os.environ.get("PYRELAY_TOKEN", ""),
                   help="Shared secret token (or set $PYRELAY_TOKEN). Auto-generated if omitted.")
    p.add_argument("--tls-cert", default=None, help="Path to TLS certificate PEM file (optional)")
    p.add_argument("--tls-key", default=None, help="Path to TLS private key PEM file (optional)")
    p.add_argument("--heartbeat-timeout", type=float, default=DEFAULT_HEARTBEAT_TIMEOUT,
                   help=f"Disconnect idle servers after N seconds (default: {DEFAULT_HEARTBEAT_TIMEOUT})")
    p.add_argument("--debug", action="store_true", help="Enable debug logging")
    return p.parse_args()


def main() -> None:
    args = parse_args()
    if args.debug:
        log.setLevel(logging.DEBUG)

    token = args.token
    if not token:
        token = secrets.token_urlsafe(32)
        log.warning("No --token provided; generated ephemeral token: %s", token)

    if bool(args.tls_cert) != bool(args.tls_key):
        log.error("Both --tls-cert and --tls-key must be specified together")
        sys.exit(2)

    bridge = BridgeServer(
        host=args.host,
        port=args.port,
        token=token,
        tls_cert=args.tls_cert,
        tls_key=args.tls_key,
        heartbeat_timeout=args.heartbeat_timeout,
    )

    def _sig_handler(signum, _frame):
        log.info("Received signal %d, shutting down...", signum)
        bridge.stop()

    signal.signal(signal.SIGINT, _sig_handler)
    signal.signal(signal.SIGTERM, _sig_handler)

    bridge.start()


if __name__ == "__main__":
    main()
