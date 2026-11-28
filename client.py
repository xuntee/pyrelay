#!/usr/bin/env python3
"""
pyrelay - Agent-Friendly Client CLI & Python SDK (client.py)

Connects to bridge.py to discover online target servers, select a server,
run structured commands, and transfer files securely.

Features:
  - Zero third-party dependencies (Python 3.7+ stdlib only)
  - Mutual HMAC-SHA256 auth + per-session HKDF/SHA256-CTR/Encrypt-then-MAC + optional TLS
  - Agent-friendly structured JSON output (--json) & deterministic exit codes
  - Environment variable configuration (PYRELAY_HOST, PYRELAY_PORT, PYRELAY_TOKEN, PYRELAY_NODE)
  - Chunked streaming file upload/download with SHA-256 verification
  - Usable as CLI, interactive REPL (`shell`), or importable Python SDK (`BridgeClient`)
"""

import argparse
import hashlib
import hmac
import json
import os
import secrets
import shlex
import socket
import ssl
import struct
import sys
import tempfile
import threading
import time
import uuid
import zlib
from typing import Dict, List, Optional, Tuple

PROTOCOL_VERSION = 1
MAX_FRAME_SIZE = 16 * 1024 * 1024  # 16 MiB
CHUNK_SIZE = 256 * 1024            # 256 KiB
DEFAULT_PORT = 9981


class BridgeError(Exception):
    """Raised on bridge transport, auth, or remote execution protocol errors."""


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


def peer_handshake(
    sock: socket.socket, token: str, role: str, meta: dict
) -> Tuple[SecureChannel, str]:
    hello = _recv_raw_json(sock)
    if hello.get("v") != PROTOCOL_VERSION or hello.get("type") != "hello":
        raise BridgeError(f"unexpected hello: {hello}")
    s_nonce = bytes.fromhex(hello["nonce"])
    if len(s_nonce) != 32:
        raise BridgeError("invalid bridge nonce")

    c_nonce = secrets.token_bytes(32)
    token_bytes = token.encode("utf-8")
    proof = hmac.new(
        token_bytes, b"peer:" + s_nonce + c_nonce + role.encode("utf-8"), hashlib.sha256
    ).hexdigest()

    _send_raw_json(
        sock,
        {
            "v": PROTOCOL_VERSION,
            "type": "auth",
            "role": role,
            "nonce": c_nonce.hex(),
            "proof": proof,
            "meta": meta,
        },
    )

    resp = _recv_raw_json(sock)
    if resp.get("type") != "auth_ok":
        raise PermissionError(resp.get("error", "authentication rejected"))

    expected_bridge_proof = hmac.new(
        token_bytes, b"bridge:" + s_nonce + c_nonce + role.encode("utf-8"), hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(str(resp.get("proof", "")), expected_bridge_proof):
        raise PermissionError("bridge mutual authentication failed")

    prk = _hkdf_extract(s_nonce + c_nonce, token_bytes)
    p2b_enc = _hkdf_expand(prk, b"p2b_enc", 32)
    p2b_mac = _hkdf_expand(prk, b"p2b_mac", 32)
    b2p_enc = _hkdf_expand(prk, b"b2p_enc", 32)
    b2p_mac = _hkdf_expand(prk, b"b2p_mac", 32)
    return SecureChannel(sock, p2b_enc, p2b_mac, b2p_enc, b2p_mac), str(resp.get("id", ""))


# ---------------------------------------------------------------------------
# Python SDK: BridgeClient
# ---------------------------------------------------------------------------

class BridgeClient:
    """High-level, agent-friendly client SDK for ai_bridge."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = DEFAULT_PORT,
        token: str = "",
        use_tls: bool = False,
        ca_cert: Optional[str] = None,
        tls_insecure: bool = False,
        connect_timeout: float = 15.0,
    ):
        self.host = host
        self.port = port
        self.token = token
        self.use_tls = use_tls
        self.ca_cert = ca_cert
        self.tls_insecure = tls_insecure
        self.connect_timeout = connect_timeout
        self.channel: Optional[SecureChannel] = None
        self.client_id: str = ""

    def connect(self) -> "BridgeClient":
        raw_sock = socket.create_connection((self.host, self.port), timeout=self.connect_timeout)
        sock: socket.socket = raw_sock
        try:
            if self.use_tls:
                ctx = ssl.create_default_context(cafile=self.ca_cert)
                if self.tls_insecure:
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                sock = ctx.wrap_socket(raw_sock, server_hostname=self.host)
            self.channel, self.client_id = peer_handshake(sock, self.token, "client", {})
            sock.settimeout(None)
            return self
        except Exception:
            try:
                sock.close()
            except OSError:
                pass
            raise

    def close(self) -> None:
        if self.channel:
            self.channel.close()
            self.channel = None

    def __enter__(self) -> "BridgeClient":
        return self.connect()

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()

    def _ensure_connected(self) -> SecureChannel:
        if self.channel is None:
            self.connect()
        assert self.channel is not None
        return self.channel

    def _request_single(self, header: dict, body: bytes = b"") -> Tuple[dict, bytes]:
        ch = self._ensure_connected()
        req_id = uuid.uuid4().hex
        header["req_id"] = req_id
        ch.send_frame(header, body)
        while True:
            resp_hdr, resp_body = ch.recv_frame()
            if resp_hdr.get("type") == "pong":
                continue
            if resp_hdr.get("req_id") != req_id:
                continue
            if resp_hdr.get("type") == "error":
                raise BridgeError(resp_hdr.get("error", "unknown bridge error"))
            return resp_hdr, resp_body

    def ping(self) -> float:
        ch = self._ensure_connected()
        t0 = time.monotonic()
        ch.send_frame({"type": "ping", "ts": t0})
        while True:
            hdr, _ = ch.recv_frame()
            if hdr.get("type") == "pong":
                return round((time.monotonic() - t0) * 1000, 2)

    def list_nodes(self, tag: Optional[str] = None) -> List[dict]:
        hdr = {"type": "list_nodes"}
        if tag:
            hdr["tag"] = tag
        resp, _ = self._request_single(hdr)
        return resp.get("nodes", [])

    def info(self, node: str) -> dict:
        resp, _ = self._request_single({"type": "info", "node": node})
        return resp.get("info", {})

    def ls(self, node: str, path: str = ".") -> dict:
        resp, _ = self._request_single({"type": "ls", "node": node, "path": path})
        return {
            "ok": True,
            "node": node,
            "path": resp.get("path", path),
            "entries": resp.get("entries", []),
        }

    def exec(
        self,
        node: str,
        cmd: str = "",
        cwd: Optional[str] = None,
        timeout: float = 120.0,
        env: Optional[Dict[str, str]] = None,
        stdin_data: bytes = b"",
        max_output: int = 2 * 1024 * 1024,
        argv: Optional[List[str]] = None,
    ) -> dict:
        hdr: dict = {
            "type": "exec",
            "node": node,
            "cmd": cmd,
            "timeout": timeout,
            "max_output": max_output,
        }
        if argv:
            hdr["argv"] = argv
        if cwd:
            hdr["cwd"] = cwd
        if env:
            hdr["env"] = env
        resp, _ = self._request_single(hdr, stdin_data)
        return {
            "ok": bool(resp.get("ok", False)),
            "node": node,
            "exit_code": int(resp.get("exit_code", -1)),
            "stdout": resp.get("stdout", ""),
            "stderr": resp.get("stderr", ""),
            "cwd": resp.get("cwd", ""),
            "duration_ms": int(resp.get("duration_ms", 0)),
            "timed_out": bool(resp.get("timed_out", False)),
            "truncated": bool(resp.get("truncated", False)),
        }

    def upload(
        self,
        node: str,
        local_path: str,
        remote_path: str,
        mkdir: bool = True,
        compress: bool = False,
    ) -> dict:
        ch = self._ensure_connected()
        if not os.path.isfile(local_path):
            raise FileNotFoundError(f"local file not found: {local_path}")

        # Precompute SHA-256 for end-to-end integrity verification
        h = hashlib.sha256()
        total_size = os.path.getsize(local_path)
        with open(local_path, "rb") as f:
            while True:
                b = f.read(CHUNK_SIZE)
                if not b:
                    break
                h.update(b)
        expected_sha = h.hexdigest()

        req_id = uuid.uuid4().hex
        t0 = time.monotonic()

        # 1. Start upload & wait for ack
        ch.send_frame(
            {
                "type": "upload_start",
                "req_id": req_id,
                "node": node,
                "path": remote_path,
                "size": total_size,
                "sha256": expected_sha,
                "mkdir": mkdir,
                "compress": compress,
            }
        )
        while True:
            ack, _ = ch.recv_frame()
            if ack.get("req_id") != req_id:
                continue
            if ack.get("type") == "error":
                raise BridgeError(ack.get("error", "upload start failed"))
            if ack.get("type") == "upload_ack":
                break

        # 2. Stream chunks
        seq = 0
        with open(local_path, "rb") as f:
            while True:
                chunk = f.read(CHUNK_SIZE)
                if not chunk:
                    break
                payload = zlib.compress(chunk, level=1) if compress else chunk
                ch.send_frame(
                    {
                        "type": "upload_chunk",
                        "req_id": req_id,
                        "node": node,
                        "seq": seq,
                    },
                    payload,
                )
                seq += 1

        # 3. Finish & wait for verification
        ch.send_frame({"type": "upload_end", "req_id": req_id, "node": node})
        while True:
            resp, _ = ch.recv_frame()
            if resp.get("req_id") != req_id:
                continue
            if resp.get("type") == "error":
                raise BridgeError(resp.get("error", "upload failed"))
            if resp.get("type") == "upload_resp":
                return {
                    "ok": True,
                    "node": node,
                    "local_path": os.path.abspath(local_path),
                    "remote_path": resp.get("path", remote_path),
                    "size": int(resp.get("size", total_size)),
                    "sha256": resp.get("sha256", expected_sha),
                    "duration_ms": int((time.monotonic() - t0) * 1000),
                }

    def download(
        self,
        node: str,
        remote_path: str,
        local_path: str,
        compress: bool = False,
    ) -> dict:
        ch = self._ensure_connected()
        local_abs = os.path.abspath(os.path.expanduser(local_path))
        parent = os.path.dirname(local_abs)
        if parent:
            os.makedirs(parent, exist_ok=True)

        req_id = uuid.uuid4().hex
        t0 = time.monotonic()
        ch.send_frame(
            {
                "type": "download_start",
                "req_id": req_id,
                "node": node,
                "path": remote_path,
                "compress": compress,
            }
        )

        fd, tmp_path = tempfile.mkstemp(prefix=".pyrelay_dl_", dir=parent)
        fobj = os.fdopen(fd, "wb")
        hasher = hashlib.sha256()
        bytes_received = 0
        try:
            while True:
                hdr, body = ch.recv_frame()
                if hdr.get("req_id") != req_id:
                    continue
                mtype = hdr.get("type")
                if mtype == "error":
                    raise BridgeError(hdr.get("error", "download failed"))
                if mtype == "download_chunk":
                    data = zlib.decompress(body) if (hdr.get("compress") and body) else body
                    fobj.write(data)
                    hasher.update(data)
                    bytes_received += len(data)
                elif mtype == "download_end":
                    fobj.flush()
                    fobj.close()
                    actual_sha = hasher.hexdigest()
                    expected_sha = hdr.get("sha256", "")
                    if expected_sha and actual_sha != expected_sha:
                        raise BridgeError(
                            f"sha256 mismatch: expected {expected_sha}, got {actual_sha}"
                        )
                    os.replace(tmp_path, local_abs)
                    return {
                        "ok": True,
                        "node": node,
                        "remote_path": hdr.get("path", remote_path),
                        "local_path": local_abs,
                        "size": bytes_received,
                        "sha256": actual_sha,
                        "duration_ms": int((time.monotonic() - t0) * 1000),
                    }
        except Exception:
            try:
                fobj.close()
            except Exception:
                pass
            try:
                if os.path.exists(tmp_path):
                    os.remove(tmp_path)
            except Exception:
                pass
            raise


# ---------------------------------------------------------------------------
# CLI & Interactive Shell
# ---------------------------------------------------------------------------

def _print_json(obj: dict) -> None:
    print(json.dumps(obj, ensure_ascii=False, indent=2))


def _format_size(n: int) -> str:
    size = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024 or unit == "TB":
            return f"{int(size)}{unit}" if unit == "B" else f"{size:.1f}{unit}"
        size /= 1024
    return f"{n}B"


def _print_nodes_table(nodes: List[dict]) -> None:
    if not nodes:
        print("(no online servers)")
        return
    headers = ["NODE_ID", "OS", "USER", "TAGS", "UPTIME", "ADDR"]
    rows = []
    for n in nodes:
        tags = ",".join(n.get("tags", [])) or "-"
        up = f"{n.get('uptime_sec', 0)}s"
        rows.append([
            n.get("node_id", ""),
            n.get("os", ""),
            n.get("user", ""),
            tags,
            up,
            n.get("addr", ""),
        ])
    widths = [max(len(headers[i]), max(len(r[i]) for r in rows)) for i in range(len(headers))]
    fmt = "  ".join(f"{{:<{w}}}" for w in widths)
    print(fmt.format(*headers))
    print("  ".join("-" * w for w in widths))
    for r in rows:
        print(fmt.format(*r))


def _run_shell(client: BridgeClient, initial_node: Optional[str]) -> int:
    current_node = initial_node
    cwds: Dict[str, str] = {}

    if not current_node:
        nodes = client.list_nodes()
        if len(nodes) == 1:
            current_node = nodes[0]["node_id"]
            print(f"[auto-selected only online node: {current_node}]")
        else:
            _print_nodes_table(nodes)
            print("Use `/use <node_id>` to select a server, `/help` for commands.")

    while True:
        cwd_label = cwds.get(current_node or "", "")
        prompt = f"[{current_node or 'no-node'}{':' + cwd_label if cwd_label else ''}]$ "
        try:
            line = input(prompt).strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if not line:
            continue
        if line in ("/exit", "/quit", "exit", "quit"):
            break
        if line == "/help":
            print(
                "Commands:\n"
                "  /nodes [tag]                   List online servers\n"
                "  /use <node_id>                 Select active server\n"
                "  /info                          Show active server info\n"
                "  /cd <dir>                      Set working directory for subsequent commands\n"
                "  /ls [path]                     List files on active server\n"
                "  /upload <local> <remote>       Upload file to active server\n"
                "  /download <remote> <local>     Download file from active server\n"
                "  /ping                          Measure RTT to bridge\n"
                "  /exit                          Quit shell\n"
                "  <any other text>               Execute shell command on active server"
            )
            continue

        if line.startswith("/"):
            parts = shlex.split(line)
            cmd = parts[0]
            try:
                if cmd == "/nodes":
                    tag = parts[1] if len(parts) > 1 else None
                    _print_nodes_table(client.list_nodes(tag=tag))
                elif cmd == "/use":
                    if len(parts) < 2:
                        print("Usage: /use <node_id>")
                    else:
                        current_node = parts[1]
                        info = client.info(current_node)
                        cwds.setdefault(current_node, info.get("cwd", ""))
                        print(f"Switched to '{current_node}' ({info.get('os')}, cwd={cwds[current_node]})")
                elif cmd == "/ping":
                    print(f"pong: {client.ping()} ms")
                elif cmd == "/info":
                    if not current_node:
                        print("No node selected. Use /use <node_id>")
                    else:
                        _print_json(client.info(current_node))
                elif cmd == "/cd":
                    if not current_node:
                        print("No node selected. Use /use <node_id>")
                    elif len(parts) < 2:
                        print(cwds.get(current_node, "(default)"))
                    else:
                        target_dir = parts[1]
                        if not os.path.isabs(target_dir) and cwds.get(current_node):
                            target_dir = os.path.join(cwds[current_node], target_dir)
                        res = client.ls(current_node, target_dir)
                        cwds[current_node] = res["path"]
                        print(f"cwd -> {cwds[current_node]}")
                elif cmd == "/ls":
                    if not current_node:
                        print("No node selected. Use /use <node_id>")
                    else:
                        path = parts[1] if len(parts) > 1 else (cwds.get(current_node) or ".")
                        res = client.ls(current_node, path)
                        for e in res["entries"]:
                            suffix = "/" if e["type"] == "dir" else ""
                            print(f"{e['type']:<5} {_format_size(e['size']):>8}  {e['name']}{suffix}")
                elif cmd == "/upload":
                    if not current_node or len(parts) < 3:
                        print("Usage: /upload <local_path> <remote_path>")
                    else:
                        res = client.upload(current_node, parts[1], parts[2])
                        print(f"Uploaded {_format_size(res['size'])} -> {res['remote_path']} (sha256={res['sha256'][:12]}..., {res['duration_ms']}ms)")
                elif cmd == "/download":
                    if not current_node or len(parts) < 3:
                        print("Usage: /download <remote_path> <local_path>")
                    else:
                        res = client.download(current_node, parts[1], parts[2])
                        print(f"Downloaded {_format_size(res['size'])} -> {res['local_path']} (sha256={res['sha256'][:12]}..., {res['duration_ms']}ms)")
                else:
                    print(f"Unknown command: {cmd}. Type /help")
            except Exception as e:
                print(f"[error] {e}", file=sys.stderr)
            continue

        if not current_node:
            print("No node selected. Run `/nodes` then `/use <node_id>`.", file=sys.stderr)
            continue

        try:
            res = client.exec(current_node, line, cwd=cwds.get(current_node) or None)
            if res["stdout"]:
                sys.stdout.write(res["stdout"])
                if not res["stdout"].endswith("\n"):
                    sys.stdout.write("\n")
            if res["stderr"]:
                sys.stderr.write(res["stderr"])
                if not res["stderr"].endswith("\n"):
                    sys.stderr.write("\n")
            if res["timed_out"]:
                print(f"[timed out after {res['duration_ms']}ms]", file=sys.stderr)
            elif res["exit_code"] != 0:
                print(f"[exit_code={res['exit_code']}]", file=sys.stderr)
        except Exception as e:
            print(f"[error] {e}", file=sys.stderr)
    return 0


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--json", dest="as_json", action="store_true", default=argparse.SUPPRESS,
                        help="Output machine-readable JSON (recommended for AI agents)")

    node_opt = argparse.ArgumentParser(add_help=False)
    node_opt.add_argument("--node", "-n", default=os.environ.get("PYRELAY_NODE", ""),
                          help="Target server node ID (or set $PYRELAY_NODE)")

    p = argparse.ArgumentParser(
        description="pyrelay agent-friendly client CLI",
        parents=[common],
    )
    p.add_argument("--host", default=os.environ.get("PYRELAY_HOST", "127.0.0.1"),
                   help="Bridge host (default: 127.0.0.1 or $PYRELAY_HOST)")
    p.add_argument("--port", type=int, default=int(os.environ.get("PYRELAY_PORT", DEFAULT_PORT)),
                   help=f"Bridge port (default: {DEFAULT_PORT} or $PYRELAY_PORT)")
    p.add_argument("--token", default=os.environ.get("PYRELAY_TOKEN", ""),
                   help="Shared secret token (required, or set $PYRELAY_TOKEN)")
    p.add_argument("--tls", action="store_true", help="Enable TLS transport")
    p.add_argument("--ca-cert", default=None, help="CA cert PEM for verifying bridge TLS")
    p.add_argument("--tls-insecure", action="store_true", help="Skip TLS cert verification")

    sub = p.add_subparsers(dest="action", required=True)

    sp_nodes = sub.add_parser("nodes", parents=[common], help="List online target servers")
    sp_nodes.add_argument("--tag", default=None, help="Filter nodes by tag")

    sub.add_parser("ping", parents=[common], help="Ping the relay bridge")

    sub.add_parser("info", parents=[common, node_opt], help="Get detailed info of a target server")

    sp_ls = sub.add_parser("ls", parents=[common, node_opt], help="List remote directory")
    sp_ls.add_argument("path", nargs="?", default=".", help="Remote path (default: .)")

    sp_exec = sub.add_parser("exec", parents=[common, node_opt], help="Execute shell command on a server")
    sp_exec.add_argument("--cwd", default=None, help="Working directory on remote server")
    sp_exec.add_argument("--timeout", type=float, default=120.0, help="Command timeout in seconds (default: 120)")
    sp_exec.add_argument("--max-output", type=int, default=2 * 1024 * 1024,
                         help="Max stdout/stderr bytes (default: 2097152)")
    sp_exec.add_argument("--env", action="append", default=[], metavar="K=V",
                         help="Extra environment variable (repeatable)")
    sp_exec.add_argument("--stdin-file", default=None, help="Read command stdin from a local file")
    sp_exec.add_argument("cmd", nargs=argparse.REMAINDER, help="Command to execute")

    sp_up = sub.add_parser("upload", parents=[common, node_opt], help="Upload local file to server")
    sp_up.add_argument("local_path", help="Local file path")
    sp_up.add_argument("remote_path", help="Remote destination file path")
    sp_up.add_argument("--no-mkdir", action="store_true", help="Do not create parent directories")
    sp_up.add_argument("--compress", action="store_true", help="Compress chunks with zlib")

    sp_dl = sub.add_parser("download", parents=[common, node_opt], help="Download file from server")
    sp_dl.add_argument("remote_path", help="Remote file path")
    sp_dl.add_argument("local_path", help="Local destination file path")
    sp_dl.add_argument("--compress", action="store_true", help="Compress chunks with zlib")

    sub.add_parser("shell", parents=[common, node_opt], help="Start interactive multi-server shell")

    return p


def main() -> None:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass

    parser = build_parser()
    args = parser.parse_args()
    as_json = bool(getattr(args, "as_json", False))

    if not args.token:
        msg = "Missing --token (or set $PYRELAY_TOKEN)"
        if as_json:
            _print_json({"ok": False, "error": msg})
        else:
            print(f"Error: {msg}", file=sys.stderr)
        sys.exit(2)

    client = BridgeClient(
        host=args.host,
        port=args.port,
        token=args.token,
        use_tls=args.tls,
        ca_cert=args.ca_cert,
        tls_insecure=args.tls_insecure,
    )

    try:
        with client:
            if args.action == "ping":
                rtt = client.ping()
                if as_json:
                    _print_json({"ok": True, "rtt_ms": rtt})
                else:
                    print(f"pong ({rtt} ms)")
                sys.exit(0)

            if args.action == "nodes":
                nodes = client.list_nodes(tag=args.tag)
                if as_json:
                    _print_json({"ok": True, "count": len(nodes), "nodes": nodes})
                else:
                    _print_nodes_table(nodes)
                sys.exit(0)

            if args.action == "shell":
                sys.exit(_run_shell(client, args.node or None))

            # Actions below require --node
            node = args.node
            if not node:
                raise BridgeError("missing --node (or set $PYRELAY_NODE). Run `nodes` to see online servers.")

            if args.action == "info":
                info = client.info(node)
                _print_json({"ok": True, "node": node, "info": info} if as_json else info)
                sys.exit(0)

            if args.action == "ls":
                res = client.ls(node, args.path)
                if as_json:
                    _print_json(res)
                else:
                    for e in res["entries"]:
                        suffix = "/" if e["type"] == "dir" else ""
                        print(f"{e['type']:<5} {_format_size(e['size']):>8}  {e['name']}{suffix}")
                sys.exit(0)

            if args.action == "exec":
                cmd_parts = args.cmd
                if cmd_parts and cmd_parts[0] == "--":
                    cmd_parts = cmd_parts[1:]
                if not cmd_parts:
                    raise BridgeError("empty command")
                if len(cmd_parts) == 1:
                    cmd_str = cmd_parts[0].strip()
                    argv_list = None
                else:
                    cmd_str = " ".join(shlex.quote(p) for p in cmd_parts)
                    argv_list = cmd_parts
                if not cmd_str:
                    raise BridgeError("empty command")
                env_dict = {}
                for item in args.env:
                    if "=" not in item:
                        raise BridgeError(f"invalid --env format (expected K=V): {item}")
                    k, v = item.split("=", 1)
                    env_dict[k] = v
                stdin_data = b""
                if args.stdin_file:
                    with open(args.stdin_file, "rb") as f:
                        stdin_data = f.read()
                res = client.exec(
                    node=node,
                    cmd=cmd_str,
                    cwd=args.cwd,
                    timeout=args.timeout,
                    env=env_dict or None,
                    stdin_data=stdin_data,
                    max_output=args.max_output,
                    argv=argv_list,
                )
                if as_json:
                    _print_json(res)
                else:
                    if res["stdout"]:
                        sys.stdout.write(res["stdout"])
                    if res["stderr"]:
                        sys.stderr.write(res["stderr"])
                sys.exit(0 if res["ok"] else (res["exit_code"] or 1))

            if args.action == "upload":
                res = client.upload(
                    node=node,
                    local_path=args.local_path,
                    remote_path=args.remote_path,
                    mkdir=not args.no_mkdir,
                    compress=args.compress,
                )
                if as_json:
                    _print_json(res)
                else:
                    print(
                        f"Uploaded {_format_size(res['size'])} -> {res['node']}:{res['remote_path']} "
                        f"(sha256={res['sha256'][:12]}..., {res['duration_ms']}ms)"
                    )
                sys.exit(0)

            if args.action == "download":
                res = client.download(
                    node=node,
                    remote_path=args.remote_path,
                    local_path=args.local_path,
                    compress=args.compress,
                )
                if as_json:
                    _print_json(res)
                else:
                    print(
                        f"Downloaded {_format_size(res['size'])} -> {res['local_path']} "
                        f"(sha256={res['sha256'][:12]}..., {res['duration_ms']}ms)"
                    )
                sys.exit(0)

    except Exception as e:
        if as_json:
            _print_json({"ok": False, "error": str(e)})
        else:
            print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
