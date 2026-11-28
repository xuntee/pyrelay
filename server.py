#!/usr/bin/env python3
"""
pyrelay - Target Agent Server (server.py)

A single-file, zero-dependency target server script.
Drop this single file onto any remote Linux / macOS / Windows host and run it
to securely expose shell execution and file transfer through bridge.py.

Features:
  - Single standalone file, Python 3.7+ stdlib only (no pip install)
  - Mutual HMAC-SHA256 auth + per-session HKDF/SHA256-CTR/Encrypt-then-MAC
  - Optional TLS 1.2/1.3 (--tls / --ca-cert / --tls-insecure)
  - Automatic reconnect with exponential backoff + heartbeat keepalive
  - Structured command execution (timeout, process-tree kill, cwd, stdin, output cap)
  - Chunked streaming file upload/download with SHA-256 verification & atomic writes
  - Optional security restrictions (--allowed-root, --read-only, --disable-exec)
"""

import argparse
import getpass
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import platform
import re
import secrets
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import zlib
from typing import Dict, Optional, Tuple

PROTOCOL_VERSION = 1
MAX_FRAME_SIZE = 16 * 1024 * 1024  # 16 MiB
CHUNK_SIZE = 256 * 1024            # 256 KiB
DEFAULT_PORT = 9981
DEFAULT_CMD_TIMEOUT = 120
DEFAULT_MAX_OUTPUT = 2 * 1024 * 1024  # 2 MiB

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
log = logging.getLogger("server")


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
    """Perform mutual HMAC challenge-response handshake from peer (server/client) side."""
    hello = _recv_raw_json(sock)
    if hello.get("v") != PROTOCOL_VERSION or hello.get("type") != "hello":
        raise ValueError(f"unexpected hello: {hello}")
    s_nonce = bytes.fromhex(hello["nonce"])
    if len(s_nonce) != 32:
        raise ValueError("invalid server nonce")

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
# Upload State & Sandbox Helpers
# ---------------------------------------------------------------------------

class UploadState:
    def __init__(self, target_path: str, tmp_path: str, file_obj, expected_sha256: str, compress: bool):
        self.target_path = target_path
        self.tmp_path = tmp_path
        self.file_obj = file_obj
        self.hasher = hashlib.sha256()
        self.expected_sha256 = expected_sha256
        self.compress = compress
        self.bytes_written = 0

    def abort(self) -> None:
        try:
            self.file_obj.close()
        except Exception:
            pass
        try:
            if os.path.exists(self.tmp_path):
                os.remove(self.tmp_path)
        except Exception:
            pass


def _kill_process_tree(proc: subprocess.Popen) -> None:
    try:
        if os.name == "nt":
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
            )
        else:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Target Agent Server
# ---------------------------------------------------------------------------

class AgentServer:
    def __init__(
        self,
        host: str,
        port: int,
        token: str,
        name: Optional[str] = None,
        tags: Optional[list] = None,
        replace: bool = True,
        allowed_root: Optional[str] = None,
        readonly: bool = False,
        disable_exec: bool = False,
        use_tls: bool = False,
        ca_cert: Optional[str] = None,
        tls_insecure: bool = False,
        heartbeat_interval: float = 20.0,
    ):
        self.host = host
        self.port = port
        self.token = token
        self.name = name or socket.gethostname()
        self.tags = tags or []
        self.replace = replace
        self.allowed_root = os.path.realpath(allowed_root) if allowed_root else None
        self.readonly = readonly
        self.disable_exec = disable_exec or readonly
        self.use_tls = use_tls
        self.ca_cert = ca_cert
        self.tls_insecure = tls_insecure
        self.heartbeat_interval = heartbeat_interval

        self.started_at = time.time()
        self._stop_event = threading.Event()
        self._channel: Optional[SecureChannel] = None
        self._uploads: Dict[Tuple[str, str], UploadState] = {}
        self._uploads_lock = threading.Lock()

        if self.allowed_root:
            os.makedirs(self.allowed_root, exist_ok=True)
            self.default_cwd = self.allowed_root
        else:
            self.default_cwd = os.getcwd()

    def _resolve_path(self, path: str, base_cwd: Optional[str] = None) -> str:
        base = base_cwd or self.default_cwd
        expanded = os.path.expanduser(path)
        if not os.path.isabs(expanded):
            expanded = os.path.join(base, expanded)
        resolved = os.path.realpath(expanded)
        if self.allowed_root:
            root = self.allowed_root
            if resolved != root and not resolved.startswith(root + os.sep):
                raise PermissionError(f"path '{path}' is outside allowed root '{root}'")
        return resolved

    def _build_meta(self) -> dict:
        try:
            user = getpass.getuser()
        except Exception:
            user = os.environ.get("USER") or os.environ.get("USERNAME") or "unknown"
        return {
            "name": self.name,
            "hostname": socket.gethostname(),
            "os": f"{platform.system()} {platform.release()}",
            "arch": platform.machine(),
            "user": user,
            "cwd": self.default_cwd,
            "tags": self.tags,
            "python": platform.python_version(),
            "readonly": self.readonly,
            "disable_exec": self.disable_exec,
            "allowed_root": self.allowed_root or "",
            "replace": self.replace,
        }

    def _connect_once(self) -> Tuple[SecureChannel, str]:
        raw_sock = socket.create_connection((self.host, self.port), timeout=15.0)
        sock: socket.socket = raw_sock
        try:
            if self.use_tls:
                ctx = ssl.create_default_context(cafile=self.ca_cert)
                if self.tls_insecure:
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                sock = ctx.wrap_socket(raw_sock, server_hostname=self.host)
            channel, node_id = peer_handshake(sock, self.token, "server", self._build_meta())
            sock.settimeout(None)
            return channel, node_id
        except Exception:
            try:
                sock.close()
            except OSError:
                pass
            raise

    def run_forever(self) -> None:
        backoff = 1.0
        while not self._stop_event.is_set():
            channel = None
            hb_stop = threading.Event()
            try:
                log.info("Connecting to bridge %s:%d as '%s'...", self.host, self.port, self.name)
                channel, node_id = self._connect_once()
                self._channel = channel
                backoff = 1.0
                log.info("Connected & registered as node '%s'", node_id)

                hb_thread = threading.Thread(
                    target=self._heartbeat_loop, args=(channel, hb_stop), daemon=True
                )
                hb_thread.start()

                self._recv_loop(channel, node_id)
            except PermissionError as e:
                log.error("Authentication error: %s", e)
                if self._stop_event.wait(min(backoff, 30.0)):
                    break
                backoff = min(backoff * 2, 30.0)
            except Exception as e:
                if not self._stop_event.is_set():
                    log.warning("Disconnected (%s). Reconnecting in %.1fs...", e, backoff)
                    if self._stop_event.wait(backoff):
                        break
                    backoff = min(backoff * 2, 30.0)
            finally:
                hb_stop.set()
                self._cleanup_uploads()
                if channel:
                    channel.close()
                self._channel = None

    def stop(self) -> None:
        self._stop_event.set()
        if self._channel:
            self._channel.close()

    def _heartbeat_loop(self, channel: SecureChannel, stop_evt: threading.Event) -> None:
        while not stop_evt.wait(self.heartbeat_interval):
            try:
                channel.send_frame({"type": "ping", "ts": time.time()})
            except Exception:
                channel.close()
                break

    def _cleanup_uploads(self) -> None:
        with self._uploads_lock:
            for st in self._uploads.values():
                st.abort()
            self._uploads.clear()

    def _recv_loop(self, channel: SecureChannel, node_id: str) -> None:
        while not self._stop_event.is_set():
            header, body = channel.recv_frame()
            mtype = header.get("type")
            if mtype == "pong":
                continue
            if mtype == "ping":
                channel.send_frame({"type": "pong", "ts": header.get("ts")})
                continue

            if mtype == "exec":
                t = threading.Thread(
                    target=self._handle_exec, args=(channel, node_id, header, body), daemon=True
                )
                t.start()
            elif mtype == "info":
                self._handle_info(channel, node_id, header)
            elif mtype == "ls":
                self._handle_ls(channel, node_id, header)
            elif mtype == "upload_start":
                self._handle_upload_start(channel, node_id, header)
            elif mtype == "upload_chunk":
                self._handle_upload_chunk(channel, node_id, header, body)
            elif mtype == "upload_end":
                self._handle_upload_end(channel, node_id, header)
            elif mtype == "download_start":
                t = threading.Thread(
                    target=self._handle_download, args=(channel, node_id, header), daemon=True
                )
                t.start()
            else:
                self._send_error(channel, node_id, header, f"unsupported request type: {mtype}")

    def _send_error(self, channel: SecureChannel, node_id: str, req_hdr: dict, msg: str) -> None:
        try:
            channel.send_frame(
                {
                    "type": "error",
                    "req_id": req_hdr.get("req_id"),
                    "client_id": req_hdr.get("client_id"),
                    "node": node_id,
                    "ok": False,
                    "error": msg,
                    "final": True,
                }
            )
        except Exception:
            pass

    # --- Handlers ---

    def _handle_info(self, channel: SecureChannel, node_id: str, header: dict) -> None:
        info = self._build_meta()
        info["node_id"] = node_id
        info["uptime_sec"] = int(time.time() - self.started_at)
        channel.send_frame(
            {
                "type": "info_resp",
                "req_id": header.get("req_id"),
                "client_id": header.get("client_id"),
                "node": node_id,
                "ok": True,
                "info": info,
                "final": True,
            }
        )

    def _handle_ls(self, channel: SecureChannel, node_id: str, header: dict) -> None:
        try:
            req_path = header.get("path") or "."
            resolved = self._resolve_path(req_path)
            if not os.path.exists(resolved):
                raise FileNotFoundError(f"path not found: {req_path}")
            entries = []
            if os.path.isdir(resolved):
                for entry in sorted(os.scandir(resolved), key=lambda e: e.name):
                    try:
                        st = entry.stat(follow_symlinks=False)
                        etype = "dir" if entry.is_dir(follow_symlinks=False) else (
                            "link" if entry.is_symlink() else "file"
                        )
                        entries.append({
                            "name": entry.name,
                            "type": etype,
                            "size": st.st_size,
                            "mtime": int(st.st_mtime),
                        })
                    except OSError:
                        entries.append({"name": entry.name, "type": "unknown", "size": 0, "mtime": 0})
            else:
                st = os.stat(resolved)
                entries.append({
                    "name": os.path.basename(resolved),
                    "type": "file",
                    "size": st.st_size,
                    "mtime": int(st.st_mtime),
                })
            channel.send_frame(
                {
                    "type": "ls_resp",
                    "req_id": header.get("req_id"),
                    "client_id": header.get("client_id"),
                    "node": node_id,
                    "ok": True,
                    "path": resolved,
                    "entries": entries,
                    "final": True,
                }
            )
        except Exception as e:
            self._send_error(channel, node_id, header, str(e))

    def _handle_exec(self, channel: SecureChannel, node_id: str, header: dict, body: bytes) -> None:
        req_id = header.get("req_id")
        client_id = header.get("client_id")
        if self.disable_exec:
            self._send_error(channel, node_id, header, "command execution is disabled on this server")
            return

        cmd = header.get("cmd", "")
        argv = header.get("argv")
        use_argv = isinstance(argv, list) and len(argv) > 0 and all(isinstance(a, str) for a in argv)
        if not use_argv and (not isinstance(cmd, str) or not cmd.strip()):
            self._send_error(channel, node_id, header, "empty command")
            return

        timeout = float(header.get("timeout") or DEFAULT_CMD_TIMEOUT)
        max_output = int(header.get("max_output") or DEFAULT_MAX_OUTPUT)
        req_cwd = header.get("cwd")
        extra_env = header.get("env")

        try:
            cwd = self._resolve_path(req_cwd) if req_cwd else self.default_cwd
            if not os.path.isdir(cwd):
                raise FileNotFoundError(f"cwd does not exist: {cwd}")
        except Exception as e:
            self._send_error(channel, node_id, header, str(e))
            return

        env = os.environ.copy()
        if isinstance(extra_env, dict):
            for k, v in extra_env.items():
                env[str(k)] = str(v)

        t0 = time.monotonic()
        timed_out = False
        popen_kwargs = {
            "shell": not use_argv,
            "cwd": cwd,
            "env": env,
            "stdin": subprocess.PIPE if body else subprocess.DEVNULL,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
        }
        if os.name != "nt":
            popen_kwargs["start_new_session"] = True

        try:
            proc = subprocess.Popen(argv if use_argv else cmd, **popen_kwargs)
            try:
                out_bytes, err_bytes = proc.communicate(
                    input=body if body else None, timeout=timeout
                )
            except subprocess.TimeoutExpired:
                timed_out = True
                _kill_process_tree(proc)
                try:
                    out_bytes, err_bytes = proc.communicate(timeout=5)
                except Exception:
                    out_bytes, err_bytes = b"", b""
            exit_code = proc.returncode if proc.returncode is not None else -1
        except Exception as e:
            self._send_error(channel, node_id, header, f"exec failed: {e}")
            return

        duration_ms = int((time.monotonic() - t0) * 1000)
        truncated = False
        if len(out_bytes) > max_output:
            out_bytes = out_bytes[:max_output]
            truncated = True
        if len(err_bytes) > max_output:
            err_bytes = err_bytes[:max_output]
            truncated = True

        # Decode with UTF-8 fallback for cross-platform safety (e.g. Windows GBK/UTF-8)
        def _decode(b: bytes) -> str:
            try:
                return b.decode("utf-8")
            except UnicodeDecodeError:
                return b.decode(sys.getdefaultencoding(), errors="replace")

        channel.send_frame(
            {
                "type": "exec_resp",
                "req_id": req_id,
                "client_id": client_id,
                "node": node_id,
                "ok": (exit_code == 0 and not timed_out),
                "exit_code": exit_code,
                "stdout": _decode(out_bytes),
                "stderr": _decode(err_bytes),
                "cwd": cwd,
                "duration_ms": duration_ms,
                "timed_out": timed_out,
                "truncated": truncated,
                "final": True,
            }
        )

    def _handle_upload_start(self, channel: SecureChannel, node_id: str, header: dict) -> None:
        if self.readonly:
            self._send_error(channel, node_id, header, "server is in read-only mode")
            return
        req_id = header.get("req_id", "")
        client_id = header.get("client_id", "")
        remote_path = header.get("path", "")
        mkdir = bool(header.get("mkdir", True))
        expected_sha = str(header.get("sha256", "")).lower()
        compress = bool(header.get("compress", False))

        try:
            if not remote_path:
                raise ValueError("missing remote path")
            target = self._resolve_path(remote_path)
            parent = os.path.dirname(target)
            if mkdir and parent:
                os.makedirs(parent, exist_ok=True)
            if not os.path.isdir(parent):
                raise FileNotFoundError(f"parent directory does not exist: {parent}")

            fd, tmp_path = tempfile.mkstemp(prefix=".pyrelay_tmp_", dir=parent)
            fobj = os.fdopen(fd, "wb")
            state = UploadState(target, tmp_path, fobj, expected_sha, compress)
            with self._uploads_lock:
                old = self._uploads.pop((client_id, req_id), None)
                if old:
                    old.abort()
                self._uploads[(client_id, req_id)] = state

            channel.send_frame(
                {
                    "type": "upload_ack",
                    "req_id": req_id,
                    "client_id": client_id,
                    "node": node_id,
                    "ok": True,
                    "path": target,
                    "final": False,
                }
            )
        except Exception as e:
            self._send_error(channel, node_id, header, str(e))

    def _handle_upload_chunk(self, channel: SecureChannel, node_id: str, header: dict, body: bytes) -> None:
        key = (header.get("client_id", ""), header.get("req_id", ""))
        with self._uploads_lock:
            state = self._uploads.get(key)
        if state is None:
            self._send_error(channel, node_id, header, "no active upload for req_id")
            return
        try:
            data = zlib.decompress(body) if (state.compress and body) else body
            state.file_obj.write(data)
            state.hasher.update(data)
            state.bytes_written += len(data)
        except Exception as e:
            with self._uploads_lock:
                self._uploads.pop(key, None)
            state.abort()
            self._send_error(channel, node_id, header, f"upload write failed: {e}")

    def _handle_upload_end(self, channel: SecureChannel, node_id: str, header: dict) -> None:
        req_id = header.get("req_id", "")
        client_id = header.get("client_id", "")
        key = (client_id, req_id)
        with self._uploads_lock:
            state = self._uploads.pop(key, None)
        if state is None:
            self._send_error(channel, node_id, header, "no active upload for req_id")
            return
        try:
            state.file_obj.flush()
            state.file_obj.close()
            actual_sha = state.hasher.hexdigest()
            if state.expected_sha256 and actual_sha != state.expected_sha256:
                state.abort()
                raise ValueError(
                    f"sha256 mismatch: expected {state.expected_sha256}, got {actual_sha}"
                )
            os.replace(state.tmp_path, state.target_path)
            channel.send_frame(
                {
                    "type": "upload_resp",
                    "req_id": req_id,
                    "client_id": client_id,
                    "node": node_id,
                    "ok": True,
                    "path": state.target_path,
                    "size": state.bytes_written,
                    "sha256": actual_sha,
                    "final": True,
                }
            )
        except Exception as e:
            state.abort()
            self._send_error(channel, node_id, header, str(e))

    def _handle_download(self, channel: SecureChannel, node_id: str, header: dict) -> None:
        req_id = header.get("req_id", "")
        client_id = header.get("client_id", "")
        remote_path = header.get("path", "")
        compress = bool(header.get("compress", False))

        try:
            if not remote_path:
                raise ValueError("missing remote path")
            target = self._resolve_path(remote_path)
            if not os.path.isfile(target):
                raise FileNotFoundError(f"file not found: {remote_path}")
            total_size = os.path.getsize(target)
            hasher = hashlib.sha256()
            seq = 0
            with open(target, "rb") as f:
                while True:
                    chunk = f.read(CHUNK_SIZE)
                    if not chunk:
                        break
                    hasher.update(chunk)
                    payload = zlib.compress(chunk, level=1) if compress else chunk
                    channel.send_frame(
                        {
                            "type": "download_chunk",
                            "req_id": req_id,
                            "client_id": client_id,
                            "node": node_id,
                            "seq": seq,
                            "compress": compress,
                            "total_size": total_size,
                            "final": False,
                        },
                        payload,
                    )
                    seq += 1

            channel.send_frame(
                {
                    "type": "download_end",
                    "req_id": req_id,
                    "client_id": client_id,
                    "node": node_id,
                    "ok": True,
                    "path": target,
                    "size": total_size,
                    "sha256": hasher.hexdigest(),
                    "final": True,
                }
            )
        except Exception as e:
            self._send_error(channel, node_id, header, str(e))


_DOMAIN_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")


def parse_host_port(raw_host: str, default_port: int) -> Tuple[str, int]:
    """Parse 'host', 'host:port', or '[ipv6]:port' into (host, port)."""
    s = (raw_host or "").strip()
    if not s:
        raise ValueError("host cannot be empty")
    port = default_port
    if s.startswith("["):
        end = s.find("]")
        if end == -1:
            raise ValueError(f"invalid IPv6 host syntax: {raw_host!r}")
        host = s[1:end]
        rest = s[end + 1:]
        if rest:
            if not rest.startswith(":"):
                raise ValueError(f"invalid host:port syntax: {raw_host!r}")
            port = int(rest[1:])
    elif s.count(":") == 1:
        host, port_str = s.rsplit(":", 1)
        if not port_str.isdigit():
            raise ValueError(f"invalid port in host: {raw_host!r}")
        port = int(port_str)
    else:
        host = s

    if not (1 <= port <= 65535):
        raise ValueError(f"port out of range (1-65535): {port}")
    return host, port


def validate_host(host: str) -> str:
    """Validate that host is a valid IPv4/IPv6 address, 'localhost', or domain name."""
    h = (host or "").strip()
    if not h or len(h) > 253:
        raise ValueError(f"invalid host (must be valid IP or domain): {host!r}")
    try:
        ipaddress.ip_address(h)
        return h
    except ValueError:
        pass
    if h.lower() == "localhost":
        return h
    labels = h.rstrip(".").split(".")
    if len(labels) < 2:
        raise ValueError(f"invalid host (must be valid IP or domain): {host!r}")
    if not all(_DOMAIN_LABEL_RE.match(lbl) for lbl in labels):
        raise ValueError(f"invalid host (must be valid IP or domain): {host!r}")
    # Reject numeric-only pseudo-domains like 999.999.1.1
    if not any("a" <= c.lower() <= "z" for c in labels[-1]):
        raise ValueError(f"invalid host (invalid IP or domain TLD): {host!r}")
    return h


def validate_token(token: str) -> str:
    """Validate token: length > 8, no whitespace, and must contain letter + digit + special char."""
    if not token:
        raise ValueError("missing token (pass positional TOKEN, --token, or set $PYRELAY_TOKEN)")
    if len(token) <= 8:
        raise ValueError(f"weak token: length must be > 8 (got {len(token)})")
    if any(c.isspace() for c in token):
        raise ValueError("invalid token: must not contain whitespace")
    has_letter = any(("a" <= c <= "z") or ("A" <= c <= "Z") for c in token)
    has_digit = any("0" <= c <= "9" for c in token)
    has_special = any((not c.isalnum()) and (not c.isspace()) for c in token)
    missing = []
    if not has_letter:
        missing.append("letter")
    if not has_digit:
        missing.append("digit")
    if not has_special:
        missing.append("special symbol")
    if missing:
        raise ValueError(f"weak token: must contain letter + digit + special symbol (missing: {', '.join(missing)})")
    return token


def parse_args(argv=None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="pyrelay standalone target agent server",
        epilog=(
            "Shorthand examples:\n"
            "  python3 server.py 1.2.3.4 MyToken@2026 gpu-01\n"
            "  python3 server.py bridge.example.com MyToken@2026\n"
            "  python3 server.py bridge.example.com:9982 MyToken@2026"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("pos_host", nargs="?", default=None, metavar="HOST[:PORT]",
                   help="Bridge IP or domain (optional shorthand, e.g. 1.2.3.4 or bridge.example.com)")
    p.add_argument("pos_token", nargs="?", default=None, metavar="TOKEN",
                   help="Shared secret token (length > 8, letter + digit + special symbol)")
    p.add_argument("pos_name", nargs="?", default=None, metavar="NAME",
                   help="Node name (optional; defaults to system hostname)")

    p.add_argument("--host", default=None,
                   help="Bridge host (default: $PYRELAY_HOST or 127.0.0.1)")
    p.add_argument("--port", type=int, default=None,
                   help=f"Bridge port (default: $PYRELAY_PORT or {DEFAULT_PORT})")
    p.add_argument("--token", default=None,
                   help="Shared secret token (or positional TOKEN / $PYRELAY_TOKEN)")
    p.add_argument("--name", default=None,
                   help="Unique node name for this server (default: positional NAME / $PYRELAY_NAME / hostname)")
    p.add_argument("--tags", default=os.environ.get("PYRELAY_TAGS", ""),
                   help="Comma-separated tags (e.g. gpu,prod,linux)")
    p.add_argument("--no-replace", action="store_true",
                   help="Fail if another server with the same --name is already online")
    p.add_argument("--allowed-root", default=None,
                   help="Restrict file operations and command cwd to this directory")
    p.add_argument("--read-only", action="store_true",
                   help="Disable command execution and file uploads (downloads & ls only)")
    p.add_argument("--disable-exec", action="store_true",
                   help="Disable shell command execution (allow file transfer only)")
    p.add_argument("--tls", action="store_true", help="Enable TLS transport")
    p.add_argument("--ca-cert", default=None, help="CA certificate PEM for verifying bridge TLS")
    p.add_argument("--tls-insecure", action="store_true",
                   help="Skip TLS certificate verification (for self-signed certs)")
    p.add_argument("--heartbeat", type=float, default=20.0,
                   help="Heartbeat interval in seconds (default: 20)")
    p.add_argument("--debug", action="store_true", help="Enable debug logging")

    args = p.parse_args(argv)
    default_port = args.port if args.port is not None else int(os.environ.get("PYRELAY_PORT", DEFAULT_PORT))
    raw_host = args.host or args.pos_host or os.environ.get("PYRELAY_HOST") or "127.0.0.1"
    host, parsed_port = parse_host_port(raw_host, default_port)
    args.host = validate_host(host)
    args.port = args.port if args.port is not None else parsed_port
    args.token = validate_token(args.token or args.pos_token or os.environ.get("PYRELAY_TOKEN", ""))
    args.name = (args.name or args.pos_name or os.environ.get("PYRELAY_NAME", "")).strip() or socket.gethostname()
    return args


def main() -> None:
    try:
        args = parse_args()
    except ValueError as e:
        log.error("Invalid arguments: %s", e)
        sys.exit(2)

    if args.debug:
        log.setLevel(logging.DEBUG)

    tags = [t.strip() for t in args.tags.split(",") if t.strip()]
    srv = AgentServer(
        host=args.host,
        port=args.port,
        token=args.token,
        name=args.name,
        tags=tags,
        replace=not args.no_replace,
        allowed_root=args.allowed_root,
        readonly=args.read_only,
        disable_exec=args.disable_exec,
        use_tls=args.tls,
        ca_cert=args.ca_cert,
        tls_insecure=args.tls_insecure,
        heartbeat_interval=args.heartbeat,
    )

    def _sig_handler(signum, _frame):
        log.info("Received signal %d, shutting down...", signum)
        srv.stop()

    signal.signal(signal.SIGINT, _sig_handler)
    signal.signal(signal.SIGTERM, _sig_handler)

    srv.run_forever()


if __name__ == "__main__":
    main()
