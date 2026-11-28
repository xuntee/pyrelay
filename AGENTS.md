# AGENTS.md — AI Agent Operating Manual for `pyrelay`

This document is written for **AI Agents**. Once you have cloned this repository and received the bridge **host (IP/domain)**, **port** (default `9981`), and **token** from the user, follow these instructions to discover and operate remote servers via `client.py`.

---

## 0. Environment & Prerequisites

- **Dependencies**: None. `client.py` uses Python 3.7+ standard library only. Do **NOT** run `pip install`.
- **Entrypoint**: `client.py` (in the repository root).
- **Never** run `client.py shell` — that is an interactive REPL for humans. Always use non-interactive subcommands with `--json`.

### Configure Connection via Environment Variables

Set these once in your shell session so you do not need to repeat flags on every call:

**Linux / macOS (bash/zsh):**
```bash
export PYRELAY_HOST="<BRIDGE_IP>"
export PYRELAY_PORT="9981"          # change if user gave another port
export PYRELAY_TOKEN="<TOKEN>"
```

**Windows (PowerShell):**
```powershell
$env:PYRELAY_HOST = "<BRIDGE_IP>"
$env:PYRELAY_PORT = "9981"
$env:PYRELAY_TOKEN = "<TOKEN>"
```

> If the user specifies TLS, add `--tls` (and `--ca-cert <path>` or `--tls-insecure` for self-signed certs) before the subcommand.
> **Security**: Never print or log `$PYRELAY_TOKEN` in user-facing output unless explicitly asked.

---

## 1. Standard Operating Workflow

### Step 1: Verify Connectivity & Discover Online Servers

Always start by listing online servers:

```bash
python3 client.py nodes --json
```

Example output:
```json
{
  "ok": true,
  "count": 2,
  "nodes": [
    {
      "node_id": "gpu-01",
      "addr": "10.0.0.5:54321",
      "hostname": "dev-gpu",
      "os": "Linux 6.1.0",
      "arch": "x86_64",
      "user": "ubuntu",
      "cwd": "/workspace",
      "tags": ["gpu", "linux"],
      "readonly": false,
      "allowed_root": "",
      "python": "3.10.12",
      "connected_at": 1732780000,
      "uptime_sec": 3600,
      "last_seen_sec": 2.4
    }
  ]
}
```

Inspect these fields before acting:
- `node_id`: Pass this to `--node <node_id>` (or set `PYRELAY_NODE`).
- `os`: Determines whether to use Linux/macOS shell commands or Windows commands.
- `cwd`: Default working directory on that server.
- `readonly`: If `true`, `exec` and `upload` are forbidden; only `ls`, `info`, and `download` are allowed.
- `allowed_root`: If non-empty, all paths (`--cwd`, `ls`, `upload`, `download`) must stay inside this directory.

You can filter by tag:
```bash
python3 client.py nodes --tag gpu --json
```

### Step 2: Run Commands on a Target Server (`exec`)

Always put `--` before the remote command so flags like `-la` or `-c` are not parsed by `client.py`:

```bash
python3 client.py exec --node <NODE_ID> --timeout 30 --json -- ls -la
```

With explicit working directory and environment variables:
```bash
python3 client.py exec --node <NODE_ID> --cwd /workspace --env FOO=bar --timeout 60 --json -- python3 script.py
```

Pass stdin from a local file:
```bash
python3 client.py exec --node <NODE_ID> --stdin-file ./input.txt --json -- cat
```

Example output:
```json
{
  "ok": true,
  "node": "gpu-01",
  "exit_code": 0,
  "stdout": "...",
  "stderr": "...",
  "cwd": "/workspace",
  "duration_ms": 48,
  "timed_out": false,
  "truncated": false
}
```

### Step 3: Browse Remote Files (`ls` / `info`)

```bash
python3 client.py ls --node <NODE_ID> /workspace --json
python3 client.py info --node <NODE_ID> --json
```

`ls` returns structured entries: `[{"name": "...", "type": "file|dir|link", "size": 123, "mtime": 1732780000}]`.

### Step 4: Transfer Files (`upload` / `download`)

Both directions use chunked streaming with automatic **SHA-256 verification** and atomic file replacement. Use `--compress` for text, logs, code, or JSON.

**Upload (Local -> Remote):**
```bash
python3 client.py upload --node <NODE_ID> ./local_file.py /remote/path/file.py --compress --json
```
- Parent directories on the remote server are created automatically (disable with `--no-mkdir`).

**Download (Remote -> Local):**
```bash
python3 client.py download --node <NODE_ID> /remote/path/result.log ./result.log --compress --json
```

---

## 2. Critical Rules for AI Agents

1. **Always use `--json`**: Every command supports `--json` (before or after the subcommand) and returns `{"ok": true|false, ...}`.
2. **Always use `--` before remote commands**: e.g. `python3 client.py exec --node gpu-01 --json -- grep -rn "error" /var/log`.
3. **`cd` does NOT persist between `exec` calls**: Each `exec` runs in a fresh subprocess. Use `--cwd <dir>` instead of running `cd` in a prior call.
4. **Never run interactive/blocking commands**: Commands like `vim`, `top`, `htop`, `tail -f`, `ssh`, or prompts waiting for stdin will hang until timeout. Use non-interactive equivalents (`top -bn1`, `tail -n 200`, `yes | ...`, or `--stdin-file`).
5. **Always set reasonable `--timeout`**: Default is `120`s. Use `--timeout 15` or `--timeout 30` for quick inspections; increase for builds/training. On timeout, the server kills the process tree and returns `"timed_out": true`.
6. **Watch for `"truncated": true`**: Default `--max-output` is `2097152` bytes (2 MiB). If output is truncated, narrow the command (`head`/`tail`/`grep`) or `download` the file to inspect locally.
7. **Prefer `upload`/`download` over `echo`/`cat` for large or binary files**: Faster, binary-safe, and SHA-256 verified.
8. **Check exit codes**: `client.py` exits with `0` on success, the remote command's exit code on `exec` failure, or `1`/`2` on transport/auth/usage error.
9. **Windows PowerShell quoting tip**: When running multiline or nested-quote remote commands from Windows PowerShell (e.g. `exec -- bash -c '...'`), Windows argument quoting rules can mangle quotes before `client.py` receives them. Prefer passing a script via stdin:
   - CLI: `python client.py exec --node <NODE_ID> --stdin-file ./script.sh --json -- bash`
   - SDK: `c.exec(node, "bash", stdin_data=b"...\n")`

---

## 3. Command Quick Reference

| Action | Command |
|---|---|
| Ping bridge | `python3 client.py ping --json` |
| List online servers | `python3 client.py nodes [--tag <tag>] --json` |
| Inspect server | `python3 client.py info --node <id> --json` |
| List remote dir | `python3 client.py ls --node <id> [path] --json` |
| Execute command | `python3 client.py exec --node <id> [--cwd <dir>] [--timeout <sec>] [--env K=V] [--max-output <bytes>] [--stdin-file <file>] --json -- <cmd>` |
| Upload file | `python3 client.py upload --node <id> <local> <remote> [--compress] [--no-mkdir] --json` |
| Download file | `python3 client.py download --node <id> <remote> <local> [--compress] --json` |

---

## 4. Python SDK (For Multi-Step Automation)

When running many operations in sequence, importing `BridgeClient` reuses a single authenticated encrypted connection:

```python
import os
from client import BridgeClient, BridgeError

with BridgeClient(
    host=os.environ["PYRELAY_HOST"],
    port=int(os.environ.get("PYRELAY_PORT", 9981)),
    token=os.environ["PYRELAY_TOKEN"],
) as c:
    nodes = c.list_nodes()  # returns list[dict], NOT {"ok": True, "nodes": [...]}
    res = c.exec("gpu-01", "uname -a", cwd="/workspace", timeout=15)
    # For multiline / nested-quote scripts (especially from Windows), pass via stdin_data:
    res2 = c.exec("gpu-01", "bash", stdin_data=b"set -e\necho 'hello'\n", timeout=30)
    c.upload("gpu-01", "./job.py", "/workspace/job.py", compress=True)
    c.download("gpu-01", "/workspace/out.json", "./out.json", compress=True)
```

### SDK Return Value Reference (Important Differences from CLI `--json`)

> **Note**: Unlike CLI `--json` (which wraps every response in `{"ok": true, ...}`), `list_nodes()`, `info()`, and `ping()` return the inner value directly, and transport/remote errors raise `BridgeError` (or `PermissionError` on auth failure).

| Method | Return Type & Shape |
|---|---|
| `c.ping()` | `float` — RTT in milliseconds |
| `c.list_nodes(tag=None)` | `list[dict]` — list of node dicts directly (not wrapped in `{"ok": ..., "nodes": ...}`) |
| `c.info(node)` | `dict` — node metadata dict directly (not wrapped in `{"ok": ..., "info": ...}`) |
| `c.ls(node, path=".")` | `dict` — `{"ok": True, "node": str, "path": str, "entries": [{"name", "type", "size", "mtime"}, ...]}` |
| `c.exec(node, cmd, ...)` | `dict` — `{"ok": bool, "node": str, "exit_code": int, "stdout": str, "stderr": str, "cwd": str, "duration_ms": int, "timed_out": bool, "truncated": bool}` |
| `c.upload(node, local_path, remote_path, ...)` | `dict` — `{"ok": True, "node": str, "local_path": str, "remote_path": str, "size": int, "sha256": str, "duration_ms": int}` |
| `c.download(node, remote_path, local_path, ...)` | `dict` — `{"ok": True, "node": str, "remote_path": str, "local_path": str, "size": int, "sha256": str, "duration_ms": int}` |

---

## 5. Error Handling Guide

| Error / Condition | Meaning & Recommended Agent Action |
|---|---|
| `"unauthorized"` | Wrong `PYRELAY_TOKEN`. Ask the user to verify the token. |
| `"node '<id>' not found or offline"` | Target server disconnected or name differs. Re-run `nodes --json` to check current online nodes. |
| `"timed_out": true` | Command exceeded `--timeout` and was killed. Check if it was waiting for interactive input, or retry with a higher `--timeout`. |
| `"path '...' is outside allowed root"` | Target server runs with `--allowed-root`. Read `allowed_root` from `nodes --json` and keep all paths inside it. |
| `"server is in read-only mode"` / `"command execution is disabled"` | Target server restricts writes/exec. Inform the user or use read-only operations (`ls`, `download`). |
| Connection refused / timeout | Bridge unreachable or wrong `PYRELAY_HOST`/`PYRELAY_PORT` (or TLS mismatch). Verify host, port, and whether `--tls` is required. |
