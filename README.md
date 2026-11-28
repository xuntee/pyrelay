# pyrelay

轻量级、零第三方依赖、对 AI Agent 友好的安全反向中继与远程操作工具（类 `socat` / 反向通道，但原生支持多服务端选择、结构化命令执行、分块文件传输与端到端认证加密）。

> **AI Agent 使用入口**：拉取本仓库后，直接让 Agent 阅读根目录的 [`AGENTS.md`](./AGENTS.md)，并告知中转 IP、端口和 Token 即可自动上手操作。
>
> **给 Agent 的一句话提示词示例**：
> ```text
> 请拉取 https://github.com/xuntee/pyrelay 并阅读其中的 AGENTS.md。
> 中转地址：<IP>:9981，Token：<YOUR_TOKEN>。
> 先列出所有在线服务端，然后帮我检查 gpu-01 上的磁盘和 GPU 状态。
> ```

## 架构概览

```text
+------------------+           +-------------------+           +--------------------+
|  Target Server 1 |  --TLS/   |                   |  <--TLS/  |   Client / Agent   |
|   (server.py)    |  E2E--->  |   Relay Bridge    |   E2E--   |    (client.py)     |
+------------------+           |    (bridge.py)    |           |  CLI / SDK / REPL  |
                               |                   |           +--------------------+
+------------------+           |  Node Registry &  |
|  Target Server N |  ------>  |   Frame Router    |
|   (server.py)    |           +-------------------+
+------------------+
```

- **`bridge.py`（中转端）**：部署在公网机器上，维护在线服务端节点注册表，负责双向认证与按 `node_id` 路由请求。
- **`server.py`（目标服务端）**：**单文件独立脚本，零第三方依赖**，直接拷贝到任意内网 Linux / macOS / Windows 机器即可运行；支持断线自动重连、心跳保活、命令执行、分块文件传输及安全沙箱限制。
- **`client.py`（客户端 / Agent 端）**：**单文件独立脚本**，同时提供 Agent 友好的 CLI（`--json` 结构化输出 + 环境变量配置）、可导入的 Python SDK（`BridgeClient`）以及人工交互式 `shell`。

---

## 核心特性

1. **极低环境依赖**：三个脚本均仅使用 Python 3.7+ 标准库，无需 `pip install`，无需 `socat` 或 SSH 配置。
2. **多服务端管理与自由切换**：
   - 多台目标机通过 `--name` 和 `--tags` 同时注册到同一个 `bridge.py`。
   - 客户端可通过 `nodes` 查看在线列表、按标签过滤，并通过 `--node <id>` 或交互式 `/use <id>` 随时切换目标服务端。
3. **安全设计**：
   - **双向 Challenge-Response 认证**：基于 `HMAC-SHA256` + 双方 32 字节随机 Nonce，明文 Token 永不上网，防重放与中间人攻击。
   - **会话级认证加密**：每次连接通过 `HKDF-SHA256` 派生独立的收发加密密钥与 MAC 密钥，采用 `SHA256-CTR` + `Encrypt-then-MAC (HMAC-SHA256)` + 严格单调递增序列号保护所有帧（包含二进制文件块）。
   - **可选 TLS 1.2/1.3**：支持 `--tls-cert` / `--tls-key` 与 `--tls` / `--ca-cert` 叠加标准 TLS 传输加密。
   - **最小权限控制**：目标端支持 `--allowed-root <dir>`（目录沙箱，防止路径穿越）、`--read-only`（仅允许查看和下载）、`--disable-exec`（仅允许文件传输）。
4. **安全可靠的文件传输**：
   - 256 KiB 分块流式传输，支持大文件且不占高内存。
   - 端到端 **SHA-256 校验** + 临时文件原子替换（`os.replace`），可选 `--compress`（zlib 压缩）。
5. **AI Agent 友好**：
   - 全命令支持 `--json` 输出结构化结果（`ok`, `exit_code`, `stdout`, `stderr`, `cwd`, `duration_ms`, `timed_out`, `truncated`）。
   - 命令支持 `--timeout`（超时自动清理进程树，防止挂死）、`--max-output`（防止超大输出撑爆上下文）、`--cwd`、`--env`、`--stdin-file`。
   - 原生支持环境变量 `PYRELAY_HOST`、`PYRELAY_PORT`、`PYRELAY_TOKEN`、`PYRELAY_NODE`，减少 Agent 重复传参。

---

## 快速开始

### 1. 启动中转服务（公网服务器）

```bash
python3 bridge.py --port 9981 --token "your-strong-secret-token"
```

> 如果不传 `--token`，`bridge.py` 会自动生成一个随机 Token 并打印到日志中。

### 2. 在目标机器上启动服务端（只需拷贝 `server.py` 一个文件）

支持**精简位置参数**（重启后快速拉起，省略节点名时自动获取 `hostname`；自动校验 IP/域名以及 Token 强度：长度 > 8 且包含字母+数字+特殊符号）：

```bash
# 精简启动（指定节点名）
python3 server.py <BRIDGE_IP> "<TOKEN>" gpu-01

# 极简启动（自动获取系统 hostname，支持域名及 host:port）
python3 server.py bridge.example.com "<TOKEN>"
python3 server.py bridge.example.com:9981 "<TOKEN>"
```

也支持完整参数模式：

```bash
# 服务器 A（例如 GPU 开发机）
python3 server.py --host <BRIDGE_IP> --port 9981 --token "<TOKEN>" --name gpu-01 --tags gpu,linux

# 服务器 B（例如只读日志机，限制在 /var/log 目录）
python3 server.py --host <BRIDGE_IP> --port 9981 --token "<TOKEN>" --name log-01 --tags prod --allowed-root /var/log --read-only
```

### 3. 客户端操作（CLI / Agent 调用）

建议先设置环境变量：

```bash
export PYRELAY_HOST=<BRIDGE_IP>
export PYRELAY_PORT=9981
export PYRELAY_TOKEN="your-strong-secret-token"
```

常用命令：

```bash
# 查看所有在线服务端
python3 client.py nodes
python3 client.py nodes --json

# 按标签筛选服务端
python3 client.py nodes --tag gpu --json

# 在指定服务端执行命令（Agent 推荐加 --json）
python3 client.py exec --node gpu-01 --timeout 30 --json -- nvidia-smi

# 指定工作目录和环境变量执行命令
python3 client.py exec --node gpu-01 --cwd /workspace --env CUDA_VISIBLE_DEVICES=0 --json -- python3 train.py

# 查看远程目录
python3 client.py ls --node gpu-01 /workspace --json

# 上传文件（自动建目录 + SHA-256 校验）
python3 client.py upload --node gpu-01 ./local_script.py /workspace/script.py --compress --json

# 下载文件（SHA-256 校验）
python3 client.py download --node gpu-01 /workspace/result.json ./result.json --json

# 启动人工交互式多节点 Shell
python3 client.py shell
```

---

## Python SDK（供 Agent 工具 / 自动化脚本调用）

```python
from client import BridgeClient

with BridgeClient(host="127.0.0.1", port=9981, token="your-strong-secret-token") as c:
    # 1. 列出在线节点
    nodes = c.list_nodes()
    print("Online:", [n["node_id"] for n in nodes])

    # 2. 选择节点执行命令
    res = c.exec("gpu-01", "uname -a", timeout=15)
    print(res["exit_code"], res["stdout"])

    # 3. 上传与下载文件
    c.upload("gpu-01", "train.py", "/tmp/train.py", compress=True)
    c.download("gpu-01", "/tmp/output.log", "./output.log")
```

---

## 启用 TLS 加密（可选）

使用 `openssl` 生成自签名证书：

```bash
openssl req -x509 -newkey rsa:2048 -keyout key.pem -out cert.pem -days 365 -nodes -subj "/CN=pyrelay"
```

启动时附加 TLS 参数：

```bash
# 中转端
python3 bridge.py --port 9981 --token "secret" --tls-cert cert.pem --tls-key key.pem

# 服务端（正式环境传 --ca-cert cert.pem；测试环境可传 --tls-insecure）
python3 server.py --host <BRIDGE_IP> --port 9981 --token "secret" --name node-1 --tls --ca-cert cert.pem

# 客户端
python3 client.py --host <BRIDGE_IP> --port 9981 --token "secret" --tls --ca-cert cert.pem nodes
```

---

## 运行测试

```bash
python3 -m unittest discover -s tests -v
```
