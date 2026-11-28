#!/usr/bin/env python3
"""End-to-end tests for pyrelay (bridge.py, server.py, client.py)."""

import hashlib
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import bridge
import server
import client as cli


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class TestAiBridgeE2E(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmpdir = tempfile.TemporaryDirectory()
        cls.port = _free_port()
        cls.token = "test-super-secret-token-2026"

        # Start relay bridge
        cls.bridge = bridge.BridgeServer("127.0.0.1", cls.port, cls.token)
        cls.bridge_thread = threading.Thread(target=cls.bridge.start, daemon=True)
        cls.bridge_thread.start()
        time.sleep(0.3)

        # Node A: unrestricted workspace
        cls.dir_a = os.path.join(cls.tmpdir.name, "node_a")
        os.makedirs(cls.dir_a, exist_ok=True)
        cls.srv_a = server.AgentServer(
            host="127.0.0.1",
            port=cls.port,
            token=cls.token,
            name="node-a",
            tags=["gpu", "dev"],
            allowed_root=cls.dir_a,
        )
        cls.srv_a_thread = threading.Thread(target=cls.srv_a.run_forever, daemon=True)
        cls.srv_a_thread.start()

        # Node B: read-only server with a pre-existing file
        cls.dir_b = os.path.join(cls.tmpdir.name, "node_b")
        os.makedirs(cls.dir_b, exist_ok=True)
        with open(os.path.join(cls.dir_b, "hello.txt"), "wb") as f:
            f.write(b"hello from node-b\n")
        cls.srv_b = server.AgentServer(
            host="127.0.0.1",
            port=cls.port,
            token=cls.token,
            name="node-b",
            tags=["readonly"],
            allowed_root=cls.dir_b,
            readonly=True,
        )
        cls.srv_b_thread = threading.Thread(target=cls.srv_b.run_forever, daemon=True)
        cls.srv_b_thread.start()

        # Wait until both nodes are registered
        deadline = time.time() + 10.0
        while time.time() < deadline:
            try:
                with cli.BridgeClient("127.0.0.1", cls.port, cls.token) as c:
                    ids = {n["node_id"] for n in c.list_nodes()}
                    if {"node-a", "node-b"}.issubset(ids):
                        break
            except Exception:
                pass
            time.sleep(0.1)

    @classmethod
    def tearDownClass(cls):
        cls.srv_a.stop()
        cls.srv_b.stop()
        cls.bridge.stop()
        time.sleep(0.2)
        cls.tmpdir.cleanup()

    def test_01_wrong_token_rejected(self):
        with self.assertRaises(PermissionError):
            with cli.BridgeClient("127.0.0.1", self.port, "wrong-token"):
                pass

    def test_02_list_nodes_and_tags(self):
        with cli.BridgeClient("127.0.0.1", self.port, self.token) as c:
            rtt = c.ping()
            self.assertGreaterEqual(rtt, 0.0)
            nodes = c.list_nodes()
            ids = [n["node_id"] for n in nodes]
            self.assertEqual(ids, ["node-a", "node-b"])

            gpu_nodes = c.list_nodes(tag="gpu")
            self.assertEqual([n["node_id"] for n in gpu_nodes], ["node-a"])

            info = c.info("node-a")
            self.assertEqual(info["node_id"], "node-a")
            self.assertEqual(info["tags"], ["gpu", "dev"])

    def test_03_exec_structured_and_special_markers(self):
        with cli.BridgeClient("127.0.0.1", self.port, self.token) as c:
            # Output containing old prototype delimiter ===END=== must not break framing
            py = f'"{sys.executable}"'
            res = c.exec(
                "node-a",
                f'{py} -c "import os, sys; print(\'===END===\\n\' + os.environ[\'MY_VAR\']); sys.stderr.write(\'warn\\n\')"',
                env={"MY_VAR": "agent_ok"},
            )
            self.assertTrue(res["ok"])
            self.assertEqual(res["exit_code"], 0)
            self.assertIn("===END===", res["stdout"])
            self.assertIn("agent_ok", res["stdout"])
            self.assertIn("warn", res["stderr"])

            # Non-zero exit code
            res_fail = c.exec("node-a", f'{py} -c "import sys; sys.exit(7)"')
            self.assertFalse(res_fail["ok"])
            self.assertEqual(res_fail["exit_code"], 7)

            # Stdin support
            res_in = c.exec(
                "node-a",
                f'{py} -c "import sys; print(sys.stdin.read().upper())"',
                stdin_data=b"hello stdin",
            )
            self.assertTrue(res_in["ok"])
            self.assertIn("HELLO STDIN", res_in["stdout"])

    def test_04_exec_timeout_and_truncation(self):
        with cli.BridgeClient("127.0.0.1", self.port, self.token) as c:
            py = f'"{sys.executable}"'
            res_to = c.exec("node-a", f'{py} -c "import time; time.sleep(10)"', timeout=0.6)
            self.assertFalse(res_to["ok"])
            self.assertTrue(res_to["timed_out"])

            res_trunc = c.exec(
                "node-a",
                f'{py} -c "print(\'A\' * 5000)"',
                max_output=256,
            )
            self.assertTrue(res_trunc["truncated"])
            self.assertEqual(len(res_trunc["stdout"]), 256)

    def test_05_multichunk_binary_upload_download_and_compress(self):
        local_src = os.path.join(self.tmpdir.name, "payload.bin")
        local_dst = os.path.join(self.tmpdir.name, "downloaded.bin")
        # 700 KiB random+repetitive binary data (spans 3 chunks)
        raw_data = os.urandom(350 * 1024) + (b"ai_bridge_data_" * 24000)
        expected_sha = hashlib.sha256(raw_data).hexdigest()
        with open(local_src, "wb") as f:
            f.write(raw_data)

        with cli.BridgeClient("127.0.0.1", self.port, self.token) as c:
            up = c.upload("node-a", local_src, "sub/dir/payload.bin", mkdir=True, compress=True)
            self.assertTrue(up["ok"])
            self.assertEqual(up["size"], len(raw_data))
            self.assertEqual(up["sha256"], expected_sha)

            ls_res = c.ls("node-a", "sub/dir")
            names = [e["name"] for e in ls_res["entries"]]
            self.assertIn("payload.bin", names)

            dl = c.download("node-a", "sub/dir/payload.bin", local_dst, compress=True)
            self.assertTrue(dl["ok"])
            self.assertEqual(dl["size"], len(raw_data))
            self.assertEqual(dl["sha256"], expected_sha)

        with open(local_dst, "rb") as f:
            self.assertEqual(f.read(), raw_data)

    def test_06_empty_file_transfer(self):
        empty_src = os.path.join(self.tmpdir.name, "empty.txt")
        empty_dst = os.path.join(self.tmpdir.name, "empty_dl.txt")
        open(empty_src, "wb").close()

        with cli.BridgeClient("127.0.0.1", self.port, self.token) as c:
            up = c.upload("node-a", empty_src, "empty.txt")
            self.assertEqual(up["size"], 0)
            dl = c.download("node-a", "empty.txt", empty_dst)
            self.assertEqual(dl["size"], 0)
            self.assertEqual(os.path.getsize(empty_dst), 0)

    def test_07_security_sandbox_and_readonly(self):
        with cli.BridgeClient("127.0.0.1", self.port, self.token) as c:
            # Path traversal outside allowed_root must be blocked
            with self.assertRaises(cli.BridgeError):
                c.ls("node-a", "../../")
            with self.assertRaises(cli.BridgeError):
                c.download("node-a", "../node_b/hello.txt", os.path.join(self.tmpdir.name, "x.txt"))

            # Read-only server blocks exec & upload, allows download & ls
            with self.assertRaises(cli.BridgeError):
                c.exec("node-b", "echo hi")
            tmp_up = os.path.join(self.tmpdir.name, "try_up.txt")
            with open(tmp_up, "wb") as f:
                f.write(b"nope")
            with self.assertRaises(cli.BridgeError):
                c.upload("node-b", tmp_up, "try_up.txt")

            dl_ro = os.path.join(self.tmpdir.name, "ro_hello.txt")
            res = c.download("node-b", "hello.txt", dl_ro)
            self.assertTrue(res["ok"])
            with open(dl_ro, "rb") as f:
                self.assertEqual(f.read(), b"hello from node-b\n")

            # Offline / unknown node
            with self.assertRaises(cli.BridgeError):
                c.exec("no-such-node", "echo hi")

    def test_08_cli_json_interface(self):
        env = os.environ.copy()
        env["PYRELAY_HOST"] = "127.0.0.1"
        env["PYRELAY_PORT"] = str(self.port)
        env["PYRELAY_TOKEN"] = self.token

        out = subprocess.check_output(
            [sys.executable, os.path.join(ROOT, "client.py"), "nodes", "--json"],
            env=env,
            text=True,
        )
        data = json.loads(out)
        self.assertTrue(data["ok"])
        self.assertEqual(data["count"], 2)

        out_exec = subprocess.check_output(
            [
                sys.executable,
                os.path.join(ROOT, "client.py"),
                "exec",
                "--json",
                "--node",
                "node-a",
                "--",
                sys.executable,
                "-c",
                "print('你好 (pyrelay)', 123+456)",
            ],
            env=env,
            text=True,
            encoding="utf-8",
        )
        exec_data = json.loads(out_exec)
        self.assertTrue(exec_data["ok"])
        self.assertEqual(exec_data["stdout"].strip(), "你好 (pyrelay) 579")

    def test_09_server_shorthand_cli_and_validation(self):
        # Shorthand with IP, token, explicit node name
        a1 = server.parse_args(["198.51.100.10", "Abcd@2026", "gpu-01"])
        self.assertEqual(a1.host, "198.51.100.10")
        self.assertEqual(a1.port, server.DEFAULT_PORT)
        self.assertEqual(a1.token, "Abcd@2026")
        self.assertEqual(a1.name, "gpu-01")

        # Shorthand with domain, auto hostname, and host:port
        a2 = server.parse_args(["bridge.example.com", "Abcd@2026"])
        self.assertEqual(a2.host, "bridge.example.com")
        self.assertEqual(a2.port, server.DEFAULT_PORT)
        self.assertEqual(a2.name, socket.gethostname())

        a3 = server.parse_args(["bridge.example.com:9988", "Abcd@2026"])
        self.assertEqual(a3.host, "bridge.example.com")
        self.assertEqual(a3.port, 9988)

        # Invalid hosts must be rejected
        for bad_host in ("not_a_host", "999.999.1.1", "Abcd@2026", "bad host.com"):
            with self.assertRaises(ValueError):
                server.parse_args([bad_host, "Abcd@2026"])

        # Weak tokens must be rejected (<=8 chars, missing digit, missing letter, missing symbol)
        for bad_token in ("Ab@12345", "abcdefghi", "123456789", "Abcdef123", "123456@78", "Abcd @2026"):
            with self.assertRaises(ValueError):
                server.parse_args(["198.51.100.10", bad_token])


if __name__ == "__main__":
    unittest.main(verbosity=2)
