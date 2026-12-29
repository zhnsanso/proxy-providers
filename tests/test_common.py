from __future__ import annotations

import http.server
import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path

import yaml

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS))

import common  # noqa: E402


class YamlDumpTests(unittest.TestCase):
    def test_dump_yaml_roundtrips_multiline_and_scalar_strings(self) -> None:
        data = {
            "proxies": [
                {
                    "name": "node-1",
                    "ca": "-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----\n",
                    "note": "line one\nline two",
                    "empty": "",
                    "flag": True,
                    "port": 443,
                    "list": ["a", "b"],
                    "block": "block\n",
                }
            ]
        }
        text = common.dump_yaml(data)
        parsed = yaml.safe_load(text)
        self.assertEqual(parsed, data)
        self.assertIn("ca: |\n", text)
        self.assertIn("note: |-\n", text)
        self.assertNotIn("null", text)

    def test_header_and_provider_yaml(self) -> None:
        proxies = [{"name": "VPNGate-01", "ca": "line\n"}]
        text = common.dump_provider_yaml(proxies, header="first line\n\nthird line")
        self.assertTrue(
            text.startswith("# first line\n#\n# third line\nproxies:\n")
        )
        self.assertEqual(yaml.safe_load(text), {"proxies": proxies})
        self.assertEqual(common.dump_yaml({"a": 1}), "a: 1\n")


class AtomicWriteTests(unittest.TestCase):
    def test_atomic_write_text_and_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "nested" / "file.txt"
            common.atomic_write_text(target, "first")
            self.assertEqual(target.read_text(encoding="utf-8"), "first")
            common.atomic_write_text(target, "second")
            self.assertEqual(target.read_text(encoding="utf-8"), "second")
            self.assertEqual([p.name for p in target.parent.iterdir()], ["file.txt"])

            json_path = Path(tmp) / "out" / "meta.json"
            payload = {"name": "VPNGate", "count": 2, "items": [1, 2]}
            common.atomic_write_json(json_path, payload)
            self.assertEqual(json.loads(json_path.read_text(encoding="utf-8")), payload)
            self.assertTrue(json_path.read_text(encoding="utf-8").endswith("\n"))


class _Handler(http.server.BaseHTTPRequestHandler):
    payload = b""
    declared_length: int | None = None

    def do_GET(self) -> None:
        if self.path == "/missing":
            self.send_error(404)
            return
        self.send_response(200)
        if self.declared_length is not None:
            self.send_header("Content-Length", str(self.declared_length))
        else:
            self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(self.payload)

    def log_message(self, format: str, *args: object) -> None:
        pass


class DownloadBoundedTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=5)

    def setUp(self) -> None:
        _Handler.payload = b"hello world"
        _Handler.declared_length = len(_Handler.payload)

    def test_downloads_within_limit(self) -> None:
        data, final_url = common.download_bounded(
            f"{self.base}/ok", timeout=5.0, max_bytes=11
        )
        self.assertEqual(data, b"hello world")
        self.assertEqual(final_url, f"{self.base}/ok")

    def test_rejects_oversized_declared_length(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "exceeds"):
            common.download_bounded(f"{self.base}/ok", timeout=5.0, max_bytes=5)

    def test_rejects_oversized_stream_without_length(self) -> None:
        _Handler.declared_length = None
        _Handler.payload = b"x" * 200_000
        with self.assertRaisesRegex(RuntimeError, "exceeds"):
            common.download_bounded(f"{self.base}/ok", timeout=5.0, max_bytes=100_000)

    def test_propagates_http_errors(self) -> None:
        with self.assertRaises(Exception):
            common.download_bounded(f"{self.base}/missing", timeout=5.0, max_bytes=100)


if __name__ == "__main__":
    unittest.main()
