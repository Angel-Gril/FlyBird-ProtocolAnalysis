"""Offline checks for refresh diagnostics and last-good output protection."""
import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
import urllib.error
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import apex_fetch as fetch


class RefreshTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        for name in ("api.crt", "api.key", "sub.crt", "sub.key"):
            (root / name).touch()
        self.out = root / "last.yaml"
        self.out.write_bytes(b"previous")
        self.config = {
            "APEX_EMAIL": "example@example.invalid", "APEX_PASSWORD": "fixture",
            "CERT_DIR": str(root), "MIN_NODES": "1", "OUT": str(self.out),
            "API_BASE": "https://api.example.invalid", "SUB_BASE": "https://sub.example.invalid",
        }

    def run_cli(self, responses, source="both", *extra):
        messages = io.StringIO()
        with patch.object(sys, "argv", ["apex_fetch.py", "--source", source, *extra]), \
                patch.object(fetch, "load_config", return_value=self.config), \
                patch.object(fetch, "http", side_effect=responses), \
                contextlib.redirect_stdout(messages):
            code = fetch.main()
        return code, messages.getvalue()

    def test_both_unavailable_does_not_publish_even_with_zero_threshold(self):
        self.config["MIN_NODES"] = "0"
        failure = urllib.error.URLError(TimeoutError("timed out"))
        code, log = self.run_cli([failure, failure])
        self.assertEqual(self.out.read_bytes(), b"previous")
        self.assertEqual(code, 1)
        self.assertIn("超时", log)
        self.assertIn("未取得可用配置", log)
        self.assertNotIn("继续仅用 v2", log)
        self.assertNotIn("节点数 0", log)

    def test_download_rejected_does_not_print_account_or_credentials(self):
        account = {"email": "private@example.invalid", "token": "synthetic-value"}
        body = json.dumps({"data": dict(account, auth_data="synthetic-auth")}).encode()
        code, log = self.run_cli([(200, body), (200, body), (403, b"denied"),
                                  (200, body), (404, b"missing")])
        self.assertEqual(code, 1)
        self.assertIn("HTTP 403", log)
        self.assertIn("HTTP 404", log)
        for value in ("synthetic-value", "synthetic-auth", account["email"]):
            self.assertNotIn(value, log)
        self.assertEqual(self.out.read_bytes(), b"previous")

    def test_invalid_responses_keep_the_body_private(self):
        for source in ("v1", "v2"):
            with self.subTest(source=source):
                code, log = self.run_cli([(200, b"private-unparseable-body")], source)
                self.assertEqual(code, 1)
                self.assertNotIn("private-unparseable-body", log)

    def test_timeouts_identify_stage_and_hide_request_details(self):
        body = json.dumps({"data": {"auth_data": "fixture", "token": "fixture"}}).encode()
        for stage, count in (("登录", 0), ("账户查询", 1), ("订阅下载", 2)):
            with self.subTest(stage=stage):
                responses = [(200, body)] * count + [TimeoutError("sensitive-url")]
                code, log = self.run_cli(responses, "v2")
                self.assertEqual(code, 1)
                self.assertIn(stage + "：请求超时", log)
                self.assertNotIn("sensitive-url", log)

    def test_invalid_node_does_not_expose_private_fields(self):
        yaml = "proxies:\n  - name: test\n    password: synthetic-password\n"
        with patch.object(fetch, "fetch_v2", return_value=yaml):
            code, log = self.run_cli([], "v2")
        self.assertEqual(code, 1)
        self.assertIn("节点缺少字段", log)
        self.assertNotIn("synthetic-password", log)

    def test_test_mode_never_writes_a_raw_export(self):
        raw = self.out.with_name("raw.txt")
        proxy = {"type": "test", "name": "x", "server": "example.invalid", "port": 443}
        with patch.object(fetch, "fetch_v1", return_value=("fixture", {})), \
                patch.object(fetch.v1_legacy, "parse_plaintext", return_value=([proxy], {}, 0)), \
                patch.object(fetch.v1_legacy, "filter_globally_resolvable", return_value=([proxy], 0)):
            code, _ = self.run_cli([], "v1", "--test", "--raw-v1", str(raw))
        self.assertEqual(code, 0)
        self.assertFalse(raw.exists())
        self.assertEqual(self.out.read_bytes(), b"previous")

    def test_valid_v2_still_publishes_when_legacy_fails(self):
        yaml = "proxies:\n  - name: example\n    type: test\n    server: example.invalid\n    port: 443\n"
        with patch.object(fetch, "fetch_v2", return_value=yaml):
            code, _ = self.run_cli([(404, b"missing")])
        self.assertEqual(code, 0)
        self.assertEqual(self.out.read_text(), yaml)


if __name__ == "__main__":
    unittest.main()
