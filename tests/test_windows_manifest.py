"""Offline Windows component integrity checks with synthetic files."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools" / "windows"))
import verify_build


class ManifestTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "app"
        (self.root / "data").mkdir(parents=True)
        self.entries = []
        for name in ("Apex.exe", "ApexCore.exe", "data/app.so"):
            data = name.encode()
            (self.root / name).write_bytes(data)
            self.entries.append({"path": name, "size": len(data),
                                 "sha256": hashlib.sha256(data).hexdigest()})
        self.manifest = {"schema": 1, "files": self.entries,
                         "core_sha256": self.entries[1]["sha256"]}
        self.path = self.root / "apex-windows-components.json"

    def check(self):
        self.path.write_text(json.dumps(self.manifest), encoding="utf-8")
        result = verify_build.Result()
        verify_build.check_manifest(self.root, result)
        return result.checks["component_manifest"]

    def test_manifest_and_corrupt_non_executable(self):
        self.assertTrue(self.check()["ok"])
        (self.root / "data/app.so").write_bytes(b"x" * self.entries[-1]["size"])
        self.assertFalse(self.check()["ok"])
        (self.root / "data/app.so").unlink()
        self.assertFalse(self.check()["ok"])

    def test_size_and_summary_must_match(self):
        self.entries[-1]["size"] += 1
        self.assertFalse(self.check()["ok"])
        self.entries[-1]["size"] -= 1
        self.manifest["core_sha256"] = "0" * 64
        self.assertFalse(self.check()["ok"])

    def test_invalid_paths_and_duplicate_entries(self):
        for name in ("../outside", r"C:\outside", r"\outside", "Apex.exe", "apex.exe"):
            with self.subTest(name=name):
                self.entries.append(dict(self.entries[0], path=name))
                self.assertFalse(self.check()["ok"])
                self.entries.pop()

    def test_required_manifest_fails_closed(self):
        for content in (None, "{", '{"files": []}'):
            with self.subTest(content=content):
                if content is not None:
                    self.path.write_text(content, encoding="utf-8")
                result = verify_build.Result()
                verify_build.check_manifest(self.root, result, required=True)
                self.assertFalse(result.ok)

    def test_legacy_without_manifest_is_explicitly_skipped(self):
        result = verify_build.Result()
        verify_build.check_manifest(self.root, result)
        self.assertTrue(result.ok)
        self.assertIn("跳过", result.checks["component_manifest"]["detail"])


if __name__ == "__main__":
    unittest.main()
