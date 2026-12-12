"""Offline CLI integration checks. No network or installed user configuration."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

import yaml


ROOT = Path(__file__).resolve().parents[1]


class LocalRefreshTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.out = self.base / "out"
        self.out.mkdir()
        self.env = {k: v for k, v in os.environ.items() if not k.upper().startswith("APEX_")}
        self.env.update(APEX_LOCAL_DIR=str(self.base), PYTHONUTF8="1", PYTHONDONTWRITEBYTECODE="1")
        (self.base / "config").write_text("SOURCE=v2\n", encoding="utf-8")
        (self.out / "v2.yaml").write_text("proxies: []\n", encoding="utf-8")

    def test_missing_inputs_are_named_without_values(self):
        flow = yaml.safe_load((ROOT / ".github/workflows/fetch.yml").read_text(encoding="utf-8"))
        steps = flow["jobs"]["fetch"]["steps"]
        step = next(s for s in steps if "--check-inputs" in s.get("run", ""))
        env = dict(self.env)
        fields = set(step["env"])
        self.assertEqual(fields, {"APEX_EMAIL", "APEX_PASSWORD", "APEX_API_CERT_B64",
                                  "APEX_API_KEY_B64", "APEX_SUB_CERT_B64", "APEX_SUB_KEY_B64"})
        for field in fields:
            env[field] = "synthetic-sensitive-value"
        cmd = [sys.executable, "scripts/_check_env.py", "--check-inputs"]
        for missing in [None, *sorted(fields)]:
            with self.subTest(missing=missing):
                current = env.copy()
                if missing:
                    current[missing] = " "
                result = subprocess.run(cmd, cwd=ROOT, env=current, capture_output=True,
                                        encoding="utf-8", timeout=10)
                self.assertEqual(result.returncode, 2 if missing else 0)
                self.assertNotIn("synthetic-sensitive-value", result.stdout + result.stderr)
                if missing:
                    self.assertIn(missing, result.stdout)

    def assert_failed_run(self, command):
        result = subprocess.run(command, cwd=ROOT, env=self.env, timeout=25,
                                capture_output=True, encoding="utf-8", errors="replace")
        self.assertIn("APEX_EMAIL", result.stdout + result.stderr)
        self.assertEqual(result.returncode, 2)
        self.assertNotIn("v2.yaml", result.stdout)
        self.assertEqual((self.out / "v2.yaml").read_text(), "proxies: []\n")

    @unittest.skipUnless(shutil.which("pwsh"), "PowerShell unavailable")
    def test_windows_preserves_error_with_cached_file(self):
        self.assert_failed_run(["pwsh", "-NoProfile", "-NonInteractive", "-File",
                                "scripts/local.ps1", "run", "-Source", "v2"])

    @unittest.skipIf(os.name == "nt" or not shutil.which("bash"), "requires POSIX Bash")
    def test_bash_preserves_error_with_cached_file(self):
        self.assert_failed_run(["bash", "scripts/local.sh", "run", "--source", "v2"])

    def test_partial_success_is_reported_separately_from_cached_outputs(self):
        # Use a local stub in place of the network client, with the real wrapper and summary.
        fake = self.base / "fixture"
        (fake / "src").mkdir(parents=True)
        (fake / "scripts").mkdir()
        (fake / "src/apex_fetch.py").write_text(
            "from pathlib import Path\nimport sys\n"
            "source=sys.argv[sys.argv.index('--source')+1]\n"
            "if source == 'v1': sys.exit(1)\n"
            "Path(sys.argv[sys.argv.index('--out')+1]).write_text('proxies: []')\n",
            encoding="utf-8")
        for script in ("local.sh", "local.ps1", "_summary.py"):
            shutil.copyfile(ROOT / "scripts" / script, fake / "scripts" / script)
        (self.out / "v1.yaml").write_text("proxies: []", encoding="utf-8")
        commands = []
        if shutil.which("pwsh"):
            commands.append(["pwsh", "-NoProfile", "-NonInteractive", "-File",
                             "scripts/local.ps1", "run", "-Source", "all"])
        if os.name != "nt" and shutil.which("bash"):
            commands.append(["bash", "scripts/local.sh", "run", "--source", "all"])
        if not commands:
            self.skipTest("No supported shell")
        for cmd in commands:
            with self.subTest(shell=cmd[0]):
                r = subprocess.run(cmd, cwd=fake, env=self.env, timeout=30,
                                   capture_output=True, encoding="utf-8", errors="replace")
                self.assertEqual(r.returncode, 1, r.stderr)
                self.assertIn("v2.yaml", r.stdout)
                self.assertIn("both.yaml", r.stdout)
                self.assertNotIn("v1.yaml", r.stdout)

    def test_summary_does_not_include_other_sources_or_raw_parse_errors(self):
        (self.out / "v1.yaml").write_text("proxies: [private-fixture", encoding="utf-8")
        cmd = [sys.executable, "scripts/_summary.py", str(self.out)]
        good = subprocess.run(cmd + ["v2"], cwd=ROOT, env=self.env, capture_output=True, encoding="utf-8", timeout=10)
        self.assertEqual(good.returncode, 0)
        self.assertIn("v2.yaml", good.stdout)
        self.assertNotIn("v1.yaml", good.stdout)
        bad = subprocess.run(cmd + ["v1"], cwd=ROOT, env=self.env, capture_output=True, encoding="utf-8", timeout=10)
        self.assertNotEqual(bad.returncode, 0)
        self.assertNotIn("private-fixture", bad.stdout + bad.stderr)


if __name__ == "__main__":
    unittest.main()
